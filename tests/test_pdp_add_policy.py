"""PDP.add_policy / PDP(policies=) are enforced by the evaluator (FEAT-109 M2)."""

import asyncio
import inspect
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
import yaml
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

import navigator_auth.rs_pep as rs_pep_module
from navigator_auth.abac.guardian import PEP
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import Policy, PolicyEffect
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.evaluator import PolicyEvaluator, PolicyLoader
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.resources import CredentialSubjectError, ResourceType
from navigator_auth.abac.policyhandler import PolicyReloadView
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
from navigator_auth.conf import AUTH_SESSION_OBJECT


@pytest.fixture(scope="module", autouse=True)
def _restore_event_loop():
    """pytest-asyncio leaves no current loop; legacy tests call get_event_loop()."""
    yield
    asyncio.set_event_loop(asyncio.new_event_loop())


def _dashboard_policy(name: str = "public_dashboard") -> Policy:
    return Policy(
        name=name,
        effect=PolicyEffect.ALLOW,
        resource=["urn:uri:/dashboard/"],
        priority=5,
    )


def _ctx(username: str = "someone@acme.com", groups=None):
    ctx = MagicMock()
    ctx.user = None
    ctx.userinfo = {"username": username, "groups": list(groups or [])}
    return ctx


@pytest.fixture(autouse=True)
def _stub_audit_log(monkeypatch):
    """Keep PDP tests local; audit-log construction otherwise resolves host DNS."""
    monkeypatch.setattr("navigator_auth.abac.pdp.AuditLog", lambda: MagicMock(log=AsyncMock()))


@pytest.fixture
def pdp_with_storage(_stub_audit_log):
    """Build a PDP with local mocked storage and the native evaluator."""
    storage = AsyncMock()
    storage.load_policies = AsyncMock(return_value=[])
    pdp = PDP(storage=storage)
    pdp._auditlog = MagicMock(log=AsyncMock())
    return pdp


_CREDENTIAL_FAILURE = "Invalid credential subject policy"
# Planted in invalid selectors: it must never reach an exception, a status or a log.
_SENTINEL = "SENTINEL-7c1e-not-a-method"
_GOOD_CREDENTIAL_POLICY = {
    "name": "keyed_api",
    "effect": "allow",
    "resources": ["uri:/api/*"],
    "actions": ["uri:read"],
    "subjects": {"groups": ["*"], "auth_methods": ["apikey"]},
}
_LEGACY_YAML_POLICY = {
    "name": "legacy_dashboard",
    "effect": "allow",
    "resources": ["uri:/dashboard/"],
    "actions": ["uri:read"],
}


def _write_policy_dir(directory: Path, *entries: dict) -> YAMLStorage:
    """Write one YAML file holding ``entries`` and return storage over the directory."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "policies.yaml").write_text(yaml.safe_dump({"version": "1.0", "policies": list(entries)}))
    return YAMLStorage(directory)


def _evaluator_state(pdp: PDP) -> dict:
    """Capture every structure a failed activation must leave untouched."""
    evaluator = pdp.evaluator
    return {
        "registered": [id(policy) for policy in pdp._registered],
        "policies": [id(policy) for policy in pdp._policies],
        "index": [id(policy) for policy in evaluator._index.all()],
        "policies_json": evaluator._policies_json,
        "cache": dict(evaluator._cache),
        "tenant_lru": [(key, id(value)) for key, value in pdp._tenant_evaluators.items()],
        "generation": pdp._generation,
        "published": pdp._published,
    }


@pytest.mark.asyncio
async def test_credential_policy_activation(
    pdp_with_storage: PDP,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Confirm invalid credentials cannot publish part of a policy set."""
    pdp = pdp_with_storage
    good = _write_policy_dir(tmp_path / "good", _GOOD_CREDENTIAL_POLICY)
    bad_selector = {**_GOOD_CREDENTIAL_POLICY, "name": "bad_selector", "subjects": {"auth_methods": [_SENTINEL]}}
    bad = _write_policy_dir(tmp_path / "bad", _GOOD_CREDENTIAL_POLICY, bad_selector)
    legacy = _write_policy_dir(tmp_path / "legacy", _LEGACY_YAML_POLICY)
    db_rows = await good.load_policies()
    pdp.storage.load_policies = AsyncMock(return_value=db_rows)

    # Startup: a valid DB row and a valid constrained YAML row, plus a bad row in the same
    # YAML file. The whole batch is rejected, so the DB row is not published either.
    pdp.yaml_storage = bad
    before = _evaluator_state(pdp)
    with pytest.raises(CredentialSubjectError) as startup:
        await pdp._load_policies()
    assert str(startup.value) == "Invalid credential subject selector"
    assert _evaluator_state(pdp) == before
    assert pdp._published is False
    # Tenant: a cold build with an empty LRU must raise, not fall back to the shared evaluator.
    with pytest.raises(CredentialSubjectError) as tenant:
        await pdp._get_tenant_evaluator(5, 7)
    assert str(tenant.value) == "Invalid credential subject selector"
    assert _evaluator_state(pdp) == before
    assert _SENTINEL not in caplog.text

    # Publish the valid set, then seed a known decision (index, cache, LRU) to protect.
    pdp.storage.load_policies = AsyncMock(return_value=[])
    pdp.yaml_storage = good
    assert await pdp.reload_policies() == 1
    pdp.evaluator.check_access(_ctx(), ResourceType.URI, "/api/x", "uri:read")
    await pdp._get_tenant_evaluator(5, 7)
    assert pdp.evaluator._cache and pdp._tenant_evaluators
    status_before = pdp.reload_status
    before = _evaluator_state(pdp)

    # Reload: the bad file must leave the live decisions, and the status records only the
    # fixed failure text.
    pdp.yaml_storage = bad
    with pytest.raises(CredentialSubjectError):
        await pdp.reload_policies()
    assert _evaluator_state(pdp) == before
    assert pdp.reload_status.last_error == _CREDENTIAL_FAILURE
    assert pdp.reload_status.last_success_at == status_before.last_success_at
    assert pdp.reload_status.policies == status_before.policies
    assert _SENTINEL not in caplog.text

    # Stale capability: the live index holds only legacy rows, so an old extension keeps
    # them usable and blocks every constrained addition and reload.
    pdp.yaml_storage = legacy
    await pdp.reload_policies()
    monkeypatch.setattr(rs_pep_module, "CREDENTIAL_SUBJECTS_V1", False)
    pdp.add_policy(Policy(name="legacy_add", resource=["urn:uri:/dashboard/"]))
    assert pdp.evaluator.check_access(_ctx(), ResourceType.URI, "/dashboard/", "uri:read").allowed
    with pytest.raises(CredentialSubjectError) as masked_add:
        pdp.add_policy(
            ResourcePolicy(
                name="masked_add",
                effect=PolicyEffect.ALLOW,
                resources=["uri:/api/*"],
                actions=["uri:read"],
                subjects={"auth_methods": ["apikey"]},
            )
        )
    assert str(masked_add.value) == "Native credential subjects are unavailable"
    before = _evaluator_state(pdp)
    pdp.yaml_storage = good
    with pytest.raises(CredentialSubjectError) as masked_reload:
        await pdp.reload_policies()
    assert str(masked_reload.value) == "Native credential subjects are unavailable"
    assert _evaluator_state(pdp) == before
    assert pdp.evaluator.check_access(_ctx(), ResourceType.URI, "/dashboard/", "uri:read").allowed

    # Restore the flag: a valid reload replaces the prior decisions and evicts the caches.
    monkeypatch.setattr(rs_pep_module, "CREDENTIAL_SUBJECTS_V1", True)
    generation = pdp._generation
    await pdp.reload_policies()
    names = [policy.name for policy in pdp.evaluator._index.all()]
    assert "keyed_api" in names
    assert "legacy_dashboard" not in names
    assert pdp.evaluator._cache == {}
    assert pdp._tenant_evaluators == {}
    assert pdp._generation > generation
    assert pdp.reload_status.last_error is None


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        (
            {"effect": "allow", "resources": ["uri:/api/*"], "subjects": {"auth_methods": ["apikey"]}},
            "Credential subject policy requires a name",
        ),
        ({**_GOOD_CREDENTIAL_POLICY, "conditions": None}, "Credential subject policy conditions must be a mapping"),
        ({**_GOOD_CREDENTIAL_POLICY, "subjects": {"auth_methods": []}}, "Invalid credential subject selector"),
        ({**_GOOD_CREDENTIAL_POLICY, "subjects": {"api_keys": None}}, "Invalid credential subject selector"),
        ({**_GOOD_CREDENTIAL_POLICY, "subjects": {"auth_methods": [_SENTINEL]}}, "Invalid credential subject selector"),
        (
            {**_GOOD_CREDENTIAL_POLICY, "subjects": {"api_keys": [{"user_id": _SENTINEL}]}},
            "Invalid credential subject selector",
        ),
        ({**_GOOD_CREDENTIAL_POLICY, "auth_methods": ["apikey"]}, "Credential subject selectors belong under subjects"),
        (
            {**_GOOD_CREDENTIAL_POLICY, "policy_type": "policy"},
            "Credential subject selectors require a resource policy",
        ),
        (
            {"name": "classic", "effect": "allow", "resource": "uri:/api/*", "subjects": {"auth_methods": ["apikey"]}},
            "Credential subject selectors require a resource policy",
        ),
    ],
)
@pytest.mark.asyncio
async def test_credential_rejections_are_exact_and_silent(tmp_path, entry, message):
    """Both YAML readers raise the fixed message and never echo the planted value."""
    storage = _write_policy_dir(tmp_path / "case", entry)

    with pytest.raises(CredentialSubjectError) as yaml_exc:
        await storage.load_policies()
    with pytest.raises(CredentialSubjectError) as loader_exc:
        PolicyLoader.load_from_dict({"policies": [entry]})

    assert str(yaml_exc.value) == message
    assert str(loader_exc.value) == message
    assert _SENTINEL not in str(yaml_exc.value) + str(loader_exc.value)


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        (
            {"name": "classic", "effect": "ALLOW", "resource": "uri:/api/*", "auth_methods": ["apikey"]},
            "Credential subjects require a resource policy",
        ),
        (
            {
                "name": "file",
                "policy_type": "file",
                "effect": "ALLOW",
                "resource": "uri:/api/*",
                "subjects": {"auth_methods": ["apikey"]},
            },
            "Credential subjects require a resource policy",
        ),
        (
            {
                "name": "object",
                "policy_type": "object",
                "effect": "ALLOW",
                "objects": ["uri:/api/*"],
                "subjects": {"auth_methods": ["apikey"]},
            },
            "Credential subjects require a resource policy",
        ),
    ],
)
def test_adapter_rejects_non_resource_credential_rows(row, expected):
    """Classic, file and object rows naming a credential selector are refused as a batch."""
    with pytest.raises(CredentialSubjectError) as exc:
        PolicyAdapter.adapt_batch([row])
    assert str(exc.value) == expected


def test_adapter_skipped_constrained_allow_fails_batch():
    """A constrained ALLOW that cannot be adapted rejects the whole batch with no partial result."""
    row = {
        "name": "skipped",
        "policy_type": "resource",
        "effect": "ALLOW",
        "resources": ["uri:/api/*"],
        "actions": 5,
        "subjects": {"auth_methods": ["apikey"]},
    }
    with pytest.raises(CredentialSubjectError) as exc:
        PolicyAdapter.adapt_batch(
            [
                row,
                {
                    "name": "plain",
                    "policy_type": "resource",
                    "effect": "ALLOW",
                    "resources": ["uri:/plain/*"],
                    "actions": ["uri:read"],
                },
            ]
        )
    assert str(exc.value) == "Credential constrained policy could not be adapted"


def test_add_policy_loads_into_evaluator(pdp_with_storage):
    pdp_with_storage.add_policy(_dashboard_policy())
    assert "public_dashboard" in [p.name for p in pdp_with_storage.evaluator._index.all()]


def test_add_policy_returns_adapted_resources(pdp_with_storage):
    loaded = pdp_with_storage.add_policy(_dashboard_policy())

    assert [policy.name for policy in loaded] == ["public_dashboard"]
    assert loaded[0] is pdp_with_storage._registered[0]


def test_add_policy_empty_subject_allows_dashboard(pdp_with_storage):
    pdp_with_storage.add_policy(_dashboard_policy())
    result = pdp_with_storage.evaluator.check_access(_ctx(), ResourceType.URI, "/dashboard/", "uri:read")
    assert result.allowed


@pytest.mark.asyncio
async def test_authorize_dashboard_no_428(pdp_with_storage):
    pdp_with_storage.add_policy(_dashboard_policy())
    request = make_mocked_request("GET", "/dashboard/", app=web.Application())
    session = {AUTH_SESSION_OBJECT: {"username": "someone@acme.com", "groups": []}}

    response = await pdp_with_storage.authorize(request=request, session=session)

    assert response.effect == PolicyEffect.ALLOW


@pytest.mark.asyncio
async def test_authorize_unmatched_still_428(pdp_with_storage):
    pdp_with_storage.add_policy(_dashboard_policy())
    request = make_mocked_request("GET", "/nothing-here", app=web.Application())
    session = {AUTH_SESSION_OBJECT: {"username": "someone@acme.com", "groups": []}}
    with pytest.raises(web.HTTPPreconditionRequired):
        await pdp_with_storage.authorize(request=request, session=session)


def test_constructor_policies_registered(pdp_with_storage):
    policies = [_dashboard_policy()]
    pdp = PDP(storage=pdp_with_storage.storage, policies=policies)
    pdp._auditlog = MagicMock(log=AsyncMock())

    result = pdp.evaluator.check_access(_ctx(), ResourceType.URI, "/dashboard/", "uri:read")

    assert result.allowed
    assert pdp._policies is not policies
    assert [policy.name for policy in pdp._registered] == ["public_dashboard"]


def test_add_policy_duplicate_name_raises(pdp_with_storage):
    pdp_with_storage.add_policy(_dashboard_policy())
    before = [id(policy) for policy in pdp_with_storage._registered]

    with pytest.raises(ValueError, match="already registered"):
        pdp_with_storage.add_policy(_dashboard_policy())

    assert [id(policy) for policy in pdp_with_storage._registered] == before


def test_add_policy_unadaptable_raises(pdp_with_storage):
    invalid = Policy(name="restricted", resource=["urn:uri:/restricted"], context={"username": "u"})

    with pytest.raises(ValueError, match="context"):
        pdp_with_storage.add_policy(invalid)

    assert pdp_with_storage._registered == []
    assert pdp_with_storage.evaluator._index.all() == []


def test_add_policy_rejection_is_atomic(pdp_with_storage):
    pdp_with_storage.add_policy(_dashboard_policy())
    tenant_evaluator = MagicMock()
    pdp_with_storage._tenant_evaluators[(5, 7)] = tenant_evaluator
    pdp_with_storage.evaluator.check_access(_ctx(), ResourceType.URI, "/unrelated", "uri:read")
    snapshots = (
        [id(policy) for policy in pdp_with_storage._registered],
        [id(policy) for policy in pdp_with_storage._policies],
        [id(policy) for policy in pdp_with_storage.evaluator._index.all()],
        pdp_with_storage.evaluator._policies_json,
        dict(pdp_with_storage.evaluator._cache),
        dict(pdp_with_storage._tenant_evaluators),
    )

    invalid_policies = [
        Policy(name="invalid_regex", resource=["urn:uri:/admin["]),
        Policy(name="restricted", resource=["urn:uri:/x"], context={"username": "u"}),
    ]
    for invalid in invalid_policies:
        with pytest.raises(ValueError):
            pdp_with_storage.add_policy(invalid)

    assert [id(policy) for policy in pdp_with_storage._registered] == snapshots[0]
    assert [id(policy) for policy in pdp_with_storage._policies] == snapshots[1]
    assert [id(policy) for policy in pdp_with_storage.evaluator._index.all()] == snapshots[2]
    assert pdp_with_storage.evaluator._policies_json == snapshots[3]
    assert pdp_with_storage.evaluator._cache == snapshots[4]
    assert dict(pdp_with_storage._tenant_evaluators) == snapshots[5]
    denied = pdp_with_storage.evaluator.check_access(_ctx(), ResourceType.URI, "/unrelated", "uri:read")
    assert not denied.allowed


def test_add_policy_invalidates_cache(pdp_with_storage):
    before = pdp_with_storage.evaluator.check_access(_ctx(), ResourceType.URI, "/cache-target", "uri:read")
    assert not before.allowed
    assert pdp_with_storage.evaluator._cache

    pdp_with_storage.add_policy(
        Policy(name="cache_target", effect=PolicyEffect.ALLOW, resource=["urn:uri:/cache-target"])
    )

    after = pdp_with_storage.evaluator.check_access(_ctx(), ResourceType.URI, "/cache-target", "uri:read")
    assert after.allowed


class _FakeIndex:
    """Minimal PolicyIndex stand-in for startup guard coverage."""

    def __init__(self):
        self._policies = []

    def add(self, policy):
        self._policies.append(policy)

    def finalize(self):
        pass

    def all(self):
        return list(self._policies)


def _make_fake_evaluator(policies=None):
    """Build a fake evaluator that tracks loaded policies without Rust."""
    evaluator = MagicMock()
    index = _FakeIndex()
    for policy in policies or []:
        index.add(policy)
    evaluator._index = index
    evaluator.load_policies = MagicMock(side_effect=lambda items: [index.add(policy) for policy in items])
    evaluator.swap_index = MagicMock()
    return evaluator


@pytest.mark.asyncio
async def test_load_policies_runs_with_only_registered():
    storage = AsyncMock()
    storage.load_policies = AsyncMock(return_value=[])
    evaluator = _make_fake_evaluator()
    pdp = PDP(storage=storage, evaluator=evaluator)
    pdp.add_policy(_dashboard_policy())

    await pdp._load_policies()

    storage.load_policies.assert_awaited_once_with()
    assert evaluator.load_policies.call_count == 2


@pytest.mark.asyncio
async def test_reload_keeps_registered(pdp_with_storage):
    pdp_with_storage.add_policy(_dashboard_policy())

    count = await pdp_with_storage.reload_policies()

    assert count == 1
    assert "public_dashboard" in [policy.name for policy in pdp_with_storage._policies]
    assert pdp_with_storage.evaluator._index.get_by_name("public_dashboard") is not None


@pytest.mark.parametrize("selector", ["auth_methods: [apikey]", "api_keys: [{user_id: 42}]"])
@pytest.mark.asyncio
async def test_yaml_rejects_selector_outside_subjects(tmp_path, selector):
    """A selector outside `subjects` must abort the load instead of being dropped."""
    text = (
        "policies:\n"
        "  - name: misplaced\n"
        "    effect: allow\n"
        "    resources: ['uri:/api/*']\n"
        "    actions: ['uri:read']\n"
        "    subjects: {groups: ['*']}\n"
        f"    {selector}\n"
    )
    (tmp_path / "policies.yaml").write_text(text)

    with pytest.raises(CredentialSubjectError):
        PolicyLoader.load_from_dict(yaml.safe_load(text))
    with pytest.raises(CredentialSubjectError):
        await YAMLStorage(directory=str(tmp_path)).load_policies()


@pytest.mark.asyncio
async def test_tenant_evaluator_includes_registered(pdp_with_storage):
    pdp_with_storage.add_policy(_dashboard_policy())

    evaluator = await pdp_with_storage._build_tenant_evaluator(5, 7)

    assert evaluator._index.get_by_name("public_dashboard") is not None


@pytest.mark.asyncio
async def test_startup_bad_legacy_yaml_row_keeps_db_rules(pdp_with_storage: PDP, tmp_path: Path) -> None:
    """Without selectors, a bad row in one source does not drop the other source's rules."""
    pdp = pdp_with_storage
    db_deny = {
        "name": "db_deny",
        "policy_type": "resource",
        "effect": "DENY",
        "resources": ["uri:/admin/*"],
        "actions": ["uri:read"],
    }
    pdp.storage.load_policies = AsyncMock(return_value=[db_deny])
    pdp.yaml_storage = _write_policy_dir(tmp_path / "bad", {**_LEGACY_YAML_POLICY, "priority": "high"})

    await pdp._load_policies()

    assert [policy.name for policy in pdp.evaluator._index.all()] == ["db_deny"]
    assert "YAML storage" in pdp.reload_status.last_error


@pytest.mark.asyncio
async def test_reload_view_reports_credential_error_as_stale() -> None:
    """A rejected selector yields the same stale 503 as any other failed reload."""
    status = MagicMock(last_success_at=None)
    pdp = MagicMock(reload_status=status)
    pdp.reload_policies = AsyncMock(side_effect=CredentialSubjectError("Invalid credential subject selector"))
    view = MagicMock()
    view.request.app = {"abac": pdp}

    response = await inspect.unwrap(PolicyReloadView.post)(view)

    assert response.status == 503
    assert json.loads(response.text) == {
        "status": "stale",
        "error": "Invalid credential subject selector",
        "last_success_at": None,
    }


@pytest.mark.parametrize(
    "subjects",
    [["apikey"], [{"auth_methods": ["apikey"]}], "auth_methods: [apikey]", [], {"api_key": [{"user_id": 42}]}],
)
@pytest.mark.parametrize("effect", ["allow", "deny"])
@pytest.mark.asyncio
async def test_misshapen_subjects_never_load_as_an_open_allow(tmp_path, subjects, effect):
    """A typo or wrong shape never loads as a rule without its restriction."""
    entry = {
        "name": "typo",
        "policy_type": "resource",
        "effect": effect,
        "resources": ["uri:/api/*"],
        "actions": ["uri:read"],
        "subjects": subjects,
    }
    storage = _write_policy_dir(tmp_path / "case", entry)
    message = "Policy subjects must be a mapping of known keys"

    for load in (
        lambda: PolicyLoader.load_from_dict({"policies": [entry]}),
        lambda: PolicyAdapter.adapt_batch([entry]),
        lambda: ResourcePolicy(name="typo", resources=["uri:/api/*"], subjects=subjects),
    ):
        with pytest.raises(CredentialSubjectError) as exc:
            load()
        assert str(exc.value) == message
    # YAMLStorage keeps its own fail-closed rule: the ALLOW is skipped, the DENY stays.
    # An empty list states no restriction, so there is nothing to lose.
    if subjects != []:
        adapted, _ = PolicyAdapter.adapt_batch(await storage.load_policies())
        assert [policy.name for policy in adapted] == ([] if effect == "allow" else ["typo"])


@pytest.mark.asyncio
async def test_startup_bad_row_beside_constrained_policy_keeps_db_rules(pdp_with_storage: PDP, tmp_path: Path) -> None:
    """A constrained DB policy survives an unrelated bad YAML row."""
    pdp = pdp_with_storage
    pdp.storage.load_policies = AsyncMock(return_value=[{**_GOOD_CREDENTIAL_POLICY, "policy_type": "resource"}])
    pdp.yaml_storage = _write_policy_dir(tmp_path / "bad", {**_LEGACY_YAML_POLICY, "priority": "high"})

    await pdp._load_policies()

    assert [policy.name for policy in pdp.evaluator._index.all()] == ["keyed_api"]
    assert "YAML storage" in pdp.reload_status.last_error


@pytest.mark.parametrize("uid", ["42", 42, "alice"])
def test_invalidate_cache_by_user_id_when_userinfo_has_no_username(uid) -> None:
    """A decision keyed by user.username is still evicted by the numeric user_id."""
    evaluator = PolicyEvaluator()
    ctx = _ctx()
    ctx.userinfo = {"user_id": 42}
    ctx.user = MagicMock(username="alice", is_authenticated=True)
    evaluator.check_access(ctx, ResourceType.URI, "/x", "uri:read")
    assert evaluator._cache

    evaluator.invalidate_cache(uid)

    assert evaluator._cache == {}


def test_non_string_group_does_not_lift_a_deny() -> None:
    """Python and Rust both keep the valid names beside a non-string one."""
    policy = ResourcePolicy(
        name="deny-blocked",
        effect=PolicyEffect.DENY,
        resources=["uri:/x"],
        actions=["uri:read"],
        subjects={"groups": ["blocked"]},
    )
    open_to_all = ResourcePolicy(
        name="allow-all", resources=["uri:/x"], actions=["uri:read"], subjects={"groups": ["*"]}
    )
    evaluator = PolicyEvaluator()
    evaluator.load_policies([policy, open_to_all])
    ctx = _ctx()
    ctx.userinfo = {"username": "alice", "groups": ["blocked", 1], "roles": [{}]}

    assert policy.matches_subject(ctx)
    assert not evaluator.check_access(ctx, ResourceType.URI, "/x", "uri:read").allowed


def _check_setup(monkeypatch, caller: dict):
    """A /check handler over a real evaluator, called by ``caller``."""
    evaluator = PolicyEvaluator()
    evaluator.load_policies(
        [
            ResourcePolicy(name="open", resources=["uri:/open"], actions=["uri:read"], subjects={"groups": ["staff"]}),
            ResourcePolicy(
                name="keyed", resources=["uri:/keyed"], actions=["uri:read"], subjects={"auth_methods": ["apikey"]}
            ),
        ]
    )
    handler = PEP.__new__(PEP)
    handler.json_response = lambda response, status: (status, response)
    handler.get_guardian = MagicMock(side_effect=AssertionError("must not evaluate the caller"))
    request = make_mocked_request("POST", "/api/v1/abac/check", app=web.Application())
    request.app["abac"] = MagicMock(_evaluator=evaluator)
    request["authenticated"] = True
    monkeypatch.setattr(
        "navigator_auth.abac.guardian.get_session", AsyncMock(return_value={AUTH_SESSION_OBJECT: caller})
    )

    async def ask(**data):
        handler.data = AsyncMock(return_value={"action": "uri:read", **data})
        status, body = await handler.check(request)
        return status, body["allowed"]

    return ask


@pytest.mark.asyncio
async def test_check_endpoint_superuser_asks_about_others(monkeypatch) -> None:
    ask = _check_setup(monkeypatch, {"username": "root", "superuser": True, "groups": ["superuser"]})

    assert await ask(user="bob", resource="uri:/open", groups=["staff"]) == (200, True)
    assert await ask(user="bob", resource="uri:/open") == (200, False)
    assert await ask(user="bob", resource="uri:/keyed", groups=["staff"]) == (200, False)
    assert await ask(user="bob", resource="bogus:x") == (200, False)
    assert await ask(user="bob", resource="nocolon") == (200, False)
    assert await ask(user="bob", resource="uri:/open", groups=["staff"], org_id="x") == (400, False)


@pytest.mark.asyncio
async def test_check_endpoint_user_asks_only_about_self(monkeypatch) -> None:
    ask = _check_setup(monkeypatch, {"username": "alice", "groups": ["users"]})

    assert await ask(user="bob", resource="uri:/open") == (403, False)
    # Groups named in the body are ignored for a non-superuser.
    assert await ask(user="alice", resource="uri:/open", groups=["staff"]) == (200, False)


@pytest.mark.parametrize("key", ["groups", "exclude_users", "users", "roles", "exclude_groups"])
def test_scalar_membership_is_one_name(key) -> None:
    """A scalar is one name, never its characters."""
    policy = ResourcePolicy(name="p", resources=["uri:/x"], subjects={key: "dev*"})
    assert getattr(policy._subjects, key) == {"dev*"}


@pytest.mark.parametrize("value", [None, 7, [["admin"]], {"admin": True}])
def test_unreadable_membership_value_is_refused(value) -> None:
    row = {
        "name": "p",
        "policy_type": "resource",
        "effect": "deny",
        "resources": ["uri:/x"],
        "subjects": {"groups": value},
    }
    for load in (lambda: PolicyLoader.load_from_dict({"policies": [row]}), lambda: PolicyAdapter.adapt_batch([row])):
        with pytest.raises(CredentialSubjectError):
            load()


@pytest.mark.parametrize(
    "extra",
    [{"Subjects": {"groups": ["admin"]}}, {"subject": {"groups": ["admin"]}}, {"users": ["admin"]}],
)
@pytest.mark.asyncio
async def test_misplaced_subjects_never_load_as_an_open_allow(tmp_path, extra) -> None:
    row = {"name": "p", "policy_type": "resource", "effect": "allow", "resources": ["uri:/x"], **extra}

    for load in (lambda: PolicyLoader.load_from_dict({"policies": [row]}), lambda: PolicyAdapter.adapt_batch([row])):
        with pytest.raises(CredentialSubjectError):
            load()
    for effect, names in (("allow", []), ("deny", ["p"])):
        storage = _write_policy_dir(tmp_path / effect, {**row, "effect": effect})
        adapted, _ = PolicyAdapter.adapt_batch(await storage.load_policies())
        assert [policy.name for policy in adapted] == names
        assert all(not policy._subjects.groups for policy in adapted)


@pytest.mark.parametrize("groups", [[["admin"]], {"admin": True}, ["bob", 7]])
@pytest.mark.asyncio
async def test_yaml_deny_with_unreadable_names_denies_everyone(tmp_path, groups) -> None:
    row = {"name": "p", "policy_type": "resource", "resources": ["uri:/x"], "subjects": {"groups": groups}}
    for effect, names in (("allow", []), ("deny", ["p"])):
        storage = _write_policy_dir(tmp_path / effect, {**row, "effect": effect})
        adapted, _ = PolicyAdapter.adapt_batch(await storage.load_policies())
        assert [policy.name for policy in adapted] == names
        assert all(not policy._subjects.groups and not policy._subjects.users for policy in adapted)
