"""Stored policies fail closed on restrictions the engine cannot enforce (FEAT-121 M1)."""

import asyncio
import copy
import logging
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

import navigator_auth
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.abac.storages.yaml_storage import YAMLStorage

DEFAULT_PACKS = Path(navigator_auth.__file__).parent / "abac" / "default_policies"
TYPES = ["policy", "file", "object", "resource"]
RESTRICTIONS = [
    ("context", {"username": "alice"}),
    ("conditions", {"username": "alice"}),
    ("scopes", ["read"]),
    ("environment", {"weekday": 1}),
]


@pytest.fixture(scope="module", autouse=True)
def _restore_event_loop():
    """pytest-asyncio leaves no current loop; legacy tests call get_event_loop()."""
    yield
    asyncio.set_event_loop(asyncio.new_event_loop())


@pytest.fixture(autouse=True)
def _stub_audit_log(monkeypatch):
    """Keep PDP tests local; audit-log construction otherwise resolves host DNS."""
    monkeypatch.setattr("navigator_auth.abac.pdp.AuditLog", lambda: MagicMock(log=AsyncMock()))


def _stored(policy_type: str = "policy", effect: str = "ALLOW", **extra) -> dict:
    """Build a stored policy dict that every policy type accepts."""
    return {
        "name": "stored",
        "policy_type": policy_type,
        "effect": effect,
        "resource": ["uri:/admin"],
        "resources": ["uri:/admin"],
        "objects": ["uri:/admin"],
        "actions": ["uri:read"],
        **extra,
    }


def _ctx(username: str) -> MagicMock:
    """Build the context shape consumed by the native evaluator."""
    context = MagicMock()
    context.user = None
    context.userinfo = {"username": username, "groups": []}
    return context


@pytest.mark.parametrize("policy_type", TYPES)
@pytest.mark.parametrize("field,value", RESTRICTIONS)
def test_stored_allow_with_restriction_is_skipped(policy_type, field, value):
    """Stored ALLOW policies with lost restrictions never reach the evaluator."""
    stored = _stored(policy_type, **{field: value})
    before = copy.deepcopy(stored)

    result = PolicyAdapter.adapt(stored)

    assert result.skipped and result.policy is None
    assert field in result.reason
    assert stored == before


@pytest.mark.parametrize("policy_type", TYPES)
@pytest.mark.parametrize("field,value", RESTRICTIONS)
def test_stored_deny_with_restriction_is_kept(policy_type, field, value):
    """Stored DENY policies remain at least as broad when restrictions are lost."""
    result = PolicyAdapter.adapt(_stored(policy_type, "DENY", **{field: value}))

    assert not result.skipped
    assert result.policy is not None
    assert field in result.warnings[0]
    assert result.policy._env_conditions == (value if field == "environment" else {})


def test_stored_deny_day_of_week_is_unchanged():
    """A DENY keeps its alias so adaptation cannot narrow its applicability."""
    result = PolicyAdapter.adapt(_stored("policy", "DENY", environment={"day_of_week": [1]}))

    assert not result.skipped
    assert result.policy._env_conditions == {"day_of_week": [1]}
    assert result.warnings == []


def test_negated_deny_survives_skipped_allow():
    """A skipped ALLOW retains its derived negated-resource DENY."""
    policies, _ = PolicyAdapter.adapt_batch([_stored(resource=["uri:/a", "!uri:/b"], context={"username": "alice"})])

    assert [policy.name for policy in policies] == ["stored_negated"]


@pytest.mark.parametrize("policy_type", TYPES)
def test_enforceable_restrictions_still_load(policy_type):
    """Empty restrictions and supported environments remain valid stored policies."""
    for field in ("context", "conditions", "scopes", "environment"):
        result = PolicyAdapter.adapt(_stored(policy_type, **{field: None}))
        assert not result.skipped
    manager = PolicyAdapter.adapt(_stored(policy_type, environment={"is_manager": True, "is_business_hours": True}))
    assert not manager.skipped
    assert manager.policy._env_conditions == {"is_manager": True, "is_business_hours": True}
    if policy_type == "resource":
        assert not PolicyAdapter.adapt(_stored(policy_type, conditions={"is_manager": True})).skipped
    else:
        assert PolicyAdapter.adapt(_stored(policy_type, conditions={"is_manager": True})).skipped
    day = PolicyAdapter.adapt(_stored(policy_type, environment={"day_of_week": [1]}))
    assert not day.skipped
    assert day.policy._env_conditions == {"dow": [1]}


@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
@pytest.mark.parametrize(
    "restriction",
    [
        {"context": ["x"]},
        {"environment": {1: 2, "z": 1}},
        {"environment": {"is_manager": "yes"}},
    ],
)
def test_malformed_restrictions_never_raise(effect, restriction):
    """Malformed restrictions skip ALLOW and preserve DENY without raising."""
    result = PolicyAdapter.adapt(_stored(effect=effect, **restriction))

    assert result.skipped is (effect == "ALLOW")
    assert result.policy is None if effect == "ALLOW" else result.policy is not None


@pytest.mark.parametrize("effect", ["ALLOW", "DENY"])
def test_restriction_errors_are_logged(effect, caplog):
    """Both fail-closed paths name the policy and lost restriction at ERROR level."""
    with caplog.at_level(logging.ERROR, logger="navigator_auth.abac.policies.adapter"):
        PolicyAdapter.adapt(_stored(effect=effect, context={"username": "alice"}))

    assert any(
        record.levelno == logging.ERROR and "stored" in record.message and "context" in record.message
        for record in caplog.records
    )


def test_default_packs_all_load():
    """All bundled YAML policies remain compatible with adapter validation."""
    paths = list(DEFAULT_PACKS.glob("*.yaml"))

    assert paths
    for path in paths:
        for policy in YAMLStorage._parse_file(path):
            assert not PolicyAdapter.adapt(policy).skipped


@pytest.mark.asyncio
async def test_pdp_denies_user_outside_stored_context():
    """Stored contexts cannot widen grants during startup, reload, or tenant builds."""
    storage = AsyncMock()
    storage.load_policies = AsyncMock(
        return_value=[
            _stored(context={"username": "alice"}),
            _stored(name="open", resource=["uri:/open"]),
        ]
    )
    pdp = PDP(storage=storage)
    pdp._auditlog = MagicMock(log=AsyncMock())

    await pdp._load_policies()
    assert not pdp.evaluator.check_access(_ctx("bob"), ResourceType.URI, "/admin", "uri:read").allowed
    assert pdp.evaluator.check_access(_ctx("bob"), ResourceType.URI, "/open", "uri:read").allowed

    await pdp.reload_policies()
    assert not pdp.evaluator.check_access(_ctx("bob"), ResourceType.URI, "/admin", "uri:read").allowed

    evaluator = await pdp._build_tenant_evaluator(5, 7)
    assert not evaluator.check_access(_ctx("bob"), ResourceType.URI, "/admin", "uri:read").allowed
