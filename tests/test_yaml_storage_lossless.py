"""YAMLStorage keeps every field that narrows a policy (FEAT-124 M1)."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
import yaml

from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.evaluator import PolicyEvaluator
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.abac.storages.yaml_storage import YAMLStorage

BASE = {"name": "p", "effect": "allow", "resources": ["uri:/a"], "actions": ["uri:read"]}


@pytest.fixture(scope="module", autouse=True)
def _restore_event_loop():
    """pytest-asyncio leaves no current loop; legacy tests call get_event_loop()."""
    yield
    asyncio.set_event_loop(asyncio.new_event_loop())


@pytest.fixture(autouse=True)
def _stub_audit_log(monkeypatch):
    """Keep PDP tests local; audit-log construction otherwise resolves host DNS."""
    monkeypatch.setattr("navigator_auth.abac.pdp.AuditLog", lambda: MagicMock(log=AsyncMock()))


def _adapt(tmp_path, **entry):
    """Write one YAML entry, parse it and adapt it."""
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump({"version": "1.0", "policies": [{**BASE, **entry}]}))
    parsed = YAMLStorage._parse_file(path)
    assert len(parsed) == 1, "the parser dropped the entry"
    return PolicyAdapter.adapt(parsed[0])


def _allowed(policy, username: str, groups=(), roles=()) -> bool:
    """Ask the real engine whether the user may read uri:/a."""
    evaluator = PolicyEvaluator()
    evaluator.load_policies([policy])
    userinfo = {"username": username, "groups": list(groups), "roles": list(roles)}
    ctx = SimpleNamespace(userinfo=userinfo, store={"userinfo": userinfo}, org_id=1, client_id=1)
    return evaluator.check_access(
        ctx=ctx, resource_type=ResourceType.URI, resource_name="/a", action="uri:read"
    ).allowed


@pytest.mark.parametrize("policy_type", ["policy", "file", "resource"])
@pytest.mark.parametrize("excluded", ["bob", ["bob"]])
def test_yaml_exclude_users_is_enforced(tmp_path, policy_type, excluded):
    result = _adapt(tmp_path, policy_type=policy_type, subjects={"groups": ["*"], "exclude_users": excluded})
    assert not _allowed(result.policy, "bob")
    assert _allowed(result.policy, "alice")


@pytest.mark.parametrize("policy_type", ["policy", "resource"])
def test_yaml_exclude_groups_is_enforced(tmp_path, policy_type):
    result = _adapt(tmp_path, policy_type=policy_type, subjects={"groups": ["*"], "exclude_groups": ["bad"]})
    assert not _allowed(result.policy, "bob", groups=["bad"])
    assert _allowed(result.policy, "alice", groups=["good"])


@pytest.mark.parametrize("policy_type", ["policy", "resource"])
def test_yaml_roles_are_kept(tmp_path, policy_type):
    result = _adapt(tmp_path, policy_type=policy_type, subjects={"roles": ["boss"]})
    assert "boss" in result.policy._subjects.roles
    assert not _allowed(result.policy, "alice")


def test_yaml_flat_classic_keys_are_kept(tmp_path):
    result = _adapt(tmp_path, groups=["*"], exclude_users=["bob"])
    assert not _allowed(result.policy, "bob")
    assert _allowed(result.policy, "alice")


def test_yaml_object_policy_keeps_objects_and_type(tmp_path):
    path = tmp_path / "o.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "version": "1.0",
                "policies": [
                    {
                        "name": "o",
                        "effect": "allow",
                        "policy_type": "object",
                        "objects": ["w1"],
                        "type": "widget",
                        "actions": ["widget:read"],
                        "subjects": {"groups": ["*"]},
                    }
                ],
            }
        )
    )
    parsed = YAMLStorage._parse_file(path)
    assert parsed[0]["objects"] == ["w1"] and parsed[0]["type"] == "widget"
    result = PolicyAdapter.adapt(parsed[0])
    assert not result.skipped
    assert [(pat.resource_type.value, pat.pattern) for pat in result.policy._resource_patterns] == [("widget", "w1")]


@pytest.mark.parametrize("policy_type", ["policy", "resource"])
def test_yaml_tenant_is_kept(tmp_path, policy_type):
    result = _adapt(tmp_path, policy_type=policy_type, subjects={"groups": ["*"]}, org_id=5, client_id=3)
    assert (result.policy.org_id, result.policy.client_id) == (5, 3)


@pytest.mark.parametrize(
    "extra",
    [
        {"subjects": {"user": ["bob"]}},
        {"subjects": {"groups": None}},
        {"groups": None},
        {"subjects": "bob"},
        {"subjects": ["bob"]},
        {"conditions": {"environment": {"hour": [9]}}, "environment": {"dow": [1]}},
        {"conditions": {"context": {"is_manager": True}}, "context": {"u": 1}},
    ],
)
def test_yaml_uncarried_fields_fail_closed(tmp_path, extra):
    allow = _adapt(tmp_path, **extra)
    assert allow.skipped
    deny = _adapt(tmp_path, effect="deny", **extra)
    assert not deny.skipped
    assert deny.policy is not None


def test_yaml_blank_group_with_a_user_still_loads(tmp_path):
    result = _adapt(tmp_path, subjects={"groups": None, "users": ["al"]})
    assert not result.skipped
    assert _allowed(result.policy, "al")
    assert not _allowed(result.policy, "bob")


def test_yaml_blank_conditions_keep_the_deny(tmp_path):
    result = _adapt(tmp_path, effect="deny", conditions=None, subjects={"groups": ["*"]})
    assert not result.skipped


def _signature(result):
    """Reduce an AdapterResult to the parts that decide authorization."""
    policy = result.policy
    return {
        "skipped": result.skipped,
        "extras": sorted(p.name for p in result.additional_policies),
        "effect": getattr(policy, "effect", None),
        "patterns": getattr(policy, "_resource_patterns", None),
        "actions": getattr(policy, "_actions", None),
        "subjects": getattr(policy, "_subjects", None),
        "env": getattr(policy, "_env_conditions", None),
        "tenant": (getattr(policy, "org_id", None), getattr(policy, "client_id", None)),
    }


ROUND_TRIP = [
    {
        "name": "c1",
        "policy_type": "policy",
        "effect": "ALLOW",
        "resource": ["uri:/a", "!uri:/b"],
        "actions": ["uri:read"],
        "groups": ["g"],
        "subject": ["al"],
    },
    {"name": "c2", "effect": "ALLOW", "resource": ["uri:/a"], "actions": ["uri:read"], "groups": ["g"]},
    {
        "name": "c3",
        "policy_type": "policy",
        "effect": "ALLOW",
        "resource": ["uri:/a"],
        "actions": ["uri:read"],
        "groups": ["g"],
        "environment": {"hour": [9]},
    },
    {
        "name": "c4",
        "policy_type": "policy",
        "effect": "ALLOW",
        "resource": ["uri:/a"],
        "actions": ["uri:read"],
        "groups": ["g"],
        "context": {"u": 1},
    },
    {
        "name": "c5",
        "policy_type": "policy",
        "effect": "DENY",
        "resource": ["uri:/a"],
        "actions": ["uri:read"],
        "groups": ["g"],
        "exclude_users": ["bob"],
    },
    {
        "name": "o1",
        "policy_type": "object",
        "effect": "ALLOW",
        "objects": ["w1"],
        "type": "widget",
        "actions": ["widget:read"],
        "groups": ["g"],
    },
    {
        "name": "t1",
        "policy_type": "policy",
        "effect": "ALLOW",
        "resource": ["uri:/a"],
        "actions": ["uri:read"],
        "groups": ["g"],
        "org_id": 5,
        "client_id": 3,
    },
    {
        "name": "n1",
        "policy_type": "resource",
        "effect": "ALLOW",
        "resources": ["uri:/a"],
        "actions": ["uri:read"],
        "subjects": {"roles": ["boss"], "groups": ["g"], "exclude_users": ["bob"]},
        "conditions": {"is_manager": True},
        "environment": {"hour": [9]},
    },
]


@pytest.mark.asyncio
@pytest.mark.parametrize("original", ROUND_TRIP, ids=lambda d: d["name"])
async def test_save_policy_round_trip(tmp_path, original):
    storage = YAMLStorage(tmp_path)
    await storage.save_policy(dict(original))
    loaded = await storage.load_policies()
    assert len(loaded) == 1
    assert _signature(PolicyAdapter.adapt(loaded[0])) == _signature(PolicyAdapter.adapt(dict(original)))


@pytest.mark.asyncio
async def test_save_policy_rejects_unreadable_values(tmp_path):
    storage = YAMLStorage(tmp_path)
    with pytest.raises(yaml.YAMLError):
        await storage.save_policy({**BASE, "effect": PolicyEffect.ALLOW})
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_pdp_denies_excluded_user_from_yaml(tmp_path):
    storage = AsyncMock()
    storage.load_policies = AsyncMock(return_value=[])
    (tmp_path / "p.yaml").write_text(
        yaml.safe_dump(
            {
                "version": "1.0",
                "policies": [
                    {**BASE, "policy_type": "policy", "subjects": {"groups": ["*"], "exclude_users": ["bob"]}}
                ],
            }
        )
    )
    pdp = PDP(storage=storage, yaml_storage=YAMLStorage(tmp_path))
    pdp._auditlog = MagicMock(log=AsyncMock())

    def _check(username):
        userinfo = {"username": username, "groups": []}
        ctx = SimpleNamespace(userinfo=userinfo, store={"userinfo": userinfo}, user=None, org_id=1, client_id=1)
        return pdp.evaluator.check_access(ctx, ResourceType.URI, "/a", "uri:read").allowed

    await pdp._load_policies()
    assert not _check("bob")
    assert _check("alice")
    await pdp.reload_policies()
    assert not _check("bob")
    assert _check("alice")
