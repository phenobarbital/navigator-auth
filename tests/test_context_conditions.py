"""Context conditions of a ResourcePolicy are enforced by the primary decision (FEAT-150)."""

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web

from navigator_auth import rs_pep
from navigator_auth.abac import pdp as pdp_module
from navigator_auth.abac.context import EvalContext
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.evaluator import PolicyEvaluator
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.resources import ResourceType
from tests.conftest import build_evaluator_from_dicts


@pytest.fixture(autouse=True)
def _stub_audit_log(monkeypatch):
    """Keep PDP tests local; audit-log construction otherwise resolves host DNS."""
    monkeypatch.setattr("navigator_auth.abac.pdp.AuditLog", lambda: MagicMock(log=AsyncMock()))


def _ctx(**userinfo) -> EvalContext:
    """Build a real EvalContext for user alice with extra userinfo fields (e.g. mfa=True)."""
    request = MagicMock(spec=web.Request)
    request.path = "/secure"
    request.method = "GET"
    # This request carries no request-local bearer metadata.
    request.get.return_value = None
    info = {"username": "alice", "user_id": "alice", "groups": ["members"], **userinfo}
    return EvalContext(request, info, info, None)


def _policy(effect: PolicyEffect = PolicyEffect.ALLOW, name: str = "", **conditions) -> ResourcePolicy:
    """Build a URI policy for group members carrying the given conditions."""
    return ResourcePolicy(
        name=name or f"p_{effect.name.lower()}",
        effect=effect,
        resources=["uri:/secure**"],
        actions=["item:read"],
        subjects={"groups": ["members"]},
        conditions=conditions,
    )


def _allowed(evaluator: PolicyEvaluator, ctx: EvalContext) -> bool:
    """Return the primary decision for the protected URI."""
    return evaluator.check_access(ctx, ResourceType.URI, "/secure", "item:read").allowed


def _serialized(evaluator: PolicyEvaluator) -> dict:
    """Return the engine JSON of an evaluator, by policy name."""
    return {entry["name"]: entry for entry in json.loads(evaluator._policies_json)}


def test_serialize_context_conditions():
    """Only context conditions are sent: never is_manager, none for a marked DENY."""
    marked = _policy(PolicyEffect.DENY, name="marked", badge="x")
    marked._context_conditions_enforced = False
    evaluator = PolicyEvaluator()
    evaluator.load_policies(
        [
            _policy(name="with_context", mfa=True, level=("a", "b"), is_manager=False),
            _policy(name="manager_only", is_manager=False),
            _policy(name="plain"),
            marked,
        ]
    )
    entries = _serialized(evaluator)
    assert entries["with_context"]["conditions"]["context"] == {"mfa": True, "level": ["a", "b"]}
    for name in ("manager_only", "plain", "marked"):
        assert "context" not in entries[name]["conditions"]
    assert evaluator._index.condition_keys == {"mfa", "level"}


def test_serialize_requires_capability_flag(monkeypatch):
    """An extension without the flag refuses context conditions and changes nothing."""
    monkeypatch.delattr(rs_pep, "CONTEXT_CONDITIONS_V1", raising=False)
    evaluator = PolicyEvaluator()
    evaluator.load_policies([_policy(name="plain")])
    index, policies_json = evaluator._index, evaluator._policies_json

    with pytest.raises(ValueError, match="Native context conditions are unavailable"):
        evaluator.load_policies([_policy(name="with_context", mfa=True)])

    assert evaluator._index is index
    assert evaluator._policies_json == policies_json
    assert [policy.name for policy in evaluator._index.all()] == ["plain"]
    assert evaluator._index.condition_keys == set()


def test_serialize_unsupported_value(caplog):
    """An unsupported value fails an ALLOW load and widens a DENY."""
    evaluator = PolicyEvaluator()
    with pytest.raises(ValueError, match="p_allow"):
        evaluator.load_policies([_policy(x={"a": 1})])
    assert evaluator._index.all() == []

    evaluator.load_policies([_policy(name="grant"), _policy(PolicyEffect.DENY, x={"a": 1})])

    assert "context" not in _serialized(evaluator)["p_deny"]["conditions"]
    assert "p_deny" in caplog.text
    for ctx in (_ctx(), _ctx(x="anything")):
        assert _allowed(evaluator, ctx) is False


@pytest.mark.parametrize("order", [(True, False), (False, True)])
def test_cache_key_separates_attributes(order):
    """A cached decision is never reused for a different attribute value."""
    evaluator = PolicyEvaluator()
    evaluator.load_policies([_policy(mfa=True)])
    for mfa in order + order:
        assert _allowed(evaluator, _ctx(mfa=mfa)) is mfa

    keys = [
        evaluator._make_cache_key(
            "alice",
            {"members"},
            ResourceType.URI,
            "/secure",
            "item:read",
            attributes=(("level", type(value).__name__, value),),
        )
        for value in (True, 1)
    ]
    assert keys[0] != keys[1]


def test_cache_key_separates_bool_from_int():
    """True and 1 never share a cached decision."""
    evaluator = PolicyEvaluator()
    evaluator.load_policies([_policy(level=1)])
    assert _allowed(evaluator, _ctx_with(level=1)) is True
    assert _allowed(evaluator, _ctx_with(level=True)) is False


def _ctx_with(**attributes) -> EvalContext:
    """Build a context with extra request attributes set on it."""
    ctx = _ctx()
    for key, value in attributes.items():
        ctx.set(key, value)
    return ctx


def test_condition_attributes_keeps_only_scalars():
    """Non-scalar, non-finite, missing and mocked values are not sent; nothing raises."""
    evaluator = PolicyEvaluator()
    evaluator.load_policies([_policy(PolicyEffect.DENY, x={"a": 1})])
    evaluator._index.condition_keys = {"flag", "count", "ratio", "label", "nan", "items", "request", "missing"}
    ctx = _ctx_with(flag=False, count=2, ratio=1.5, label="a", nan=float("nan"))

    assert evaluator._condition_attributes(ctx) == {"flag": False, "count": 2, "ratio": 1.5, "label": "a"}
    assert evaluator._condition_attributes(MagicMock()) == {}


@pytest.mark.parametrize("tenant_sql", [False, True])
def test_primary_decision_enforces_mfa(monkeypatch, tenant_sql):
    """A registered ResourcePolicy restricts the primary decision in both tenant modes."""
    monkeypatch.setattr(pdp_module, "ABAC_TENANT_SQL_FILTERING", tenant_sql)
    pdp = PDP(storage=MagicMock(), evaluator=build_evaluator_from_dicts([]))
    pdp.add_policy(_policy(mfa=True))

    assert _allowed(pdp.evaluator, _ctx(mfa=False)) is False
    assert _allowed(pdp.evaluator, _ctx(mfa=True)) is True
    assert _allowed(pdp.evaluator, _ctx(mfa=False)) is False


def test_filter_resources_enforces_conditions():
    """Batch filtering applies the same conditions."""
    evaluator = PolicyEvaluator()
    evaluator.load_policies([_policy(mfa=True)])
    for mfa in (True, False):
        result = evaluator.filter_resources(_ctx(mfa=mfa), ResourceType.URI, ["/secure"], "item:read")
        assert result.allowed == (["/secure"] if mfa else [])
        assert result.denied == ([] if mfa else ["/secure"])


def test_deny_condition_absent_attribute_applies():
    """An absent attribute keeps a DENY applying and grants nothing to an ALLOW."""
    denying = PolicyEvaluator()
    denying.load_policies([_policy(name="grant"), _policy(PolicyEffect.DENY, badge="x")])
    assert _allowed(denying, _ctx()) is False
    assert _allowed(denying, _ctx_with(badge="y")) is True

    granting = PolicyEvaluator()
    granting.load_policies([_policy(badge="x")])
    assert _allowed(granting, _ctx()) is False
    assert _allowed(granting, _ctx_with(badge="x")) is True


@pytest.mark.parametrize("flag", ["yes", 1])
def test_malformed_is_manager_never_narrows_a_deny(flag):
    """Only True narrows a DENY to the hierarchy check; an ALLOW stays restricted."""
    denying = PolicyEvaluator()
    denying.load_policies([_policy(name="grant"), _policy(PolicyEffect.DENY, is_manager=flag)])
    assert _serialized(denying)["p_deny"]["conditions"]["is_manager"] is False
    assert _allowed(denying, _ctx()) is False

    granting = PolicyEvaluator()
    granting.load_policies([_policy(is_manager=flag)])
    assert _serialized(granting)["p_allow"]["conditions"]["is_manager"] is True


def test_named_path_treats_a_tuple_as_membership():
    """The named evaluation accepts the same tuple values as the primary decision."""
    policy = _policy(auth_method=("otp", "passkey"))
    assert policy.evaluate_conditions(_ctx_with(auth_method="otp"), None) is True
    assert policy.evaluate_conditions(_ctx_with(auth_method="bearer"), None) is False


def test_tenant_evaluator_enforces_conditions(monkeypatch):
    """The tenant-filtered evaluator applies the same conditions."""
    monkeypatch.setattr(pdp_module, "ABAC_TENANT_SQL_FILTERING", True)
    pdp = PDP(storage=MagicMock(), evaluator=build_evaluator_from_dicts([]))
    pdp.add_policy(_policy(mfa=True))
    pdp._published = True

    tenant = asyncio.run(pdp._get_tenant_evaluator(9, 3))

    assert tenant is not pdp.evaluator
    for mfa in (False, True):
        result = tenant.check_access(
            _ctx(mfa=mfa), ResourceType.URI, "/secure", "item:read", org_id=9, client_id=3
        )
        assert result.allowed is mfa
