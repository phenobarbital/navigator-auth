"""Stored ALLOW policies with invalid resource patterns are rejected whole (FEAT-120)."""

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import Policy, PolicyEffect
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.resources import ResourceType


@pytest.fixture(scope="module", autouse=True)
def _restore_event_loop():
    """pytest-asyncio leaves no current loop; legacy tests call get_event_loop()."""
    yield
    asyncio.set_event_loop(asyncio.new_event_loop())


@pytest.fixture(autouse=True)
def _stub_audit_log(monkeypatch):
    """Keep PDP tests local; audit-log construction otherwise resolves host DNS."""
    monkeypatch.setattr("navigator_auth.abac.pdp.AuditLog", lambda: MagicMock(log=AsyncMock()))


def _stored(name, resources, effect="ALLOW", policy_type="policy"):
    """Build a storage policy dict."""
    data = {"policy_type": policy_type, "name": name, "effect": effect, "actions": ["uri:read"]}
    if policy_type == "object":
        return {**data, "type": "uri", "objects": resources}
    return {**data, "resource": resources}


def _batch():
    """One valid ALLOW plus ALLOWs broken by a positive and by a negated pattern."""
    return [
        _stored("bad_positive", ["urn:uri:/admin["]),
        _stored("bad_negated", ["urn:uri:/api/.*", "!urn:uri:/api/admin["]),
        _stored("good", ["urn:uri:/dashboard/"]),
    ]


def _pdp(policies=None):
    """Build a PDP on mocked storage returning :func:`_batch`, with the native evaluator."""
    storage = AsyncMock()
    storage.load_policies = AsyncMock(return_value=_batch())
    return PDP(storage=storage, policies=policies)


def _allowed(evaluator, path):
    """Tell whether ``evaluator`` grants a plain user ``uri:read`` on ``path``."""
    ctx = MagicMock()
    ctx.user = None
    ctx.userinfo = {"username": "someone@acme.com", "groups": []}
    return evaluator.check_access(ctx, ResourceType.URI, path, "uri:read").allowed


def _assert_rejected(evaluator):
    """The broken ALLOWs left no trace and grant nothing; the valid one works."""
    names = {policy.name for policy in evaluator._index.all()}
    assert "good" in names
    for name in ("bad_positive", "bad_negated"):
        assert not any(loaded.startswith(name) for loaded in names)
        assert name not in evaluator._policies_json
    assert _allowed(evaluator, "/dashboard/")
    for path in ("/unrelated", "/admin", "/api/users", "/api/admin"):
        assert not _allowed(evaluator, path)


@pytest.mark.parametrize("policy_type", ["policy", "file", "object"])
@pytest.mark.parametrize(
    "resources",
    [
        ["urn:uri:/admin["],
        ["urn:uri:/ok", "urn:uri:/admin["],
        ["urn:uri:/ok", "!urn:uri:/admin["],
        ["!urn:uri:/ok", "!urn:uri:/admin["],
    ],
)
def test_allow_with_invalid_resource_is_skipped(policy_type, resources):
    """Any invalid resource rejects the whole ALLOW, derived DENY included."""
    result = PolicyAdapter.adapt(_stored("bad", resources, policy_type=policy_type))

    assert result.skipped
    assert result.policy is None
    assert result.additional_policies == []
    assert "/admin[" in result.reason


def test_deny_with_invalid_resource_keeps_restriction():
    """A DENY is never dropped: that would remove an enforced restriction."""
    mixed = PolicyAdapter.adapt(_stored("mixed", ["urn:uri:/ok", "urn:uri:/bad["], effect="DENY"))
    broken = PolicyAdapter.adapt(_stored("broken", ["urn:uri:/bad["], effect="DENY"))

    for result in (mixed, broken):
        assert not result.skipped
        assert result.policy.effect == PolicyEffect.DENY
        assert len(result.warnings) == 1
        assert "/bad[" in result.warnings[0]
    assert [pattern.pattern for pattern in mixed.policy._resource_patterns] == ["/ok"]
    assert broken.policy._resource_patterns == []


def test_adapt_batch_keeps_valid_policies():
    """Only the broken policies are left out, each named in a warning."""
    policies, warnings = PolicyAdapter.adapt_batch(_batch())

    assert [policy.name for policy in policies] == ["good"]
    assert len(warnings) == 2
    assert "bad_positive" in warnings[0] and "/admin[" in warnings[0]
    assert "bad_negated" in warnings[1] and "/api/admin[" in warnings[1]


@pytest.mark.asyncio
async def test_startup_load_rejects_invalid_allow():
    """The startup load never registers the broken ALLOWs."""
    pdp = _pdp()
    await pdp._load_policies()

    _assert_rejected(pdp.evaluator)
    assert [policy.name for policy in pdp.policies()] == ["good"]


@pytest.mark.asyncio
async def test_reload_rejects_invalid_allow():
    """A reload rejects them too and keeps the registered policies."""
    pdp = _pdp(policies=[Policy(name="registered", resource=["urn:uri:/registered"])])
    await pdp.reload_policies()

    _assert_rejected(pdp.evaluator)
    assert _allowed(pdp.evaluator, "/registered")
    assert {policy.name for policy in pdp.policies()} == {"good", "registered"}


@pytest.mark.asyncio
async def test_tenant_evaluator_rejects_invalid_allow():
    """Per-tenant evaluators are built from the same checked batch."""
    _assert_rejected(await _pdp()._build_tenant_evaluator(5, 7))
