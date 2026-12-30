"""Network conditions for QuerySource slugs and URI policies."""

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth import auth, conf, rs_pep
from navigator_auth.abac.context import EvalContext
from navigator_auth.abac.networks import SOURCE_NETWORKS
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.environment import Environment
from navigator_auth.abac.policies.evaluator import PolicyEvaluator, PolicyLoader
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.resources import CredentialSubjectError, ResourceType
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
from navigator_auth.authorizations import SubnetAuthzHandler, authz_powerbi

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "querysource_powerbi.yaml"
INSIDE = "192.0.2.15"
OUTSIDE = "203.0.113.8"
SLUG = (ResourceType.SLUG, "sales_report", "slug:execute")


def context(remote=INSIDE, method="apikey", group="powerbi_users", forwarded=None, configured=True):
    app = web.Application()
    if configured:
        app[SOURCE_NETWORKS] = {
            "powerbi": SubnetAuthzHandler(allowed=["192.0.2.0/24", "2001:db8::/64"], proxies=["127.0.0.1"])
        }
    headers = {"X-Forwarded-For": forwarded} if forwarded else {}
    request = make_mocked_request("GET", "/reports", app=app, headers=headers).clone(remote=remote)
    request["authenticated"] = True
    request[conf.AUTH_MECHANISM_KEY] = method
    if method == "apikey":
        request[conf.AUTH_API_KEY_IDENTITY_KEY] = (7, "11111111-2222-3333-4444-555555555555")
    info = {"username": "reader", "user_id": 7, "groups": [group], "source_networks": ["powerbi"]}
    return EvalContext(request, info, info, None)


def evaluator_with_baseline():
    evaluator = PolicyEvaluator()
    evaluator.load_policies(
        [
            ResourcePolicy(
                name="baseline",
                resources=["slug:*"],
                actions=["slug:execute"],
                subjects={"groups": ["*"]},
                enforcing=True,
                priority=100,
            )
        ]
    )
    evaluator.load_from_file(EXAMPLE)
    return evaluator


@pytest.mark.parametrize("first,second", [(INSIDE, OUTSIDE), (OUTSIDE, INSIDE)])
def test_example_cache_and_batch(first, second):
    evaluator = evaluator_with_baseline()
    for remote in (first, second, first):
        ctx = context(remote)
        allowed = remote == INSIDE
        assert evaluator.check_access(ctx, *SLUG).allowed is allowed
        batch = evaluator.filter_resources(ctx, ResourceType.SLUG, ["sales_report", "other"], "slug:execute")
        assert ("sales_report" in batch.allowed) is allowed
        assert "other" in batch.allowed
    assert evaluator._stats["cache_hits"] == 1
    assert evaluator._stats["cache_misses"] == 2


@pytest.mark.parametrize("method", ["cookie", "bearer", "django", "token", "partner"])
def test_other_methods_follow_existing_grants(method):
    ctx = context(OUTSIDE, method=method, group="users")
    assert evaluator_with_baseline().check_access(ctx, *SLUG).matched_policy == "baseline"
    evaluator = PolicyEvaluator()
    evaluator.load_from_file(EXAMPLE)
    assert evaluator.check_access(ctx, *SLUG).matched_policy is None


@pytest.mark.parametrize(
    "kwargs,allowed",
    [
        ({}, True),
        ({"group": "other"}, False),
        ({"remote": "2001:db8::1"}, True),
        ({"remote": "127.0.0.1", "forwarded": INSIDE}, True),
        ({"remote": "127.0.0.1", "forwarded": f"{INSIDE}, {OUTSIDE}"}, False),
        ({"remote": OUTSIDE, "forwarded": INSIDE}, False),
        ({"remote": "invalid"}, False),
        ({"configured": False}, False),
    ],
)
def test_storage_and_python_match_native(kwargs, allowed):
    policies, warnings = PolicyAdapter.adapt_batch(YAMLStorage._parse_file(EXAMPLE))
    assert not warnings
    ctx = context(**kwargs)
    assert policies[0].applies_to(ctx, Environment(), *SLUG) is allowed
    evaluator = PolicyEvaluator()
    evaluator.load_policies(policies)
    assert evaluator.check_access(ctx, *SLUG).allowed is allowed


def test_uri_condition_uses_request_only():
    evaluator = PolicyEvaluator()
    evaluator.load_policies(
        [
            ResourcePolicy(
                name="report",
                resources=["uri:/reports"],
                actions=["uri:read"],
                subjects={"auth_methods": ["apikey"]},
                environment={"source_networks": ["powerbi"]},
            )
        ]
    )
    ctx = context()
    args = (ResourceType.URI, "/reports", "uri:read")
    assert evaluator.check_access(ctx, *args).allowed
    ctx.store["request"] = None
    ctx.store["source_networks"] = ["powerbi"]
    assert not evaluator.check_access(ctx, *args).allowed


@pytest.mark.parametrize("value", [None, [], "powerbi", ["PowerBl"], ["powerbi", 1], [["powerbi"]]])
def test_invalid_network_condition_refused(value):
    with pytest.raises(CredentialSubjectError):
        PolicyLoader.load_from_dict(
            {
                "policies": [
                    {
                        "name": "invalid",
                        "effect": "allow",
                        "resources": ["uri:/reports"],
                        "subjects": {"auth_methods": ["apikey"]},
                        "conditions": {"environment": {"source_networks": value}},
                    }
                ]
            }
        )
    with pytest.raises(CredentialSubjectError):
        PolicyEvaluator().load_policies([ResourcePolicy(name="invalid", environment={"source_networks": value})])


@pytest.mark.parametrize(
    "misplaced", [{"source_networks": ["powerbi"]}, {"environment": {"source_networks": ["powerbi"]}}]
)
def test_misplaced_network_cannot_widen_allow(misplaced):
    row = {"name": "invalid", "effect": "allow", "resources": ["uri:/reports"], **misplaced}
    with pytest.raises(CredentialSubjectError, match="conditions.environment"):
        PolicyLoader.load_from_dict({"policies": [row]})


def test_old_engine_cannot_activate_network_policies(monkeypatch):
    monkeypatch.delattr(rs_pep, "SOURCE_NETWORKS_V1")
    evaluator = PolicyEvaluator()
    with pytest.raises(CredentialSubjectError, match="Native source network"):
        evaluator.load_from_file(EXAMPLE)
    assert not evaluator._index.all()


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy", [True, False])
async def test_classification_does_not_add_a_sessionless_grant(monkeypatch, legacy):
    monkeypatch.setattr(auth, "ABAC_POWERBI_ENABLED", True)
    monkeypatch.setattr(auth, "setup_vault_keyring", MagicMock())
    monkeypatch.setattr(auth, "login_outcomes", lambda *args: (False, False))
    load = AsyncMock(return_value=1)
    monkeypatch.setattr(authz_powerbi, "load_service_tags", load)
    monkeypatch.setattr(authz_powerbi, "service_tags", ["PowerBI"])
    handler = object.__new__(auth.AuthHandler)
    handler.app = web.Application()
    handler.backends = {}
    handler._exclude_providers = []
    handler.logger = MagicMock()
    original = [authz_powerbi()] if legacy else []
    handler._authz_backends = list(original)
    await handler.auth_startup(handler.app)
    assert handler._authz_backends == original
    matcher = handler.app[SOURCE_NETWORKS]["powerbi"]
    assert isinstance(matcher, authz_powerbi)
    if legacy:
        assert matcher is original[0]
    load.assert_awaited_once()
