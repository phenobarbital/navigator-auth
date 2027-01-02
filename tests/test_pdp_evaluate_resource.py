"""PDP.evaluate_resource: the decision path shared by is_allowed and ABACMixin."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.abac import pdp as pdp_module
from navigator_auth.abac.context import EvalContext
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.conf import AUTH_MECHANISM_BEARER, AUTH_MECHANISM_KEY, AUTH_SESSION_OBJECT
from tests.conftest import build_evaluator_from_dicts

USERINFO = {"username": "alice", "groups": ["members"]}
POLICY = {
    "name": "item_read",
    "effect": "ALLOW",
    "resource": ["uri:/items**"],
    "actions": ["item:read"],
    "groups": ["members"],
}


def _pdp(monkeypatch: pytest.MonkeyPatch) -> PDP:
    """Build a PDP whose audit dependencies stay local to the test."""
    monkeypatch.setattr("socket.gethostbyname", lambda hostname: "127.0.0.1")
    pdp = PDP(storage=MagicMock(), evaluator=build_evaluator_from_dicts([POLICY]))
    pdp.auditlog = AsyncMock()
    return pdp


def _context(request: web.Request, org_id: int = 1, client_id: int = 1) -> EvalContext:
    """Build an evaluation context for the requested tenant."""
    userinfo = {**USERINFO, "org_id": org_id, "client_id": client_id}
    return EvalContext(request, userinfo, userinfo, None)


@pytest.mark.asyncio
async def test_is_allowed_delegates(monkeypatch: pytest.MonkeyPatch) -> None:
    """is_allowed returns the shared decision and audits exactly once."""
    pdp = _pdp(monkeypatch)
    request = make_mocked_request("GET", "/items/4")
    pdp.evaluate_resource = AsyncMock(wraps=pdp.evaluate_resource)
    pdp._debug_authorization = MagicMock()

    response = await pdp.is_allowed(
        request,
        session={AUTH_SESSION_OBJECT: USERINFO},
        resource="uri:/items/4",
        action="item:read",
    )

    assert response.effect is PolicyEffect.ALLOW
    assert pdp.evaluate_resource.await_count == 1
    assert pdp.evaluate_resource.await_args.kwargs["user"] is USERINFO
    assert pdp._debug_authorization.call_args.args[1] is USERINFO
    assert pdp._debug_authorization.call_args.args[3] == "uri:/items/4"
    assert pdp.auditlog.await_args.args[1] is USERINFO
    assert pdp.auditlog.await_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("filtering", [False, True])
async def test_returns_deciding_evaluator(monkeypatch: pytest.MonkeyPatch, filtering: bool) -> None:
    """The response returns the same evaluator that made the decision."""
    pdp = _pdp(monkeypatch)
    request = make_mocked_request("GET", "/items/4")
    ctx = _context(request, org_id=9, client_id=3)
    tenant_evaluator = build_evaluator_from_dicts([POLICY])
    pdp._build_tenant_evaluator = AsyncMock(return_value=tenant_evaluator)
    monkeypatch.setattr(pdp_module, "ABAC_TENANT_SQL_FILTERING", filtering)

    response, evaluator = await pdp.evaluate_resource(request, ctx, ResourceType.URI, "/items/4", "item:read")

    assert response.effect is PolicyEffect.ALLOW
    assert evaluator is (tenant_evaluator if filtering else pdp._evaluator)
    assert pdp._build_tenant_evaluator.await_count == int(filtering)
    assert pdp.auditlog.await_args.args[1] is ctx.user
    assert pdp.auditlog.await_count == 1


@pytest.mark.asyncio
async def test_debug_label_preserves_custom_resource_type(monkeypatch: pytest.MonkeyPatch) -> None:
    """Debug labels normalize enums while preserving custom resource types."""
    pdp = _pdp(monkeypatch)
    request = make_mocked_request("GET", "/items/4")
    pdp._debug_authorization = MagicMock()
    ctx = _context(request)

    enum_response, _ = await pdp.evaluate_resource(request, ctx, ResourceType.URI, "/items/4", "item:read")
    custom_response, _ = await pdp.evaluate_resource(request, ctx, "document", "42", "item:read")

    assert enum_response.effect is PolicyEffect.ALLOW
    assert custom_response.effect is PolicyEffect.DENY
    assert [call.args[3] for call in pdp._debug_authorization.call_args_list] == [
        "uri:/items/4",
        "document:42",
    ]
    assert pdp.auditlog.await_count == 2


@pytest.mark.asyncio
async def test_tenant_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Strict tenant decisions deny fallback while legacy and global calls proceed."""
    pdp = _pdp(monkeypatch)
    request = make_mocked_request("GET", "/items/4")
    tenant_ctx = _context(request, org_id=9, client_id=3)
    global_ctx = _context(request)
    pdp._build_tenant_evaluator = AsyncMock(side_effect=RuntimeError("tenant store unavailable"))
    monkeypatch.setattr(pdp_module, "ABAC_TENANT_SQL_FILTERING", True)

    response, evaluator = await pdp.evaluate_resource(request, tenant_ctx, ResourceType.URI, "/items/4", "item:read")
    assert response.effect is PolicyEffect.ALLOW
    assert evaluator is pdp._evaluator

    with pytest.raises(web.HTTPForbidden):
        await pdp.evaluate_resource(
            request,
            tenant_ctx,
            ResourceType.URI,
            "/items/4",
            "item:read",
            require_tenant_evaluator=True,
        )

    global_response, global_evaluator = await pdp.evaluate_resource(
        request,
        global_ctx,
        ResourceType.URI,
        "/items/4",
        "item:read",
        require_tenant_evaluator=True,
    )
    assert global_response.effect is PolicyEffect.ALLOW
    assert global_evaluator is pdp._evaluator
    assert pdp.auditlog.await_count == 2


@pytest.mark.asyncio
async def test_is_allowed_audits_the_user_it_resolved(monkeypatch: pytest.MonkeyPatch) -> None:
    """A bearer request with no session user is audited as None, not as the context's user."""
    pdp = _pdp(monkeypatch)
    request = make_mocked_request("GET", "/items/4")
    request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_BEARER

    await pdp.is_allowed(request, resource="uri:/items/4", action="item:read")

    assert pdp.auditlog.await_args.args[1] is None
    assert pdp.auditlog.await_count == 1
