"""A policy requiring mfa follows the bearer token, not the session (FEAT-119 AC5)."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.abac import ABACMixin
from navigator_auth.abac import pdp as pdp_module
from navigator_auth.abac.context import EvalContext, bearer_context_from_claims
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.conf import AUTH_BEARER_CONTEXT_KEY, AUTH_MECHANISM_BEARER, AUTH_MECHANISM_KEY, AUTH_SESSION_OBJECT
from tests.conftest import build_evaluator_from_dicts

# A non-global tenant, so that SQL filtering selects a tenant evaluator.
SESSION_USER = {
    "user_id": "alice",
    "username": "alice",
    "groups": ["members"],
    "mfa": True,
    "org_id": 9,
    "client_id": 3,
}


class SecureView(ABACMixin, web.View):
    """View whose named policy requires a second factor."""

    abac_namespace = "item"
    abac_enforce = True
    abac_policy = "needs_mfa"

    async def get(self) -> web.Response:
        """Return a marker response."""
        return web.Response(text="ok")


def _mfa_policy() -> ResourcePolicy:
    """Build the ALLOW policy that requires mfa."""
    return ResourcePolicy(
        name="needs_mfa",
        effect=PolicyEffect.ALLOW,
        resources=["uri:/secure**"],
        actions=["item:read"],
        subjects={"groups": ["members"]},
        conditions={"mfa": True},
    )


def _pdp() -> PDP:
    """Build a real PDP holding one policy that requires mfa."""
    pdp = PDP(storage=MagicMock(), evaluator=build_evaluator_from_dicts([]))
    pdp.add_policy(_mfa_policy())
    # Tenant evaluators are filtered from the published index, not loaded from storage.
    pdp._published = True
    return pdp


async def _status(pdp: PDP, claims: dict | None) -> int:
    """Call the view with a bearer token carrying claims and return the HTTP status."""
    request = make_mocked_request("GET", "/secure", app=web.Application())
    request.app["abac"] = pdp
    request["authenticated"] = True
    request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_BEARER
    if claims is not None:
        request[AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims(claims)
    try:
        response = await SecureView(request).get()
    except web.HTTPException as error:
        return error.status
    return response.status


@pytest.fixture(autouse=True)
def patch_context_builder():
    """Patch the context builder to return a consistent session user."""

    async def _mock_context(request):
        return EvalContext(request, SESSION_USER, SESSION_USER, {AUTH_SESSION_OBJECT: SESSION_USER})

    with patch("navigator_auth.decorators._abac_eval_context", side_effect=_mock_context):
        with patch("socket.gethostbyname", return_value="127.0.0.1"):
            yield


@pytest.mark.asyncio
@pytest.mark.parametrize("tenant_filtering", [False, True])
@pytest.mark.parametrize("call_order", ["mfa_first", "no_mfa_first"])
async def test_mfa_policy_follows_token(tenant_filtering, call_order):
    """Test that the mfa policy follows the bearer token, not the session.

    Expected results (FEAT-119 AC5):
    - Token with mfa=True -> 200 (access granted)
    - Token with mfa=False -> 403 (access denied)
    - Token with different user_id -> 403 (access denied)
    - No token claims -> 403 (access denied)
    """
    # Set tenant filtering mode
    original_filtering = pdp_module.ABAC_TENANT_SQL_FILTERING
    try:
        pdp_module.ABAC_TENANT_SQL_FILTERING = tenant_filtering

        pdp = _pdp()

        # Define test cases
        test_cases = [
            ({"user_id": "alice", "mfa": True}, 200),
            ({"user_id": "alice", "mfa": False}, 403),
            ({"user_id": "bob", "mfa": True}, 403),
            (None, 403),
        ]

        # Execute in the specified order
        if call_order == "mfa_first":
            # Execute in original order
            results = []
            for claims, expected in test_cases:
                status = await _status(pdp, claims)
                results.append((claims, status, expected))
        else:
            # Execute in reverse order (no_mfa_first)
            results = []
            for claims, expected in reversed(test_cases):
                status = await _status(pdp, claims)
                results.append((claims, status, expected))

        # Verify all results
        for claims, status, expected in results:
            assert status == expected, f"Expected {expected} for claims {claims}, got {status}"

    finally:
        # Restore original setting
        pdp_module.ABAC_TENANT_SQL_FILTERING = original_filtering


@pytest.mark.asyncio
async def test_named_policy_uses_tenant_evaluator(monkeypatch: pytest.MonkeyPatch) -> None:
    """The abac_policy restriction is read from the evaluator that took the decision (AC3)."""
    monkeypatch.setattr(pdp_module, "ABAC_TENANT_SQL_FILTERING", True)
    pdp = PDP(storage=MagicMock(), evaluator=build_evaluator_from_dicts([]))
    tenant_evaluator = build_evaluator_from_dicts([])
    tenant_evaluator.load_policies([_mfa_policy()])
    pdp._build_tenant_evaluator = AsyncMock(return_value=tenant_evaluator)

    assert await _status(pdp, {"user_id": "alice", "mfa": True}) == 200
    assert pdp._build_tenant_evaluator.await_count == 1
