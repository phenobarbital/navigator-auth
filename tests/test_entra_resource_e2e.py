"""FEAT-144 — a signed Entra token reaches ABAC through a real ``AuthHandler.setup`` application.

The token, signature check, link lookup SQL path, middleware chain and policy evaluation are real.
Only the network (discovery/JWKS), Redis, the identity rows and the user row are in memory.
"""

import warnings
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from navigator_auth import AuthHandler
from navigator_auth.abac.guardian import Guardian
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.evaluator import PolicyEvaluator
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.backends import jwksutils
from navigator_auth.decorators import allow_entra_bearer, policy_allows, user_session
from tests.test_entra_resource_bearer import (  # noqa: F401  (resource_keypair is a fixture)
    OID,
    _configure_resource,
    _link_row,
    _mock_resource_documents,
    _pool,
    _resource_claims,
    _resource_token,
    resource_keypair,
)
from tests.test_resource_route_oauth_token import _Redis

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


@allow_entra_bearer
async def reports(request: web.Request) -> web.Response:
    filtered = await request.app["security"].filter_resources(
        resources=["read_report", "delete_report"],
        request=request,
        resource_type=ResourceType.TOOL,
        action="tool:execute",
    )
    return web.json_response({"user_id": request["userdata"]["user_id"], "allowed": filtered.allowed})


@allow_entra_bearer
async def guarded(request: web.Request) -> web.Response:
    allowed, *_ = await policy_allows(
        request.query["policy"].split(","),
        request,
        action="tool:execute",
        resource="named_report",
        resource_type=ResourceType.TOOL,
        require_all=True,
    )
    return web.json_response({"allowed": allowed})


@allow_entra_bearer
@user_session()
async def who(request: web.Request, session=None, user=None) -> web.Response:
    return web.json_response({"user_id": session["user_id"], "username": user.username})


def _policy(name, effect, subjects, resource="named_report"):
    return ResourcePolicy(
        name=name, effect=effect, resources=[f"tool:{resource}"], actions=["tool:execute"], subjects=subjects
    )


@pytest_asyncio.fixture
async def served(monkeypatch, resource_keypair):  # noqa: F811
    """A running application with one tenant-bound link and one ABAC policy."""
    _configure_resource(monkeypatch)
    private_key, jwk = resource_keypair
    _mock_resource_documents(monkeypatch, jwk)
    jwksutils.clear_jwks_cache()
    monkeypatch.setattr(_Redis, "data", {})
    monkeypatch.setattr("redis.asyncio.Redis", _Redis)
    monkeypatch.setattr("socket.gethostbyname", lambda _: "127.0.0.1")

    database = AsyncMock()
    database.fetch_all = AsyncMock(return_value=[_link_row()])
    app = web.Application()
    app["authdb"] = _pool(database)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(enable_authdb=False, backends=(), authz_backends=[])
        auth.setup(app)

    user = {"user_id": 7, "username": "carol", "email": "c@example.test", "is_active": True, "groups": ["finance"]}
    auth._entra_resource.validate_user = AsyncMock(return_value=user)

    policies = [
        _policy("finance-reads-reports", PolicyEffect.ALLOW, {"groups": ["finance"]}, resource="read_report"),
        _policy("finance-only", PolicyEffect.ALLOW, {"groups": ["finance"]}),
        _policy("anyone", PolicyEffect.ALLOW, {"groups": ["*"]}),
        _policy("not-finance", PolicyEffect.DENY, {"groups": ["finance"]}),
    ]
    pdp = PDP(storage=AsyncMock(), policies=policies, evaluator=PolicyEvaluator())
    app["abac"] = pdp
    app["security"] = Guardian(pdp)
    app.router.add_get("/guarded", guarded)
    app.router.add_get("/who", who)
    app.router.add_get("/reports", reports)

    client = TestClient(TestServer(app))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        await client.start_server()

    token = _resource_token(private_key, _resource_claims())
    headers = {"Authorization": f"Bearer {token}"}
    yield client, headers, database, user
    await client.close()


@pytest.mark.asyncio
async def test_signed_entra_token_reaches_abac(served):
    client, headers, database, _ = served
    response = await client.get("/reports", headers={**headers, "Cookie": "AUTH_SESSION=someone-else"})
    assert response.status == 200, await response.text()
    assert await response.json() == {"user_id": 7, "allowed": ["read_report"]}
    assert database.fetch_all.await_args.args[3] == OID


@pytest.mark.asyncio
async def test_unlinked_and_disabled_subjects_never_reach_abac(served):
    client, headers, database, user = served
    database.fetch_all.return_value = []
    unlinked = await client.get("/reports", headers=headers)
    assert unlinked.status == 401
    assert (await unlinked.json())["code"] == "entra_invalid"

    database.fetch_all.return_value = [_link_row()]
    user["is_active"] = False
    assert (await client.get("/reports", headers=headers)).status == 401


@pytest.mark.asyncio
async def test_named_policies_see_the_resource_identity(served):
    """check_access/policy_allows evaluate the caller's groups, so a group DENY applies."""
    client, headers, _, _ = served

    async def decision(policy):
        response = await client.get("/guarded", params={"policy": policy}, headers=headers)
        assert response.status == 200, await response.text()
        return (await response.json())["allowed"]

    assert await decision("finance-only") is True
    assert await decision("anyone") is True
    assert await decision("anyone,not-finance") is False


@pytest.mark.asyncio
async def test_user_session_receives_the_resource_identity(served):
    client, headers, _, _ = served
    response = await client.get("/who", headers=headers)
    assert response.status == 200, await response.text()
