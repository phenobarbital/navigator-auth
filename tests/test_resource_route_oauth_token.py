"""FEAT-144 M6 — a Navigator OAuth2 user token authenticates a third-party resource route (NA-5).

The application is built with ``AuthHandler.setup``; codes, tokens and the middleware chain are the
real ones. Only the stores are in memory (Redis, ``auth.users`` and the OAuth2 storages), so the
test needs no server.
"""

import base64
import json
import re
import secrets
import time
import warnings
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from types import SimpleNamespace
from typing import Optional
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
import pytest_asyncio
from aiohttp import DummyCookieJar, web
from aiohttp.test_utils import TestClient, TestServer
from asyncdb.exceptions import NoDataFound
from datamodel import BaseModel, Column
from navigator_session import SESSION_ID

from navigator_auth import AuthHandler, conf
from navigator_auth.backends.oauth2 import resources
from navigator_auth.backends.oauth2.client_access import MemoryClientAccessStorage
from navigator_auth.backends.oauth2.client_backend import MemoryClientStorage
from navigator_auth.backends.oauth2.models import OAuthClient
from navigator_auth.backends.oauth2.pkce import generate_challenge
from navigator_auth.conf import AUTH_BEARER_CONTEXT_KEY, AUTH_MECHANISM_BEARER, AUTH_MECHANISM_KEY, SECRET_KEY
from navigator_auth.conf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from navigator_auth.decorators import allow_apikeys, allow_basic_apikeys, allow_entra_bearer
from navigator_auth.libs.cipher import Cipher
from navigator_auth.libs.csrf import generate_csrf_token
from navigator_auth.scopes import requires_scopes
from tests.test_oauth2_mcp_conformance import (
    _JtiRedis,
    _MemoryAccessTokenStorage,
    _MemoryCodeStorage,
    _MemoryGrantStorage,
    _MemoryRefreshStorage,
)
from tests.test_oauth2_resource_policy import FakeConn

pytestmark = [
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
    pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
]

RESOURCE = "https://reports.example.com/api"
CALLBACK = "https://powerbi.example.com/callback"
CLIENT_ID = "powerbi_connector"
SECOND_CLIENT_ID = "excel_connector"
SERVICE_ID = "service_client"
SERVICE_SECRET = "service-secret-0123456789"
KEY_SECRET = "0123456789abcdef0123456789abcdef"
DEVICE = "11111111-2222-3333-4444-555555555555"
READ = "reports:read"
SCOPE = f"default {READ} offline_access"


class _User(BaseModel):
    user_id: int = Column(required=True)
    username: str = Column(required=True)
    is_active: bool = True
    is_authenticated: bool = False


class _Redis:
    """The few Redis calls of the session storage and the token index."""

    data: dict = {}

    def __init__(self, *args, **kwargs) -> None:
        pass

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, *args, **kwargs):
        self.data[key] = value
        return True

    async def setex(self, key, ttl, value):
        return await self.set(key, value)

    async def delete(self, *keys):
        for key in keys:
            self.data.pop(key, None)

    async def exists(self, key):
        return int(key in self.data)

    async def expire(self, *args):
        return True

    async def ttl(self, *args):
        return -1

    def pipeline(self):
        return _Pipeline(self)


class _Pipeline:
    """``WATCH``/``MULTI``/``SET``/``EXEC`` of a session save."""

    def __init__(self, redis: _Redis) -> None:
        self.redis = redis
        self.queued: list = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False

    async def watch(self, *keys):
        return True

    async def get(self, key):
        return await self.redis.get(key)

    def multi(self):
        return None

    def set(self, key, value, **kwargs):
        self.queued.append((key, value))

    async def execute(self):
        for key, value in self.queued:
            await self.redis.set(key, value)


class _IndexRedis(_JtiRedis):
    async def sadd(self, *args):
        return 1

    async def ttl(self, *args):
        return -1

    async def expire(self, *args):
        return True

    async def aclose(self):
        return None


class _AuthDB:
    """``app["authdb"]``: no security generation row, no device tables, one API key."""

    def __init__(self, key: str) -> None:
        self.key = key
        # The tenant resource registry: both public clients are bound to RESOURCE.
        self.policy = FakeConn()
        self.policy.registrations = {
            (CLIENT_ID, 1): {"pk": 10, "source": "static", "gate": False},
            (SECOND_CLIENT_ID, 1): {"pk": 11, "source": "static", "gate": False},
        }
        self.policy.targets = {(1, RESOURCE): FakeConn.target(100)}
        self.policy.bindings = {(1, 10, 100): "granted", (1, 11, 100): "granted"}

    def is_in_transaction(self) -> bool:
        return True

    async def acquire(self):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False

    async def transaction(self):
        return self

    async def commit(self):
        return None

    async def rollback(self):
        return None

    async def execute(self, *args):
        return None

    async def fetchval(self, sql: str, *args):
        registry = ("oauth_clients", "oauth_resources", "oauth_client_resources", "client_access", "xact_lock_shared")
        if any(marker in sql for marker in registry):
            return await self.policy.fetchval(sql, *args)
        return None

    async def fetch_all(self, *args):
        return []

    async def fetch_one(self, *args):
        return {
            "user_id": 1,
            "name": "ci",
            "device_id": DEVICE,
            "api_key": self.key,
            "duration_days": 1,
            "expires_at": datetime.now(timezone.utc) + timedelta(days=1),
            "expired": False,
        }


def _resource(scope: Optional[str] = None, first_party: bool = True):
    async def handler(request: web.Request) -> web.Response:
        user = getattr(request, "user", None)
        context = request.get(AUTH_BEARER_CONTEXT_KEY) or {}
        return web.json_response(
            {
                "user": getattr(user, "username", None),
                "user_id": getattr(user, "user_id", None),
                "token_user_id": context.get("user_id"),
                "userdata_user_id": (request.get("userdata") or {}).get("user_id"),
                "scopes": sorted(context["scopes"]) if context.get("scopes") is not None else None,
                "mechanism": request.get(AUTH_MECHANISM_KEY),
                "evidence": [context.get(name) for name in ("resource_authorized", "tenant_id", "resource")],
            }
        )

    if scope:
        handler = requires_scopes(scope, first_party=first_party)(handler)
    return allow_apikeys(allow_basic_apikeys(allow_entra_bearer(handler)))


class _AllowAll:
    """A host/IP style authorization backend: grants every request."""

    async def check_authorization(self, request) -> bool:
        return True


@pytest_asyncio.fixture
async def env(monkeypatch):
    """``AuthHandler.setup`` application with a public PKCE client and three users."""
    backend_module = "navigator_auth.backends.oauth2.backend"
    monkeypatch.setattr(f"{backend_module}.OAUTH_SCOPES", ["default", "offline_access", READ, "reports:write"])
    registry = [{"client_uid": "reports_rs", "tenant_id": 1, "resource": RESOURCE}]
    monkeypatch.setattr(f"{backend_module}.OAUTH_INTROSPECTION_RESOURCES", json.dumps(registry))
    monkeypatch.setattr("navigator_auth.auth.RESOURCE_ROUTE_AUDIENCES", [RESOURCE])
    monkeypatch.setattr("navigator_auth.security_state.active.AUTH_ACTIVE_CHECK_TTL", 0)
    monkeypatch.setattr("navigator_auth.conf.AUTH_DEVICE_API_KEY", KEY_SECRET)
    monkeypatch.setattr(_Redis, "data", {})
    monkeypatch.setattr("redis.asyncio.Redis", _Redis)
    # AuthHandler startup resolves the host name, which an isolated runner cannot.
    monkeypatch.setattr("socket.gethostbyname", lambda _: "127.0.0.1")

    # "1" is the username of another account: the collision with alice's user_id.
    users = {
        1: _User(user_id=1, username="alice"),
        2: _User(user_id=2, username="bob"),
        3: _User(user_id=3, username="1"),
    }

    async def get_exact(model, conn, **search):
        ((field, value),) = search.items()
        for user in users.values():
            if getattr(user, field) == value:
                return _User(user_id=user.user_id, username=user.username, is_active=user.is_active)
        raise NoDataFound("no user")

    monkeypatch.setattr("navigator_auth.backends.idp.get_exact", get_exact)

    key = Cipher(KEY_SECRET, type="AES").encode(json.dumps({"user_id": 1, "device_id": DEVICE}))
    app = web.Application()
    app["authdb"] = _AuthDB(key)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(
            secure_cookies=True,
            enable_authdb=False,
            backends=("navigator_auth.backends.Oauth2Provider", "navigator_auth.backends.APIKeyAuth"),
            authz_backends=[],
        )
        auth.setup(app)
    provider = auth.backends["Oauth2Provider"]

    async def login(request: web.Request) -> web.Response:
        response = web.Response()
        user = await auth._idp.user_from_id(int(request.query["user_id"]))
        session = await provider._create_user_session(request, user, response=response)
        response.text = session.session_id
        return response

    app.router.add_get("/_test/login", login)
    app.router.add_get("/res/read", _resource(READ))
    app.router.add_get("/res/write", _resource("reports:write"))
    app.router.add_get("/res/token-only", _resource(READ, first_party=False))
    app.router.add_get("/res/undeclared", _resource())
    auth.add_exclude_list("/_test/login")

    client = TestClient(TestServer(app), cookie_jar=DummyCookieJar())
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        await client.start_server()

    tokens = _MemoryAccessTokenStorage()
    tokens.redis = _IndexRedis(tokens)
    tokens.save_grant_token = lambda record, *args, **kwargs: tokens.save(record)
    tokens.bind_reuse_stores = lambda *args: None
    tokens.revoke_code_family = AsyncMock(return_value=True)
    provider.client_storage = MemoryClientStorage()
    provider.code_storage = _MemoryCodeStorage()
    provider.refresh_token_storage = _MemoryRefreshStorage()
    provider.access_token_storage = tokens
    provider.grant_storage = _MemoryGrantStorage()
    provider.client_access_storage = MemoryClientAccessStorage()
    # Single-use consent reviews; the fake Redis above only serves sessions.
    reviews: dict = {}

    async def store_review(key, payload, ttl):
        reviews[key] = payload

    async def take_review(key):
        return reviews.pop(key, None)

    provider._flow_store = SimpleNamespace(set=store_review, getdel=take_review)
    provider._require_code_reuse_support()
    auth._idp.access_token_storage = tokens
    app["oauth2_access_token_storage"] = tokens

    for public_id, client_pk, name in ((CLIENT_ID, 10, "Power BI"), (SECOND_CLIENT_ID, 11, "Excel")):
        await provider.client_storage.save_client(
            OAuthClient(
                client_id=public_id,
                client_pk=client_pk,
                client_name=name,
                client_type="public",
                tenant_id=1,
                redirect_uris=[CALLBACK],
                default_scopes=["default", "offline_access", READ],
                allowed_grant_types=["authorization_code", "refresh_token"],
                registration_source="static",
                enforce_access_gate=False,
            )
        )
    await provider.client_storage.save_client(
        OAuthClient(
            client_id=SERVICE_ID,
            client_name="Service",
            client_type="confidential",
            client_secret=SERVICE_SECRET,
            redirect_uris=[CALLBACK],
            default_scopes=["default", READ],
            allowed_grant_types=["client_credentials"],
            registration_source="static",
            enforce_access_gate=False,
        )
    )
    backend = auth.backends["APIKeyAuth"]
    backend.validate_user = AsyncMock(
        return_value={"user_id": 1, "username": "alice", "email": "a@example.com", "is_active": True}
    )
    backend._remote_host = AsyncMock(return_value="")
    backend._auditlog = SimpleNamespace(log=AsyncMock())

    try:
        yield SimpleNamespace(
            client=client,
            auth=auth,
            provider=provider,
            users=users,
            tokens=tokens,
            key=key,
            app=app,
            policy=app["authdb"].policy,
        )
    finally:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            await client.close()


async def _browser(env, user_id: int) -> tuple[str, str]:
    """Log a user in; return the session id and the ``Cookie`` header."""
    response = await env.client.get("/_test/login", params={"user_id": str(user_id)})
    assert response.status == 200, await response.text()
    cookie = SimpleCookie()
    for header in response.headers.getall("Set-Cookie"):
        cookie.load(header)
    return await response.text(), "; ".join(f"{name}={morsel.coded_value}" for name, morsel in cookie.items())


async def _issue(
    env, scope: str = SCOPE, resource: Optional[str] = None, client_id: str = CLIENT_ID, consent: bool = False
) -> dict:
    """Authorization code with PKCE S256: authorize, rendered consent, token.

    ``consent=True`` requires the approval screen; otherwise a stored grant may skip it.
    """
    session_id, cookie = await _browser(env, 1)
    verifier = secrets.token_urlsafe(48)
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": CALLBACK,
        "scope": scope,
        "state": "state-1",
        "code_challenge": generate_challenge(verifier),
        "code_challenge_method": "S256",
    }
    if resource:
        params["resource"] = resource
    response = await env.client.get(
        "/oauth2/authorize", params=params, headers={"Cookie": cookie}, allow_redirects=False
    )
    location = response.headers.get("Location", "")
    assert response.status == 302 and "error" not in location, (response.status, location, await response.text())

    if consent:
        assert urlparse(location).path == "/oauth2/consent", location
    # A repeated request is covered by the grant and goes straight to the callback.
    if urlparse(location).path == "/oauth2/consent":
        review = await env.client.get(location, headers={"Cookie": cookie}, allow_redirects=False)
        page = await review.text()
        assert review.status == 200, page
        handle = re.search(r'name="approval_handle" value="([^"]+)"', page).group(1)

        csrf = generate_csrf_token(SECRET_KEY, session_id)
        approval = {**params, "action": "approve", "approval_handle": handle}
        # A mismatched CSRF token is refused before the review is consumed.
        response = await env.client.post(
            "/oauth2/consent",
            data=approval,
            headers={CSRF_HEADER_NAME: "forged", "Cookie": f"{cookie}; {CSRF_COOKIE_NAME}={csrf}"},
            allow_redirects=False,
        )
        assert response.status == 403
        response = await env.client.post(
            "/oauth2/consent",
            data=approval,
            headers={CSRF_HEADER_NAME: csrf, "Cookie": f"{cookie}; {CSRF_COOKIE_NAME}={csrf}"},
            allow_redirects=False,
        )
        location = response.headers.get("Location", "")
        assert response.status == 302, (response.status, await response.text())
    code = parse_qs(urlparse(location).query)["code"][0]

    response = await env.client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": CALLBACK,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    body = await response.json()
    assert response.status == 200, body
    return body


async def _get(env, token: str, path: str = "/res/read", **headers) -> tuple[int, dict]:
    response = await env.client.get(path, headers={"Authorization": f"Bearer {token}", **headers})
    text = await response.text()
    return response.status, json.loads(text) if response.status == 200 else {"error": text, **response.headers}


def _claims(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def _assert_alice(result: tuple) -> None:
    status, body = result
    assert status == 200, body
    assert (body["user"], body["user_id"], body["token_user_id"], body["userdata_user_id"]) == ("alice", 1, 1, 1)
    assert body["mechanism"] == AUTH_MECHANISM_BEARER
    assert READ in body["scopes"]


@pytest.mark.asyncio
async def test_resource_route_oauth_token(env, monkeypatch):
    """Real issuance and middleware: user binding, scope, audience, revocation and refresh cases."""
    issued = await _issue(env)
    token = issued["access_token"]
    assert _claims(token)["aud"] == "user"

    # No browser session.
    _assert_alice(await _get(env, token))

    # Another user's cookie has no effect.
    _, bob_cookie = await _browser(env, 2)
    _assert_alice(await _get(env, token, Cookie=bob_cookie))

    # A session whose user differs from the token's is refused.
    storage = env.auth.session.storage
    sid = _claims(token)[SESSION_ID]
    bob_sid, _ = await _browser(env, 2)
    original = _Redis.data[f"session:{sid}"]
    tampered = storage._decoder(original)
    tampered["user"] = storage._decoder(_Redis.data[f"session:{bob_sid}"])["user"]
    _Redis.data[f"session:{sid}"] = storage._encoder(tampered)
    assert (await _get(env, token))[0] == 401
    _Redis.data[f"session:{sid}"] = original

    # Numeric username collision: a token with no session claims resolves by user_id, not username "1".
    # ``{}`` is the provider's documented degraded path when no session can be bound.
    with patch.object(env.provider, "_token_session_claims", AsyncMock(return_value={})):
        unbound = (await _issue(env))["access_token"]
    assert "username" not in _claims(unbound)
    _Redis.data.clear()
    _assert_alice(await _get(env, unbound))

    # Disabled owner.
    env.users[1].is_active = False
    assert (await _get(env, token))[0] == 401
    env.users[1].is_active = True

    # Expired token.
    monkeypatch.setattr("navigator_auth.backends.oauth2.backend.OAUTH_ACCESS_TOKEN_TTL", -120)
    expired = (await _issue(env))["access_token"]
    monkeypatch.setattr("navigator_auth.backends.oauth2.backend.OAUTH_ACCESS_TOKEN_TTL", 3600)
    assert (await _get(env, expired))[0] == 401

    # Revoked token.
    revoked = (await _issue(env))["access_token"]
    await env.tokens.revoke(_claims(revoked)["jti"])
    assert (await _get(env, revoked))[0] == 401

    # Missing scope.
    status, body = await _get(env, token, "/res/write")
    assert status == 403, body
    assert 'error="insufficient_scope"' in body["WWW-Authenticate"]

    # Audience: only the registered resource, never one taken from Host.
    bound = (await _issue(env, resource=RESOURCE))["access_token"]
    assert _claims(bound)["aud"] == ["user", RESOURCE]
    _assert_alice(await _get(env, bound))
    other = (await _issue(env, resource="https://other.example.com/api"))["access_token"]
    status, body = await _get(env, other, Host="other.example.com")
    assert status == 401, body
    assert "resource_metadata" in body["WWW-Authenticate"]
    # Registering a resource for introspection grants nothing: only this app's own list does.
    with patch("navigator_auth.auth.RESOURCE_ROUTE_AUDIENCES", []):
        assert (await _get(env, bound))[0] == 401
        _assert_alice(await _get(env, token))

    # App-only token never gets a user identity.
    response = await env.client.post(
        "/oauth2/token",
        data={
            "grant_type": "client_credentials",
            "client_id": SERVICE_ID,
            "client_secret": SERVICE_SECRET,
            "scope": READ,
        },
    )
    app_token = await response.json()
    assert response.status == 200, app_token
    assert _claims(app_token["access_token"])["aud"] == "app"
    assert (await _get(env, app_token["access_token"]))[0] == 401

    # A host/IP grant does not short-circuit an explicit Bearer.
    env.auth._authz_backends.append(_AllowAll())
    assert (await env.client.get("/res/read")).status == 200
    assert (await _get(env, revoked))[0] == 401
    assert (await _get(env, "not-a-jwt"))[0] == 401
    assert (await _get(env, f"{token}:"))[0] == 401
    _assert_alice(await _get(env, token))

    # Undeclared-scope baseline and the public-client switch still apply.
    monkeypatch.setattr(conf, "OAUTH_UNDECLARED_HANDLER_SCOPES", ["admin"])
    assert (await _get(env, token, "/res/undeclared"))[0] == 403
    monkeypatch.setattr(conf, "OAUTH_UNDECLARED_HANDLER_SCOPES", ["default"])
    assert (await _get(env, token, "/res/undeclared"))[0] == 200
    monkeypatch.setattr(conf, "OAUTH_ALLOW_PUBLIC_CLIENTS", False)
    assert (await _get(env, token))[0] == 401
    monkeypatch.setattr(conf, "OAUTH_ALLOW_PUBLIC_CLIENTS", True)
    env.auth._authz_backends.clear()

    # API keys and Entra credentials confer no Navigator scopes.
    basic = base64.b64encode(f":{env.key}".encode()).decode()
    for headers in ({"X-API-KEY": env.key}, {"Authorization": f"Basic {basic}"}):
        response = await env.client.get("/res/read", headers=headers)
        assert response.status == 200, await response.text()
        assert (await response.json())["scopes"] is None
        assert (await env.client.get("/res/token-only", headers=headers)).status == 403
    entra = jwt.encode(
        {"iss": "https://login.microsoftonline.com/tenant/v2.0", "scp": READ, "exp": int(time.time()) + 60},
        secrets.token_hex(32),
        algorithm="HS256",
    )
    with patch.object(env.auth._entra_resource, "check_credentials", AsyncMock()):
        assert (await _get(env, entra))[1]["scopes"] is None
        assert (await _get(env, entra, "/res/token-only"))[0] == 403

    # Refresh succeeds once; the consumed refresh token is rejected.
    form = {"grant_type": "refresh_token", "client_id": CLIENT_ID, "refresh_token": issued["refresh_token"]}
    response = await env.client.post("/oauth2/token", data=form)
    refreshed = await response.json()
    assert response.status == 200, refreshed
    assert refreshed["refresh_token"] != issued["refresh_token"]
    _assert_alice(await _get(env, refreshed["access_token"]))
    response = await env.client.post("/oauth2/token", data=form)
    assert response.status == 400
    assert (await response.json())["error"] == "invalid_grant"


@pytest.mark.asyncio
async def test_resource_route_signed_evidence_for_two_clients(env, monkeypatch):
    """Rendered consent gives each client signed proof; the proof never widens route authorization."""
    monkeypatch.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "enforce")
    monkeypatch.setattr(resources, "OAUTH_DCR_ALLOWED_RESOURCES", frozenset())
    monkeypatch.setattr(resources, "OAUTH_ACCESS_GATE_ENABLED", False)
    proof = {"tenant_id": 1, "resource": RESOURCE}
    request = SimpleNamespace(app=env.app)

    async def live(claims: dict) -> bool:
        return await env.provider.check_resource_token(request, claims, tenant_id=1, resource=RESOURCE)

    issued = {}
    for client_id in (CLIENT_ID, SECOND_CLIENT_ID):
        body = await _issue(env, resource=RESOURCE, client_id=client_id, consent=True)
        _, claims = env.auth._idp.decode_token(body["access_token"])
        assert (claims["client_id"], claims["aud"]) == (client_id, ["user", RESOURCE])
        assert claims["resource_authorization"] == proof
        status, answer = await _get(env, body["access_token"])
        assert status == 200 and answer["evidence"] == [True, 1, RESOURCE], answer
        assert (await _get(env, body["access_token"], "/res/write"))[0] == 403
        with patch("navigator_auth.auth.RESOURCE_ROUTE_AUDIENCES", []):
            assert (await _get(env, body["access_token"]))[0] == 401
        assert await live(claims)
        issued[client_id] = (body, claims)

    # A targetless token carries no evidence, whatever the caller asks for.
    plain = (await _issue(env))["access_token"]
    status, answer = await _get(env, plain, **{"X-Tenant-Id": "1", "X-Resource": RESOURCE})
    assert status == 200 and answer["evidence"] == [False, None, None]

    # Refresh keeps the proof; withdrawing one binding fails that client only.
    body, _ = issued[CLIENT_ID]
    form = {"grant_type": "refresh_token", "client_id": CLIENT_ID, "refresh_token": body["refresh_token"]}
    response = await env.client.post("/oauth2/token", data=form)
    rotated = await response.json()
    assert response.status == 200, rotated
    _, claims = env.auth._idp.decode_token(rotated["access_token"])
    assert claims["resource_authorization"] == proof and await live(claims)

    env.policy.bindings[(1, 10, 100)] = "denied"
    assert not await live(claims) and not await live(issued[CLIENT_ID][1])
    assert await live(issued[SECOND_CLIENT_ID][1])
    form["refresh_token"] = rotated["refresh_token"]
    response = await env.client.post("/oauth2/token", data=form)
    assert response.status == 400 and (await response.json())["error"] == "invalid_target"
