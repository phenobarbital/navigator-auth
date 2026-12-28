"""FEAT-144 — API keys sent as the Basic password, selected once per resource request."""

import base64
import json
import logging
import warnings
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from aiohttp import DummyCookieJar, web
from aiohttp.test_utils import TestClient, TestServer

from navigator_auth import AuthHandler
from navigator_auth.abac.guardian import Guardian
from navigator_auth.backends.api import RESOURCE_AUTH_DONE, APIKeyAuth
from navigator_auth.conf import (
    AUTH_API_KEY_IDENTITY_KEY,
    AUTH_MECHANISM_APIKEY,
    AUTH_MECHANISM_KEY,
    AUTH_SESSION_OBJECT,
)
from navigator_auth.decorators import allow_apikeys, allow_basic_apikeys
from navigator_auth.libs.cipher import Cipher

pytestmark = [
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
    pytest.mark.asyncio(loop_scope="module"),
]

SECRET = "0123456789abcdef0123456789abcdef"
DEVICE = "11111111-2222-3333-4444-555555555555"
OWNER = {
    "user_id": 7,
    "username": "jdoe",
    "first_name": "John",
    "last_name": "Doe",
    "email": "jdoe@example.com",
    "is_active": True,
    "is_superuser": False,
}


def _make_key(device_id: str = DEVICE) -> str:
    """Encode a key as the platform does; a Cipher instance encodes only once."""
    return Cipher(SECRET, type="AES").encode(json.dumps({"user_id": 7, "device_id": device_id}))


KEY = _make_key()


def _basic(password: str, username: str = "") -> dict:
    return {"Authorization": "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()}


def _row(**changes) -> dict:
    row = {
        "user_id": 7,
        "name": "ci",
        "device_id": DEVICE,
        "duration_days": 180,
        "expires_at": datetime.now(timezone.utc) + timedelta(days=180),
        "expired": False,
        "api_key": KEY,
        "revoked": False,
    }
    row.update(changes)
    return row


class Store:
    """auth.api_keys behind the asyncdb calls the backend makes."""

    def __init__(self) -> None:
        self.row: dict = _row()

    async def acquire(self) -> "Store":
        return self

    async def __aenter__(self) -> "Store":
        return self

    async def __aexit__(self, *exc_info: object) -> bool:
        return False

    async def execute(self, sql: str, *args: object) -> None:
        return None

    async def fetchval(self, sql: str, *args: object) -> None:
        return None

    async def fetch_all(self, sql: str, *args: object) -> list:
        return []

    async def fetch_one(self, sql: str, *args: object) -> dict | None:
        if self.row["revoked"] and "revoked = FALSE" in sql:
            return None
        return dict(self.row)


def _served(request: web.Request) -> web.Response:
    """Echo the request state a resource handler sees."""
    userdata = request.get("userdata") or {}
    identity = request.get(AUTH_API_KEY_IDENTITY_KEY)
    return web.json_response(
        {
            "user": getattr(request.user, "username", None),
            "authenticated": request.get("authenticated", False),
            "mechanism": request.get(AUTH_MECHANISM_KEY),
            "identity": list(identity) if identity else None,
            "userdata": json.loads(json.dumps(userdata, default=str)),
        }
    )


def _handler(*marks):
    async def handler(request: web.Request) -> web.Response:
        request.app["calls"].append(request.path)
        return _served(request)

    for mark in marks:
        handler = mark(handler)
    return handler


class MethodMarked(web.View):
    """Markers on the serving method only."""

    @allow_basic_apikeys
    @allow_apikeys
    async def get(self) -> web.Response:
        return _served(self.request)


class AuditSink:
    """Collects the usage records."""

    def __init__(self) -> None:
        self.records: list = []

    async def log(self, answer, status, user) -> None:
        self.records.append(answer.response)


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def resource_app():
    """A real AuthHandler.setup application with BasicAuth and APIKeyAuth."""
    store = Store()
    app = web.Application()
    app["authdb"] = store
    app["calls"] = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(
            secure_cookies=False,
            enable_authdb=False,
            backends=("navigator_auth.backends.BasicAuth", "navigator_auth.backends.APIKeyAuth"),
        )
        auth.setup(app)
    app.router.add_get("/res/basic", _handler(allow_basic_apikeys))
    app.router.add_get("/res/both", _handler(allow_basic_apikeys, allow_apikeys))
    app.router.add_get("/res/header", _handler(allow_apikeys))
    app.router.add_get("/res/plain", _handler())
    app.router.add_view("/res/view", MethodMarked)

    client = TestClient(TestServer(app), cookie_jar=DummyCookieJar())
    device_secret = patch("navigator_auth.conf.AUTH_DEVICE_API_KEY", SECRET)
    with device_secret, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        await client.start_server()
    backend = auth.backends["APIKeyAuth"]
    backend.validate_user = AsyncMock(return_value=OWNER)
    backend._remote_host = AsyncMock(return_value="")
    audit = AuditSink()
    backend._auditlog = audit
    try:
        yield SimpleNamespace(client=client, auth=auth, backend=backend, store=store, audit=audit, app=app)
    finally:
        await client.close()


@pytest.fixture
def env(resource_app):
    """The shared application with a live key and empty records."""
    resource_app.store.row = _row()
    resource_app.audit.records.clear()
    resource_app.app["calls"].clear()
    return resource_app


async def test_basic_password_parsing():
    assert APIKeyAuth._basic_password(_basic("k:with:colons", "u")["Authorization"]) == "k:with:colons"
    assert APIKeyAuth._basic_password("Basic !!!") is None
    assert APIKeyAuth._basic_password("basic " + base64.b64encode(b":k").decode()) == "k"
    assert APIKeyAuth._basic_password("Basic " + base64.b64encode(b"nocolon").decode()) is None
    assert APIKeyAuth._basic_password("Basic " + base64.b64encode(b"\xff:k").decode()) is None
    assert APIKeyAuth._basic_password("Basic") is None


@pytest.mark.parametrize("username", ["", "someone-else"])
async def test_basic_key_on_opted_route(env, username, caplog):
    header_state = await (await env.client.get("/res/both", headers={"X-API-KEY": KEY})).json()
    env.audit.records.clear()
    storage = env.auth.session.storage
    new_session = AsyncMock(side_effect=AssertionError("session created"))
    load_session = AsyncMock(side_effect=AssertionError("session loaded"))
    caplog.set_level(logging.DEBUG)
    with (
        patch.object(env.backend, "_decode_key", wraps=env.backend._decode_key) as decode,
        patch.object(env.backend, "_load_key_row", wraps=env.backend._load_key_row) as load,
        patch.object(env.auth._idp, "get_payload", AsyncMock()) as bearer,
        patch.object(storage, "new_session", new_session),
        patch.object(storage, "load_session", load_session),
    ):
        resp = await env.client.get("/res/basic", headers=_basic(KEY, username))
    assert resp.status == 200
    state = await resp.json()
    assert state == header_state
    assert state["user"] == "jdoe"
    assert state["authenticated"] is True
    assert state["mechanism"] == AUTH_MECHANISM_APIKEY
    assert state["identity"] == [7, DEVICE]
    assert state["userdata"][AUTH_SESSION_OBJECT]["apikey_name"] == "ci"
    decode.assert_called_once()
    load.assert_called_once()
    bearer.assert_not_awaited()
    assert storage.cookie_name not in resp.cookies
    assert len(env.audit.records) == 1
    record = env.audit.records[0]
    assert "transport=basic" in record and "outcome=allowed" in record
    for secret in (KEY, _basic(KEY, username)["Authorization"].split()[1], "someone-else"):
        assert secret not in record
        assert secret not in caplog.text


@pytest.mark.parametrize("transport", ["header", "query"])
async def test_explicit_key_audit_transport(env, transport):
    if transport == "header":
        resp = await env.client.get("/res/both", headers={"X-API-KEY": KEY})
    else:
        resp = await env.client.get("/res/both", params={"apikey": KEY})
    assert resp.status == 200
    assert len(env.audit.records) == 1
    assert f"transport={transport}" in env.audit.records[0]


async def test_basic_key_needs_its_own_marker(env):
    # header key on a Basic-only route
    resp = await env.client.get("/res/basic", headers={"X-API-KEY": KEY})
    assert (resp.status, (await resp.json())["code"]) == (403, "apikey_not_allowed")
    resp = await env.client.get("/res/basic", params={"apikey": KEY})
    assert (resp.status, (await resp.json())["code"]) == (403, "apikey_not_allowed")
    assert env.app["calls"] == []
    # Basic on routes without the Basic marker is not a key
    for path in ("/res/header", "/res/plain"):
        resp = await env.client.get(path, headers=_basic(KEY))
        assert resp.status == 401
    assert env.app["calls"] == []
    assert all("transport=basic" not in record for record in env.audit.records)
    # header key still works where it did
    assert (await env.client.get("/res/header", headers={"X-API-KEY": KEY})).status == 200
    resp = await env.client.get("/res/plain", headers={"X-API-KEY": KEY})
    assert resp.status == 403
    # markers on the view method
    assert (await env.client.get("/res/view", headers=_basic(KEY))).status == 200
    assert (await env.client.get("/res/view", headers={"X-API-KEY": KEY})).status == 200


async def test_explicit_key_takes_precedence(env):
    # the explicit key wins over Basic, in both directions
    resp = await env.client.get("/res/both", headers={"X-API-KEY": KEY, **_basic("garbage")})
    assert resp.status == 200
    resp = await env.client.get("/res/both", headers={"X-API-KEY": "garbage", **_basic(KEY)})
    assert (resp.status, (await resp.json())["code"]) == (401, "apikey_invalid")
    resp = await env.client.get("/res/both", params={"apikey": "garbage"}, headers=_basic(KEY))
    assert resp.status == 401
    resp = await env.client.get("/res/both", params={"apikey": "garbage"}, headers={"X-API-KEY": KEY})
    assert resp.status == 200


@pytest.mark.parametrize(
    "headers, query",
    [
        ([("X-API-KEY", KEY), ("X-API-KEY", KEY)], ""),
        ([("Authorization", "Basic YTpi"), ("Authorization", "Basic YTpi")], ""),
        ([("X-API-KEY", "")], ""),
        ([], "?apikey="),
        ([], "?apikey=a&apikey=b"),
    ],
)
async def test_basic_key_ambiguous_credentials_refused(env, headers, query):
    with patch.object(env.backend, "_apikey_request", AsyncMock()) as dispatch:
        resp = await env.client.get(f"/res/both{query}", headers=headers)
    # aiohttp itself may refuse a repeated singleton header with 400.
    assert resp.status in (400, 401)
    if resp.status == 401:
        assert (await resp.json())["code"] == "apikey_invalid"
    dispatch.assert_not_awaited()
    assert env.app["calls"] == []


@pytest.mark.parametrize(
    "changes, code",
    [
        ({"revoked": True}, "apikey_invalid"),
        ({"expired": True}, "apikey_expired"),
        ({"api_key": "another-issued-key"}, "apikey_invalid"),
    ],
)
async def test_basic_key_dead_key_refused(env, changes, code):
    env.store.row = _row(**changes)
    resp = await env.client.get("/res/basic", headers=_basic(KEY))
    assert (resp.status, (await resp.json())["code"]) == (401, code)
    assert env.app["calls"] == []
    assert len(env.audit.records) == 1 and "transport=basic" in env.audit.records[0]


@pytest.mark.parametrize(
    "authorization",
    [
        "Basic !!!",
        "Basic",
        "Basic\tnot-base64!",
        "bAsIc " + base64.b64encode(b"nocolon").decode(),
        _basic("")["Authorization"],
        _basic("a-password", "jdoe")["Authorization"],
    ],
)
async def test_basic_non_key_untouched(env, authorization):
    """On a marked route a non-key Basic credential ends the request, whatever else would admit it."""
    with patch.object(env.auth, "verify_exceptions", AsyncMock(return_value=True)) as grant:
        resp = await env.client.get("/res/basic", headers={"Authorization": authorization})
    assert (resp.status, (await resp.json())["code"]) == (401, "apikey_invalid")
    assert env.app["calls"] == []
    grant.assert_not_awaited()


async def test_basic_login_on_unmarked_route_untouched(env):
    """Unmarked routes never reach the key dispatch."""
    with (
        patch.object(env.backend, "resource_key") as select,
        patch.object(env.backend, "_apikey_request", AsyncMock()) as dispatch,
    ):
        resp = await env.client.post("/api/v1/login", headers=_basic("secret", "jdoe"))
        await env.client.get("/res/plain", headers=_basic(KEY))
    assert resp.status != 200
    assert "apikey_invalid" not in await resp.text()
    select.assert_not_called()
    dispatch.assert_not_awaited()


async def test_missing_key_backend_fails_closed(env):
    with patch.dict(env.auth.backends):
        del env.auth.backends["APIKeyAuth"]
        resp = await env.client.get("/res/basic", headers=_basic(KEY))
    assert (resp.status, (await resp.json())["code"]) == (401, "apikey_invalid")
    assert env.app["calls"] == []


async def test_guardian_uses_key_owner_over_cookie(monkeypatch):
    """A verified resource request never reads the (possibly another user's) session."""
    session_read = AsyncMock(side_effect=AssertionError("session read"))
    monkeypatch.setattr("navigator_auth.abac.guardian.get_session", session_read)
    userdata = {AUTH_SESSION_OBJECT: {"user_id": 7}}
    owner = SimpleNamespace(username="jdoe")

    class Request(dict):
        user = owner

    request = Request({RESOURCE_AUTH_DONE: True, AUTH_MECHANISM_KEY: AUTH_MECHANISM_APIKEY, "userdata": userdata})
    assert await Guardian(None).get_user(request) == (userdata, owner)
    session_read.assert_not_awaited()
