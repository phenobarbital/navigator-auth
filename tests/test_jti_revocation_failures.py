"""Revocation outages must never authenticate a bearer request."""

import json
import logging
import time
from types import SimpleNamespace
from typing import Optional
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_session import SESSION_OBJECT, SessionData
from navigator_session.middleware import session_middleware
from navigator_session.storages.abstract import AbstractStorage

from navigator_auth.auth import AuthHandler
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.exceptions import InvalidAuth


def _auth(payload: dict, lookup: AsyncMock) -> AuthHandler:
    """Build middleware with only token decoding and storage stubbed."""
    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger(__name__)
    auth.backends = {"oauth2": SimpleNamespace(access_token_storage=SimpleNamespace(is_revoked=lookup))}
    auth._idp = SimpleNamespace(get_payload=AsyncMock(return_value="token"), decode_token=lambda **kw: (None, payload))
    auth.verify_exceptions = AsyncMock(return_value=False)
    return auth


@pytest.mark.asyncio
@pytest.mark.parametrize("public", [False, True])
async def test_middleware_outage_never_authenticates(public: bool, caplog: pytest.LogCaptureFixture) -> None:
    """Protected routes return 503; public routes continue anonymously."""
    payload = {"user_id": 42, "jti": "private-jti"}
    lookup = AsyncMock(side_effect=RuntimeError("private-store-detail"))
    auth = _auth(payload, lookup)
    auth.verify_exceptions.return_value = public
    request = make_mocked_request("GET", "/resource", headers={"Authorization": "Bearer token"})
    handler = AsyncMock(return_value=web.Response())
    with patch("navigator_auth.auth.get_session", new=AsyncMock()) as session:
        if public:
            response = await auth.auth_middleware(request, handler)
            assert response.status == 200
            handler.assert_awaited_once_with(request)
        else:
            with pytest.raises(web.HTTPServiceUnavailable):
                await auth.auth_middleware(request, handler)
            handler.assert_not_awaited()
        session.assert_not_awaited()
    assert not request.get("authenticated", False)
    lookup.assert_awaited_once_with("private-jti")
    assert "private-jti" not in caplog.text
    assert "private-store-detail" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("revoked", [False, True])
async def test_middleware_revocation_result(revoked: bool) -> None:
    """Successful lookups preserve the stored revocation result."""
    lookup = AsyncMock(return_value=revoked)
    payload = {"jti": "jti"}
    assert await _auth(payload, lookup)._token_is_revoked(payload) is revoked
    lookup.assert_awaited_once_with("jti")


@pytest.mark.asyncio
async def test_legacy_token_skips_lookup() -> None:
    """Tokens minted without a JTI retain their compatibility path."""
    lookup = AsyncMock(side_effect=RuntimeError())
    assert await _auth({}, lookup)._token_is_revoked({"user_id": 42}) is False
    lookup.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome, status", [(RuntimeError("private-store-detail"), 503), (True, 401), (False, 200)])
async def test_provider_revocation_result(outcome: object, status: int, caplog: pytest.LogCaptureFixture) -> None:
    """Direct authentication refuses outage/revocation before loading a session."""
    payload = {"user_id": 42, "jti": "private-jti"}
    lookup = AsyncMock(side_effect=outcome) if isinstance(outcome, Exception) else AsyncMock(return_value=outcome)
    provider = Oauth2Provider.__new__(Oauth2Provider)
    provider.logger = logging.getLogger(__name__)
    provider._idp = _auth(payload, lookup)._idp
    provider.access_token_storage = SimpleNamespace(is_revoked=lookup)
    provider.get_session_user = AsyncMock(return_value=SimpleNamespace(user_id=42))
    provider._set_user_request = MagicMock()
    request = make_mocked_request("GET", "/resource")
    with patch(
        "navigator_auth.backends.oauth2.backend.get_session", new=AsyncMock(return_value={"id": "sid"})
    ) as session:
        if status == 200:
            assert await provider.authenticate(request) == payload
            assert request["authenticated"] is True
            session.assert_awaited_once()
        else:
            with pytest.raises(InvalidAuth) as caught:
                await provider.authenticate(request)
            assert caught.value.status == status
            session.assert_not_awaited()
            provider._set_user_request.assert_not_called()
            assert not request.get("authenticated", False)
    assert "private-jti" not in caplog.text
    assert "private-store-detail" not in caplog.text


def _provider(save: AsyncMock) -> IdentityProvider:
    """IdentityProvider with only token decoding and storage stubbed."""
    provider = IdentityProvider.__new__(IdentityProvider)
    provider.logger = logging.getLogger(__name__)
    provider.decode_token = lambda *args, **kw: (None, {"jti": str(uuid4()), "exp": int(time.time()) + 60})
    provider.create_ephemeral_token = lambda **kw: ("private-token", None, int(time.time()) + 60, "Bearer")
    provider.access_token_storage = SimpleNamespace(save=save, redis=AsyncMock())
    return provider


class _IssuingBackend:
    """A backend whose login reaches the real ``index_token``."""

    def __init__(self, provider: IdentityProvider) -> None:
        self._idp = provider

    async def authenticate(self, request: web.Request) -> dict:
        """Issue a fixed token after indexing it."""
        await self._idp.index_token("private-token", 42)
        return {"token": "private-token"}


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["provider", "backend_auth", "login_token", "api_create_token"])
async def test_index_token_failure_is_503(path: str, caplog: pytest.LogCaptureFixture) -> None:
    """A failed index write answers 503 and no token leaves the server."""
    save = AsyncMock(side_effect=RuntimeError("private-store-detail"))
    provider = _provider(save)
    backend = _IssuingBackend(provider)
    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger(__name__)
    auth._idp = provider
    auth.backends = {"TrocToken": backend}
    request = make_mocked_request("GET", "/resource")
    request["authenticated"] = True
    request.user = SimpleNamespace(user_id=42, username="user")
    calls = {
        "provider": lambda: provider.index_token("private-token", 42),
        "backend_auth": lambda: auth._backend_auth(request, backend),
        "login_token": lambda: auth._login_token(request),
        "api_create_token": lambda: auth.api_create_token(request),
    }
    with pytest.raises(web.HTTPServiceUnavailable) as caught:
        await calls[path]()
    save.assert_awaited_once()
    assert "private-token" not in f"{caught.value.reason}{caught.value.text}"
    assert "private-token" not in caplog.text
    assert "private-store-detail" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("user_id", [None, "a@b.c", True])
async def test_index_token_skips_non_integer_user(user_id: object) -> None:
    """Identities without a local integer id never touch the storage."""
    save = AsyncMock()
    provider = _provider(save)
    await provider.index_token("private-token", user_id)
    save.assert_not_awaited()
    assert not provider.access_token_storage.redis.method_calls


@pytest.mark.asyncio
async def test_provider_storage_is_consulted() -> None:
    """Without any backend storage, the provider's revocations still apply."""
    lookup = AsyncMock(return_value=True)
    auth = _auth({}, AsyncMock())
    auth.backends = {}
    auth._idp.access_token_storage = SimpleNamespace(is_revoked=lookup)
    assert await auth._token_is_revoked({"jti": "jti"}) is True
    lookup.assert_awaited_once_with("jti")


def _device_app(fetchval: AsyncMock) -> tuple[web.Application, AsyncMock]:
    """Application whose authdb pool yields a connection with the given fetchval."""
    conn = SimpleNamespace(fetchval=fetchval)
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=conn)
    context.__aexit__ = AsyncMock(return_value=False)
    acquire = AsyncMock(return_value=context)
    app = web.Application()
    app["authdb"] = SimpleNamespace(acquire=acquire)
    return app, acquire


def _device_fetchval(tables: set, row_in: Optional[str]) -> AsyncMock:
    """Fake fetchval: ``tables`` exist, and only the query on ``row_in`` finds a row.

    Also checks the predicate: revoked-only for user_devices, any row for auth.api_keys.
    """

    async def fetchval(sql: str, *args: object) -> object:
        if "to_regclass" in sql:
            return args[0] if args[0] in tables else None
        table = sql.split(" FROM ")[1].split()[0]
        assert table in tables, "a missing table must not be queried"
        assert args == (42, "11111111-2222-3333-4444-555555555555")
        assert ("revoked = TRUE" in sql) is (table == _DEVICES)
        return 1 if table == row_in else None

    return AsyncMock(side_effect=fetchval)


_DEVICES = f"{AUTH_DB_SCHEMA}.user_devices"
_DEVICE_PAYLOAD = {"user_id": 42, "device_id": "11111111-2222-3333-4444-555555555555"}


@pytest.mark.asyncio
@pytest.mark.parametrize("public", [False, True])
@pytest.mark.parametrize(
    "tables, row_in, status",
    [
        ({_DEVICES, "auth.api_keys"}, _DEVICES, 401),
        ({_DEVICES, "auth.api_keys"}, "auth.api_keys", 401),
        ({_DEVICES, "auth.api_keys"}, None, 200),
        ({_DEVICES}, None, 200),
        ({"auth.api_keys"}, "auth.api_keys", 401),
        (set(), None, 200),
        (None, None, 503),
    ],
)
async def test_device_token_revoked(tables: Optional[set], row_in: Optional[str], status: int, public: bool) -> None:
    """Revoked devices are rejected, active ones pass, and outages fail closed."""
    if tables is None:
        fetchval = AsyncMock(side_effect=RuntimeError("private-store-detail"))
    else:
        fetchval = _device_fetchval(tables, row_in)
    app, _ = _device_app(fetchval)
    auth = _auth(dict(_DEVICE_PAYLOAD), AsyncMock())
    auth.verify_exceptions.return_value = public
    auth._user_enabled = AsyncMock(return_value=True)
    auth._json = json  # __new__ skips __init__; 401 bodies need a serializer
    auth.get_session_user = AsyncMock(return_value=SimpleNamespace(user_id=42))
    request = make_mocked_request("GET", "/resource", headers={"Authorization": "Bearer token"}, app=app)
    handler = AsyncMock(return_value=web.Response())
    with patch("navigator_auth.auth.get_session", new=AsyncMock(return_value={"id": "sid"})):
        if public:
            assert (await auth.auth_middleware(request, handler)).status == 200
            assert request.get("authenticated", False) is (status == 200)
        elif status == 200:
            assert (await auth.auth_middleware(request, handler)).status == 200
            assert request["authenticated"] is True
        else:
            expected = web.HTTPUnauthorized if status == 401 else web.HTTPServiceUnavailable
            with pytest.raises(expected) as caught:
                await auth.auth_middleware(request, handler)
            if status == 401:
                assert "token_revoked" in caught.value.text
            handler.assert_not_awaited()


@pytest.mark.asyncio
async def test_device_token_of_api_key_row_rejected() -> None:
    """A live (not revoked) auth.api_keys row answers 401 token_revoked."""
    fetchval = _device_fetchval({_DEVICES, "auth.api_keys"}, "auth.api_keys")
    app, _ = _device_app(fetchval)
    auth = _auth(dict(_DEVICE_PAYLOAD), AsyncMock())
    auth._json = json  # __new__ skips __init__; 401 bodies need a serializer
    request = make_mocked_request("GET", "/resource", headers={"Authorization": "Bearer token"}, app=app)
    handler = AsyncMock(return_value=web.Response())
    with pytest.raises(web.HTTPUnauthorized) as caught:
        await auth.auth_middleware(request, handler)
    assert "token_revoked" in caught.value.text
    handler.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {**_DEVICE_PAYLOAD, "jti": "jti"},
        {"user_id": 42},
        {"device_id": _DEVICE_PAYLOAD["device_id"]},
    ],
)
async def test_device_check_costs_nothing_for_other_tokens(payload: dict) -> None:
    """Tokens that are not device tokens never acquire a connection."""
    app, acquire = _device_app(AsyncMock())
    request = make_mocked_request("GET", "/resource", app=app)
    assert await _auth(payload, AsyncMock())._device_token_revoked(request, payload) is False
    acquire.assert_not_called()


# ---------------------------------------------------------------------------
# TASK-279 — logout revokes the calling token, not the shared session
# ---------------------------------------------------------------------------


class _FakeRedis:
    """Dict-backed stand-in for the session Redis connection."""

    def __init__(self, data: dict, fail: bool = False) -> None:
        self.data = data
        self.fail = fail
        self.deleted: list = []

    async def get(self, key: str) -> Optional[str]:
        if self.fail:
            raise RuntimeError("private-store-detail")
        return self.data.get(key)

    async def delete(self, *keys: str) -> int:
        self.deleted.extend(keys)
        return len(keys)


def _logout_auth(claims: Optional[dict], token: Optional[str] = "token") -> AuthHandler:
    """Build a handler whose provider, token storage and session are stubs."""

    def decode(**kwargs: object) -> tuple:
        if claims is None:
            raise InvalidAuth("private-decode-detail")
        return None, claims

    auth = _auth(claims or {}, AsyncMock(return_value=False))
    auth._idp = SimpleNamespace(
        get_payload=AsyncMock(return_value=token),
        decode_token=decode,
        access_token_storage=SimpleNamespace(revoke=AsyncMock(return_value=True)),
    )
    auth._session = SimpleNamespace(
        storage=SimpleNamespace(forgot=AsyncMock(), forgot_cookie=MagicMock(), _redis=object())
    )
    return auth


class _CookieStorage(AbstractStorage):
    """Cookie-writing storage that records saves instead of reaching Redis."""

    def __init__(self) -> None:
        super().__init__(use_cookies=True)
        self._redis = object()
        self.saved: list = []

    async def on_startup(self, app: web.Application) -> None:
        """Nothing to open."""

    async def on_cleanup(self, app: web.Application) -> None:
        """Nothing to close."""

    async def new_session(self, request: web.Request, data: Optional[dict] = None) -> SessionData:
        """Not used by these tests."""
        raise NotImplementedError

    async def load_session(self, request: web.Request, *args: object, **kwargs: object) -> SessionData:
        """Not used by these tests."""
        raise NotImplementedError

    async def get_session(self, request: web.Request) -> SessionData:
        """Not used by these tests."""
        raise NotImplementedError

    async def invalidate(self, request: web.Request, session: SessionData) -> None:
        """Not used by these tests."""
        raise NotImplementedError

    async def save_session(
        self, request: web.Request, response: Optional[web.StreamResponse], session: SessionData
    ) -> None:
        """Record the save; write the cookie when a response is given, as RedisStorage does."""
        self.saved.append(response)
        if response is not None:
            self.save_cookie(response, cookie_data='{"session_id": "sid-1"}', max_age=3600)


def _logout_request(method: str = "GET", body: Optional[bytes] = None) -> web.Request:
    """A logout request; a body makes it readable as a POST payload."""
    request = make_mocked_request(method, "/api/v1/logout", headers={"Authorization": "Bearer token"})
    if body is not None:
        request = MagicMock(wraps=request)
        request.method = method
        request.can_read_body = True
        request.json = AsyncMock(side_effect=lambda: json.loads(body))
    return request


def _digest(value: str) -> str:
    import hashlib

    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@pytest.mark.asyncio
async def test_revoke_with_ttl_needs_no_record() -> None:
    """An explicit ttl is used as is; without it the stored record decides."""
    from navigator_auth.backends.oauth2.code_backend import AccessTokenStorage

    storage = AccessTokenStorage.__new__(AccessTokenStorage)
    storage.prefix = "oauth2:jti:"
    storage.revoked_prefix = "oauth2:jti:revoked:"
    storage.redis = SimpleNamespace(get=AsyncMock(return_value=None), set=AsyncMock())

    assert await storage.revoke("jti-1", ttl=120) is True
    storage.redis.get.assert_not_awaited()
    storage.redis.set.assert_awaited_once_with("oauth2:jti:revoked:jti-1", "1", ex=120)

    storage.redis.set.reset_mock()
    assert await storage.revoke("jti-1", ttl=-5) is True
    storage.redis.set.assert_awaited_once_with("oauth2:jti:revoked:jti-1", "1", ex=1)

    storage.redis.set.reset_mock()
    assert await storage.revoke("jti-2") is True
    storage.redis.get.assert_awaited_once_with("oauth2:jti:jti-2")
    storage.redis.set.assert_awaited_once_with("oauth2:jti:revoked:jti-2", "1", ex=3600)


@pytest.mark.asyncio
@pytest.mark.parametrize("changed", [True, False])
async def test_bearer_logout_cookie_survives_session_middleware(changed: bool) -> None:
    """The expired cookie reaches the browser even when the session was modified.

    The session middleware saves a changed session onto the response after the
    handler, which used to write the live cookie over the deletion: the browser
    kept its session and needed a second logout.
    """
    claims = {"jti": "jti-1", "user_id": 42, "exp": time.time() + 600}
    auth = _logout_auth(claims)
    storage = _CookieStorage()
    auth._session = SimpleNamespace(storage=storage)
    session = SessionData(data={"user_id": 42}, id="sid-1", new=changed, max_age=3600)
    assert session.is_changed is changed
    request = _logout_request()
    request[SESSION_OBJECT] = session
    with patch("redis.asyncio.Redis", return_value=_FakeRedis({})):
        response = await session_middleware(app=None, storage=storage)(request, auth.api_logout)
    assert response.status == 202
    cookie = response.cookies[storage.cookie_name]
    assert cookie.value == ""
    assert str(cookie["max-age"]) == "0"
    # Pending changes were stored without a response, so no cookie was written.
    assert storage.saved == ([None] if changed else [])
    assert session.is_changed is False


@pytest.mark.asyncio
async def test_logout_revokes_only_current_token() -> None:
    """A bearer logout revokes its jti until the token expires and keeps the session."""
    claims = {"jti": "jti-1", "user_id": 42, "exp": time.time() + 600}
    auth = _logout_auth(claims)
    fake = _FakeRedis({})
    with patch("redis.asyncio.Redis", return_value=fake):
        response = await auth.api_logout(_logout_request())
    assert response.status == 202
    revoke = auth._idp.access_token_storage.revoke
    revoke.assert_awaited_once()
    assert revoke.await_args.args == ("jti-1",)
    assert abs(revoke.await_args.kwargs["ttl"] - 660) <= 2
    auth._session.storage.forgot.assert_not_awaited()
    # The caller's own cookie is expired; the shared session is not deleted.
    auth._session.storage.forgot_cookie.assert_called_once_with(response)
    assert fake.deleted == ["auth:refresh_by_jti:jti-1"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case, expected",
    [
        ("index", ["auth:refresh_by_jti:jti-1", "auth:refresh_binding:" + "a" * 64]),
        ("index_bytes", ["auth:refresh_by_jti:jti-1", "auth:refresh_binding:" + "a" * 64]),
        ("body_same_user", ["auth:refresh_by_jti:jti-1", "auth:refresh_binding:BODY"]),
        ("body_other_user", ["auth:refresh_by_jti:jti-1"]),
        ("body_unknown", ["auth:refresh_by_jti:jti-1"]),
        ("bad_json", ["auth:refresh_by_jti:jti-1"]),
        ("get_with_body", ["auth:refresh_by_jti:jti-1"]),
    ],
)
async def test_logout_kills_refresh_token(case: str, expected: list) -> None:
    """Only the caller's own refresh bindings are deleted; the answer is always 202."""
    claims = {"jti": "jti-1", "user_id": 42, "exp": time.time() + 600}
    body_key = "auth:refresh_binding:" + _digest("refresh-secret")
    expected = [body_key if key.endswith("BODY") else key for key in expected]
    data: dict = {}
    method, body = "GET", None
    if case == "index":
        data["auth:refresh_by_jti:jti-1"] = "a" * 64
    elif case == "index_bytes":
        data["auth:refresh_by_jti:jti-1"] = b"a" * 64
    elif case in ("body_same_user", "get_with_body"):
        data[body_key] = json.dumps({"v": 1, "kind": "basic", "user_id": "42"})
        method = "GET" if case == "get_with_body" else "POST"
        body = json.dumps({"refresh_token": "refresh-secret"}).encode()
    elif case == "body_other_user":
        data[body_key] = json.dumps({"v": 1, "kind": "basic", "user_id": "7"})
        method, body = "POST", json.dumps({"refresh_token": "refresh-secret"}).encode()
    elif case == "body_unknown":
        method, body = "POST", json.dumps({"refresh_token": "refresh-secret"}).encode()
    elif case == "bad_json":
        method, body = "POST", b"{not json"
    auth = _logout_auth(claims)
    fake = _FakeRedis(data)
    with patch("redis.asyncio.Redis", return_value=fake):
        response = await auth.api_logout(_logout_request(method, body))
    assert response.status == 202
    assert fake.deleted == expected
    auth._session.storage.forgot.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["no_header", "no_jti"])
async def test_logout_cookie_only_forgets_session(case: str) -> None:
    """Without a usable bearer the session is forgotten and nothing is revoked."""
    claims: Optional[dict] = {"jti": "jti-1", "user_id": 42, "exp": time.time() + 600}
    token: Optional[str] = "token"
    if case == "no_header":
        token = None
    else:
        claims = {"user_id": 42, "exp": time.time() + 600}
    auth = _logout_auth(claims, token)
    request = _logout_request()
    response = await auth.api_logout(request)
    assert response.status == 202
    auth._session.storage.forgot.assert_awaited_once_with(request, response)
    auth._idp.access_token_storage.revoke.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["invalid_token", "malformed_header"])
async def test_logout_with_unusable_bearer_is_a_noop(case: str) -> None:
    """A presented bearer that cannot be used answers 202 and never forgets the cookie session."""
    auth = _logout_auth(None, "token")
    if case == "malformed_header":
        auth._idp.get_payload = AsyncMock(side_effect=InvalidAuth("private-header-detail"))
    request = _logout_request()
    response = await auth.api_logout(request)
    assert response.status == 202
    auth._session.storage.forgot.assert_not_awaited()
    auth._session.storage.forgot_cookie.assert_not_called()
    auth._idp.access_token_storage.revoke.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("failing", ["revoke", "redis", "no_pool"])
async def test_logout_storage_failure_is_503(failing: str, caplog: pytest.LogCaptureFixture) -> None:
    """A storage failure answers 503 and leaks nothing into the log."""
    claims = {"jti": "private-jti", "user_id": 42, "exp": time.time() + 600}
    auth = _logout_auth(claims)
    if failing == "revoke":
        auth._idp.access_token_storage.revoke = AsyncMock(side_effect=RuntimeError("private-store-detail"))
    elif failing == "no_pool":
        auth._session.storage._redis = None
    fake = _FakeRedis({}, fail=failing == "redis")
    with caplog.at_level(logging.DEBUG), patch("redis.asyncio.Redis", return_value=fake):
        with pytest.raises(web.HTTPServiceUnavailable):
            await auth.api_logout(_logout_request())
    auth._session.storage.forgot.assert_not_awaited()
    auth._session.storage.forgot_cookie.assert_not_called()
    assert fake.deleted == []
    for secret in ("private-jti", "private-store-detail", "token"):
        assert secret not in caplog.text.replace("token could not be revoked", "")


def test_refresh_index_key_and_ttl() -> None:
    """The reverse index is keyed by jti and lives as long as the access token."""
    auth = _logout_auth({"jti": "jti-1", "user_id": 42, "exp": time.time() + 300})
    key, ttl = auth._refresh_index("token")
    assert key == "auth:refresh_by_jti:jti-1"
    assert abs(ttl - 360) <= 2
    # Inside the 30 s decoding leeway the index is still alive.
    assert _logout_auth({"jti": "jti-1", "exp": time.time() - 20})._refresh_index("token")[1] >= 38
    assert _logout_auth({"jti": "jti-1", "exp": time.time() - 500})._refresh_index("token")[1] == 1
    assert _logout_auth({"user_id": 42, "exp": time.time() + 300})._refresh_index("token") is None
    assert _logout_auth(None)._refresh_index("token") is None
    assert auth._refresh_index(None) is None


# ---------------------------------------------------------------------------
# TASK-295 — Keep unidentified revocation stores distinct
# ---------------------------------------------------------------------------


def _storage_with_kwargs(revoked_prefix: str, connection_kwargs: dict) -> SimpleNamespace:
    """Build a storage stub with the given connection_kwargs."""
    connection_pool = SimpleNamespace(connection_kwargs=connection_kwargs)
    redis = SimpleNamespace(connection_pool=connection_pool)
    return SimpleNamespace(redis=redis, revoked_prefix=revoked_prefix, is_revoked=AsyncMock(return_value=False))


def _storage_without_kwargs() -> SimpleNamespace:
    """Build a storage stub without connection_kwargs (AttributeError path)."""
    return SimpleNamespace(is_revoked=AsyncMock(return_value=False))


@pytest.mark.asyncio
async def test_distinct_endpoint_less_storages_are_consulted() -> None:
    """Two distinct endpoint-less storages are consulted when only the second reports revocation."""
    # Both storages have no host or path (endpoint-less), but are distinct objects
    storage1 = _storage_with_kwargs("prefix:", {"port": 6379, "db": 0})  # no host, no path
    storage2 = _storage_with_kwargs("prefix:", {"port": 6379, "db": 0})  # same kwargs, different object
    storage1.is_revoked.return_value = False
    storage2.is_revoked.return_value = True  # Only the second reports revoked

    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger(__name__)
    auth.backends = {
        "backend1": SimpleNamespace(access_token_storage=storage1),
        "backend2": SimpleNamespace(access_token_storage=storage2),
    }
    auth._idp = None

    payload = {"jti": "test-jti"}
    assert await auth._token_is_revoked(payload) is True
    # Both storages should be consulted because they are distinct
    storage1.is_revoked.assert_awaited_once_with("test-jti")
    storage2.is_revoked.assert_awaited_once_with("test-jti")


@pytest.mark.asyncio
async def test_equivalent_storages_are_deduplicated() -> None:
    """Storages with the same host/port/db/path are deduplicated (asked once)."""
    # Both storages point to the same Redis endpoint
    storage1 = _storage_with_kwargs("prefix:", {"host": "localhost", "port": 6379, "db": 0})
    storage2 = _storage_with_kwargs("prefix:", {"host": "localhost", "port": 6379, "db": 0})
    storage1.is_revoked.return_value = False

    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger(__name__)
    auth.backends = {
        "backend1": SimpleNamespace(access_token_storage=storage1),
        "backend2": SimpleNamespace(access_token_storage=storage2),
    }
    auth._idp = None

    payload = {"jti": "test-jti"}
    assert await auth._token_is_revoked(payload) is False
    # Only one storage should be consulted because they are equivalent
    assert storage1.is_revoked.await_count + storage2.is_revoked.await_count == 1


@pytest.mark.asyncio
async def test_storage_with_host_is_deduplicated_by_endpoint() -> None:
    """Storages with identifiable endpoints are deduplicated by endpoint."""
    storage1 = _storage_with_kwargs("prefix:", {"host": "redis1.example.com", "port": 6379, "db": 0})
    storage2 = _storage_with_kwargs("prefix:", {"host": "redis1.example.com", "port": 6379, "db": 0})
    storage3 = _storage_with_kwargs("prefix:", {"host": "redis2.example.com", "port": 6379, "db": 0})
    storage1.is_revoked.return_value = False
    storage2.is_revoked.return_value = False
    storage3.is_revoked.return_value = True

    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger(__name__)
    auth.backends = {
        "backend1": SimpleNamespace(access_token_storage=storage1),
        "backend2": SimpleNamespace(access_token_storage=storage2),  # same as backend1
        "backend3": SimpleNamespace(access_token_storage=storage3),  # different host
    }
    auth._idp = None

    payload = {"jti": "test-jti"}
    assert await auth._token_is_revoked(payload) is True
    # storage1 and storage2 are equivalent, so only one of them is consulted
    # storage3 is different, so it is also consulted
    assert storage1.is_revoked.await_count + storage2.is_revoked.await_count == 1
    storage3.is_revoked.assert_awaited_once_with("test-jti")


@pytest.mark.asyncio
async def test_storage_with_socket_path_is_deduplicated_by_path() -> None:
    """Storages with socket paths are deduplicated by path."""
    storage1 = _storage_with_kwargs("prefix:", {"path": "/tmp/redis1.sock", "db": 0})
    storage2 = _storage_with_kwargs("prefix:", {"path": "/tmp/redis1.sock", "db": 0})
    storage3 = _storage_with_kwargs("prefix:", {"path": "/tmp/redis2.sock", "db": 0})
    storage1.is_revoked.return_value = False
    storage2.is_revoked.return_value = False
    storage3.is_revoked.return_value = True

    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger(__name__)
    auth.backends = {
        "backend1": SimpleNamespace(access_token_storage=storage1),
        "backend2": SimpleNamespace(access_token_storage=storage2),  # same as backend1
        "backend3": SimpleNamespace(access_token_storage=storage3),  # different path
    }
    auth._idp = None

    payload = {"jti": "test-jti"}
    assert await auth._token_is_revoked(payload) is True
    # storage1 and storage2 are equivalent, so only one of them is consulted
    # storage3 is different, so it is also consulted
    assert storage1.is_revoked.await_count + storage2.is_revoked.await_count == 1
    storage3.is_revoked.assert_awaited_once_with("test-jti")


@pytest.mark.asyncio
async def test_attribute_error_uses_object_identity() -> None:
    """When connection_kwargs cannot be accessed, object identity is used."""
    storage1 = _storage_without_kwargs()
    storage2 = _storage_without_kwargs()
    storage1.is_revoked.return_value = False
    storage2.is_revoked.return_value = True

    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger(__name__)
    auth.backends = {
        "backend1": SimpleNamespace(access_token_storage=storage1),
        "backend2": SimpleNamespace(access_token_storage=storage2),
    }
    auth._idp = None

    payload = {"jti": "test-jti"}
    assert await auth._token_is_revoked(payload) is True
    # Both storages should be consulted because they are distinct objects
    storage1.is_revoked.assert_awaited_once_with("test-jti")
    storage2.is_revoked.assert_awaited_once_with("test-jti")
