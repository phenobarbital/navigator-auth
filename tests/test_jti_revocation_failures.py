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


def _device_fetchval(tables: set, revoked_in: Optional[str]) -> AsyncMock:
    """Fake fetchval: ``tables`` exist, and only ``revoked_in`` holds a revoked row."""

    async def fetchval(sql: str, *args: object) -> object:
        if "to_regclass" in sql:
            return args[0] if args[0] in tables else None
        table = sql.split(" FROM ")[1].split()[0]
        assert table in tables, "a missing table must not be queried"
        assert args == (42, "11111111-2222-3333-4444-555555555555")
        return 1 if table == revoked_in else None

    return AsyncMock(side_effect=fetchval)


_DEVICES = f"{AUTH_DB_SCHEMA}.user_devices"
_DEVICE_PAYLOAD = {"user_id": 42, "device_id": "11111111-2222-3333-4444-555555555555"}


@pytest.mark.asyncio
@pytest.mark.parametrize("public", [False, True])
@pytest.mark.parametrize(
    "tables, revoked_in, status",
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
async def test_device_token_revoked(
    tables: Optional[set], revoked_in: Optional[str], status: int, public: bool
) -> None:
    """Revoked devices are rejected, active ones pass, and outages fail closed."""
    if tables is None:
        fetchval = AsyncMock(side_effect=RuntimeError("private-store-detail"))
    else:
        fetchval = _device_fetchval(tables, revoked_in)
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
