"""Backward-compatibility tests for old middleware class names."""
import json
import os
import time
from types import SimpleNamespace
import pytest
from unittest.mock import AsyncMock
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from navigator_auth import conf
from navigator_auth.exceptions import (
    ConfigError,
    FailedAuth,
    IdentityStoreUnavailable,
    InvalidAuth,
    UserNotFound,
)
from navigator_auth.libs.troc_keys import _b64url_encode


LOGIN_KEY = bytes(range(32))
ACCESS_KEY = bytes(range(32, 64))


def _keyring_document():
    return json.dumps(
        {
            "audience": "navigator-auth-test",
            "local_issuer": "navigator-test",
            "keys": [
                {
                    "kid": "test-login-1",
                    "issuer": "navigator-test",
                    "purpose": "login",
                    "state": "active",
                    "key": _b64url_encode(LOGIN_KEY),
                },
                {
                    "kid": "test-access-1",
                    "issuer": "partner-test",
                    "purpose": "access",
                    "state": "active",
                    "key": _b64url_encode(ACCESS_KEY),
                    "subjects": [42],
                },
            ],
        }
    )


def _access_token():
    now = int(time.time())
    claims = {
        "iss": "partner-test",
        "aud": "navigator-auth-test",
        "purpose": "access",
        "sub": "42",
        "iat": now,
        "exp": now + 300,
        "jti": _b64url_encode(os.urandom(16)),
    }
    protected = _b64url_encode(
        json.dumps(
            {"alg": "dir", "enc": "A256GCM", "typ": "troctoken-v2", "kid": "test-access-1"},
            separators=(",", ":"),
        ).encode()
    )
    iv = os.urandom(12)
    sealed = AESGCM(ACCESS_KEY).encrypt(
        iv, json.dumps(claims, separators=(",", ":")).encode(), protected.encode()
    )
    return ".".join(
        (
            protected,
            "",
            _b64url_encode(iv),
            _b64url_encode(sealed[:-16]),
            _b64url_encode(sealed[-16:]),
        )
    )


@pytest.fixture
def troc_config(monkeypatch):
    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", _keyring_document())
    monkeypatch.setattr(conf, "TROCTOKEN_ISSUE_BUDGET", 10)
    return _access_token()


class TestAPIKeyMiddlewareCompat:
    def test_old_import_works(self):
        from navigator_auth.middlewares.apikey import apikey_middleware
        mw = apikey_middleware(
            user_fn=AsyncMock(),
            protected_routes=("/api/v2",),
        )
        assert hasattr(mw, "strategy")

    def test_no_user_fn(self):
        from navigator_auth.middlewares.apikey import apikey_middleware
        mw = apikey_middleware()
        assert mw._fn is None

    @pytest.mark.asyncio
    async def test_middleware_callable(self):
        from navigator_auth.middlewares.apikey import apikey_middleware
        mw = apikey_middleware(user_fn=AsyncMock())
        handler = AsyncMock(return_value=web.Response(text="ok"))
        app = web.Application()
        inner = await mw.middleware(app, handler)
        assert callable(inner)


class TestTokenMiddlewareCompat:
    def test_old_import_works(self):
        from navigator_auth.middlewares.token import token_middleware
        mw = token_middleware(user_fn=AsyncMock())
        assert hasattr(mw, "strategy")

    def test_with_exclude_routes(self):
        from navigator_auth.middlewares.token import token_middleware
        mw = token_middleware(
            user_fn=AsyncMock(),
            exclude_routes=("/health",),
        )
        assert "/health" in mw.exclude_routes

    @pytest.mark.asyncio
    async def test_user_fn_receives_three_args(self):
        """Original token_middleware called user_fn(token, scheme, request)."""
        from navigator_auth.middlewares.token import token_middleware
        from aiohttp.test_utils import make_mocked_request

        received = {}

        async def user_fn(token, scheme, request):
            received["token"] = token
            received["scheme"] = scheme
            return {"id": 1}

        mw = token_middleware(user_fn=user_fn)
        mw.protected_routes = ()
        request = make_mocked_request(
            "GET", "/api",
            headers={"Authorization": "Bearer mytoken"},
        )
        handler = AsyncMock(return_value=web.Response(text="ok"))
        await mw(request, handler)
        assert received["token"] == "mytoken"
        assert received["scheme"] == "Bearer"


class TestTrocMiddlewareCompat:
    def test_old_import_works(self, troc_config):
        from navigator_auth.middlewares.troc import troctoken_middleware

        mw = troctoken_middleware(
            user_fn=AsyncMock(),
            protected_routes=("/partner",),
        )
        assert hasattr(mw, "strategy")

    def test_constructor_requires_resolver_and_routes(self, monkeypatch):
        from navigator_auth.middlewares.troc import troctoken_middleware

        with pytest.raises(ConfigError):
            troctoken_middleware(None, ("/partner",))
        with pytest.raises(ConfigError):
            troctoken_middleware(AsyncMock(), ())

        monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", None)
        with pytest.raises(ConfigError):
            troctoken_middleware(AsyncMock(), ("/partner",))

    @pytest.mark.asyncio
    async def test_matching_active_user_runs_handler(self, troc_config):
        from navigator_auth.middlewares.troc import troctoken_middleware

        user_fn = AsyncMock(return_value={"user_id": 42, "is_active": True})
        mw = troctoken_middleware(user_fn, ("/partner",))
        request = make_mocked_request(
            "GET", "/partner", headers={"Authorization": f"TrocToken {troc_config}"}
        )
        handler = AsyncMock(return_value=web.Response(text="ok"))

        response = await mw(request, handler)

        assert response.status == 200
        assert handler.call_args.args[0].user == {"user_id": 42, "is_active": True}
        user_fn.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_matching_object_user_runs_handler(self, troc_config):
        from navigator_auth.middlewares.troc import troctoken_middleware

        user = SimpleNamespace(user_id=42, is_active=True)
        mw = troctoken_middleware(AsyncMock(return_value=user), ("/partner",))
        request = make_mocked_request(
            "GET", "/partner", headers={"Authorization": f"TrocToken {troc_config}"}
        )
        handler = AsyncMock(return_value=web.Response(text="ok"))

        await mw(request, handler)

        assert handler.call_args.args[0].user is user

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "user",
        [{"user_id": 41}, {"user_id": 42, "is_active": False}, None],
    )
    async def test_mismatched_inactive_or_missing_user_is_unauthorized(self, troc_config, user):
        from navigator_auth.middlewares.troc import troctoken_middleware

        mw = troctoken_middleware(AsyncMock(return_value=user), ("/partner",))
        request = make_mocked_request(
            "GET", "/partner", headers={"Authorization": f"TrocToken {troc_config}"}
        )
        handler = AsyncMock()

        with pytest.raises(web.HTTPUnauthorized) as exc:
            await mw(request, handler)

        assert exc.value.reason == "Invalid Token"
        handler.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("error", [UserNotFound, InvalidAuth, FailedAuth, IdentityStoreUnavailable])
    async def test_resolver_denial_and_outage(self, troc_config, error):
        from navigator_auth.middlewares.troc import troctoken_middleware

        mw = troctoken_middleware(AsyncMock(side_effect=error("detail")), ("/partner",))
        request = make_mocked_request("GET", "/partner", headers={"Authorization": f"TrocToken {troc_config}"})
        expected = web.HTTPServiceUnavailable if error is IdentityStoreUnavailable else web.HTTPUnauthorized

        with pytest.raises(expected):
            await mw(request, AsyncMock())

    @pytest.mark.asyncio
    async def test_missing_credential_is_forbidden(self, troc_config):
        from navigator_auth.middlewares.troc import troctoken_middleware

        mw = troctoken_middleware(AsyncMock(), ("/partner",))
        request = make_mocked_request("GET", "/partner")
        handler = AsyncMock()

        with pytest.raises(web.HTTPForbidden) as exc:
            await mw(request, handler)

        assert exc.value.reason == "Missing credentials"

    @pytest.mark.asyncio
    async def test_resolver_outage_is_generic_service_unavailable(self, troc_config):
        from navigator_auth.middlewares.troc import troctoken_middleware

        mw = troctoken_middleware(
            AsyncMock(side_effect=RuntimeError("database password")), ("/partner",)
        )
        request = make_mocked_request(
            "GET", "/partner", headers={"Authorization": f"TrocToken {troc_config}"}
        )

        with pytest.raises(web.HTTPServiceUnavailable) as exc:
            await mw(request, AsyncMock())

        assert exc.value.reason == "Authentication temporarily unavailable"

    @pytest.mark.asyncio
    async def test_unprotected_and_login_routes_are_untouched(self, troc_config):
        from navigator_auth.middlewares.troc import troctoken_middleware

        user_fn = AsyncMock()
        mw = troctoken_middleware(user_fn, ("/partner", "/api/v1/login"))
        handler = AsyncMock(return_value=web.Response(text="ok"))

        for path in ("/public", "/api/v1/login"):
            request = make_mocked_request("GET", path)
            response = await mw(request, handler)
            assert response.status == 200

        user_fn.assert_not_awaited()


class TestJWTMiddlewareCompat:
    def test_old_import_works(self):
        from navigator_auth.middlewares.jwt import jwt_middleware
        mw = jwt_middleware(user_fn=AsyncMock())
        assert hasattr(mw, "strategy")

    def test_custom_algorithm(self):
        from navigator_auth.middlewares.jwt import jwt_middleware
        mw = jwt_middleware(user_fn=AsyncMock(), jwt_algorithm="HS512")
        assert mw.strategy._algorithm == "HS512"


class TestDjangoMiddlewareCompat:
    def test_old_import_works(self):
        from navigator_auth.middlewares.django import django_middleware
        mw = django_middleware(user_fn=AsyncMock())
        assert hasattr(mw, "strategy")


class TestPackageExports:
    def test_old_exports(self):
        from navigator_auth.middlewares import (
            jwt_middleware,
            token_middleware,
            apikey_middleware,
        )
        assert jwt_middleware is not None

    def test_new_exports(self):
        from navigator_auth.middlewares import (
            UnifiedAuthMiddleware,
            TokenStrategy,
        )
        assert UnifiedAuthMiddleware is not None
        assert TokenStrategy is not None
