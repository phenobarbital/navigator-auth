"""Unit tests for the concrete token strategies in navigator_auth.middlewares.strategies."""
import json
import os
import time

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from navigator_auth import conf
from navigator_auth.exceptions import ConfigError
from navigator_auth.libs.troc_keys import TrocKeyRing, _b64url_encode
from navigator_auth.libs.troctoken import TrocTokenCodec
from navigator_auth.middlewares.strategies import (
    APIKeyStrategy,
    PlainTokenStrategy,
    TrocTokenStrategy,
    JWTStrategy,
    DjangoSessionStrategy,
)


class TestAPIKeyStrategy:
    def setup_method(self):
        self.strategy = APIKeyStrategy()

    def test_extract_from_header(self):
        request = make_mocked_request("GET", "/api", headers={"x-api-key": "KEY123"})
        token, scheme = self.strategy.extract(request)
        assert token == "KEY123"
        assert scheme == "api"

    def test_extract_from_query(self):
        request = make_mocked_request("GET", "/api?api_key=QKEY")
        token, scheme = self.strategy.extract(request)
        assert token == "QKEY"
        assert scheme == "api"

    def test_extract_none(self):
        request = make_mocked_request("GET", "/api")
        token, scheme = self.strategy.extract(request)
        assert token is None
        assert scheme is None

    def test_header_takes_precedence(self):
        request = make_mocked_request(
            "GET", "/api?api_key=QKEY",
            headers={"x-api-key": "HKEY"},
        )
        token, _ = self.strategy.extract(request)
        assert token == "HKEY"

    @pytest.mark.asyncio
    async def test_validate_queries_db(self):
        # The validate method uses: async with await db.acquire() as conn:
        # So we need acquire() to return an async context manager.
        mock_conn = AsyncMock()
        mock_conn.fetch_one = AsyncMock(return_value={"user_id": 1, "name": "test"})

        # acquire() is awaited, then the result is used as async context manager.
        # mock_pool.acquire must be an AsyncMock that returns an object
        # implementing __aenter__/__aexit__.
        mock_ctx = AsyncMock()
        mock_ctx.__aenter__ = AsyncMock(return_value=mock_conn)
        mock_ctx.__aexit__ = AsyncMock(return_value=False)

        mock_pool = MagicMock()
        mock_pool.acquire = AsyncMock(return_value=mock_ctx)

        app = web.Application()
        app["authdb"] = mock_pool
        result = await self.strategy.validate("TOKEN", "api", app)
        assert result["user_id"] == 1

    @pytest.mark.asyncio
    async def test_validate_invalid_key(self):
        mock_conn = AsyncMock()
        mock_conn.fetch_one = AsyncMock(return_value=None)

        mock_ctx = AsyncMock()
        mock_ctx.__aenter__ = AsyncMock(return_value=mock_conn)
        mock_ctx.__aexit__ = AsyncMock(return_value=False)

        mock_pool = MagicMock()
        mock_pool.acquire = AsyncMock(return_value=mock_ctx)

        app = web.Application()
        app["authdb"] = mock_pool
        with pytest.raises(web.HTTPForbidden):
            await self.strategy.validate("BAD", "api", app)


class TestPlainTokenStrategy:
    def setup_method(self):
        self.strategy = PlainTokenStrategy()

    def test_extract_from_authorization(self):
        request = make_mocked_request(
            "GET", "/api",
            headers={"Authorization": "Bearer mytoken"},
        )
        token, scheme = self.strategy.extract(request)
        assert token == "mytoken"
        assert scheme == "Bearer"

    def test_extract_from_auth_query(self):
        request = make_mocked_request("GET", "/api?auth=QTOKEN")
        token, scheme = self.strategy.extract(request)
        assert token == "QTOKEN"
        assert scheme is None

    def test_extract_from_x_token_header(self):
        request = make_mocked_request(
            "GET", "/api",
            headers={"X-Token": "XVAL"},
        )
        token, scheme = self.strategy.extract(request)
        assert token == "XVAL"
        assert scheme is None

    def test_extract_none(self):
        request = make_mocked_request("GET", "/api")
        token, scheme = self.strategy.extract(request)
        assert token is None
        assert scheme is None

    @pytest.mark.asyncio
    async def test_validate_returns_token_and_scheme(self):
        result = await self.strategy.validate("tok", "Bearer", None)
        assert result == {"token": "tok", "scheme": "Bearer"}

    def test_enforce_always_required(self):
        request = make_mocked_request("GET", "/api")
        assert self.strategy.should_enforce(request, ()) is True


LOGIN_KEY = bytes(range(32))
ACCESS_KEY = bytes(range(32, 64))


def _troc_keyring_document():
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


def _seal_troc(purpose="access", *, iat=None, exp=None):
    now = int(time.time())
    iat = now if iat is None else iat
    exp = now + 300 if exp is None else exp
    key, kid, issuer = (
        (LOGIN_KEY, "test-login-1", "navigator-test")
        if purpose == "login"
        else (ACCESS_KEY, "test-access-1", "partner-test")
    )
    claims = {
        "iss": issuer,
        "aud": "navigator-auth-test",
        "purpose": purpose,
        "sub": "42",
        "iat": iat,
        "exp": exp,
        "jti": _b64url_encode(os.urandom(16)),
    }
    protected = _b64url_encode(
        json.dumps(
            {"alg": "dir", "enc": "A256GCM", "typ": "troctoken-v2", "kid": kid},
            separators=(",", ":"),
        ).encode()
    )
    iv = os.urandom(12)
    sealed = AESGCM(key).encrypt(iv, json.dumps(claims, separators=(",", ":")).encode(), protected.encode())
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
def troc_strategy(monkeypatch):
    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", _troc_keyring_document())
    monkeypatch.setattr(conf, "TROCTOKEN_ISSUE_BUDGET", 10)
    codec = TrocTokenCodec(TrocKeyRing.from_config(), 300)
    return TrocTokenStrategy(codec)


class TestTrocTokenStrategy:
    def test_requires_codec(self):
        with pytest.raises(ConfigError):
            TrocTokenStrategy(object())

    def test_extracts_troc_header_or_auth_query(self, troc_strategy):
        token, scheme = troc_strategy.extract(
            make_mocked_request("GET", "/api", headers={"Authorization": "TrocToken value"})
        )
        assert (token, scheme) == ("value", "TrocToken")

        assert troc_strategy.extract(make_mocked_request("GET", "/api", headers={"Authorization": "Bearer value"})) == (
            None,
            None,
        )
        assert troc_strategy.extract(make_mocked_request("GET", "/api?auth=value")) == ("value", "TrocToken")
        # Another scheme owns the request: the query is not read.
        assert troc_strategy.extract(
            make_mocked_request("GET", "/api?auth=value", headers={"Authorization": "Bearer value"})
        ) == (None, None)
        assert troc_strategy.query_params == frozenset({"auth"})

    def test_rejects_mixed_credentials(self, troc_strategy):
        request = make_mocked_request(
            "GET",
            "/api",
            headers={"Authorization": "TrocToken value", "X-Token": "legacy"},
        )
        with pytest.raises(web.HTTPForbidden):
            troc_strategy.extract(request)
        for request in (
            make_mocked_request("GET", "/api?auth=value", headers={"Authorization": "TrocToken value"}),
            make_mocked_request("GET", "/api?auth=value&auth=other"),
            make_mocked_request("GET", "/api?auth="),
            make_mocked_request("GET", "/api?auth=value", headers={"X-Token": "legacy"}),
        ):
            with pytest.raises(web.HTTPForbidden):
                troc_strategy.extract(request)

    @pytest.mark.asyncio
    async def test_validates_access_token_to_projected_claims(self, troc_strategy):
        claims = await troc_strategy.validate(_seal_troc(), "TrocToken", None)
        assert claims["purpose"] == "access"
        assert claims["sub"] == "42"

    @pytest.mark.asyncio
    async def test_rejects_login_legacy_expired_and_wrong_scheme_uniformly(self, troc_strategy):
        cases = (
            (_seal_troc("login"), "TrocToken"),
            (_seal_troc(iat=int(time.time()) - 301, exp=int(time.time()) - 1), "TrocToken"),
            ("legacy-rnc-token", "TrocToken"),
            (_seal_troc(), "Bearer"),
        )
        for token, scheme in cases:
            with pytest.raises(web.HTTPUnauthorized) as exc:
                await troc_strategy.validate(token, scheme, None)
            assert exc.value.reason == "Invalid Token"


# RFC 7518 3.2 requires an HMAC key at least as long as the hash output, and
# PyJWT warns below 32 bytes for HS256. The suite runs with warnings as errors,
# so short test secrets fail the run rather than just nagging.
JWT_TEST_SECRET = "test-secret-key-for-hs256-32-byte"


class TestJWTStrategy:
    def setup_method(self):
        self.strategy = JWTStrategy(
            secret_key=JWT_TEST_SECRET, algorithm="HS256"
        )

    def test_extract_bearer_only(self):
        request = make_mocked_request(
            "GET", "/api",
            headers={"Authorization": "Bearer jwt.token.here"},
        )
        token, scheme = self.strategy.extract(request)
        assert token == "jwt.token.here"
        assert scheme == "Bearer"

    def test_extract_wrong_scheme_returns_none(self):
        request = make_mocked_request(
            "GET", "/api",
            headers={"Authorization": "Basic dXNlcjpwYXNz"},
        )
        token, scheme = self.strategy.extract(request)
        assert token is None

    def test_extract_from_auth_query(self):
        request = make_mocked_request("GET", "/api?auth=jwt.q.token")
        token, scheme = self.strategy.extract(request)
        assert token == "jwt.q.token"

    @pytest.mark.asyncio
    async def test_validate_decodes_jwt(self):
        import jwt as pyjwt
        encoded = pyjwt.encode(
            {"user_id": 42}, JWT_TEST_SECRET, algorithm="HS256"
        )
        result = await self.strategy.validate(encoded, "Bearer", None)
        assert result["user_id"] == 42

    @pytest.mark.asyncio
    async def test_validate_expired_raises(self):
        import jwt as pyjwt
        import time
        encoded = pyjwt.encode(
            {"user_id": 42, "exp": int(time.time()) - 100},
            JWT_TEST_SECRET, algorithm="HS256",
        )
        with pytest.raises(web.HTTPBadRequest, match="Expired"):
            await self.strategy.validate(encoded, "Bearer", None)

    @pytest.mark.asyncio
    async def test_validate_bad_token_raises(self):
        with pytest.raises(web.HTTPBadRequest, match="Invalid"):
            await self.strategy.validate("not.a.jwt", "Bearer", None)


class TestDjangoSessionStrategy:
    def setup_method(self):
        self.strategy = DjangoSessionStrategy(session_prefix="nav_session")

    def test_extract_from_header(self):
        request = make_mocked_request(
            "GET", "/api",
            headers={"x-sessionid": "SESSID123"},
        )
        token, scheme = self.strategy.extract(request)
        assert token == "SESSID123"
        assert scheme == "django"

    def test_extract_none(self):
        request = make_mocked_request("GET", "/api")
        token, scheme = self.strategy.extract(request)
        assert token is None
        assert scheme is None

    @pytest.mark.asyncio
    async def test_validate_decodes_session(self):
        import base64
        session_payload = base64.b64encode(b'abc123:{"user_id":7,"name":"django_user"}')
        mock_redis = AsyncMock()
        mock_redis.get = AsyncMock(return_value=session_payload)
        app = web.Application()
        app["redis"] = mock_redis
        result = await self.strategy.validate("SESSID", "django", app)
        assert result["user_id"] == 7
        assert result["session_id"] == "abc123"
        assert result["key"] == "SESSID"
        mock_redis.get.assert_called_once_with("nav_session:SESSID")

    @pytest.mark.asyncio
    async def test_validate_missing_session(self):
        mock_redis = AsyncMock()
        mock_redis.get = AsyncMock(return_value=None)
        app = web.Application()
        app["redis"] = mock_redis
        with pytest.raises(web.HTTPBadRequest, match="Invalid Django Session"):
            await self.strategy.validate("BADSESS", "django", app)
