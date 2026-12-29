"""The ``iss`` claim of Navigator JWTs is verified on decode."""

import json
import logging
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import jwt
import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.backends import idp as idp_module
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.conf import AUTH_TOKEN_ISSUER, IMPERSONATION_ISSUER
from navigator_auth.auth import AuthHandler
from navigator_auth.exceptions import (
    AuthExpired,
    FailedAuth,
    IdentityStoreUnavailable,
    InvalidAudience,
    InvalidAuth,
    InvalidIssuer,
    InvalidTokenSignature,
    MalformedToken,
    MissingTokenClaim,
    TokenExpired,
    TokenNotYetValid,
)
from navigator_auth.middlewares import strategies
from navigator_auth.middlewares.strategies import JWTStrategy

SECRET = "issuer-test-secret-at-least-32-bytes-long"


@pytest.fixture(autouse=True)
def secret(monkeypatch):
    """Use a known signing secret in both decode paths."""
    monkeypatch.setattr(idp_module, "SECRET_KEY", SECRET)
    monkeypatch.setattr(strategies, "SECRET_KEY", SECRET)


@pytest.fixture
def provider():
    return IdentityProvider()


def _token(**claims) -> str:
    claims.setdefault("exp", datetime.now(timezone.utc) + timedelta(minutes=5))
    return jwt.encode(claims, SECRET, algorithm="HS256")


def _ago(**delta) -> datetime:
    return datetime.now(timezone.utc) - timedelta(**delta)


def _rejected() -> dict:
    """Token per rejection cause -> (specific class, legacy base class, code)."""
    own = AUTH_TOKEN_ISSUER
    return {
        "expired": (_token(iss=own, exp=_ago(hours=1)), TokenExpired, AuthExpired, "token_expired"),
        "signature": (_token(iss=own)[:-4] + "AAAA", InvalidTokenSignature, InvalidAuth, "invalid_signature"),
        "malformed": ("not-a-jwt", MalformedToken, FailedAuth, "malformed_token"),
        "issuer": (_token(iss="urn:other"), InvalidIssuer, InvalidAuth, "invalid_issuer"),
        "no_issuer": (_token(), MissingTokenClaim, InvalidAuth, "missing_claim"),
        "immature": (_token(iss=own, nbf=_ago(hours=-1)), TokenNotYetValid, InvalidAuth, "token_not_yet_valid"),
    }


CAUSES = ["expired", "signature", "malformed", "issuer", "no_issuer", "immature"]


@pytest.mark.parametrize("cause", CAUSES)
def test_decode_token_names_the_cause(provider, cause):
    token, specific, base, code = _rejected()[cause]
    with pytest.raises(specific) as err:
        provider.decode_token(token)
    assert isinstance(err.value, base)
    assert err.value.code == code


def test_decode_token_wrong_audience(provider):
    with pytest.raises(InvalidAudience) as err:
        provider.decode_token(_token(iss=AUTH_TOKEN_ISSUER, aud="app"), audience="user")
    assert err.value.code == "invalid_audience"


@pytest.mark.parametrize("cause", CAUSES)
@pytest.mark.asyncio
async def test_middleware_401_carries_the_code(provider, cause):
    token, _, _, code = _rejected()[cause]
    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger(__name__)
    auth._idp = provider
    auth._json = json
    auth.verify_exceptions = AsyncMock(return_value=False)
    request = make_mocked_request("GET", "/resource", headers={"Authorization": f"Bearer {token}"})
    with pytest.raises(web.HTTPUnauthorized) as err:
        await auth.auth_middleware(request, AsyncMock())
    assert json.loads(err.value.text)["code"] == code
    assert err.value.headers["X-AUTH-CODE"] == code


def test_own_token_is_accepted(provider):
    token, *_ = provider.create_token(data={"user_id": 1})
    _, payload = provider.decode_token(token)
    assert payload["iss"] == AUTH_TOKEN_ISSUER


@pytest.mark.parametrize("claims", [{"iss": "urn:other"}, {}], ids=["foreign", "missing"])
def test_decode_token_rejects_bad_issuer(provider, claims):
    with pytest.raises(InvalidAuth):
        provider.decode_token(_token(**claims))


def test_decode_token_explicit_issuer(provider):
    _, payload = provider.decode_token(_token(iss="urn:other"), issuer="urn:other")
    assert payload["iss"] == "urn:other"


@pytest.mark.asyncio
async def test_strategy_accepts_own_issuer():
    payload = await JWTStrategy().validate(_token(iss=AUTH_TOKEN_ISSUER), "Bearer", None)
    assert payload["iss"] == AUTH_TOKEN_ISSUER


@pytest.mark.parametrize("claims", [{"iss": "urn:other"}, {}], ids=["foreign", "missing"])
@pytest.mark.asyncio
async def test_strategy_rejects_bad_issuer(claims):
    with pytest.raises(web.HTTPBadRequest):
        await JWTStrategy().validate(_token(**claims), "Bearer", None)


@pytest.mark.asyncio
async def test_strategy_custom_secret_skips_issuer():
    other = "another-secret-at-least-32-bytes-long!!"
    token = jwt.encode({"sub": "x"}, other, algorithm="HS256")
    assert await JWTStrategy(secret_key=other).validate(token, "Bearer", None) == {"sub": "x"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "claims", [{"act": {"sub": "7"}}, {"impersonation_id": "2b715c9a-7fea-4631-8b47-c00599fc985a"}]
)
async def test_strategy_refuses_impersonation(claims):
    """A Navigator-signed token marked as an impersonation is refused by the standalone strategy."""
    with pytest.raises(web.HTTPForbidden):
        await JWTStrategy().validate(_token(iss=AUTH_TOKEN_ISSUER, **claims), "Bearer", None)


@pytest.mark.asyncio
async def test_strategy_refuses_dedicated_issuer():
    """The dedicated issuer is refused even when configured, with no marker claim."""
    with pytest.raises(web.HTTPForbidden):
        await JWTStrategy(issuer=IMPERSONATION_ISSUER).validate(_token(iss=IMPERSONATION_ISSUER), "Bearer", None)


@pytest.mark.asyncio
async def test_strategy_custom_secret_keeps_foreign_actor_claim():
    """``act`` is the RFC 8693 actor claim: a foreign token signed with its own key may carry it."""
    other = "another-secret-at-least-32-bytes-long!!"
    token = jwt.encode({"sub": "x", "act": {"sub": "y"}}, other, algorithm="HS256")
    payload = await JWTStrategy(secret_key=other).validate(token, "Bearer", None)
    assert payload["act"] == {"sub": "y"}


def test_decode_token_does_not_log_claims(provider, caplog):
    """Neither profile writes decoded claims to the log, at any level."""
    with caplog.at_level(logging.DEBUG):
        provider.decode_token(_token(iss=AUTH_TOKEN_ISSUER, marker="private-claim-value"))
        provider.decode_token(
            _token(iss=IMPERSONATION_ISSUER, marker="private-claim-value"), issuer=IMPERSONATION_ISSUER
        )
    assert "private-claim-value" not in caplog.text


@pytest.mark.asyncio
async def test_user_from_id_logs_id_only(provider, caplog):
    """A failed lookup logs the numeric id and the exception type, nothing from the exception."""
    pool = SimpleNamespace(acquire=AsyncMock(side_effect=RuntimeError("private-detail")))
    provider.app = {"authdb": pool}
    with caplog.at_level(logging.DEBUG), pytest.raises(IdentityStoreUnavailable):
        await provider.user_from_id(7)
    assert "user_id=7" in caplog.text
    assert "RuntimeError" in caplog.text
    assert "private-detail" not in caplog.text
