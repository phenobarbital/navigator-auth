"""API-key JWT codec round trips and rejects invalid credentials."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import jwt
import pytest

from navigator_auth import conf
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.exceptions import InvalidTokenSignature
from navigator_auth.libs.apikey_jwt import (
    APIKEY_JWT_AUDIENCE,
    APIKEY_JWT_TYP,
    apikey_jwt_key,
    decode_apikey_jwt,
    encode_apikey_jwt,
    is_apikey_jwt,
)

SECRET = "0123456789abcdef0123456789abcdef"
DEVICE = "11111111-2222-3333-4444-555555555555"


@pytest.fixture(autouse=True)
def device_secret():
    """Set the device secret as read at call time."""
    with patch("navigator_auth.conf.AUTH_DEVICE_API_KEY", SECRET):
        yield


def _token(**overrides):
    values = {
        "user_id": 7,
        "device_id": DEVICE,
        "jti": "j-1",
        "expires_at": datetime.now(timezone.utc) + timedelta(days=1),
    }
    return encode_apikey_jwt(**{**values, **overrides})


def _claims():
    return {
        "user_id": 7,
        "device_id": DEVICE,
        "jti": "j-1",
        "exp": (datetime.now(timezone.utc) + timedelta(days=1)).timestamp(),
        "aud": APIKEY_JWT_AUDIENCE,
    }


def _forged(claims, *, key=None, algorithm="HS256", typ=APIKEY_JWT_TYP):
    return jwt.encode(claims, apikey_jwt_key() if key is None else key, algorithm=algorithm, headers={"typ": typ})


def test_codec_round_trip():
    token = _token()
    assert jwt.get_unverified_header(token) == {"alg": "HS256", "typ": APIKEY_JWT_TYP}
    assert decode_apikey_jwt(token) == {"user_id": 7, "device_id": DEVICE, "jti": "j-1", "expired": False}
    assert set(jwt.decode(token, options={"verify_signature": False})) == {"user_id", "device_id", "jti", "exp", "aud"}


@pytest.mark.parametrize(
    "case",
    [
        "session_key",
        "other_key",
        "typ",
        "missing_aud",
        "wrong_aud",
        "missing_jti",
        "missing_exp",
        "missing_user_id",
        "missing_device_id",
        "hs512",
        "none",
        "string_user",
        "bool_user",
        "bad_device",
        "garbage",
        "empty",
        "empty_jti",
        "bad_exp",
        "nan_exp",
    ],
)
def test_codec_rejects(case):
    claims = _claims()
    if case.startswith("missing_"):
        del claims[case.removeprefix("missing_")]
    if case == "wrong_aud":
        claims["aud"] = "user"
    if case == "string_user":
        claims["user_id"] = "7"
    if case == "bool_user":
        claims["user_id"] = True
    if case == "bad_device":
        claims["device_id"] = "not-a-uuid"
    if case == "empty_jti":
        claims["jti"] = ""
    if case == "bad_exp":
        claims["exp"] = "not-a-number"
    if case == "nan_exp":
        claims["exp"] = float("nan")
    if case == "garbage":
        token = "garbage"
    elif case == "empty":
        token = ""
    elif case == "none":
        token = jwt.encode(claims, key="", algorithm="none", headers={"typ": APIKEY_JWT_TYP})
    else:
        key = (
            conf.SECRET_KEY
            if case == "session_key"
            else b"a-different-key-with-32-bytes!!!" if case == "other_key" else None
        )
        if case == "hs512":
            key = apikey_jwt_key() * 2
        token = _forged(
            claims,
            key=key,
            algorithm="HS512" if case == "hs512" else "HS256",
            typ="JWT" if case == "typ" else APIKEY_JWT_TYP,
        )
    assert decode_apikey_jwt(token) is None


def test_codec_expired_flag():
    token = _token(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    assert decode_apikey_jwt(token)["expired"] is True


def test_is_apikey_jwt():
    assert is_apikey_jwt(_token()) is True
    assert not is_apikey_jwt(_forged(_claims(), typ="JWT"))
    assert not is_apikey_jwt("opaque")
    assert not is_apikey_jwt("")


@pytest.mark.parametrize("overrides", [{"expires_at": None}, {"expires_at": datetime.now()}, {"jti": ""}])
def test_encode_requires_aware_expiration_and_jti(overrides):
    with pytest.raises(ValueError):
        _token(**overrides)


def test_session_decoder_refuses_apikey_jwt():
    idp = object.__new__(IdentityProvider)
    idp.logger = MagicMock()
    with pytest.raises(InvalidTokenSignature):
        idp.decode_token(_token())
