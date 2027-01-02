"""Sign and verify API-key JWTs with a purpose-specific independent key."""

from __future__ import annotations as _annotations

import hashlib as _hashlib
import hmac as _hmac
from datetime import datetime as _datetime, timezone as _timezone
from uuid import UUID as _UUID

import jwt as _jwt

from .hmac_keys import _independent_secret

APIKEY_JWT_TYP: str = "apikey+jwt"
APIKEY_JWT_AUDIENCE: str = "apikey"
APIKEY_JWT_ALGORITHM: str = "HS256"
_KEY_LABEL: bytes = b"navigator-auth:apikey-jwt"


def apikey_jwt_key() -> bytes:
    """Derive the signing key from the independently configured device secret."""
    secret = _independent_secret("AUTH_DEVICE_API_KEY").encode("utf-8")
    return _hmac.new(secret, _KEY_LABEL, _hashlib.sha256).digest()


def is_apikey_jwt(token: str) -> bool:
    """Select the API-key verifier from an unverified header, without trusting it."""
    try:
        return _jwt.get_unverified_header(token).get("typ") == APIKEY_JWT_TYP
    except Exception:  # pylint: disable=broad-exception-caught
        return False


def encode_apikey_jwt(*, user_id: int, device_id: _UUID | str, jti: str, expires_at: _datetime) -> str:
    """Sign one API key; require a nonempty jti and an aware expiration."""
    if expires_at is None or expires_at.tzinfo is None or expires_at.utcoffset() is None or not jti:
        raise ValueError("an API-key JWT needs a jti and an aware expiration")
    claims = {
        "user_id": int(user_id),
        "device_id": str(device_id),
        "jti": jti,
        "exp": expires_at,
        "aud": APIKEY_JWT_AUDIENCE,
    }
    return _jwt.encode(claims, apikey_jwt_key(), algorithm=APIKEY_JWT_ALGORITHM, headers={"typ": APIKEY_JWT_TYP})


def decode_apikey_jwt(token: str) -> dict | None:
    """Return verified, normalized claims and expiration state, or None."""
    if not is_apikey_jwt(token):
        return None
    try:
        claims = _jwt.decode(
            token,
            apikey_jwt_key(),
            algorithms=[APIKEY_JWT_ALGORITHM],
            audience=APIKEY_JWT_AUDIENCE,
            options={"require": ["exp", "jti", "aud"], "verify_exp": False},
        )
        user_id = claims["user_id"]
        jti = claims["jti"]
        exp = claims["exp"]
        if isinstance(user_id, bool) or not isinstance(user_id, int) or not isinstance(jti, str) or not jti:
            return None
        if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not float("-inf") < exp < float("inf"):
            return None
        device_id = str(_UUID(str(claims["device_id"])))
        return {
            "user_id": user_id,
            "device_id": device_id,
            "jti": jti,
            "expired": exp <= _datetime.now(_timezone.utc).timestamp(),
        }
    except Exception:  # pylint: disable=broad-exception-caught  # untrusted token
        return None
