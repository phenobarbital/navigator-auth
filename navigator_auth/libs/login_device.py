"""Issue and validate login device cookies independently of MFA."""

import hashlib
import hmac
import secrets
import time
from typing import Optional

from aiohttp import web
from pydantic import BaseModel, ConfigDict

from navigator_auth import conf as auth_conf
from navigator_auth.libs.b64url import b64url_encode
from navigator_auth.mfa.types import trusted_cookie_kwargs

DEVICE_COOKIE: str = "nav_login_device"
LOGIN_DEVICE_KEY: str = "_login_device"  #: transient userdata key, popped by finalize_login

_B64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_OWNER_LENGTH = 22
_NONCE_LENGTH = 22
_SIGNATURE_LENGTH = 43


class DeviceCookie(BaseModel):
    """A verified device cookie: owner tag, nonce and expiry (frozen)."""

    model_config = ConfigDict(frozen=True)

    owner: str
    nonce: str
    expires_at: int


def _secret_bytes() -> bytes:
    secret = auth_conf.SECRET_KEY
    return secret.encode("utf-8") if isinstance(secret, str) else secret


def _login_device_key() -> bytes:
    return hmac.new(
        _secret_bytes(),
        b"navigator-auth/login-device/v1",
        hashlib.sha256,
    ).digest()


def _is_b64url(value: str, length: int) -> bool:
    return len(value) == length and all(character in _B64URL_ALPHABET for character in value)


def owner_tag(username: str) -> str:
    """Return the keyed, unpadded base64url tag of a normalized username (16 bytes)."""
    normalized_username = username.strip().lower()
    digest = hmac.new(
        _login_device_key(),
        f"owner|{normalized_username}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return b64url_encode(digest[:16])


def encode_device_cookie(username: str, *, now: Optional[float] = None) -> str:
    """Return a new ``v1.<owner>.<nonce>.<exp>.<sig>`` cookie value."""
    current_time = time.time() if now is None else now
    expires_at = int(current_time) + auth_conf.AUTH_LOGIN_DEVICE_TTL
    owner = owner_tag(username)
    nonce = b64url_encode(secrets.token_bytes(16))
    unsigned = f"v1.{owner}.{nonce}.{expires_at}"
    signature = b64url_encode(
        hmac.new(_login_device_key(), unsigned.encode("ascii"), hashlib.sha256).digest()
    )
    return f"{unsigned}.{signature}"


def decode_device_cookie(value: Optional[str], *, now: Optional[float] = None) -> Optional[DeviceCookie]:
    """Return a verified, unexpired device cookie, or ``None`` for invalid input.

    Malformed, tampered, oversized and expired values are rejected without raising.
    """
    if not isinstance(value, str) or len(value) > 512 or not value.isascii():
        return None

    try:
        parts = value.split(".")
        if len(parts) != 5:
            return None
        version, owner, nonce, expires_text, signature = parts
        if version != "v1":
            return None
        if not _is_b64url(owner, _OWNER_LENGTH):
            return None
        if not _is_b64url(nonce, _NONCE_LENGTH):
            return None
        if not _is_b64url(signature, _SIGNATURE_LENGTH):
            return None
        if not expires_text or not expires_text.isdecimal():
            return None
        expires_at = int(expires_text)
        if str(expires_at) != expires_text:
            return None

        unsigned = f"{version}.{owner}.{nonce}.{expires_text}"
        expected_signature = b64url_encode(
            hmac.new(_login_device_key(), unsigned.encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(expected_signature, signature):
            return None

        current_time = time.time() if now is None else now
        if expires_at <= current_time:
            return None
        return DeviceCookie(owner=owner, nonce=nonce, expires_at=expires_at)
    except (OverflowError, TypeError, UnicodeError, ValueError):
        return None


def set_device_cookie(response: web.StreamResponse, username: str) -> None:
    """Set the secure login device cookie for ``username``."""
    response.set_cookie(
        DEVICE_COOKIE,
        encode_device_cookie(username),
        **trusted_cookie_kwargs(auth_conf.AUTH_LOGIN_DEVICE_TTL),
    )
