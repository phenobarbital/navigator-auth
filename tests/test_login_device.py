"""Device cookie contract at deterministic times."""

import hashlib
import hmac

import pytest
from aiohttp import web

from navigator_auth import conf as auth_conf
from navigator_auth.exceptions import ConfigError
from navigator_auth.libs.hmac_keys import derived_key
from navigator_auth.libs.login_device import (
    DEVICE_COOKIE,
    decode_device_cookie,
    encode_device_cookie,
    owner_tag,
    set_device_cookie,
)


def test_cookie_round_trip_and_owner() -> None:
    """An encoded cookie binds to its normalized owner and has a fresh nonce."""
    first = encode_device_cookie("  Alice  ", now=0)
    second = encode_device_cookie("alice", now=0)

    first_parts = first.split(".")
    decoded = decode_device_cookie(first, now=0)

    assert len(first_parts) == 5
    assert first_parts[0] == "v1"
    assert decoded is not None
    assert decoded.owner == owner_tag("Alice")
    assert decoded.owner == owner_tag(" alice ")
    assert decoded.nonce == first_parts[2]
    assert decoded.expires_at == auth_conf.AUTH_LOGIN_DEVICE_TTL
    assert first_parts[2] != second.split(".")[2]
    assert "Alice" not in first
    assert decode_device_cookie(first, now=auth_conf.AUTH_LOGIN_DEVICE_TTL - 1) is not None
    assert decode_device_cookie(first, now=auth_conf.AUTH_LOGIN_DEVICE_TTL) is None


def test_cookie_rejects_tampered_expired_malformed() -> None:
    """Changed fields, expiry, malformed values and non-ASCII input are rejected."""
    value = encode_device_cookie("alice", now=100)
    parts = value.split(".")

    tampered_owner = parts.copy()
    tampered_owner[1] = owner_tag("bob")
    tampered_expiry = parts.copy()
    tampered_expiry[3] = str(int(parts[3]) + 1)
    huge_expiry = f"v1.{parts[1]}.{parts[2]}.{'9' * 400}.{parts[4]}"

    assert decode_device_cookie(".".join(tampered_owner), now=100) is None
    assert decode_device_cookie(".".join(tampered_expiry), now=100) is None
    assert decode_device_cookie(value, now=auth_conf.AUTH_LOGIN_DEVICE_TTL + 100) is None
    assert decode_device_cookie(".".join(parts[:-1]), now=100) is None
    assert decode_device_cookie("x" * 513, now=100) is None
    assert decode_device_cookie("\N{SNOWMAN}", now=100) is None
    assert decode_device_cookie(huge_expiry, now=100) is None


def test_set_device_cookie_attributes() -> None:
    """The setter applies the secure, scoped attributes to a real response."""
    response = web.Response()

    set_device_cookie(response, "alice")

    morsel = response.cookies[DEVICE_COOKIE]
    assert morsel.value
    assert morsel["httponly"]
    assert morsel["secure"]
    assert morsel["samesite"] == "Lax"
    assert morsel["path"] == "/"
    assert morsel["max-age"] == str(auth_conf.AUTH_LOGIN_DEVICE_TTL)
    assert decode_device_cookie(morsel.value) is not None


def test_login_keys_are_derived_per_purpose_from_the_secret(monkeypatch) -> None:
    """The key of each purpose is HMAC(secret, label): a change would void every issued cookie."""
    keys = {}
    for secret in ("s" * 40, b"\x00\xff" * 20):
        monkeypatch.setattr(auth_conf, "SECRET_KEY", secret)
        raw = secret.encode() if isinstance(secret, str) else secret
        for purpose in (b"device", b"pow", b"unlock"):
            label = b"navigator-auth/login-" + purpose + b"/v1"
            keys[secret, purpose] = derived_key(label)
            assert keys[secret, purpose] == hmac.new(raw, label, hashlib.sha256).digest()
    assert len(set(keys.values())) == 6

    monkeypatch.setattr(auth_conf, "SECRET_KEY", "")
    with pytest.raises(ConfigError):
        derived_key(b"navigator-auth/login-device/v1")
