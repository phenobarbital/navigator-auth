"""Startup check for short HMAC signing keys (FEAT-109).

PyJWT warns on every token signed with an HMAC key shorter than the hash
output (RFC 7518 §3.2). ``warn_short_hmac_keys`` checks the configured keys
once at setup and logs one WARNING per short key on the security logger,
naming the setting and its byte length — never the value.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
from collections.abc import Mapping

from .. import conf
from ..exceptions import ConfigError

MIN_HMAC_KEY_BYTES: int = 32
SECURITY_LOGGER = "navigator_auth.security"  # same name as middlewares/probes.py:31


def configured_hmac_keys() -> dict[str, str | bytes | None]:
    """Return the configured HMAC keys, read from ``navigator_auth.conf`` at call time.

    Returns:
        ``{setting label: value}``: "AUTH_SECRET_KEY" -> ``conf.SECRET_KEY``;
        "AUTH_TOKEN_SECRET" -> ``conf.AUTH_TOKEN_SECRET``;
        "AUTH_RECOVERY_SECRET" only when it differs from the encoded
        ``SECRET_KEY`` fallback.
    """
    keys: dict[str, str | bytes | None] = {"AUTH_SECRET_KEY": conf.SECRET_KEY}
    keys["AUTH_TOKEN_SECRET"] = conf.AUTH_TOKEN_SECRET
    secret = conf.SECRET_KEY
    fallback = secret.encode("utf-8") if isinstance(secret, str) else secret
    if conf.AUTH_RECOVERY_SECRET != fallback:
        keys["AUTH_RECOVERY_SECRET"] = conf.AUTH_RECOVERY_SECRET
    return keys


#: Settings that must never share a value with a consumer secret.
_SECRET_SETTINGS = (
    "SECRET_KEY",
    "AUTH_TOKEN_SECRET",
    "AUTH_DEVICE_API_KEY",
    "AUTH_RECOVERY_SECRET",
    "PARTNER_KEY",
)


def _secret_bytes(value: str | bytes | None) -> bytes:
    """Return a configured secret as bytes, empty when unset."""
    if not value:
        return b""
    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


def derived_key(label: bytes) -> bytes:
    """Return the key that ``AUTH_SECRET_KEY`` yields for one purpose.

    Args:
        label: Constant that separates this use of the secret from every other.

    Raises:
        ConfigError: The secret is not configured.
    """
    secret = _secret_bytes(conf.SECRET_KEY)
    if not secret:
        raise ConfigError("AUTH_SECRET_KEY is not configured")
    return hmac.new(secret, label, hashlib.sha256).digest()


def _independent_secret(name: str) -> str:
    """Return the ``conf`` secret *name*, required and shared with no other setting.

    Args:
        name: "AUTH_TOKEN_SECRET" or "AUTH_DEVICE_API_KEY".

    Raises:
        ConfigError: The secret is missing, malformed or equal to another one. The
            message names settings only.
    """
    secret = _secret_bytes(getattr(conf, name))
    if not secret:
        raise ConfigError(f"{name} is not configured")
    if name == "AUTH_DEVICE_API_KEY" and (len(secret) != 32 or not secret.isascii()):
        raise ConfigError(f"{name} is invalid")
    for other in _SECRET_SETTINGS:
        if other != name and hmac.compare_digest(secret, _secret_bytes(getattr(conf, other))):
            raise ConfigError(f"{name} must not share its value with {other}")
    try:
        return secret.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{name} is invalid") from exc


def short_hmac_keys(keys: Mapping[str, str | bytes | None]) -> list[tuple[str, int]]:
    """Measure keys against ``MIN_HMAC_KEY_BYTES``.

    Args:
        keys: ``{label: value}``; ``str`` values are measured as UTF-8 bytes.

    Returns:
        ``(label, byte length)`` for every non-empty key shorter than the
        minimum, in input order. None/empty keys are ignored.
    """
    short: list[tuple[str, int]] = []
    for label, value in keys.items():
        if not value:
            continue
        size = len(value.encode("utf-8")) if isinstance(value, str) else len(value)
        if size < MIN_HMAC_KEY_BYTES:
            short.append((label, size))
    return short


def warn_short_hmac_keys(logger: logging.Logger | None = None) -> list[str]:
    """Log one WARNING per configured HMAC key shorter than 32 bytes.

    Args:
        logger: Target logger; defaults to ``logging.getLogger(SECURITY_LOGGER)``.

    Returns:
        The labels of the short keys. Never raises, never calls ``warnings.warn``,
        never logs a key value.
    """
    log = logger or logging.getLogger(SECURITY_LOGGER)
    try:
        short = short_hmac_keys(configured_hmac_keys())
    except Exception as exc:  # pylint: disable=W0703
        log.debug("HMAC key-length check skipped: %s", type(exc).__name__)
        return []
    for label, size in short:
        log.warning(
            "%s is %d bytes; HMAC keys should be at least %d bytes (RFC 7518 §3.2).",
            label,
            size,
            MIN_HMAC_KEY_BYTES,
        )
    return [label for label, _ in short]
