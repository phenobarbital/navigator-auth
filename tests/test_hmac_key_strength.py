"""HMAC key-length startup warning (FEAT-109 M4)."""

import base64
import json
import logging
import threading
import warnings
from unittest.mock import MagicMock

import pytest
from aiohttp import web

import navigator_auth.auth as auth_mod
from navigator_auth import conf
from navigator_auth.backends.api import APIKeyAuth
from navigator_auth.backends.token import TokenAuth
from navigator_auth.exceptions import ConfigError, InvalidAuth
from navigator_auth.handlers.partners import PartnerKeyHandler
from navigator_auth.libs.hmac_keys import (
    SECURITY_LOGGER,
    _independent_secret,
    configured_hmac_keys,
    short_hmac_keys,
    warn_short_hmac_keys,
)
from navigator_auth.libs.troc_keys import TrocKeyRing
from navigator_auth.models import UserDevices

LONG = "k" * 48


@pytest.fixture
def long_keys(monkeypatch):
    """All configured keys >= 32 bytes."""
    monkeypatch.setattr(conf, "SECRET_KEY", LONG)
    monkeypatch.setattr(conf, "PARTNER_KEY", None)
    monkeypatch.setattr(conf, "AUTH_TOKEN_SECRET", LONG + "t")
    monkeypatch.setattr(conf, "AUTH_RECOVERY_SECRET", LONG.encode("utf-8"))


@pytest.fixture
def independent_secrets(monkeypatch):
    """Configure distinct valid secrets for independent-consumer tests."""
    monkeypatch.setattr(conf, "SECRET_KEY", "s" * 48)
    monkeypatch.setattr(conf, "AUTH_TOKEN_SECRET", "t" * 48)
    monkeypatch.setattr(conf, "AUTH_DEVICE_API_KEY", "d" * 32)
    monkeypatch.setattr(conf, "AUTH_RECOVERY_SECRET", b"r" * 48)
    monkeypatch.setattr(conf, "PARTNER_KEY", "p" * 48)


def test_short_hmac_keys_reports_lengths():
    keys = {"A": "abcdef", "B": b"x" * 16, "C": "y" * 32, "D": None}
    assert short_hmac_keys(keys) == [("A", 6), ("B", 16)]


def test_warn_short_hmac_keys_never_logs_value(long_keys, monkeypatch, caplog):
    monkeypatch.setattr(conf, "SECRET_KEY", "s3cr3t")
    monkeypatch.setattr(conf, "AUTH_RECOVERY_SECRET", b"s3cr3t")
    caplog.set_level(logging.WARNING, logger=SECURITY_LOGGER)
    assert warn_short_hmac_keys() == ["AUTH_SECRET_KEY"]
    messages = [r.getMessage() for r in caplog.records if r.name == SECURITY_LOGGER]
    assert len(messages) == 1 and "AUTH_SECRET_KEY" in messages[0] and "6 bytes" in messages[0]
    assert "s3cr3t" not in messages[0]


def test_auth_setup_calls_warn_once(monkeypatch):
    spy = MagicMock(return_value=[])
    monkeypatch.setattr(auth_mod, "warn_short_hmac_keys", spy)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        handler = auth_mod.AuthHandler(secure_cookies=False, enable_authdb=False)
    handler.setup(web.Application())
    spy.assert_called_once_with()


def test_configured_hmac_keys_recovery_fallback_skipped(long_keys, monkeypatch):
    assert "AUTH_RECOVERY_SECRET" not in configured_hmac_keys()
    monkeypatch.setattr(conf, "AUTH_RECOVERY_SECRET", b"other-recovery")
    assert "AUTH_RECOVERY_SECRET" in configured_hmac_keys()


def test_partner_key_has_no_label(long_keys, monkeypatch):
    monkeypatch.setattr(conf, "PARTNER_KEY", "p" * 16)
    monkeypatch.setattr(conf, "AUTH_TOKEN_SECRET", "p" * 16)
    assert set(configured_hmac_keys()) == {"AUTH_SECRET_KEY", "AUTH_TOKEN_SECRET"}


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("AUTH_TOKEN_SECRET", None),
        ("AUTH_DEVICE_API_KEY", None),
        ("AUTH_DEVICE_API_KEY", "a" * 31),
        ("AUTH_DEVICE_API_KEY", "a" * 33),
        ("AUTH_DEVICE_API_KEY", "é" * 32),
    ],
)
def test_independent_secret_rejects_invalid_values(independent_secrets, monkeypatch, caplog, name, value):
    monkeypatch.setattr(conf, name, value)
    with pytest.raises(ConfigError) as exc:
        _independent_secret(name)
    if value:
        assert value not in str(exc.value)
        assert all(value not in record.getMessage() for record in caplog.records)


@pytest.mark.parametrize(
    ("name", "other"),
    [
        ("AUTH_TOKEN_SECRET", "SECRET_KEY"),
        ("AUTH_TOKEN_SECRET", "AUTH_DEVICE_API_KEY"),
        ("AUTH_TOKEN_SECRET", "AUTH_RECOVERY_SECRET"),
        ("AUTH_TOKEN_SECRET", "PARTNER_KEY"),
        ("AUTH_DEVICE_API_KEY", "SECRET_KEY"),
        ("AUTH_DEVICE_API_KEY", "AUTH_TOKEN_SECRET"),
        ("AUTH_DEVICE_API_KEY", "AUTH_RECOVERY_SECRET"),
        ("AUTH_DEVICE_API_KEY", "PARTNER_KEY"),
    ],
)
def test_independent_secret_rejects_shared_settings(independent_secrets, monkeypatch, caplog, name, other):
    shared = getattr(conf, other)
    monkeypatch.setattr(conf, name, shared)
    with pytest.raises(ConfigError) as exc:
        _independent_secret(name)
    secret_text = shared.decode("utf-8") if isinstance(shared, bytes) else shared
    assert secret_text not in str(exc.value)
    assert all(secret_text not in record.getMessage() for record in caplog.records)


def test_independent_secret_accepts_valid_settings(independent_secrets):
    assert _independent_secret("AUTH_TOKEN_SECRET") == "t" * 48
    assert _independent_secret("AUTH_DEVICE_API_KEY") == "d" * 32


@pytest.mark.asyncio
async def test_consumers_fail_closed_for_missing_or_shared_secrets(independent_secrets, monkeypatch):
    monkeypatch.setattr(conf, "AUTH_DEVICE_API_KEY", None)
    api_backend = APIKeyAuth(user_model=MagicMock())
    with pytest.raises(ConfigError):
        await api_backend.on_startup(web.Application())
    with pytest.raises(ConfigError):
        UserDevices(user_id=1, name="device", token="token")

    monkeypatch.setattr(conf, "AUTH_DEVICE_API_KEY", "d" * 32)
    monkeypatch.setattr(conf, "AUTH_TOKEN_SECRET", None)
    token_backend = TokenAuth(user_model=MagicMock())
    with pytest.raises(ConfigError):
        await token_backend.on_startup(web.Application())
    handler = PartnerKeyHandler.__new__(PartnerKeyHandler)
    with pytest.raises(ConfigError):
        await handler._get_token(None, None, {"name": "name", "partner": "partner"})

    monkeypatch.setattr(conf, "AUTH_TOKEN_SECRET", "t" * 48)
    monkeypatch.setattr(conf, "AUTH_DEVICE_API_KEY", "t" * 48)
    with pytest.raises(ConfigError):
        await api_backend.on_startup(web.Application())
    with pytest.raises(ConfigError):
        UserDevices(user_id=1, name="device", token="token")

    monkeypatch.setattr(conf, "AUTH_DEVICE_API_KEY", "d" * 32)
    monkeypatch.setattr(conf, "AUTH_TOKEN_SECRET", "p" * 48)
    with pytest.raises(ConfigError):
        await token_backend.on_startup(web.Application())
    with pytest.raises(ConfigError):
        await handler._get_token(None, None, {"name": "name", "partner": "partner"})


def _key(seed: int) -> str:
    return base64.urlsafe_b64encode(bytes([seed]) * 32).rstrip(b"=").decode()


def _document(**overrides) -> dict:
    """A valid synthetic keyring: a local login key and a partner access key."""
    return {
        "audience": "test-aud",
        "local_issuer": "test-nav",
        "keys": [
            {"kid": "login-1", "issuer": "test-nav", "purpose": "login", "state": "active", "key": _key(1)},
            {
                "kid": "acc-1",
                "issuer": "partner",
                "purpose": "access",
                "state": "active",
                "key": _key(2),
                "subjects": [42],
            },
        ],
        **overrides,
    }


def _ring(monkeypatch, document: dict, budget: str | int | None = "10") -> TrocKeyRing:
    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", json.dumps(document))
    monkeypatch.setattr(conf, "TROCTOKEN_ISSUE_BUDGET", budget)
    return TrocKeyRing.from_config()


@pytest.mark.parametrize(
    "document",
    [
        {},
        {"audience": "test", "local_issuer": "local", "keys": []},
        _document(audience=""),
        _document(
            keys=[{"kid": "bad id", "issuer": "test-nav", "purpose": "login", "state": "active", "key": _key(1)}]
        ),
        _document(
            keys=[{"kid": "login-1", "issuer": "test-nav", "purpose": "access", "state": "active", "key": _key(1)}]
        ),
        _document(
            keys=[
                {
                    "kid": "login-1",
                    "issuer": "test-nav",
                    "purpose": "login",
                    "state": "active",
                    "key": _key(1),
                    "accept_until": 2,
                }
            ]
        ),
        _document(keys=[{"kid": "acc-1", "issuer": "partner", "purpose": "access", "state": "active", "key": _key(2)}]),
        _document(
            keys=[
                {
                    "kid": "acc-1",
                    "issuer": "partner",
                    "purpose": "access",
                    "state": "retiring",
                    "key": _key(2),
                    "subjects": [0],
                    "issue_cutoff": 1000,
                    "accept_until": 1331,
                }
            ]
        ),
    ],
)
def test_troc_keyring_rejects_invalid_documents(monkeypatch, caplog, document):
    secret = json.dumps(document)
    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", secret)
    with pytest.raises(ConfigError) as exc:
        TrocKeyRing.from_config()
    assert secret not in str(exc.value)
    assert all(secret not in record.getMessage() for record in caplog.records)


def test_troc_keyring_refuses_duplicate_members_and_shared_secret(monkeypatch):
    duplicate = b'{"audience":"a","audience":"b","local_issuer":"local","keys":[]}'
    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", duplicate)
    with pytest.raises(ConfigError):
        TrocKeyRing.from_config()

    monkeypatch.setattr(conf, "SECRET_KEY", _key(1))
    with pytest.raises(ConfigError):
        _ring(monkeypatch, _document())


def test_troc_keyring_configuration_matrix(monkeypatch):
    local = _document()["keys"][0]
    partner = _document()["keys"][1]
    duplicate_kid = {**partner, "kid": local["kid"]}
    duplicate_key = {**partner, "key": local["key"]}
    second_active = {**local, "kid": "login-2", "key": _key(3)}
    invalid_documents = [
        _document(local_issuer=""),
        _document(keys=[local] * 65),
        _document(keys=[{**local, "unknown": True}]),
        _document(keys=[{**local, "issuer": ""}]),
        _document(keys=[{**local, "purpose": "other"}]),
        _document(keys=[{**local, "key": _key(1)[:-1] + "="}]),
        _document(keys=[{**local, "key": _key(1)[:-1]}]),
        _document(keys=[{**local, "key": _key(1) + "A"}]),
        _document(keys=[local, duplicate_kid]),
        _document(keys=[local, duplicate_key]),
        _document(keys=[local, second_active]),
        _document(keys=[{**partner, "subjects": []}]),
        _document(keys=[{**local, "subjects": None}]),
        _document(keys=[{**partner, "subjects": [True]}]),
        _document(keys=[{**partner, "subjects": [2**63]}]),
        _document(keys=[{**local, "purpose": "access"}]),
        _document(keys=[{**local, "state": "withdrawn"}]),
        _document(
            keys=[
                {
                    **local,
                    "state": "retiring",
                    "issue_cutoff": 1000,
                    "accept_until": 1000,
                }
            ]
        ),
        _document(
            keys=[
                {
                    **local,
                    "kid": "old-1",
                    "state": "retiring",
                    "issue_cutoff": 1000,
                    "accept_until": 1330,
                }
            ]
        ),
        _document(
            keys=[
                {
                    **local,
                    "state": "retiring",
                    "issue_cutoff": 1000,
                    "accept_until": 1331,
                }
            ]
        ),
    ]
    for document in invalid_documents:
        with pytest.raises(ConfigError):
            _ring(monkeypatch, document)


def test_troc_keyring_rejects_raw_shared_secret_and_redacts_record_repr(monkeypatch):
    raw_key = bytes([1]) * 32
    monkeypatch.setattr(conf, "SECRET_KEY", raw_key)
    with pytest.raises(ConfigError):
        _ring(monkeypatch, _document())

    monkeypatch.setattr(conf, "SECRET_KEY", _key(1) + "=")
    with pytest.raises(ConfigError):
        _ring(monkeypatch, _document())

    monkeypatch.setattr(conf, "SECRET_KEY", "different-secret")
    ring = _ring(monkeypatch, _document())
    assert _key(1) not in repr(ring)
    assert _key(1) not in repr(next(iter(ring._records.values())))


def test_troc_keyring_lifecycle_and_fail_closed_resolution(monkeypatch):
    retiring = {
        "kid": "old-1",
        "issuer": "test-nav",
        "purpose": "login",
        "state": "retiring",
        "key": _key(3),
        "issue_cutoff": 1000,
        "accept_until": 1330,
    }
    document = _document(keys=[_document()["keys"][0], retiring, _document()["keys"][1]])
    ring = _ring(monkeypatch, document, budget="2")
    assert ring.issuing()[0] == "login-1"
    assert ring.resolve("old-1", "login", 1329)[0] == "test-nav"
    assert ring._issue_cutoff("old-1") == 1000
    for kid, purpose, now in (("old-1", "login", 1330), ("old-1", "access", 1), ("missing", "login", 1)):
        with pytest.raises(InvalidAuth, match="^Invalid Token$"):
            ring.resolve(kid, purpose, now)


def test_troc_keyring_budget_is_atomic_and_missing_budget_disables_issuance(monkeypatch):
    ring = _ring(monkeypatch, _document(), budget=4)
    issued: list[str] = []
    threads = [threading.Thread(target=lambda: issued.append(ring.issuing()[0])) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert issued == ["login-1"] * 4
    with pytest.raises(ConfigError) as exc:
        ring.issuing()
    assert exc.value.status == 503

    disabled = _ring(monkeypatch, _document(), budget=None)
    with pytest.raises(ConfigError) as exc:
        disabled.issuing()
    assert exc.value.status == 503


def test_troc_keyring_fork_fence_prevents_issuance(monkeypatch):
    ring = _ring(monkeypatch, _document())
    monkeypatch.setattr("navigator_auth.libs.troc_keys.os.getpid", lambda: ring._pid + 1)
    with pytest.raises(ConfigError) as exc:
        ring.issuing()
    assert exc.value.status == 503


@pytest.mark.parametrize("budget", [0, "0", -1, "-1", True, "1.0", str(2**32)])
def test_troc_keyring_rejects_invalid_budget(monkeypatch, budget):
    with pytest.raises(ConfigError):
        _ring(monkeypatch, _document(), budget=budget)


def test_no_warning_when_all_keys_long(long_keys, caplog):
    caplog.set_level(logging.WARNING, logger=SECURITY_LOGGER)
    assert warn_short_hmac_keys() == []
    assert not [r for r in caplog.records if r.name == SECURITY_LOGGER]


def test_no_warnings_warn(monkeypatch):
    monkeypatch.setattr(conf, "SECRET_KEY", "short")
    with warnings.catch_warnings(record=True) as recorded:
        warnings.simplefilter("always")
        warn_short_hmac_keys()
    assert recorded == []
