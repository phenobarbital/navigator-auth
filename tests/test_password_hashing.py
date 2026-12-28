"""Password format, configuration and scheduling regressions."""

import asyncio
import base64
import logging
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from navigator_auth import conf as auth_conf
from navigator_auth.backends.basic import BasicAuth
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.exceptions import AuthException, ConfigError, FailedAuth, InvalidAuth
from navigator_auth.libs import passwords


def test_argon2id_format_and_roundtrip() -> None:
    """Check the PHC parameters, random salt and password comparison."""
    first = passwords.hash_password("synthetic-password")
    second = passwords.hash_password("synthetic-password")

    assert len(first) == 97
    empty, algorithm, version, parameters, salt_field, hash_field = first.split("$")
    assert empty == ""
    assert algorithm == passwords.ARGON2ID
    assert version == "v=19"
    assert parameters == "m=47104,t=1,p=1"
    salt = base64.b64decode(salt_field + "=" * (-len(salt_field) % 4))
    output = base64.b64decode(hash_field + "=" * (-len(hash_field) % 4))
    second_salt = base64.b64decode(second.split("$")[4] + "=" * (-len(second.split("$")[4]) % 4))
    assert len(salt) == 16
    assert len(output) == 32
    assert salt != second_salt
    assert passwords.verify_password(first, "synthetic-password") is True
    assert passwords.verify_password(first, "wrong-password") is False


def test_pbkdf2_fixed_vector_verifies(monkeypatch: pytest.MonkeyPatch) -> None:
    """Read an independent 1.0.0 literal under the default writer."""
    old_hash = "pbkdf2_sha256$80000$001122334455$" "1iqmPKoVasyFHod6hCJZbQx47Owlat9DEES4JXAthD4="
    argon2_hash = passwords.hash_password("synthetic-password")

    assert passwords.verify_password(old_hash, "synthetic-password") is True
    assert passwords.verify_password(old_hash, "wrong-password") is False
    monkeypatch.setattr(passwords, "AUTH_PWD_ALGORITHM", passwords.PBKDF2_SHA256)
    assert passwords.verify_password(old_hash, "synthetic-password") is True
    assert passwords.verify_password(argon2_hash, "synthetic-password") is True
    assert passwords.needs_rehash(old_hash) is False


def test_unusable_stored_values_raise() -> None:
    """Malformed inputs produce a generic AuthException."""
    unusable_values = (
        "",
        "unknown$1$salt$hash",
        "$argon2id$v=19$m=47104,t=1,p=1$truncated",
        "$argon2id$v=18$m=47104,t=1,p=1$c2FsdHNhbHQ$aGFzaA",
        "$argon2id$v=19$m=invalid,t=1,p=1$c2FsdHNhbHQ$aGFzaA",
        "pbkdf2_sha256$80000$salt$not-base64!",
        "pbkdf2_sha256$99999999999$salt$" + "A" * 43 + "=",
        "$argon2id$v=19$m=99999999999,t=1,p=1$c2FsdHNhbHRzYWx0$" + "A" * 43,
        None,
        ["not", "a", "stored", "string"],
    )

    for stored in unusable_values:
        with pytest.raises(AuthException) as exc_info:
            passwords.verify_password(stored, "synthetic-password")
        assert str(exc_info.value) == "Invalid stored password"
        assert not isinstance(stored, str) or not stored or stored not in str(exc_info.value)


def test_empty_password_never_matches() -> None:
    """Reject an empty candidate for either stored format."""
    argon2_hash = passwords.hash_password("synthetic-password")
    pbkdf2_hash = passwords.hash_pbkdf2("synthetic-password")

    assert passwords.verify_password(argon2_hash, "") is False
    assert passwords.verify_password(pbkdf2_hash, "") is False
    assert passwords.verify_password(argon2_hash, ["not", "a", "string"]) is False


def test_algorithm_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise the default, compatibility mode and invalid import."""
    probe = """
import sys
sys.path.insert(0, sys.argv[1])
from navigator_auth.conf import AUTH_PWD_ALGORITHM
from navigator_auth.libs.passwords import hash_password, needs_rehash
hashed = hash_password("synthetic-password")
expected_prefix = "$argon2id$" if AUTH_PWD_ALGORITHM == "argon2id" else "pbkdf2_sha256$600000$"
print(f"RESULT|{AUTH_PWD_ALGORITHM}|{hashed.startswith(expected_prefix)}|{needs_rehash('pbkdf2_sha256$80000$salt$hash')}")
"""
    repository_root = next(path for path in sys.path if path and passwords.__file__.startswith(path))

    def run_probe() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-c", probe, repository_root],
            check=False,
            capture_output=True,
            text=True,
        )

    monkeypatch.delenv("AUTH_PWD_ALGORITHM", raising=False)
    default = run_probe()
    assert default.returncode == 0, default.stderr
    assert "RESULT|argon2id|True|True" in default.stdout

    monkeypatch.setenv("AUTH_PWD_ALGORITHM", "pbkdf2_sha256")
    compatibility = run_probe()
    assert compatibility.returncode == 0, compatibility.stderr
    assert "RESULT|pbkdf2_sha256|True|False" in compatibility.stdout

    monkeypatch.setenv("AUTH_PWD_ALGORITHM", "unknown")
    invalid_probe = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys\nsys.path.insert(0, sys.argv[1])\ntry:\n import navigator_auth.conf\nexcept Exception as exc:\n print('ERROR|' + type(exc).__name__)",
            repository_root,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert invalid_probe.returncode == 0, invalid_probe.stderr
    assert f"ERROR|{ConfigError.__name__}" in invalid_probe.stdout


@pytest.mark.asyncio
async def test_work_runs_off_loop_and_bounded() -> None:
    """Prove loop progress and measure simultaneous worker calls."""
    gate = threading.Event()
    all_slots_active = threading.Event()
    lock = threading.Lock()
    active = 0
    maximum_active = 0

    def worker(value: int, *, suffix: str) -> str:
        nonlocal active, maximum_active
        with lock:
            active += 1
            maximum_active = max(maximum_active, active)
            if active == 4:
                all_slots_active.set()
        try:
            if not gate.wait(timeout=5):
                raise RuntimeError("worker gate timed out")
            return f"{value}{suffix}"
        finally:
            with lock:
                active -= 1

    async def wait_for_slots() -> None:
        while not all_slots_active.is_set():
            await asyncio.sleep(0)

    jobs = [asyncio.create_task(passwords.run_password_work(worker, value, suffix="!")) for value in range(6)]
    try:
        loop_advanced = asyncio.Event()
        asyncio.get_running_loop().call_soon(loop_advanced.set)
        await asyncio.wait_for(loop_advanced.wait(), timeout=1)
        await asyncio.wait_for(wait_for_slots(), timeout=2)
        assert maximum_active == 4
        gate.set()
        results = await asyncio.gather(*jobs)
        assert results == ["0!", "1!", "2!", "3!", "4!", "5!"]
    finally:
        gate.set()
        await asyncio.gather(*jobs, return_exceptions=True)

    def fail(message: str) -> None:
        raise RuntimeError(message)

    with pytest.raises(RuntimeError, match="worker failed"):
        await passwords.run_password_work(fail, "worker failed")

    cancellation_gate = threading.Event()
    cancellation_started = threading.Event()

    def cancellable() -> None:
        cancellation_started.set()
        cancellation_gate.wait(timeout=5)

    cancelled_job = asyncio.create_task(passwords.run_password_work(cancellable))
    try:
        while not cancellation_started.is_set():
            await asyncio.sleep(0)
        cancelled_job.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled_job
    finally:
        cancellation_gate.set()


_PASSWORD = "synthetic-password"
_LEGACY_HASH = "pbkdf2_sha256$80000$001122334455$" "1iqmPKoVasyFHod6hCJZbQx47Owlat9DEES4JXAthD4="


class _PasswordConnection:
    """Model the single conditional password update used during login."""

    def __init__(self, row: dict, *, error: BaseException | None = None) -> None:
        self.row = row
        self.error = error
        self.calls: list[tuple[str, tuple]] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False

    async def fetchval(self, sql: str, *args):
        self.calls.append((sql, args))
        if self.error is not None:
            raise self.error
        user_id, stored, new_hash = args
        if self.row["user_id"] != user_id or self.row["password"] != stored:
            return None
        self.row["password"] = new_hash
        return user_id


class _PasswordPool:
    """Return one isolated connection without installing a database fixture."""

    def __init__(self, connection: _PasswordConnection) -> None:
        self.connection = connection

    async def acquire(self) -> _PasswordConnection:
        return self.connection


class _AsyncValue:
    """Minimal async context manager for the MFA service and user lock."""

    def __init__(self, value) -> None:
        self.value = value

    async def __aenter__(self):
        return self.value

    async def __aexit__(self, *_args):
        return False


def _identity_provider(row: dict, connection: _PasswordConnection) -> IdentityProvider:
    """Build a real IdP verifier around isolated row and pool collaborators."""
    provider = object.__new__(IdentityProvider)
    provider.logger = logging.getLogger("test.password-upgrade")
    provider.app = {"authdb": _PasswordPool(connection)}
    provider.userid_attribute = "user_id"
    provider.pwd_atrribute = "password"
    provider.get_user = AsyncMock(side_effect=lambda _login: dict(row))
    return provider


def _basic_auth(provider: IdentityProvider) -> BasicAuth:
    """Build BasicAuth around the supplied real identity provider methods."""
    backend = object.__new__(BasicAuth)
    backend._idp = provider
    backend.logger = logging.getLogger("test.password-upgrade")
    backend.userid_attribute = "user_id"
    backend.username_attribute = "username"
    backend.pwd_atrribute = "password"
    return backend


@pytest.mark.asyncio
async def test_login_upgrades_legacy_hash() -> None:
    """Check independent row and request values, then log in again."""
    row = {
        "user_id": 7,
        "username": "alice",
        "password": _LEGACY_HASH,
        "is_active": True,
    }
    connection = _PasswordConnection(row)
    provider = _identity_provider(row, connection)
    provider.check_password = Mock(wraps=provider.check_password)
    backend = _basic_auth(provider)

    first = await backend.validate_user(login="alice", password=_PASSWORD)

    provider.check_password.assert_called_once_with(_LEGACY_HASH, _PASSWORD, login="alice")
    assert first is not row
    assert first["password"] == row["password"]
    assert row["password"].startswith("$argon2id$")
    assert len(connection.calls) == 1
    sql, arguments = connection.calls[0]
    assert "WHERE user_id = $1 AND password = $2 RETURNING user_id" in sql
    assert arguments[:2] == (7, _LEGACY_HASH)
    assert arguments[2] == row["password"]

    second = await backend.validate_user(login="alice", password=_PASSWORD)

    assert second["password"] == row["password"]
    assert provider.check_password.call_count == 2
    assert len(connection.calls) == 1


@pytest.mark.asyncio
async def test_upgrade_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    """Refuse the wrong password and skip ineligible upgrades."""
    row = {"user_id": 7, "username": "alice", "password": _LEGACY_HASH}
    connection = _PasswordConnection(row)
    provider = _identity_provider(row, connection)
    backend = _basic_auth(provider)

    with pytest.raises(FailedAuth):
        await backend.validate_user(login="alice", password="wrong-password")
    assert connection.calls == []

    row["password"] = passwords.hash_password(_PASSWORD)
    current = await backend.validate_user(login="alice", password=_PASSWORD)
    assert current["password"] == row["password"]
    assert connection.calls == []

    monkeypatch.setattr(passwords, "AUTH_PWD_ALGORITHM", passwords.PBKDF2_SHA256)
    row["password"] = _LEGACY_HASH
    compatible = await backend.validate_user(login="alice", password=_PASSWORD)
    assert compatible["password"] == _LEGACY_HASH
    assert connection.calls == []


@pytest.mark.asyncio
async def test_upgrade_lost_race_keeps_row() -> None:
    """Preserve another writer's change and leave the request untouched."""
    changed_hash = passwords.hash_password("changed-password")
    row = {"user_id": 7, "password": changed_hash}
    connection = _PasswordConnection(row)
    provider = _identity_provider(row, connection)
    request_user = SimpleNamespace(user_id=7, password=_LEGACY_HASH)

    await provider.upgrade_password_hash(request_user, _LEGACY_HASH, _PASSWORD)

    assert len(connection.calls) == 1
    assert row["password"] == changed_hash
    assert request_user.password == _LEGACY_HASH


@pytest.mark.asyncio
async def test_upgrade_failure_does_not_fail_login(caplog: pytest.LogCaptureFixture) -> None:
    """Successful verification survives a storage failure."""
    sensitive = f"storage leaked {_PASSWORD} {_LEGACY_HASH}"
    row = {"user_id": 7, "username": "alice", "password": _LEGACY_HASH}
    connection = _PasswordConnection(row, error=RuntimeError(sensitive))
    provider = _identity_provider(row, connection)
    backend = _basic_auth(provider)

    with caplog.at_level(logging.WARNING, logger="test.password-upgrade"):
        user = await backend.validate_user(login="alice", password=_PASSWORD)

    assert user["password"] == _LEGACY_HASH
    messages = [record.getMessage() for record in caplog.records if record.name == "test.password-upgrade"]
    assert messages == ["Password upgrade failed: RuntimeError"]
    assert sensitive not in caplog.text
    assert _PASSWORD not in caplog.text
    assert _LEGACY_HASH not in caplog.text

    cancelled = _PasswordConnection(row, error=asyncio.CancelledError())
    provider.app = {"authdb": _PasswordPool(cancelled)}
    with pytest.raises(asyncio.CancelledError):
        await provider.upgrade_password_hash(dict(row), _LEGACY_HASH, _PASSWORD)


def test_idp_check_password_errors() -> None:
    """Check null and unusable storage separately."""
    provider = object.__new__(IdentityProvider)

    with pytest.raises(InvalidAuth) as missing:
        provider.check_password(None, _PASSWORD, login="alice")
    assert missing.value.status == 412
    assert _PASSWORD not in str(missing.value)

    with pytest.raises(InvalidAuth) as unusable:
        provider.check_password("unknown$stored$value", _PASSWORD, login="alice")
    assert unusable.value.status == 401
    assert _PASSWORD not in str(unusable.value)
    assert "unknown$stored$value" not in str(unusable.value)


@pytest.mark.asyncio
async def test_mfa_login_with_legacy_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    """The first login sees consistent hashes without resetting security state."""
    row = {
        "user_id": 7,
        "username": "alice",
        "password": _LEGACY_HASH,
        "is_active": True,
    }
    connection = _PasswordConnection(row)
    provider = _identity_provider(row, connection)
    fresh_reads = []
    revoker = Mock()
    monkeypatch.setattr(
        "navigator_auth.handlers.recovery.handler.PasswordRecoveryHandler.session_revoker",
        revoker,
    )

    def fresh_user(_uid, **_kwargs):
        fresh = dict(row)
        fresh_reads.append(fresh)
        return fresh

    provider.user_from_id = AsyncMock(side_effect=fresh_user)
    backend = _basic_auth(provider)
    backend.get_payload = AsyncMock(return_value=("alice", _PASSWORD))
    backend.open_session = AsyncMock(return_value={"token": "session"})

    security = SimpleNamespace(
        user_lock=Mock(side_effect=lambda _uid: _AsyncValue(object())),
        commit_before_session=AsyncMock(),
    )
    services = SimpleNamespace(
        available=True,
        backend=SimpleNamespace(_idp=provider),
        security=security,
        evaluate=AsyncMock(return_value=SimpleNamespace(state="none")),
    )
    monkeypatch.setattr(auth_conf, "AUTH_BASIC_2FA_ENABLED", True)
    monkeypatch.setattr(
        "navigator_auth.backends.basic.mfa_services_lease",
        lambda _app: _AsyncValue(services),
    )

    result = await backend.authenticate(SimpleNamespace(app={}))

    assert result == {"token": "session"}
    assert row["password"].startswith("$argon2id$")
    provider.user_from_id.assert_awaited_once()
    assert len(fresh_reads) == 1
    assert fresh_reads[0] is not row
    assert fresh_reads[0]["password"] == row["password"]
    # No session revocation, and the password update is the only database statement,
    # so neither the security generation nor trusted devices are touched.
    revoker.assert_not_called()
    assert [sql.split(" SET ")[1] for sql, _args in connection.calls] == [
        "password = $3 WHERE user_id = $1 AND password = $2 RETURNING user_id"
    ]
    security.commit_before_session.assert_awaited_once()


@pytest.mark.asyncio
async def test_oauth2_form_upgrades_legacy_hash() -> None:
    """A form POST reaches the real IdP verifier and upgrades the row."""
    row = {
        "user_id": 7,
        "username": "alice",
        "password": _LEGACY_HASH,
        "is_active": True,
    }
    connection = _PasswordConnection(row)
    provider = _identity_provider(row, connection)
    oauth = object.__new__(Oauth2Provider)
    oauth._idp = provider
    oauth._login_guard = None
    oauth.logger = logging.getLogger("test.password-upgrade.oauth2")
    oauth.get_login_form = AsyncMock(return_value=("alice", _PASSWORD, {}))
    response = SimpleNamespace()
    oauth._authorize_redirect = Mock(return_value=response)
    oauth._create_user_session = AsyncMock(return_value=True)
    oauth._publish_login = Mock()
    oauth._set_login_device = Mock()

    result = await oauth.auth_login(SimpleNamespace(method="POST"))

    assert result is response
    assert row["password"].startswith("$argon2id$")
    assert len(connection.calls) == 1
    oauth._create_user_session.assert_awaited_once()


def test_limit_survives_a_second_event_loop() -> None:
    """Contended password work runs on one event loop after another."""

    async def contend() -> None:
        await asyncio.gather(*(passwords.run_password_work(time.sleep, 0.02) for _ in range(8)))

    asyncio.run(contend())
    asyncio.run(contend())


class _FailingReleaseConnection(_PasswordConnection):
    """Commit the update, then fail while the connection is released."""

    async def __aexit__(self, *_args):
        raise RuntimeError("release failed")


@pytest.mark.asyncio
async def test_upgrade_updates_user_when_release_fails() -> None:
    """The request user follows the committed row."""
    row = {"user_id": 7, "password": _LEGACY_HASH}
    connection = _FailingReleaseConnection(row)
    provider = _identity_provider(row, connection)
    request_user = dict(row)

    await provider.upgrade_password_hash(request_user, _LEGACY_HASH, _PASSWORD)

    assert row["password"].startswith("$argon2id$")
    assert request_user["password"] == row["password"]


@pytest.mark.asyncio
async def test_upgrade_binds_the_row_id_with_another_userid_attribute() -> None:
    """The update is keyed by user_id even when logins identify users otherwise."""
    row = {"user_id": 7, "username": "alice", "password": _LEGACY_HASH}
    connection = _PasswordConnection(row)
    provider = _identity_provider(row, connection)
    provider.userid_attribute = "username"
    request_user = dict(row)

    await provider.upgrade_password_hash(request_user, _LEGACY_HASH, _PASSWORD)

    assert connection.calls[0][1][0] == 7
    assert request_user["password"] == row["password"] != _LEGACY_HASH
