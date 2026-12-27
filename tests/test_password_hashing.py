"""Password format, configuration and scheduling regressions."""

import asyncio
import base64
import subprocess
import sys
import threading

import pytest

from navigator_auth.exceptions import AuthException, ConfigError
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
    second_salt = base64.b64decode(
        second.split("$")[4] + "=" * (-len(second.split("$")[4]) % 4)
    )
    assert len(salt) == 16
    assert len(output) == 32
    assert salt != second_salt
    assert passwords.verify_password(first, "synthetic-password") is True
    assert passwords.verify_password(first, "wrong-password") is False


def test_pbkdf2_fixed_vector_verifies(monkeypatch: pytest.MonkeyPatch) -> None:
    """Read an independent 1.1.1 literal under the default writer."""
    old_hash = (
        "pbkdf2_sha256$80000$001122334455$"
        "1iqmPKoVasyFHod6hCJZbQx47Owlat9DEES4JXAthD4="
    )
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
    repository_root = next(
        path for path in sys.path if path and passwords.__file__.startswith(path)
    )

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

    jobs = [
        asyncio.create_task(passwords.run_password_work(worker, value, suffix="!"))
        for value in range(6)
    ]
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
