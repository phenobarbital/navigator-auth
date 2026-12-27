# TASK-394: Add configurable password hashing and bounded thread work

**Feature**: FEAT-143 - Argon2id password hashing alongside PBKDF2
**Spec**: `sdd/specs/argon2id-password-hashing.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

§3 M1 and §4 define a common reader for both formats. The configured algorithm controls new writes. Legacy logins must keep working during a mixed deployment.

---

## Scope

**Ladder**: R7 · reuses `Argon2id` — `pyproject.toml:60`, `hashlib.pbkdf2_hmac`, `asyncio.to_thread`. Nothing covers dispatch by prefix. Does NOT Exist `navigator_auth.libs.passwords` (query `git grep -niE "argon2" -- navigator_auth`) · est. ~85 LOC

Raise the existing cryptography minimum, validate the setting at import, add the five functions and two algorithm constants, and cover the six library cases in §4. Keep library imports independent of backends and handlers.

**NOT in scope**: Login and writer wiring, extra configuration, a new executor, database changes, lockfile changes and additional packages.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `pyproject.toml` | MODIFY | Require the existing dependency with PHC support |
| `navigator_auth/conf.py` | MODIFY | Validate the new-write algorithm |
| `navigator_auth/libs/passwords.py` | CREATE | Implement the five §3 functions and constants |
| `tests/test_password_hashing.py` | CREATE | Start the shared §4 test module with six M1 cases |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
import asyncio
import base64
import hashlib
import secrets
from typing import Any, Callable, TypeVar

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from navigator_auth.conf import AUTH_PWD_ALGORITHM, AUTH_PWD_DIGEST, AUTH_PWD_LENGTH
from navigator_auth.exceptions import AuthException, ConfigError

# Tests only
import subprocess
import sys
import threading
import pytest
from navigator_auth.libs import passwords  # created here
```

### Existing Signatures to Use

- `navigator_auth/conf.py:12,388–392` uses `config.get(name, fallback=...)`. The digest and output length default to sha256 and 32. The module-level assignment `AUTH_PWD_ALGORITHM` is visible in source at line 389. The wiki does not index this constant.
- `navigator_auth/exceptions.py:6,45` defines `AuthException(message: str, status: int = 400, **kwargs)` and `ConfigError(message: str = None, status=500)`.
- Local cryptography 50.0.2 exposes `Argon2id(salt, length, iterations, lanes, memory_cost, ad=None, secret=None)`, `derive_phc_encoded(key_material) -> str` and static `verify_phc_encoded(key_material, phc_encoded, secret=None) -> None`. Use the first two verification arguments positionally.
- `navigator_auth/handlers/users/passwd.py:12–25` has `set_basic_password(password: str, token_num: int = 6, iterations: int = 80000, salt: str = None)`. Use its historical UTF-8, hex salt and standard padded base64 conventions as the compatibility reference only.

### Does NOT Exist

- `navigator_auth.libs.passwords` and `tests/test_password_hashing.py` are new. No library-level prefix dispatcher exists.
- Neither `argon2` nor `passlib` is installed. No independent tuning settings are approved.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "pyproject.toml",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/libs/passwords.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_password_hashing.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/conf.py#AUTH_PWD_ALGORITHM",
    "sym:navigator_auth/exceptions.py#AuthException",
    "sym:navigator_auth/exceptions.py#ConfigError",
    "sym:navigator_auth/handlers/users/passwd.py#set_basic_password"
  ]
}
```

---

## Implementation Notes

Exclusive because pyproject.toml sets the shared cryptography dependency floor. This task creates navigator_auth/libs/passwords.py and tests/test_password_hashing.py.

Use the approved parameters in §2. InvalidKey also covers malformed PHC input, so establish structural validity before treating it as mismatch. Suppress sensitive parser details in public exceptions. The semaphore bounds active callers under normal operation. §7 explicitly records an exception during cancellation. Recheck anchors at execution. Keep changes inside the declared targets (AC13).

---

## Implementation Blueprint

### Steps (in order)

1. Change the dependency floor and configuration together because the default needs the PHC helpers at import.
2. Implement both formats and the shared worker because all asynchronous consumers must use the same limit.
3. Create deterministic vector, configuration and concurrency tests because round-tripping alone cannot establish compatibility or scheduling.

### `pyproject.toml` (MODIFY)

```toml
# REPLACE `"cryptography>=41.0",` (pyproject.toml:60)
# occurrences: 1 (verified with grep -Fc)
    "cryptography>=45.0",
```

**Why**: The approved minimum supports both PHC operations. The installed version already satisfies it.

### `navigator_auth/conf.py` (MODIFY)

```python
# AFTER `from navigator_session import SESSION_TIMEOUT` (navigator_auth/conf.py:14)
# occurrences: 1 (verified with grep -Fc)
from navigator_auth.exceptions import ConfigError

# REPLACE `AUTH_PWD_ALGORITHM = config.get("AUTH_PWD_ALGORITHM", fallback="pbkdf2_sha256")` (navigator_auth/conf.py:389)
# occurrences: 1 (verified with grep -Fc)
AUTH_PWD_ALGORITHM = config.get("AUTH_PWD_ALGORITHM", fallback="argon2id")
if AUTH_PWD_ALGORITHM not in ("argon2id", "pbkdf2_sha256"):
    raise ConfigError("Invalid AUTH_PWD_ALGORITHM")
```

**Why**: Reject misconfiguration at import so an unsupported writer cannot reach a request. Avoid importing the hashing library back into configuration.

### `navigator_auth/libs/passwords.py` (CREATE)

```python
"""Hash and verify local passwords and offload password work."""
import asyncio
import base64
import hashlib
import secrets
from typing import Any, Callable, TypeVar

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from navigator_auth.conf import AUTH_PWD_ALGORITHM, AUTH_PWD_DIGEST, AUTH_PWD_LENGTH
from navigator_auth.exceptions import AuthException

ARGON2ID = "argon2id"
PBKDF2_SHA256 = "pbkdf2_sha256"
T = TypeVar("T")
_slots = asyncio.Semaphore(4)


def hash_pbkdf2(
    password: str, token_num: int = 6, iterations: int = 600000, salt: str | None = None
) -> str:
    """Return a pbkdf2_sha256$iterations$salt$hash string."""
    # FILL IN: keep the old encoding and supplied costs, always label PBKDF2 (AC2, AC8).


def hash_password(password: str) -> str:
    """Hash a password with the configured writer and a fresh random salt."""
    # FILL IN: use hash_pbkdf2 or Argon2id.derive_phc_encoded (AC1, AC8).
    # Argon2id(salt=secrets.token_bytes(16), length=32, iterations=1, lanes=1, memory_cost=47104)


def verify_password(stored: str, password: str) -> bool:
    """Check by stored prefix in constant time. Empty passwords never match.

    Raises:
        AuthException: The value is malformed or its algorithm is unknown.
    """
    # FILL IN: validate encoding and fields before verification (AC2, AC8, AC9).
    # Use secrets.compare_digest for PBKDF2 and Argon2id.verify_phc_encoded for PHC.


def needs_rehash(stored: str) -> bool:
    """Return True only for PBKDF2 with the Argon2id writer selected."""
    # FILL IN: match the entire algorithm field including its delimiter (AC3, AC8).


async def run_password_work(func: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Run a hashing function in a thread, at most four at a time per process."""
    # shortcut: a cancelled request frees its slot before its thread ends, move to a dedicated executor if memory exceeds the bound
    async with _slots:
        return await asyncio.to_thread(func, *args, **kwargs)
```

**Why**: Use one shared limiter for reads and writes. The stored prefix and encoded parameters determine verification even when the writer changes. Keep the §7 cancellation comment.

### `tests/test_password_hashing.py` (CREATE)

```python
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
    # FILL IN: decode both unpadded fields and check sizes and distinct salts (AC1).


def test_pbkdf2_fixed_vector_verifies() -> None:
    """Read an independent 1.1.1 literal under the default writer."""
    # FILL IN: freeze a synthetic 80000-round vector from the old helper (AC2).


def test_unusable_stored_values_raise() -> None:
    """Malformed inputs produce a generic AuthException."""
    # FILL IN: cover empty, truncated, invalid encoding and unknown prefixes (AC9).


def test_empty_password_never_matches() -> None:
    """Reject an empty candidate for either stored format."""
    # FILL IN: exercise both readers (AC2).


def test_algorithm_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise the default, compatibility mode and invalid import."""
    # FILL IN: isolate configuration imports in fresh processes (AC8).


@pytest.mark.asyncio
async def test_work_runs_off_loop_and_bounded() -> None:
    """Prove loop progress and measure simultaneous worker calls."""
    # FILL IN: use more than four jobs, a gate, bounded waits and a locked counter (AC6–7).
```

**Why**: Keep the literal independent of the new code. Make progress observable without relying on cryptographic timing. Preserve the module docstring as the insertion anchor for TASK-396.

### FILL IN checklist

- [ ] Complete both encoders and prefix verification including secret-free failures (AC1–3, AC8–9).
- [ ] Exercise the six named cases. Release worker gates in cleanup even on assertion failure (AC6–7).

---

## Acceptance Criteria

- [ ] Default writes are 97-character `$argon2id$v=19$m=47104,t=1,p=1$…` strings with 16-byte salts and 32-byte output. Fresh salts differ.
- [ ] An unset setting selects Argon2id. PBKDF2 mode writes 600,000 rounds, accepts both formats and disables upgrades. Unknown settings raise ConfigError.
- [ ] Wrong or empty passwords fail. Malformed stored values raise a sanitized AuthException. No authentication result uses assert.
- [ ] Under ordinary concurrency the event loop advances and the maximum measured active count is four. Preserve cancellation propagation and the documented exception.

---

## Validation Commands

- `pytest tests/test_password_hashing.py -q`

---

## Test Specification

Use only synthetic credentials. Verify the old vector with both writer settings and verify Argon2id while PBKDF2 is selected. Confirm positional and keyword forwarding, return values and exception propagation. Keep each subprocess isolated from the parent configuration. The other §4 suites run at integration time once the delegates are in place.

---

## Agent Instructions

1. Use the FEAT-143 worktree provisioned by `$sdd-start`. Read the spec and confirm dependencies are done in `sdd/tasks/index/argon2id-password-hashing.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any stale contract first. Record the start in the per-spec index.
3. Complete the blueprint, remove all planning markers and run the listed checks. Save logs under `artifacts/logs/`. Compare failures with dev (AC11).
4. Commit only declared implementation targets. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note and status move.

---

## Completion Note

Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 379s · Tokens: n/a

Delivered the four declared files. `tests/test_password_hashing.py`: 6 passed. Review fixes: none.

Closed as `partial`: the merge-tier check on HEAD 7d93016 was red (59 failed, 272 passed, 5 skipped). The default is now
`argon2id` while `handlers/users/passwd.py` and `backends/idp` still hash with PBKDF2 and label the result with the
setting, so logins answer 401 and the width test sees 72 characters. TASK-395 owns those files. The check must be
green after TASK-395 and again at feature end.

Full check rerun (supersedes `partial`): handle `364d2ae5:full:merge` on HEAD 0eb9467 with the pytest runner limit raised to 600 s: 341 passed, 6 skipped, 0 failed. Verification set to `verified`.
