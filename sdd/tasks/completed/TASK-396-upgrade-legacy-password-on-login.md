# TASK-396: Upgrade legacy hashes before BasicAuth and OAuth2 MFA checks

**Feature**: FEAT-143 - Argon2id password hashing alongside PBKDF2
**Spec**: `sdd/specs/argon2id-password-hashing.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-394, TASK-395
**Assigned-to**: unassigned

---

## Context

§2 and §3 M2 require a best-effort conditional upgrade before the second factor. A stale request object would fail the gate’s fresh-row comparison immediately after a successful update.

---

## Scope

**Ladder**: R7 · reuses `IdentityProvider.check_password` — verified at `navigator_auth/backends/idp/__init__.py:244`. Nothing rewrites a hash. Does NOT Exist `IdentityProvider.upgrade_password_hash` (query `git grep -niE "rehash" -- navigator_auth/backends navigator_auth/handlers`) · est. ~45 LOC

Offload both login checks, add the single upgrade method, and exercise the five M2 cases and two login integrations from §4. Use the existing login paths and existing application pool.

**NOT in scope**: Changing the OAuth2 form handler, MFA gate or login-attempt accounting. No password-change transition, session revocation, generation bump, device deletion or downgrade.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/idp/__init__.py` | MODIFY | Offload credential verification and add conditional upgrade |
| `navigator_auth/backends/basic.py` | MODIFY | Await verification and upgrade before returning the user |
| `tests/test_password_hashing.py` | MODIFY | Append login, race, failure and MFA regressions to the M1 tests |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from navigator_auth.identities import Identity
from navigator_auth.libs.passwords import hash_password, needs_rehash, run_password_work  # TASK-394

# Tests
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
import pytest
from navigator_auth import conf as auth_conf
from navigator_auth.backends.basic import BasicAuth
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.exceptions import FailedAuth, InvalidAuth
from navigator_auth.libs import passwords
```

### Existing Signatures to Use

- TASK-394 supplies `tests/test_password_hashing.py::test_work_runs_off_loop_and_bounded() -> None` as the last library test. Verify this planned insertion point when that task lands. The test module is absent on the planning base.

- `navigator_auth/backends/idp/__init__.py:54,63–64,177,191,218,244` defines `IdentityProvider`, `async get_user(self, login: str) -> Identity`, `async authenticate_credentials(self, login: str = None, password: str = None)` and sync `check_password(self, current_password, password, login: str = None)`. Use `self.userid_attribute` and the existing spelling `self.pwd_atrribute`. Identity is defined at `navigator_auth/identities.py:185`.
- `navigator_auth/backends/basic.py:186,462,507,546` defines `async validate_user(self, login: str = None, password: str = None)`, `authenticate(self, request)`, `_check_password` and `_second_factor`. The latter calls the gate at line 564.
- `navigator_auth/backends/oauth2/backend.py:2264,2549,2591` has `Oauth2Provider.get_login_form(self, request: web.Request)` and `auth_login(self, request: web.Request)`. POST uses the IdP method directly.
- `navigator_auth/conf.py:34–35` supplies schema and table. Use the pool acquisition pattern from IdP.get_user and `await conn.fetchval(sql, *args)` as in `navigator_auth/handlers/users/session.py:158`.
- `navigator_auth/mfa/login.py:100,119` defines `SecondFactorGate.decide(self, request, user, issue)`. It compares the fresh hash with the request value. `MfaSecurity.context_digest` includes the password at `navigator_auth/mfa/security.py:313`.

### Does NOT Exist

- `IdentityProvider.upgrade_password_hash` is new. No generic rehash hook exists.
- `BasicAuth.check_password` does not exist. `_check_password` reports outcomes to the guard.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/idp/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/basic.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_password_hashing.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:tests/test_password_hashing.py#test_work_runs_off_loop_and_bounded",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.get_user",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.authenticate_credentials",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.check_password",
    "sym:navigator_auth/identities.py#Identity",
    "sym:navigator_auth/backends/basic.py#BasicAuth.validate_user",
    "sym:navigator_auth/backends/basic.py#BasicAuth.authenticate",
    "sym:navigator_auth/backends/basic.py#BasicAuth._check_password",
    "sym:navigator_auth/backends/basic.py#BasicAuth._second_factor",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.auth_login",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.get_login_form",
    "sym:navigator_auth/mfa/login.py#SecondFactorGate.decide",
    "sym:navigator_auth/mfa/security.py#MfaSecurity.context_digest",
    "sym:navigator_auth/handlers/users/session.py#UserSession.password_change",
    "sym:navigator_auth/exceptions.py#InvalidAuth",
    "sym:navigator_auth/exceptions.py#FailedAuth"
  ]
}
```

---

## Implementation Notes

Consumes needs_rehash, hash_password, run_password_work and the shared tests/test_password_hashing.py from TASK-394. Follows TASK-395 in navigator_auth/backends/idp/__init__.py and calls its synchronous check_password.

Verify the old value once before attempting the write. Never call conn.execute for this operation. Propagate cancellation. A lost race leaves the in-memory hash unchanged and the normal gate can still reject stale credentials (§7). Recheck anchors at execution. Keep changes inside the declared targets (AC13).

---

## Implementation Blueprint

### Steps (in order)

1. Implement the IdP conditional update before attaching consumers so the two entry points share one error boundary.
2. Await the synchronous verifier through the shared worker at both verified anchors because custom providers replace it with a plain callable.
3. Exercise both real entry points and use independent row and request objects because aliasing would mask a missed refresh.

### `navigator_auth/backends/idp/__init__.py` (MODIFY)

```python
# AFTER `from ...libs.safe_model import get_exact` (navigator_auth/backends/idp/__init__.py:51)
# occurrences: 1 (verified with grep -Fc)
# Merge with the existing TASK-395 imports. Keep Identity and hash_password.
from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from navigator_auth.libs.passwords import needs_rehash, run_password_work

# REPLACE `if self.check_password(pwd, password, login=login):` (navigator_auth/backends/idp/__init__.py:233)
# occurrences: 1 (verified with grep -Fc)
            if await run_password_work(self.check_password, pwd, password, login=login):
                await self.upgrade_password_hash(user, pwd, password)
                return user
# Retain the FailedAuth path and enclosing exception mapping.

# Insert the new method at class scope after authenticate_credentials (anchor above).
    async def upgrade_password_hash(self, user: Identity, stored: str, password: str) -> None:
        """Upgrade a verified legacy hash conditionally. Only cancellation propagates."""
        try:
            if not needs_rehash(stored):
                return
            # FILL IN: read the configured user id on mapping and model records (AC3).
            new_hash = await run_password_work(hash_password, password)
            async with await self.app["authdb"].acquire() as conn:
                updated = await conn.fetchval(
                    f"UPDATE {AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE} SET password = $3 "
                    "WHERE user_id = $1 AND password = $2 RETURNING user_id",
                    user_id, stored, new_hash,
                )
            if updated is not None:
                # FILL IN: refresh only this request's password attribute (AC4–5).
        except Exception as err:
            self.logger.warning("Password upgrade failed: %s", type(err).__name__)
```

**Why**: Hash before acquiring the pooled connection. The old value protects a concurrent reset, and RETURNING distinguishes an update from a lost race. Keep the error log free of exception text and traceback data.

### `navigator_auth/backends/basic.py` (MODIFY)

```python
# AFTER `from ..libs.expiry import expiry_fields` (navigator_auth/backends/basic.py:32)
# occurrences: 1 (verified with grep -Fc)
from navigator_auth.libs.passwords import run_password_work

# REPLACE `if self._idp.check_password(pwd, password, login=login):` (navigator_auth/backends/basic.py:205)
# occurrences: 1 (verified with grep -Fc)
            if await run_password_work(self._idp.check_password, pwd, password, login=login):
                await self._idp.upgrade_password_hash(user, pwd, password)
                return user
# Preserve the existing else branch and surrounding exception handlers.
```

**Why**: The gate reads the returned object after validate_user. The guard must still receive the original failures.

### `tests/test_password_hashing.py` (MODIFY)

```python
# AFTER `"""Password format, configuration and scheduling regressions."""`
# occurrences: 1 in TASK-394's CREATE blueprint, pending on disk.
# Verify with grep -Fc after TASK-394 and merge these imports with its imports.
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from navigator_auth import conf as auth_conf
from navigator_auth.backends.basic import BasicAuth
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.exceptions import FailedAuth, InvalidAuth

# AFTER `async def test_work_runs_off_loop_and_bounded() -> None:` and its full body.
# occurrences: 1 in TASK-394's CREATE blueprint. Recheck with grep -Fc on disk.
# Append at module scope using pytest and passwords from TASK-394.
@pytest.mark.asyncio
async def test_login_upgrades_legacy_hash() -> None:
    """Check independent row and request values, then log in again."""
    # FILL IN: assert bound arguments and exactly one update (AC2–3).

@pytest.mark.asyncio
async def test_upgrade_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    """Refuse the wrong password and skip ineligible upgrades."""
    # FILL IN: exercise wrong, current and compatibility-mode cases (AC3, AC8).

@pytest.mark.asyncio
async def test_upgrade_lost_race_keeps_row() -> None:
    """Preserve another writer's change and leave the request untouched."""
    # FILL IN: simulate a no-row RETURNING result (AC5).

@pytest.mark.asyncio
async def test_upgrade_failure_does_not_fail_login(caplog: pytest.LogCaptureFixture) -> None:
    """Successful verification survives a storage failure."""
    # FILL IN: inject sensitive exception text, check only the type is logged (AC5, AC9).

def test_idp_check_password_errors() -> None:
    """Check null and unusable storage separately."""
    # FILL IN: assert 412 and InvalidAuth respectively (AC10).

@pytest.mark.asyncio
async def test_mfa_login_with_legacy_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    """The first login sees consistent hashes without resetting security state."""
    # FILL IN: enable the gate with an independent fresh read and retained trust (AC4).

@pytest.mark.asyncio
async def test_oauth2_form_upgrades_legacy_hash() -> None:
    """A form POST reaches the real IdP verifier and upgrades the row."""
    # FILL IN: exercise Oauth2Provider.auth_login, isolating session issuance (AC2–3).
```

**Why**: TASK-394 creates this file. Verify its docstring on checkout and append the new cases without replacing the six existing tests. Exercise real verifier and gate logic with local collaborators.

### FILL IN checklist

- [ ] Resolve configured keys and update both supported record shapes only on a returned row.
- [ ] Complete all seven tests with isolated storage, real checks and captured logs. Recheck the dependency-owned imports and test anchor.

---

## Acceptance Criteria

- [ ] BasicAuth and OAuth2 accept legacy credentials and perform a single conditional upgrade off the loop. A repeat login, wrong password or PBKDF2 setting causes no update.
- [ ] The first MFA login succeeds with fresh matching values. Existing sessions, trusted devices and generation survive the upgrade.
- [ ] A lost race preserves the changed row. An upgrade exception never rejects an otherwise valid login and logs only its type with a fixed message. Cancellation propagates.
- [ ] The verifier preserves the IdP 412 and InvalidAuth contracts. No plaintext, stored value, SQL or traceback leaks.

---

## Validation Commands

- `pytest tests/test_password_hashing.py -q`
- `pytest tests/test_basic_auth.py tests/test_login_attempts.py tests/test_login_password_backends.py -q`
- `pytest tests/test_mfa_basic_auth_hook.py tests/test_mfa_auth_login_integration.py -q`

---

## Test Specification

Use a synthetic legacy row and a distinct object returned by the IdP. Model fetchval as a conditional write with separate win, no-row and exception outcomes. Check worker invocation with the login keyword, both first-login paths, and security state before and after the write. Never substitute a mock for the method under test.

---

## Agent Instructions

1. Use the FEAT-143 worktree provisioned by `$sdd-start`. Read the spec and confirm dependencies are done in `sdd/tasks/index/argon2id-password-hashing.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any stale contract first. Record the start in the per-spec index.
3. Complete the blueprint, remove all planning markers and run the listed checks. Save logs under `artifacts/logs/`. Compare failures with dev (AC11).
4. Commit only declared implementation targets. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note and status move.

---

## Completion Note

Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 476s · Tokens: n/a

Review fixes: none. Closed as `partial`: the merge-tier check (handle `02c0c30e:chunk3:merge`) timed out at the engine's 60 s pytest runner limit with only passes and skips printed. Database-backed tests are pending host verification (prerequisites: Redis, Postgres).

Final review fix e06c286 (supersedes `Review fixes: none`): the AC4 assertions could not fail; they now check the recorded DB statements and a session-revoker spy. `tests/test_password_hashing.py`: 13 passed. Feedback: coder-feedback:ff05636b1855f81b36643bf2.

Full check rerun (supersedes `partial`): handle `364d2ae5:full:merge` on HEAD 0eb9467 with the pytest runner limit raised to 600 s: 341 passed, 6 skipped, 0 failed. Verification set to `verified`.
