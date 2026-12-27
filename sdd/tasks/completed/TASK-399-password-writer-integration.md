# TASK-399: Verify stored hashes across all four password writers

**Feature**: FEAT-143 - Argon2id password hashing alongside PBKDF2
**Spec**: `sdd/specs/argon2id-password-hashing.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-395, TASK-397
**Assigned-to**: unassigned

---

## Context

§4 requires test_password_writers_store_argon2id. Successful responses alone cannot prove which value reached storage or whether a policy check occupied the event loop.

---

## Scope

**Ladder**: R6 · reuses `set_basic_password` — verified at `navigator_auth/handlers/users/passwd.py:12` · est. ~12 LOC

Add a four-case integration test to the existing §4 recovery test file. Exercise the real asynchronous handlers, delegates and hashing library with synthetic rows and isolated persistence. Verify the bound password value and the worker calls.

**NOT in scope**: New fixture files, global conftest changes, live accounts, changes to handler code and direct edits to the database schema.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_password_recovery.py` | MODIFY | Add the parameterized writer regression in the §4 test file |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
import asyncio
import base64
import threading
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock
import pytest
from navigator_auth.handlers.users import session
from navigator_auth.handlers.recovery import handler as recovery
from navigator_auth.invitations import handler as invitations
from navigator_auth.handlers.recovery.policy import PasswordPolicy
from navigator_auth.libs import passwords  # TASK-394
from navigator_auth.models import User
```

### Existing Signatures to Use

- `tests/test_password_recovery.py:3–8,15,25,62` already imports SimpleNamespace, AsyncMock, pytest, PasswordPolicy and User. Insert before `TestPasswordPolicy`. TASK-395 updates the preceding class.
- `navigator_auth/handlers/users/session.py:113,180` has `async UserSession.password_change(self, request: web.Request)` and `async password_reset(self, request: web.Request)`. Successful direct writes bind the new value as argument two of fetchval.
- `navigator_auth/handlers/recovery/handler.py:175,287` has `PasswordRecoveryHandler.session_revoker(cls)` and `async _step3_confirm(self)`. Its token store at `navigator_auth/handlers/recovery/store.py:167,185,233` has `peek_confirmation(token)`, `current_confirmation(token)` and `drop_pair(recovery_key, confirm_key)`.
- `navigator_auth/invitations/handler.py:101,161` has `async InvitationHandler._complete(self, token: str) -> web.Response` and `_validate(self, password, confirm_password, current_hash)`. `navigator_auth/invitations/store.py:47,61` has `invitation_user(conn, token)` and `consume_invitation(conn, token)`.
- `navigator_auth/handlers/recovery/policy.py:35` defines `PasswordPolicy.validate(self, password, current_hash=None)`. Keep it real. `navigator_auth/mfa/events.py:36` defines `security_transition(app, user_id, event, *, actor_user_id=None, ...)` as an async context manager. TASK-397 adds the module-local worker bindings.

### Does NOT Exist

- `test_password_writers_store_argon2id` does not yet exist. There is no shared four-handler fixture in this module.
- The link-only administrator reset stores NULL. It provides no password value to inspect.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_password_recovery.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:tests/test_password_recovery.py#TestPasswordPolicy",
    "sym:navigator_auth/models.py#User",
    "sym:navigator_auth/handlers/users/session.py#UserSession.password_change",
    "sym:navigator_auth/handlers/users/session.py#UserSession.password_reset",
    "sym:navigator_auth/handlers/recovery/handler.py#PasswordRecoveryHandler._step3_confirm",
    "sym:navigator_auth/handlers/recovery/handler.py#PasswordRecoveryHandler.session_revoker",
    "sym:navigator_auth/invitations/handler.py#InvitationHandler._complete",
    "sym:navigator_auth/invitations/handler.py#InvitationHandler._validate",
    "sym:navigator_auth/handlers/recovery/policy.py#PasswordPolicy.validate",
    "sym:navigator_auth/handlers/recovery/store.py#RecoveryTokenStore.peek_confirmation",
    "sym:navigator_auth/handlers/recovery/store.py#RecoveryTokenStore.current_confirmation",
    "sym:navigator_auth/handlers/recovery/store.py#RecoveryTokenStore.drop_pair",
    "sym:navigator_auth/invitations/store.py#invitation_user",
    "sym:navigator_auth/invitations/store.py#consume_invitation",
    "sym:navigator_auth/mfa/events.py#security_transition"
  ]
}
```

---

## Implementation Notes

Extends tests/test_password_recovery.py after TASK-395. Exercises the new run_password_work bindings in session.py, recovery/handler.py and invitations/handler.py from TASK-397.

Scope patches to the test. Capture the UPDATE separately from the locked read and token bookkeeping. Use private helpers in this test file only. Do not rely on clock-speed thresholds. Recheck anchors at execution. Keep changes inside the declared targets (AC13).

---

## Implementation Blueprint

### Steps (in order)

1. Build isolated read and transaction doubles because the test needs the actual password argument supplied by each handler.
2. Observe the real worker at each handler import because a stubbed result would conceal a synchronous hash or missing await.
3. Drive each valid path and inspect the captured write because success codes alone also pass for legacy writes.

### `tests/test_password_recovery.py` (MODIFY)

```python
# BEFORE `class TestPasswordPolicy:` (tests/test_password_recovery.py:62)
# occurrences: 1 (verified with grep -Fc)
# Merge imports with the file header. Keep the existing pytest, AsyncMock,
# SimpleNamespace, PasswordPolicy and User imports.
import asyncio
import base64
import threading
from contextlib import asynccontextmanager
from navigator_auth.handlers.users import session
from navigator_auth.handlers.recovery import handler as recovery
from navigator_auth.invitations import handler as invitations
from navigator_auth.libs import passwords


@pytest.mark.asyncio
@pytest.mark.parametrize("flow", ["change", "reset", "recovery", "invitation"])
async def test_password_writers_store_argon2id(
    flow: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Check the stored password and the scheduling of each real writer."""
    loop_thread = threading.get_ident()
    # FILL IN: arrange an isolated current row and a distinct valid candidate (AC1).
    # FILL IN: capture the conditional write and observe each worker (AC6).
    # FILL IN: invoke the corresponding handler and verify the submitted value (AC1).
    # FILL IN: verify policy or old-password work runs after pool release (AC6).
```

**Why**: Parameterize one test so each flow fails independently. Resolve the insertion point by class name after the width assertion changes.

### FILL IN checklist

- [ ] Use a released-read flag, a transition connection with fetchval and valid session, token, marker and revocation doubles for each success path.
- [ ] Observe thread identity inside the callable and forward all arguments through the real worker. Check PHC fields and verify the submitted password.

---

## Acceptance Criteria

- [ ] The four cases drive actual handlers and assert a single stored `$argon2id$v=19$m=47104,t=1,p=1$…` value with a 16-byte salt, 32-byte result and correct password (AC1).
- [ ] All hashing and verification work, including policy checks, occurs off the loop and outside the read connection (AC6).
- [ ] Existing authorization, policy and transaction regressions keep passing. No real session or user data is used.

---

## Validation Commands

- `pytest tests/test_password_recovery.py::test_password_writers_store_argon2id -q`

---

## Test Specification

Model change with the correct old password, an authorized administrator setting a first password, a live recovery confirmation, and a valid first-access invitation. Expect 202 on the first three paths and 303 on invitation. Check two worker calls for change, recovery and invitation and one for direct reset. Use a distinct old hash when checking policy reuse. Verify captured values via the library worker after the handler finishes.

---

## Agent Instructions

1. Use the FEAT-143 worktree provisioned by `$sdd-start`. Read the spec and confirm dependencies are done in `sdd/tasks/index/argon2id-password-hashing.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any stale contract first. Record the start in the per-spec index.
3. Complete the blueprint, remove all planning markers and run the listed checks. Save logs under `artifacts/logs/`. Compare failures with dev (AC11).
4. Commit only declared implementation targets. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note and status move.

---

## Completion Note

Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: n/a · Tokens: n/a

Review fixes: none. Closed as `partial`: the merge-tier check (handle `02c0c30e:chunk4:merge`) timed out at the engine's 60 s pytest runner limit with only passes and skips printed. Database-backed tests are pending host verification (prerequisites: Redis, Postgres).

Full check rerun (supersedes `partial`): handle `364d2ae5:full:merge` on HEAD 0eb9467 with the pytest runner limit raised to 600 s: 341 passed, 6 skipped, 0 failed. Verification set to `verified`.
