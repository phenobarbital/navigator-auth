# TASK-397: Move password changes, resets, recovery and invitations off the event loop

**Feature**: FEAT-143 - Argon2id password hashing alongside PBKDF2
**Spec**: `sdd/specs/argon2id-password-hashing.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (1–2h)
**Depends-on**: TASK-394, TASK-395
**Assigned-to**: unassigned

---

## Context

§3 M3 covers both explicit hashing and the current-password check hidden in policy validation. Waiting for a worker slot while holding the read connection would starve the pool.

---

## Scope

**Ladder**: R6 · reuses `set_basic_password` — verified at `navigator_auth/handlers/users/passwd.py:12` · est. ~12 LOC

Use the shared worker at the seven named operations. In password_change capture the row values before releasing the read connection and verify after release.

**NOT in scope**: Changing public signatures, policy rules, transaction boundaries, link-mode behavior, login upgrades or test files.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/users/session.py` | MODIFY | Release the pool before verification and await both password writes |
| `navigator_auth/handlers/recovery/handler.py` | MODIFY | Offload recovery policy validation and hashing before the transition |
| `navigator_auth/invitations/handler.py` | MODIFY | Await invitation validation and hashing after the read phase |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from navigator_auth.libs.passwords import run_password_work  # TASK-394
from .passwd import check_password, set_basic_password  # session.py:19
from navigator_auth.handlers.users.passwd import set_basic_password  # recovery:44 and invitation:26
```

### Existing Signatures to Use

- `navigator_auth/handlers/users/session.py:113,180` defines `UserSession.password_change(self, request: web.Request)` and `password_reset(self, request: web.Request)`. `handlers/users/passwd.py:12,28` provides ordinary synchronous setters and checks with the TASK-395 signatures `set_basic_password(password, token_num=6, iterations=None, salt=None)` and `check_password(current_password, password)`.
- `navigator_auth/handlers/recovery/handler.py:287` has `async PasswordRecoveryHandler._step3_confirm(self)`. Its policy uses `PasswordPolicy.validate(self, password: str, current_hash: str = None) -> list[PolicyViolation]` at `navigator_auth/handlers/recovery/policy.py:35,67`.
- `navigator_auth/invitations/handler.py:101,161` has `async InvitationHandler._complete(self, token: str) -> web.Response` and sync `_validate(self, password: Any, confirm_password: Any, current_hash: Optional[str]) -> list[PolicyViolation]`.
- TASK-394 provides `async run_password_work(func, *args, **kwargs)` in `navigator_auth/libs/passwords.py`.

### Does NOT Exist

- `PasswordPolicy.validate` has no async overload. `_validate` also runs synchronously.
- No additional hashing helper or password-writing endpoint is required.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/users/session.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/recovery/handler.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/invitations/handler.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/users/session.py#UserSession.password_change",
    "sym:navigator_auth/handlers/users/session.py#UserSession.password_reset",
    "sym:navigator_auth/handlers/recovery/handler.py#PasswordRecoveryHandler._step3_confirm",
    "sym:navigator_auth/invitations/handler.py#InvitationHandler._complete",
    "sym:navigator_auth/invitations/handler.py#InvitationHandler._validate",
    "sym:navigator_auth/handlers/recovery/policy.py#PasswordPolicy.validate",
    "sym:navigator_auth/handlers/users/passwd.py#set_basic_password",
    "sym:navigator_auth/handlers/users/passwd.py#check_password"
  ]
}
```

---

## Delegation Contract

```json
{
  "schema_version": 1,
  "task_id": "TASK-397",
  "spec_path": "sdd/specs/argon2id-password-hashing.spec.md",
  "design_complete": true,
  "targets": [
    {
      "path": "navigator_auth/handlers/users/session.py",
      "action": "modify",
      "expected_sha256": "e05c0916a1d899e73b5d92267ccd9fd38661234856094d2f2e30133e4b92c609",
      "planned_changes": "Release the pool before verification and await both password writes",
      "blocks": [
        "impl-session"
      ]
    },
    {
      "path": "navigator_auth/handlers/recovery/handler.py",
      "action": "modify",
      "expected_sha256": "0c4e808167eac884a84ff5effafd613606e94d08cdca4a17eb0bb613a3cc8cf3",
      "planned_changes": "Offload recovery policy validation and hashing before the transition",
      "blocks": [
        "impl-recovery"
      ]
    },
    {
      "path": "navigator_auth/invitations/handler.py",
      "action": "modify",
      "expected_sha256": "bbf9f07e5d56ffb3b5815c9c27cc0ee206e0c2ef5ed077b48725d7e270d89ef8",
      "planned_changes": "Await invitation validation and hashing after the read phase",
      "blocks": [
        "impl-invite"
      ]
    }
  ],
  "references": [
    {
      "path": "navigator_auth/handlers/users/session.py",
      "sha256": "e05c0916a1d899e73b5d92267ccd9fd38661234856094d2f2e30133e4b92c609",
      "start_line": 142,
      "end_line": 225,
      "purpose": "Release the pool before verification and await both password writes"
    },
    {
      "path": "navigator_auth/handlers/recovery/handler.py",
      "sha256": "0c4e808167eac884a84ff5effafd613606e94d08cdca4a17eb0bb613a3cc8cf3",
      "start_line": 308,
      "end_line": 327,
      "purpose": "Offload recovery policy validation and hashing before the transition"
    },
    {
      "path": "navigator_auth/invitations/handler.py",
      "sha256": "bbf9f07e5d56ffb3b5815c9c27cc0ee206e0c2ef5ed077b48725d7e270d89ef8",
      "start_line": 110,
      "end_line": 128,
      "purpose": "Await invitation validation and hashing after the read phase"
    }
  ],
  "implementation_blocks": [
    "impl-session",
    "impl-recovery",
    "impl-invite"
  ],
  "acceptance_criteria": [
    "The current-password comparison, four writes and two policy calls all run through run_password_work (AC1, AC6).",
    "No worker wait holds a pooled connection. Wrong current credentials still yield 403 and a concurrent change still yields 409.",
    "Reset by link, invitation replay, recovery policy failure and strict revocation keep their existing behavior."
  ],
  "validation_commands": [
    [
      "pytest",
      "tests/test_auth_crud_write_envelope.py::TestPasswordPathsUnchanged",
      "-q"
    ],
    [
      "pytest",
      "tests/test_password_recovery.py",
      "tests/test_invitations.py",
      "-q"
    ]
  ]
}
```

---

## Implementation Notes

Wraps the synchronous set_basic_password and check_password delegates from TASK-395 in run_password_work from TASK-394. Writes only the session, recovery and invitation handlers.

Pass the function object to the worker before evaluating any password operation. Keep every lock-time comparison, token consumption and revocation where it is. Recompute target digests before delegating. Recheck anchors at execution. Keep changes inside the declared targets (AC13).

---

## Implementation Blueprint

### Steps (in order)

1. Move the current-password comparison after the read block because a pool connection must not wait on the password limiter.
2. Wrap all four new-password writes and both policy calls because policy validation can recheck an existing hash.
3. Run the handler suites to confirm response codes, token use and transaction behavior.

### `navigator_auth/handlers/users/session.py` (MODIFY)

```python id=impl-session
# AFTER `from .passwd import check_password, set_basic_password` (navigator_auth/handlers/users/session.py:19)
# occurrences: 1 (verified with grep -Fc)
from navigator_auth.libs.passwords import run_password_work

# REPLACE `# Phase 1: read + validate on a pooled connection, released before the lock.` (navigator_auth/handlers/users/session.py:144)
# occurrences: 1 (verified with grep -Fc)
            # Phase 1: capture the row, release the connection, then verify.
# AT `if not check_password(user.password, old_password):` (navigator_auth/handlers/users/session.py:148)
# occurrences: 1 (verified with grep -Fc)
# AT `new_hash = set_basic_password(new_password)` (navigator_auth/handlers/users/session.py:152, 223)
# occurrences: 2 (verified with grep -Fc)
# In password_change replace lines 148–152, ending with this original pair:
#     captured = user.password
# new_hash = set_basic_password(new_password)
# Leave user = await User.get(user_id=user_id) inside the read block.
                target_id = user.user_id
                captured = user.password
            if not await run_password_work(check_password, captured, old_password):
                return self.error(reason="Forbidden: Current Password doesn't match.", status=403)
            new_hash = await run_password_work(set_basic_password, new_password)

# In password_reset replace only the assignment between these original lines:
# else:
#     new_hash = set_basic_password(new_password)
# revoker = PasswordRecoveryHandler.session_revoker()
                new_hash = await run_password_work(set_basic_password, new_password)
```

**Why**: Keep the locked comparison against captured. The direct reset branch writes a hash, while the link branch must still invalidate the password.

### `navigator_auth/handlers/recovery/handler.py` (MODIFY)

```python id=impl-recovery
# AFTER `from navigator_auth.handlers.users.passwd import set_basic_password` (navigator_auth/handlers/recovery/handler.py:44)
# occurrences: 1 (verified with grep -Fc)
from navigator_auth.libs.passwords import run_password_work

# REPLACE `violations = self._policy.validate(password, current_hash=captured_hash)` (navigator_auth/handlers/recovery/handler.py:319)
# occurrences: 1 (verified with grep -Fc)
        violations = await run_password_work(
            self._policy.validate, password, current_hash=captured_hash
        )
# REPLACE `new_hash = set_basic_password(password)` (navigator_auth/handlers/recovery/handler.py:325)
# occurrences: 1 (verified with grep -Fc)
        new_hash = await run_password_work(set_basic_password, password)
```

**Why**: Keep the 422 response before hashing and consumption so an invalid candidate leaves confirmation usable.

### `navigator_auth/invitations/handler.py` (MODIFY)

```python id=impl-invite
# AFTER `from navigator_auth.handlers.users.passwd import set_basic_password` (navigator_auth/invitations/handler.py:26)
# occurrences: 1 (verified with grep -Fc)
from navigator_auth.libs.passwords import run_password_work

# REPLACE `violations = self._validate(password, confirm_password, captured_hash)` (navigator_auth/invitations/handler.py:122)
# occurrences: 1 (verified with grep -Fc)
        violations = await run_password_work(
            self._validate, password, confirm_password, captured_hash
        )
# REPLACE `new_hash = set_basic_password(password)` (navigator_auth/invitations/handler.py:126)
# occurrences: 1 (verified with grep -Fc)
        new_hash = await run_password_work(set_basic_password, password)
```

**Why**: The invitation wrapper performs confirmation and policy checks together. Preserve their order and the single-use token transition.

### FILL IN checklist

- [ ] No design gaps. Confirm all seven operations are awaited and the password_change read context has ended before verification.

---

## Acceptance Criteria

- [ ] The current-password comparison, four writes and two policy calls all run through run_password_work (AC1, AC6).
- [ ] No worker wait holds a pooled connection. Wrong current credentials still yield 403 and a concurrent change still yields 409.
- [ ] Reset by link, invitation replay, recovery policy failure and strict revocation keep their existing behavior.

---

## Validation Commands

- `pytest tests/test_auth_crud_write_envelope.py::TestPasswordPathsUnchanged -q`
- `pytest tests/test_password_recovery.py tests/test_invitations.py -q`

---

## Test Specification

Exercise direct change and reset, wrong current password, stale rows, invalid policy input, invitation completion and replay. TASK-399 adds explicit stored-format coverage.

---

## Agent Instructions

1. Use the FEAT-143 worktree provisioned by `$sdd-start`. Read the spec and confirm dependencies are done in `sdd/tasks/index/argon2id-password-hashing.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any stale contract first. Record the start in the per-spec index.
3. Complete the blueprint, remove all planning markers and run the listed checks. Save logs under `artifacts/logs/`. Compare failures with dev (AC11).
4. Commit only declared implementation targets. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note and status move.

---

## Completion Note

Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: n/a · Tokens: n/a

Review fixes: none. Closed as `partial`: the merge-tier check (handle `02c0c30e:chunk3:merge`) timed out at the engine's 60 s pytest runner limit with only passes and skips printed. Database-backed tests are pending host verification (prerequisites: Redis, Postgres).

Full check rerun (supersedes `partial`): handle `364d2ae5:full:merge` on HEAD 0eb9467 with the pytest runner limit raised to 600 s: 341 passed, 6 skipped, 0 failed. Verification set to `verified`.
