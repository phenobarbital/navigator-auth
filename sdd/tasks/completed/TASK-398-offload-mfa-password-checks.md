# TASK-398: Await fresh password checks in MFA management

**Feature**: FEAT-143 - Argon2id password hashing alongside PBKDF2
**Spec**: `sdd/specs/argon2id-password-hashing.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (1–2h)
**Depends-on**: TASK-394, TASK-395
**Assigned-to**: unassigned

---

## Context

§3 M4 requires enrollment, disenrollment and backup-code replacement to verify the current password off the event loop. Leaving a coroutine unawaited would bypass the boolean refusal.

---

## Scope

**Ladder**: R6 · reuses `_fresh_password_ok` — verified at `navigator_auth/handlers/mfa.py:181` · est. ~6 LOC

Make the private static helper asynchronous and await all three callers, keeping proof order and the existing failure mapping.

**NOT in scope**: Rehashing at management time, changing MFA providers, login behavior, rate limits, additional files or new public API.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/mfa.py` | MODIFY | Convert the static helper and await the three management guards |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from typing import Any, Optional
from navigator_auth.exceptions import InvalidAuth
from navigator_auth.libs.passwords import run_password_work  # TASK-394
```

### Existing Signatures to Use

- `navigator_auth/handlers/mfa.py:117,181` has `MfaHandler._fresh_password_ok(services: Any, record: Any, password: Optional[str]) -> bool` as a static method.
- Lines 260, 355 and 419 define `async enroll_totp`, `async disenroll_totp` and `async backup_codes`, each taking `(self, request: web.Request, services: Optional[MfaServices]) -> web.Response`.
- `navigator_auth/backends/idp/__init__.py:244` defines sync `IdentityProvider.check_password(self, current_password, password, login: str = None)`. `InvalidAuth` is defined at `navigator_auth/exceptions.py:78`. TASK-394 supplies `async run_password_work(func, *args, **kwargs)`.

### Does NOT Exist

- There is no async IdP check_password method or BasicAuth.check_password. Resolve the bound method through services.backend._idp.
- No fresh-password management check triggers a login upgrade.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/mfa.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/mfa.py#MfaHandler._fresh_password_ok",
    "sym:navigator_auth/handlers/mfa.py#MfaHandler.enroll_totp",
    "sym:navigator_auth/handlers/mfa.py#MfaHandler.disenroll_totp",
    "sym:navigator_auth/handlers/mfa.py#MfaHandler.backup_codes",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.check_password",
    "sym:navigator_auth/exceptions.py#InvalidAuth"
  ]
}
```

---

## Delegation Contract

```json
{
  "schema_version": 1,
  "task_id": "TASK-398",
  "spec_path": "sdd/specs/argon2id-password-hashing.spec.md",
  "design_complete": true,
  "targets": [
    {
      "path": "navigator_auth/handlers/mfa.py",
      "action": "modify",
      "expected_sha256": "b127de329e976de339858107da081b7cf1ba95bc388409bd86293f38ddb42e5a",
      "planned_changes": "Convert the static helper and await the three management guards",
      "blocks": [
        "impl-mfa"
      ]
    }
  ],
  "references": [
    {
      "path": "navigator_auth/handlers/mfa.py",
      "sha256": "b127de329e976de339858107da081b7cf1ba95bc388409bd86293f38ddb42e5a",
      "start_line": 180,
      "end_line": 433,
      "purpose": "Convert the static helper and await the three management guards"
    }
  ],
  "implementation_blocks": [
    "impl-mfa"
  ],
  "acceptance_criteria": [
    "All three guards await the helper and pass the sync verifier and login keyword to run_password_work (AC6, AC10).",
    "Missing or incorrect passwords and the existing exception tuple return False. Rate limits precede work and proofs follow a valid password.",
    "The management tests emit no unawaited coroutine warnings and keep the original status codes."
  ],
  "validation_commands": [
    [
      "pytest",
      "tests/test_mfa_review_fixes_management.py",
      "-q"
    ]
  ]
}
```

---

## Implementation Notes

Uses run_password_work from TASK-394 with the synchronous IdentityProvider.check_password delegate from TASK-395. Only navigator_auth/handlers/mfa.py changes.

Retain the staticmethod decorator, missing-password fast refusal and exact exception tuple. Revalidate the file digest before delegation. Recheck anchors at execution. Keep changes inside the declared targets (AC13).

---

## Implementation Blueprint

### Steps (in order)

1. Convert the helper and hand the bound callable to the worker because IdP.check_password must remain synchronous.
2. Await all three guards in place because a coroutine object is truthy. Leave both limiters ahead of password work.

### `navigator_auth/handlers/mfa.py` (MODIFY)

```python id=impl-mfa
# AFTER `from navigator_auth.exceptions import IdentityStoreUnavailable, InvalidAuth, MFARefused, UserNotFound` (navigator_auth/handlers/mfa.py:22)
# occurrences: 1 (verified with grep -Fc)
from navigator_auth.libs.passwords import run_password_work

# REPLACE `def _fresh_password_ok(services: Any, record: Any, password: Optional[str]) -> bool:` (navigator_auth/handlers/mfa.py:181)
# occurrences: 1 (verified with grep -Fc)
# AT `return services.backend._idp.check_password(stored, password, login=username)` (navigator_auth/handlers/mfa.py:188)
# occurrences: 1 (verified with grep -Fc)
# Replace lines 181–190 under the existing @staticmethod.
    async def _fresh_password_ok(services: Any, record: Any, password: Optional[str]) -> bool:
        """Check the password supplied in this request against the stored hash, off the event loop."""
        if not password:
            return False
        try:
            stored = record["password"] if isinstance(record, dict) else getattr(record, "password", None)
            username = record.get("username") if isinstance(record, dict) else getattr(record, "username", None)
            return await run_password_work(
                services.backend._idp.check_password, stored, password, login=username
            )
        except (InvalidAuth, ValueError, TypeError, AttributeError):
            return False

# REPLACE `if not self._fresh_password_ok(services, record, body.get("password")):` (navigator_auth/handlers/mfa.py:269, 365, 428)
# occurrences: 3 (verified with grep -Fc)
# Change just the condition in each method. The lines following each 403 identify it.
# enroll_totp (269): return _error("invalid_credentials", 403)
#     try:
#         if await services.state.has_strong_factor(record) and not await self._strong_factor_proof(
# disenroll_totp (365): return _error("invalid_credentials", 403)
#     try:
#         if not await services.providers[PROVIDER_TOTP].is_enrolled(record):
# backup_codes (428): return _error("invalid_credentials", 403)
#     try:
#         if not await services.state.has_strong_factor(record):
        if not await self._fresh_password_ok(services, record, body.get("password")):
            return _error("invalid_credentials", 403)
```

**Why**: Await inside the try block so errors from the worker use the existing refusal path. All three checks remain between the limiters and the proof logic.

### FILL IN checklist

- [ ] No design gaps. Verify the three conditions each have exactly one await and one 403 response.

---

## Acceptance Criteria

- [ ] All three guards await the helper and pass the sync verifier and login keyword to run_password_work (AC6, AC10).
- [ ] Missing or incorrect passwords and the existing exception tuple return False. Rate limits precede work and proofs follow a valid password.
- [ ] The management tests emit no unawaited coroutine warnings and keep the original status codes.

---

## Validation Commands

- `pytest tests/test_mfa_review_fixes_management.py -q`

---

## Test Specification

Use the existing management suite for both limiters, rejected passwords, shared budgets, valid enrollment, disenrollment and backup-code replacement. Confirm a denied request never consumes proofs.

---

## Agent Instructions

1. Use the FEAT-143 worktree provisioned by `$sdd-start`. Read the spec and confirm dependencies are done in `sdd/tasks/index/argon2id-password-hashing.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any stale contract first. Record the start in the per-spec index.
3. Complete the blueprint, remove all planning markers and run the listed checks. Save logs under `artifacts/logs/`. Compare failures with dev (AC11).
4. Commit only declared implementation targets. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note and status move.

---

## Completion Note

Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: n/a · Tokens: n/a

Review fixes: none. Closed as `partial`: the merge-tier check (handle `02c0c30e:chunk3:merge`) timed out at the engine's 60 s pytest runner limit with only passes and skips printed. Database-backed tests are pending host verification (prerequisites: Redis, Postgres).

Full check rerun (supersedes `partial`): handle `364d2ae5:full:merge` on HEAD 0eb9467 with the pytest runner limit raised to 600 s: 341 passed, 6 skipped, 0 failed. Verification set to `verified`.
