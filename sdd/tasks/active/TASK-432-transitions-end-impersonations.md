# TASK-432: Credential transitions end impersonations in their transaction

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: pending
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-431
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 7, caller half (G5, AC13). Password reset, recovery completion and invitation completion already run
inside `security_transition`, which yields one connection in one transaction. They now hand that connection to the
revoker, so the impersonation rows end with the credential change or not at all, and publish `ImpersonationEnded`
only after the transaction committed.

---

## Scope

**Ladder**: R2 (M7, part 2 of 2) · reuses `security_transition` (navigator_auth/mfa/events.py:36) · est. ~10 of ~80 LOC

- Three call sites pass `conn=conn`, `ended_by=<verified id>` and `pending_ends=<list>`; each publishes after the `async with` block.
- Revoker doubles in three test files accept the new keywords; one test per caller asserts them.

**NOT in scope**: `revoke.py` itself; `handlers/session_invalidation.py` (not in the spec Edit Sites: the revoker resolves its acting user); the issue and end endpoints.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/users/session.py` | MODIFY | password reset call site |
| `navigator_auth/handlers/recovery/handler.py` | MODIFY | recovery completion call site |
| `navigator_auth/invitations/handler.py` | MODIFY | invitation completion call site |
| `tests/test_mfa_review_fixes_transitions.py` | MODIFY | `_Revoker` double and assertions |
| `tests/test_invitations.py` | MODIFY | `_Revoker` double and assertions |
| `tests/test_password_recovery.py` | MODIFY | `failing` double accepts the keywords |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from navigator_auth.security_state.impersonation import publish_ended     # created by TASK-429: publish_ended(app, rows) -> None
from navigator_auth.mfa.events import TransitionAborted, security_transition   # verified: navigator_auth/handlers/recovery/handler.py:52, navigator_auth/invitations/handler.py:31
from navigator_auth.handlers.recovery.revoke import RevocationError, SessionRevoker   # verified: navigator_auth/handlers/recovery/handler.py:48
```

### Existing Signatures to Use
```python
# navigator_auth/mfa/events.py:36 — yields ONE connection in ONE transaction; the body's exception rolls it back
async def security_transition(app, user_id, event, *, actor_user_id=None, revoke_devices=True, detail=None, request_id=None)

# after TASK-431 (navigator_auth/handlers/recovery/revoke.py)
async def revoke_user(self, request, user, *, strict=False, conn=None, ended_by=_FROM_REQUEST, pending_ends=None) -> int

# the three call sites
#   navigator_auth/handlers/users/session.py:354     inside `async with security_transition(request.app, user.user_id, "password_reset", actor_user_id=userinfo.get("user_id")) as conn:`
#   navigator_auth/handlers/recovery/handler.py:358  inside the "recovery_completion" transition; `user_id` is the verified account
#   navigator_auth/invitations/handler.py:153   inside `security_transition(self.request.app, user_id, "invitation_completion", actor_user_id=user_id)`

# test doubles to adapt
#   tests/test_mfa_review_fixes_transitions.py:254   _Revoker.revoke_user(self, request, user, *, strict: bool = False)
#   tests/test_invitations.py:161                     _Revoker.revoke_user(self, request, user, *, strict: bool = False)
#   tests/test_password_recovery.py:1820              async def failing(self, request, user, *, strict=False)
```

### Does NOT Exist
- ~~a second `app["authdb"].acquire()` inside a transition~~ — forbidden: `single_connection_authdb` tests prove the transition uses one connection
- ~~publishing inside the `async with` block~~ — a later statement can still roll the transaction back
- ~~`ended_by=user.user_id` for a superuser password reset~~ — the acting administrator ends the rows: `userinfo.get("user_id")`
- ~~a background task that keeps the connection~~ — never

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
    },
    {
      "path": "tests/test_mfa_review_fixes_transitions.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_invitations.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_password_recovery.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/mfa/events.py#security_transition",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker.revoke_user"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- `ended_by`: password reset → the administrator from the session (`userinfo.get("user_id")`); recovery completion and invitation completion → the verified account (`user_id`).
- The list is created before the `async with` and published after it. On rollback (any exception) it is simply dropped.
- Redis deletions cannot be rolled back; that asymmetry is accepted by the spec.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Add `pending: list = []` before each transition and pass the three keywords — *why*: the revoker then ends rows on the transition connection and returns them unpublished.
2. Call `publish_ended(app, pending)` right after each `async with` block, on the success path only — *why*: an event is a fact about a committed row.
3. Make the three doubles accept the keywords and record them; add the assertions; run the Validation Commands.

### `navigator_auth/handlers/users/session.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'await revoker.revoke_user(request, user, strict=True)' navigator_auth/handlers/users/session.py)
# REPLACE `await revoker.revoke_user(request, user, strict=True)` (verified: navigator_auth/handlers/users/session.py:354)
                await revoker.revoke_user(
                    request, user, strict=True, conn=conn, ended_by=userinfo.get("user_id"), pending_ends=pending
                )
            publish_ended(request.app, pending)  # after the commit: this line is OUTSIDE the `async with` block

# occurrences: 1 (verified: grep -cF 'revoker = PasswordRecoveryHandler.session_revoker()' navigator_auth/handlers/users/session.py)
# BEFORE — insert above `revoker = PasswordRecoveryHandler.session_revoker()` (verified: navigator_auth/handlers/users/session.py:319)
            pending: list = []
# import at the top of the file, with the other `...security_state` imports:
from ...security_state.impersonation import publish_ended
```
**Why**: `publish_ended` sits at the indentation of the `async with` statement, before `if link_mode:` (session.py:355).

### `navigator_auth/handlers/recovery/handler.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'revoked = await revoker.revoke_user(self.request, user, strict=True)' navigator_auth/handlers/recovery/handler.py)
# REPLACE `revoked = await revoker.revoke_user(self.request, user, strict=True)` (verified: navigator_auth/handlers/recovery/handler.py:358)
                revoked = await revoker.revoke_user(
                    self.request, user, strict=True, conn=conn, ended_by=int(user_id), pending_ends=pending
                )
# FILL IN: create `pending: list = []` before the `try:` that wraps this transition, and call
#   `publish_ended(self.request.app, pending)` after the whole try/except, next to the "After commit" cleanup
#   (verified: handler.py:369 `# After commit: Redis cleanup is best effort`) — bounded by "publish only after
#   successful context exit"
# import: from navigator_auth.security_state.impersonation import publish_ended
```
**Why**: Every `except` branch of that `try` returns, so code after it runs only when the transaction committed.

### `navigator_auth/invitations/handler.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'await revoker.revoke_user(self.request, user, strict=True)' navigator_auth/invitations/handler.py)
# REPLACE `await revoker.revoke_user(self.request, user, strict=True)` (verified: navigator_auth/invitations/handler.py:153)
                await revoker.revoke_user(
                    self.request, user, strict=True, conn=conn, ended_by=user_id, pending_ends=pending
                )
# FILL IN: `pending: list = []` next to `revoker = PasswordRecoveryHandler.session_revoker()` (verified: handler.py:128);
#   `publish_ended(self.request.app, pending)` after the try/except, directly above the final redirect
#   (verified: handler.py:160 `raise web.HTTPSeeOther(...)`)
# import: from navigator_auth.security_state.impersonation import publish_ended
```
**Why**: Both `except TransitionAborted` branches return a page, so the line above the redirect is reached only after a commit.

### `tests/test_mfa_review_fixes_transitions.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def revoke_user(self, request, user, *, strict: bool = False) -> int:' tests/test_mfa_review_fixes_transitions.py)
# REPLACE `async def revoke_user(self, request, user, *, strict: bool = False) -> int:` (verified: tests/test_mfa_review_fixes_transitions.py:254)
    async def revoke_user(self, request, user, *, strict: bool = False, **kwargs) -> int:
        """Record the request and either succeed or raise the configured error."""
        self.calls.append((user, strict))
        self.kwargs = kwargs
# FILL IN: in the existing password-reset success test of this file assert, after the call, that
#   revoker.kwargs["conn"] is the transition connection, kwargs["ended_by"] is the acting superuser id and
#   kwargs["pending_ends"] == [] — bounded by AC13. Keep `self.calls` entries unchanged: other tests compare them.
```
**Why**: `self.calls` keeps its `(user, strict)` shape because existing assertions compare it.

### `tests/test_invitations.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def revoke_user(self, request, user, *, strict: bool = False) -> int:' tests/test_invitations.py)
# REPLACE `async def revoke_user(self, request, user, *, strict: bool = False) -> int:` (verified: tests/test_invitations.py:161)
    async def revoke_user(self, request, user, *, strict: bool = False, **kwargs) -> int:
        self.kwargs = kwargs
# FILL IN: in the existing successful-completion test assert kwargs["ended_by"] == the invited user_id, that
#   kwargs["conn"] is not None and kwargs["pending_ends"] == [] — bounded by AC13
# FILL IN: one new test: monkeypatch the handler module's publish_ended; make the double append a marker to
#   kwargs["pending_ends"]; a successful completion publishes [marker] once, a completion whose double raises
#   RevocationError publishes nothing
```
**Why**: The invitation double is the cheapest place to prove "published after commit, dropped on rollback".

### `tests/test_password_recovery.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def failing(self, request, user, *, strict=False):' tests/test_password_recovery.py)
# REPLACE `async def failing(self, request, user, *, strict=False):` (verified: tests/test_password_recovery.py:1820)
        async def failing(self, request, user, *, strict=False, **kwargs):
# and two lines below it (verified: tests/test_password_recovery.py:1823) forward the keywords:
            return await original(self, request, user, strict=strict, **kwargs)
```
**Why**: The recovery handler now passes keywords this monkeypatched method must accept and forward.

### FILL IN checklist
- [ ] `recovery/handler.py` — placement of `pending` and `publish_ended`; bounded by "publish only after successful context exit"
- [ ] `invitations/handler.py` — placement of `pending` and `publish_ended`
- [ ] `test_mfa_review_fixes_transitions.py` — keyword assertions in the password-reset success test
- [ ] `test_invitations.py` — keyword assertions and the publish-after-commit test

---

## Acceptance Criteria

- [ ] Each of the three transitions passes its own connection, a verified `ended_by` and a list to `revoke_user` (AC13)
- [ ] `publish_ended` runs once after a committed transition and not at all after a rollback
- [ ] No transition acquires a second connection: the existing single-connection tests pass unchanged
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_mfa_review_fixes_transitions.py -q`
- `pytest tests/test_invitations.py -q`
- `pytest tests/test_password_recovery.py -q`

---

## Test Specification

See the three test blocks. `tests/test_password_recovery.py::TestRecoveryTransactional` (single-connection and strict-failure cases) must pass with only the `failing` signature changed.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug short-lived-tokens --feature-id FEAT-149`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/short-lived-tokens.json`
4. **Verify the Codebase Contract** before writing any code; if something moved, update the contract first.
   Never reference an import, attribute or method that is not in the contract without verifying it exists
5. **Update status** in `sdd/tasks/index/short-lived-tokens.json` → `"in-progress"` and commit only that index file
6. **Implement** — start from the Implementation Blueprint blocks, complete every `FILL IN` marker, and never
   change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands, one file at a time
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-432 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note

*(Agent fills this in when done)*

**Completed by**:
**Date**:
**Notes**:

**Deviations from spec**: none | describe if any
