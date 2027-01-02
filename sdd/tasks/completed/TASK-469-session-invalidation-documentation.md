# TASK-469: Documentation — session-invalidation.md

**Feature**: FEAT-155 — BasicAuth ended-session enforcement in middleware and credential check
**Spec**: `sdd/specs/backends-basic-fixes-2.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-467, TASK-468
**Assigned-to**: unassigned

---

## Context

Spec §10. TASK-467 changes protected-route middleware behavior for ended Basic sessions (`401 session_ended` instead of recreating `session:{old_sid}`) and ensures non-Basic fallback sessions allocate a fresh `session_id`. TASK-468 tightens `BasicAuth._live_session` to reject fallback rows missing `login_generation` while keeping multi-device logins working. `wiki/users/session-invalidation.md` currently states that all non-impersonation tokens open a new session on protected routes and must be updated.

---

## Scope

- Update the `### Credential check after a session ends` section of `wiki/users/session-invalidation.md` to document:
  - Protected routes now refuse Basic login tokens (carrying `login_generation`) with `401` (`session_ended`) when their session has ended (and `503` when session storage is unavailable), without recreating any session.
  - Other unrevoked, non-impersonation tokens (such as OAuth2 tokens) still open a fallback session on protected routes when theirs is gone, but with a fresh session id instead of reusing the ended one.
  - `GET /auth/basic/check_credentials` also refuses stored rows that lack `login_generation` for a Basic login token while continuing to support multi-device Basic logins on a shared session id.

**NOT in scope**: code edits; other wiki pages.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/session-invalidation.md` | MODIFY | Update ended-session behavior for protected routes and `check_credentials` |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
None.

### Existing Signatures to Use
```python
# navigator_auth/auth.py:2465 — AuthHandler._auth_middleware (returns 401 code="session_ended" or 503 for ended Basic sessions)
# navigator_auth/backends/basic.py:757 — BasicAuth._live_session (requires live login_generation presence for login_generation tokens)
```

### Does NOT Exist
- ~~exact `login_generation` equality check in `BasicAuth._live_session`~~ — multi-device logins remain supported

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/session-invalidation.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Re-read the merged code of TASK-467 (`navigator_auth/auth.py`) and TASK-468 (`navigator_auth/backends/basic.py`) — *why*: documentation must match the shipped behavior verbatim.
2. Update the `### Credential check after a session ends` subsection in `wiki/users/session-invalidation.md` — *why*: replace the outdated statement that Basic tokens recreate sessions on protected routes.

### `wiki/users/session-invalidation.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^### Credential check after a session ends' wiki/users/session-invalidation.md) -->
<!-- REPLACE the paragraph block between `### Credential check after a session ends` (:238) and `## Logout` (:249) with: -->
### Credential check after a session ends

`GET /auth/basic/check_credentials` answers only while the session of the token is alive. After it ends the answer is `401`, even if the token has
not expired; the route never creates a session, and for Basic login tokens it also rejects fallback session rows that carry no `login_generation`
(while keeping multi-device Basic logins working on the shared session id). It answers `503` when the session storage is not configured or cannot be read.

A session logout (`/api/v1/logout` without a bearer) also drops the user's session index, so the next login gets a new session id and
the tokens of the old session stay refused.

On protected routes, Basic login tokens (carrying `login_generation`) behave the same way: when their session has ended they answer `401`
(`session_ended`) without recreating the session, and `503` when session storage is unavailable. Other unrevoked, non-impersonation tokens
(such as OAuth2 tokens) still open a fallback session when theirs is gone, using a fresh session id rather than reusing the ended one.
To end access for those tokens, revoke the token (logout with the bearer) or use the invalidation call above.
```

### FILL IN checklist
- None.

---

## Acceptance Criteria

- [ ] AC7: `wiki/users/session-invalidation.md` accurately describes the merged behavior of TASK-467 and TASK-468
- [ ] `parrot sdd techwiki check --spec sdd/specs/backends-basic-fixes-2.spec.md --root .` passes

---

## Validation Commands

- `pytest tests/test_basic_auth.py::test_token_stays_refused_after_cookie_logout_and_new_login -q`

---

## Agent Instructions

1. Work in the feature worktree (`feat-FEAT-155-backends-basic-fixes-2`), never on `dev`. Check that `TASK-467` and `TASK-468` are `done` in `sdd/tasks/index/backends-basic-fixes-2.json`.
2. Re-verify the anchor counts before editing.
3. Update `wiki/users/session-invalidation.md`, run `parrot sdd techwiki check --spec sdd/specs/backends-basic-fixes-2.spec.md --root .` and the Validation Command.
4. Commit only `wiki/users/session-invalidation.md`, then close with `parrot sdd task close TASK-469 backends-basic-fixes-2 verified`.

---

## Completion Note

Written directly by the worker, outside the sdd-coder engine, with the owner's explicit approval.

- Updated `### Credential check after a session ends`; `parrot sdd techwiki check` passes.
- Difference from blueprint: the guard is described as rejecting any stored row without `login_generation`, not only fallback rows.
- **Host verification pending**: `tests/test_basic_auth.py::test_token_stays_refused_after_cookie_logout_and_new_login`;
  prerequisite: PostgreSQL (with Redis).
- **Host verification (supersedes "pending" above)**: run by the owner outside the sandbox, with live services, on the feature
  worktree after the review fix: `test_basic_auth` 204 passed 1 skipped, `test_auth_middleware_exempt_userdata` 2 passed,
  `test_mfa_review_fixes_oauth2` 17 passed, `test_troctoken_impersonation` 69 passed, `test_session_invalidation` 34 passed.
