# TASK-421: Documentation — login-attack-protection.md, session-invalidation.md

**Feature**: FEAT-148 — BasicAuth fixes: login code limits and ended sessions
**Spec**: `sdd/specs/backends-basic-fixes.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-419, TASK-420
**Assigned-to**: unassigned

---

## Context

Spec §10. Both changes alter what clients see: a new `429` on login and a `401` where `check_credentials` answered `200`.

---

## Scope

- Document the limit on login codes in `wiki/users/login-attack-protection.md`.
- Document `check_credentials` in `wiki/users/session-invalidation.md`.

**NOT in scope**: code; other pages.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/login-attack-protection.md` | MODIFY | New subsection |
| `wiki/users/session-invalidation.md` | MODIFY | New gotcha |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
None.

### Existing Signatures to Use
```python
# navigator_auth/conf.py:870-871
AUTH_OTP_RATE_USER = config.get("AUTH_OTP_RATE_USER", fallback="10/hour")
AUTH_OTP_RATE_IP = config.get("AUTH_OTP_RATE_IP", fallback="30/hour")
```

### Does NOT Exist
- ~~a separate setting for login codes~~ — the two MFA settings apply
- ~~`Retry-After` on `429 rate_limited`~~

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/login-attack-protection.md",
      "action": "MODIFY"
    },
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
1. Re-read the merged code of TASK-419 and TASK-420 — *why*: the page must state what the code does.
2. Insert the two blocks — *why*: clients see both changes.

### `wiki/users/login-attack-protection.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^## Gotchas' wiki/users/login-attack-protection.md) — insert ABOVE that heading -->
### E-mail codes sent by a login

When the second factor of a password login is an e-mail code, sending it is limited per user (`AUTH_OTP_RATE_USER`, default `10/hour`) and
per client IP (`AUTH_OTP_RATE_IP`, default `30/hour`). Over a limit, `POST /api/v1/login` answers `429` with
`{"error": "rate_limited", "message": "..."}`, sends no message and opens no challenge; the OAuth2 login form answers `429` too. There is no
`Retry-After` header. If Redis fails, the code is refused.

These counters use the same settings as `/auth/mfa/verify` and `/auth/mfa/challenge` but are separate from theirs. Logins that send no
e-mail are not counted. Users behind one address share the IP limit: raise `AUTH_OTP_RATE_IP` for a large office. Someone who knows a password
can still use up that user's login codes until the window ends, so change a leaked password.
```

### `wiki/users/session-invalidation.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^## Logout' wiki/users/session-invalidation.md) — insert ABOVE that heading -->
### Credential check after a session ends

`GET /auth/basic/check_credentials` answers only while the session of the token is alive. After it ends the answer is `401`, even if the token has
not expired; the route never creates a session. It answers `503` when the session storage is not configured.

Other protected routes behave differently: a token that is not revoked and not an impersonation opens a new session there when its own is gone.
To end access, revoke the token (logout with the bearer) or use the invalidation call above.
```

### FILL IN checklist
- None.

---

## Acceptance Criteria

- [ ] Both pages describe the merged behaviour
- [ ] `parrot sdd techwiki check --spec sdd/specs/backends-basic-fixes.spec.md --root .` passes

---

## Validation Commands

- `pytest tests/test_login_protection_docs.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every dependency is `done` in `sdd/tasks/index/backends-basic-fixes.json`.
2. Re-verify the Codebase Contract and re-run every anchor count before editing.
3. Implement from the blueprint. The blocks were run against dev `6b5b3e7` and pass; never change a signature or path fixed here.
4. Run the Validation Commands, one file at a time and with a shell `timeout` (`pytest-timeout` is not installed).
5. Commit only the files this task lists. Close with `parrot sdd task close TASK-421 backends-basic-fixes verified`.

---

## Completion Note


- Task: TASK-421
- Feature: backends-basic-fixes
- Implementation SHA: e765fb430749842432a89f2fb766401be9f3f652
- Closed at (UTC): 2026-12-28T23:57:59+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 163s · Tokens: n/a |
