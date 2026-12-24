# TASK-277: Documentation — wiki/users/session-invalidation.md

**Feature**: FEAT-127 — Invalidate user sessions
**Spec**: `sdd/specs/invalidate-user-sessions.spec.md`
**Status**: pending
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-273, TASK-275, TASK-278, TASK-279
**Assigned-to**: unassigned

---

## Context

Spec §10: the documentation policy is `required` and names one page. Operators need to know what the endpoint covers and, above all, what it does not.

---

## Scope

**Ladder**: R7 · reuses `sdd/templates/techwiki-page.md` · est. 0 new non-test LOC (page of Module 5)

- Create the page from `sdd/templates/techwiki-page.md`, describing the code as merged.

**NOT in scope**: other wiki pages, `docs/`, the changelog and the version number.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/session-invalidation.md` | CREATE | operator and integrator page |

---

## Codebase Contract (Anti-Hallucination)

Verified against `41ab8d9` (`dev`).

### Verified Imports
```python
# Reference targets; the label names the symbol, the target only the module
# (ref:navigator_auth.handlers.session_invalidation)
# (ref:navigator_auth.security_state.invalidation)
```

### Existing Signatures to Use
```python
SessionInvalidationHandler.post                     # navigator_auth/handlers/session_invalidation.py (TASK-275)
revoke_api_keys, record_invalidation                # navigator_auth/security_state/invalidation.py (TASK-274)
AUTH_SESSION_REVOKE_MAX_USERS = 100                 # navigator_auth/conf.py (TASK-275)
AuthHandler.api_logout                              # navigator_auth/auth.py (TASK-279); GET and POST /api/v1/logout
```

### Does NOT Exist
- ~~A single-session or all-users mode~~, ~~a self-service version~~ — deferred in the spec; do not describe them as available.
- ~~Blocking the next login~~ — the user can sign in again at once.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/session-invalidation.md",
      "action": "CREATE"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

Read the merged code first and document what it does, not what the spec planned. Use `example.com` and invented ids. Existing pages in the same style: `wiki/users/basic-session-renewal.md`, `wiki/users/first-access-invitation.md`.

---

## Implementation Blueprint

### Steps (in order)
1. Read the handler and note the real failure names and counts.
2. Write the page.
3. Run the documentation check.

### `wiki/users/session-invalidation.md` (CREATE)
```markdown
---
title: Invalidate user sessions
summary: Revoke every session, token and API key of a list of users.
---

# Invalidate user sessions

## Purpose
FILL IN: what the call does, who may use it, that the user can sign in again at once and that MFA and trusted
devices are unchanged.

## Public API
- [`SessionInvalidationHandler`](ref:navigator_auth.handlers.session_invalidation) — `POST /api/v1/users/sessions/revoke`.
- [`revoke_api_keys`](ref:navigator_auth.security_state.invalidation) — disables a user's keys.
- [`record_invalidation`](ref:navigator_auth.security_state.invalidation) — writes the audit row.

## Configuration & Parameters
FILL IN: AUTH_SESSION_REVOKE_MAX_USERS; body fields; status codes 200, 400, 401, 403, 503; the meaning of each
status, count and failure name; the audit table, created at startup; the mail settings it shares with invitations.

## Usage Examples
FILL IN: one curl call with a bearer token, one 200 body and one 503 body; how to retry.

## Gotchas
FILL IN: every item of the list below.

## Related
- [BasicAuth token and session renewal](basic-session-renewal.md)
- [First-access invitation](first-access-invitation.md)
```
**Why**: the Gotchas section must state all of these, because each one is a way for access to survive the call:
- Tokens issued before the upgrade were never indexed. They stay valid until they expire and can rebuild a session.
- JWT, Django-session and TROC strategies in `middlewares/strategies.py` do not check revocation. Only the API-key strategy is covered.
- Partner tokens (`TokenAuth`) have no local user and are not covered.
- A login that happens while the call runs may survive.
- A session rebuilt from a TROC token stores the email as `user_id`, so the scan does not find it; its bearer token is revoked, but a browser holding that session's cookie can keep it until it expires.
- `public.api_keys`: migration `identity/007_public_api_keys_expiration.sql` (TASK-278) adds `expiration` where it is missing. Until it runs, `APIKeyStrategy` fails on every key there; afterwards it accepts every key that is not revoked. The strategy reads only `expiration`: setting `revoked` by hand does not stop a key.
- API keys are not restored: the user must create new ones, and a `public.api_keys` row with an expiration loses the original value.
- Logging in now answers 503 when the token index cannot be written.
- The call scans the session Redis, so its cost grows with the number of keys there.
- The user's own logout (`/api/v1/logout`, TASK-279) is narrower than this call: with a bearer it revokes only that token and its refresh token, and the session and the user's other tokens stay alive; with only a cookie it deletes the session. A token issued before the upgrade has no link to its refresh token, so the client must send `refresh_token` in a `POST` body to end it.

### FILL IN checklist
- [ ] five prose sections — bounded by the merged code and the Gotchas list

---

## Acceptance Criteria

- [ ] The page exists, states the accepted gap for tokens issued before the upgrade, and lists every gotcha above.
- [ ] `parrot sdd techwiki check --spec sdd/specs/invalidate-user-sessions.spec.md --root .` reports no missing page.
- [ ] No real user, host or token appears in the examples.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/invalidate-user-sessions.spec.md --root .`

---

## Test Specification

No automated test beyond the documentation check.

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug invalidate-user-sessions --feature-id FEAT-127`), never on `dev`.
2. Read the spec and check that every `Depends-on` task is `"done"` in `sdd/tasks/index/invalidate-user-sessions.json`.
3. Re-verify the Codebase Contract before writing code; line numbers in a file an earlier task edited will have moved, the anchor text is what counts.
4. Set the task `"in-progress"` in the index, implement from the blueprint, complete every `# FILL IN:` marker.
5. Run the Validation Commands one file at a time and without `--timeout` (the plugin is not installed; the full suite hangs in one process). A short `AUTH_SECRET_KEY` in `env/.env` causes known failures: compare failing test ids with the base before blaming this change.
6. Stage only the files listed here (never `git add .`), commit, then `parrot sdd task close <TASK-ID> invalidate-user-sessions verified` and fill in the Completion Note.

---

## Completion Note

**Completed by**:
**Date**:
**Notes**:

**Deviations from spec**: none | describe if any
