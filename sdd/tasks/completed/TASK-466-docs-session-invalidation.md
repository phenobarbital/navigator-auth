# TASK-466: Documentation — session-invalidation.md

**Feature**: FEAT-154 — Auth middleware and logout fixes from the ledger
**Spec**: `sdd/specs/navigator-auth-auth-tech-debt.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-462, TASK-463
**Assigned-to**: unassigned

---

## Context

Spec §10 (`docs.policy: required`). `wiki/users/session-invalidation.md` § Logout still says that a headless
client whose bearer has expired "gets `202` but its refresh token stays usable". TASK-463 changes that, and
TASK-462 changes what a request without credentials gets when `secure_cookies` is False.

---

## Scope

**Ladder**: R6 · reuses `wiki/users/session-invalidation.md` § Logout · est. 0 LOC

- Update the Logout section: logout with only a refresh token (possession).
- Add the 401 for a request without credentials when `secure_cookies` is False.

**NOT in scope**: code, tests, `CHANGELOG.md` (TASK-462 and TASK-463 write their entries).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/session-invalidation.md` | MODIFY | Logout section and a note on `secure_cookies=False` |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
# none — documentation only
```

### Existing Signatures to Use
```text
wiki/users/session-invalidation.md
  L249  ## Logout
  L255  - With only a session cookie, it deletes the session and, when a `POST` body supplies `refresh_token`, ...
  L258  - A missing, expired or invalid bearer is treated as "no bearer": the answer is `202`, never `401`.
  L263  The body `refresh_token` is deleted only when the request also identifies its owner, with a valid
        bearer token or a session cookie. A headless client whose bearer has expired, and that sends no
        cookie, gets `202` but its refresh token stays usable.
  L265  ```bash  curl -X POST https://example.com/api/v1/logout ...
```
Behaviour to document (read the merged code of TASK-462 and TASK-463 before writing):
`AuthHandler.api_logout` and `AuthHandler._auth_middleware` in `navigator_auth/auth.py`.

### Does NOT Exist
- ~~a setting that turns the possession rule off~~ — there is none
- ~~cookie sessions with `secure_cookies=False`~~ — the cookie is not honoured in that mode

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "wiki/users/session-invalidation.md", "action": "MODIFY"}
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Follow `sdd/templates/techwiki-page.md` and the page's existing tone; describe only behaviour the merged
  code has.
- Never show a real token in an example.

---

## Implementation Blueprint

### Steps (in order)
1. Read `api_logout` and `_drop_refresh_bindings` as merged by TASK-463 — *why*: the page must state what the
   code does, including what happens without a Redis pool.
2. Edit the Logout section.
3. Add the `secure_cookies=False` note where the page describes protected routes.
4. Run the validation command.

### `wiki/users/session-invalidation.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c 'gets `202` but its refresh token stays usable' wiki/users/session-invalidation.md) -->
<!-- REPLACE the paragraph that ends with that sentence with: -->
The body `refresh_token` of an identified caller (valid bearer token or session cookie) is deleted only when
it belongs to that caller. A caller that cannot be identified — a headless client whose bearer has expired
or is invalid, and that sends no cookie — proves its right by presenting the refresh token itself: the token
is deleted and can no longer be exchanged.

<!-- ADD a second example after the existing curl block: -->
```bash
# Headless client, access token already expired
curl -X POST https://example.com/api/v1/logout \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "3f9c1e...refresh"}'
# 202 {"message": "Logout successful", "state": 202}
```
```
<!-- FILL IN: one short paragraph, placed where the page describes protected routes ("Other protected
routes behave differently…"), saying that a request without a bearer token answers 401 on a protected route
also when the application runs with `secure_cookies=False`, and that the session cookie is not read in that
mode — bounded by AC10 and by what TASK-462 merged. -->

### FILL IN checklist
- [ ] `secure_cookies=False` paragraph; AC10
- [ ] Logout bullets re-read against the merged code (the "With only a session cookie" and "missing, expired
  or invalid bearer" bullets stay true)

---

## Acceptance Criteria

- [ ] The page describes logout by possession and no longer says the refresh token stays usable (AC10)
- [ ] The page states the 401 without credentials for `secure_cookies=False` (AC10)
- [ ] The validation command passes

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/navigator-auth-auth-tech-debt.spec.md --root .`

---

## Test Specification

None — documentation.

---

## Agent Instructions

1. Work in the feature worktree; TASK-462 and TASK-463 must be `done`.
2. Set the task `in-progress` in `sdd/tasks/index/navigator-auth-auth-tech-debt.json`.
3. Edit the page, run the validation command, commit only the listed file.
4. Close with `parrot sdd task close TASK-466 navigator-auth-auth-tech-debt verified` and fill in the
   Completion Note.

---

## Completion Note


- Task: TASK-466
- Feature: navigator-auth-auth-tech-debt
- Implementation SHA: 240deb6f3d11a3e67e0b620e6733ef51543e9be3
- Closed at (UTC): 2027-01-01T22:56:36+00:00
- Fix commits: 240deb6f3d11a3e67e0b620e6733ef51543e9be3

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| notes | review fix: 401 rule now states the backend-identity exemption; feedback coder-feedback:d05da646b88fb7578fc608fc |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 62s · Tokens: 78192 total |
| validation | merge tier: 535 passed, 2 skipped, exit 0 |
