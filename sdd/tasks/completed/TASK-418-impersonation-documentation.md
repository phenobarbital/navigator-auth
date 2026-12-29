# TASK-418: Documentation — wiki/users/troctoken-v2.md

**Feature**: FEAT-146 — TrocToken impersonation
**Spec**: `sdd/specs/troctoken-impersonation.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-417
**Assigned-to**: unassigned

---

## Context

Spec §10. `gen_token` changes for every existing consumer, so the page must say what the ticket opens now.

---

## Scope

- Update `wiki/users/troctoken-v2.md` with the impersonation behaviour and the behaviour change.

**NOT in scope**: other pages, `CHANGELOG` (not declared in the spec).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/troctoken-v2.md` | MODIFY | Impersonation section |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
None: documentation only.

### Existing Signatures to Use
```text
POST /api/v2/user/gen_token/{userid}   body {"duration": 60..28800}, default 3600
200 {"token", "expires_at", "duration"}
session["impersonator"] = {"user_id", "username"}; JWT act = {"sub": "<actor id>"}
event UserImpersonated(actor_user_id, duration, ...target fields)
```

### Does NOT Exist
- ~~a setting for the default or maximum duration~~ — both are fixed
- ~~an "end impersonation" endpoint~~ — logout ends it

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/troctoken-v2.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

- Verify every statement against the merged code of TASK-414 to TASK-417, not against the spec.
- Plain English like the rest of the page. Synthetic ids and placeholders only.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN`. Never change a signature or path fixed here.

### Steps (in order)
1. Read the merged code — *why*: the page documents behaviour, not intent.
2. Edit the page and run the check.

### `wiki/users/troctoken-v2.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified at :12): REPLACE the "Login tickets." bullet so it says that the ticket opens an impersonation session -->
<!-- FILL IN: new section "Impersonation" before "## Operations": request and response, duration, what the session and JWT carry,
     what is refused (first-party endpoints, OAuth2 grants, superuser targets), how it ends, how it is audited -->
<!-- FILL IN: "Issue a login ticket" example and the 400/403 rows of the status table -->
<!-- FILL IN: behaviour change note: previous gen_token logins had SESSION_TIMEOUT and a refresh token -->
<!-- FILL IN: warning that applications must check impersonator themselves for their own sensitive actions, and that
     session["id"] is impersonation:{sid}, not the username -->
```
**Why**: the table row that says "a non-superuser or inactive target" is ambiguous today; it means a caller who is not a superuser.

### FILL IN checklist
- [ ] the four markers above — bounded by the merged code

---

## Acceptance Criteria

- [ ] The page describes issuance, session, restrictions, revocation, audit and the behaviour change
- [ ] `parrot sdd techwiki check` passes
- [ ] `ruff check` passes on the changed Python files; no file outside the table is changed

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/troctoken-impersonation.spec.md --root .`

---

## Test Specification

No code tests. The validation command checks the page.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every dependency is `done` in `sdd/tasks/index/troctoken-impersonation.json`.
2. Re-verify the Codebase Contract and re-run every anchor count before editing.
3. Implement from the blueprint and complete every FILL IN marker.
4. Run the Validation Commands, one file at a time and with a shell `timeout` (`pytest-timeout` is not installed).
5. Commit only the files this task lists. Close with `parrot sdd task close TASK-418 troctoken-impersonation verified`.

---

## Completion Note


- Task: TASK-418
- Feature: troctoken-impersonation
- Implementation SHA: d127ec8023ace6122b0e6f2cb0f19e45e941fef6
- Closed at (UTC): 2026-12-28T21:06:50+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 193s · Tokens: n/a |
