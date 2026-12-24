# TASK-286: Documentation — session-invalidation and basic-session-renewal pages

**Feature**: FEAT-128 — navigator_auth/auth.py fixes (ledger group a646aac908f8)
**Spec**: `sdd/specs/navigator-auth-auth-fixes.spec.md`
**Status**: done
**Priority**: low
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-280, TASK-281, TASK-284
**Assigned-to**: unassigned

---

## Context

Spec §10. Two existing wiki pages describe behaviour this feature changes.

---

## Scope

**Ladder**: not a ladder module (documentation task, spec §10)

- `wiki/users/session-invalidation.md`: password reset, recovery, invitations and admin invalidation revoke non-Basic
  refresh tokens through the refresh epoch (`auth:refresh_epoch:{user_id}`); a logout without a bearer deletes the
  refresh token sent in the body when it belongs to the session's user.
- `wiki/users/basic-session-renewal.md`: in the Errors table, `/api/v1/token/create` answers 503 when the session
  store does not answer, instead of 401.

**NOT in scope**: new pages; restructuring the existing ones; documenting private method names beyond the Redis key.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/session-invalidation.md` | MODIFY | refresh epoch, cookie logout |
| `wiki/users/basic-session-renewal.md` | MODIFY | 503 row |

---

## Codebase Contract (Anti-Hallucination)

Line numbers were verified at `origin/dev` 354214b. Earlier tasks of this feature edit
`navigator_auth/auth.py`, so find each anchor by its text, not its number.

### Verified Imports
```python
# none (documentation)
```

### Existing Signatures to Use
```python
# wiki/users/session-invalidation.md:6      "# Invalidate user sessions"
# wiki/users/basic-session-renewal.md:6     "# BasicAuth token and session renewal"
# wiki/users/basic-session-renewal.md:127   "### Errors"   (table; the 503 row is at line 134)
# Behaviour to document — read the merged code of TASK-280, TASK-281 and TASK-284, do not paraphrase this task:
#   SessionRevoker._mark_refresh_epoch            navigator_auth/handlers/recovery/revoke.py
#   AuthHandler._unbound_refresh_exchange, api_logout, api_create_token   navigator_auth/auth.py
```

### Does NOT Exist
- ~~a new HTTP endpoint~~ — this feature adds none
- ~~a configuration key for the epoch lifetime~~ — it is a constant (90 days)

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/session-invalidation.md",
      "action": "MODIFY"
    },
    {
      "path": "wiki/users/basic-session-renewal.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Keep each page's front matter and section order (`sdd/templates/techwiki-page.md`).
- Describe what a caller observes (status codes, when a refresh token stops working), in plain sentences.

---

## Implementation Blueprint

### Steps (in order)
1. Read the final code of the three tasks above — *why*: the pages must describe what was merged.
2. Edit the two pages. 3. Run the validation command.

### `wiki/users/session-invalidation.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c -F '# Invalidate user sessions' wiki/users/session-invalidation.md) -->
<!-- FILL IN: in the section that lists what is revoked, add the refresh epoch and the cookie-logout rule; bounded by spec §2 -->
```

### `wiki/users/basic-session-renewal.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c -F '### Errors' wiki/users/basic-session-renewal.md) -->
<!-- FILL IN: extend the 503 row: also returned by /api/v1/token/create when the session store does not answer; bounded by AC10 -->
```

### FILL IN checklist
- [ ] both pages; bounded by spec §10

---

## Acceptance Criteria

- [ ] Both pages describe the new behaviour and nothing the code does not do.
- [ ] `parrot sdd techwiki check --spec sdd/specs/navigator-auth-auth-fixes.spec.md --root .` passes.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/navigator-auth-auth-fixes.spec.md --root .`

---

## Test Specification

None (documentation).

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug navigator-auth-auth-fixes --feature-id FEAT-128`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in
   `sdd/tasks/index/navigator-auth-auth-fixes.json`
4. **Verify the Codebase Contract** before writing any code; line numbers move as earlier tasks land,
   so locate each anchor by its text
5. **Update status** in the index → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** — start from the Implementation Blueprint, complete every `# FILL IN:` marker, and never
   change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands, one test file per pytest process
   (no `--timeout`: pytest-timeout is not installed). The local 6-byte `AUTH_SECRET_KEY` fails a known
   set of tests on `dev`; compare against the base before treating a failure as yours
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-286 navigator-auth-auth-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-286
- Feature: navigator-auth-auth-fixes
- Implementation SHA: c7b1e9591035f742b1414e9e4f7f662d69f9339c
- Closed at (UTC): 2026-12-24T03:04:32+00:00
- Fix commits: e021066653e452d7fdb5619c540d226d2426b9b3

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 167.556s · Tokens: n/a |
