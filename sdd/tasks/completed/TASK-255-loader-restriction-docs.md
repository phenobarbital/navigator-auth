# TASK-255: Document that PolicyLoader now applies the restriction check

**Feature**: FEAT-123 — PolicyLoader fails closed on restrictions the engine cannot enforce
**Spec**: `sdd/specs/fixgroup-4e1f3b339a07.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:a275768cdefb`

---

## Context

FEAT-121's operator documentation says pre-loaded policies skip the restriction check. After TASK-254 that is no longer true.
Implements spec `3 Module 2.

---

## Scope

**Ladder**: R6 · reuses `documentation/pdp.md` · est. 0 LOC

- Replace one bullet of `documentation/pdp.md`.

**NOT in scope**: code, `CHANGELOG.md` (TASK-254).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `documentation/pdp.md` | MODIFY | replace the PolicyLoader bullet |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
None (documentation only).

### Existing Signatures to Use
- `documentation/pdp.md` section "Restrictions on stored policies" (FEAT-121) ends with the bullet to replace, at line 161.
- `PolicyLoader.load_from_file`, `load_from_directory`, `PolicyEvaluator.load_from_file`, `PolicyEvaluator.load_from_directory` all go through
  `PolicyLoader.load_from_dict` (`navigator_auth/abac/policies/evaluator.py`).

### Does NOT Exist
- ~~A setting to disable the check~~ — do not document one
- ~~A CLI command that lists affected YAML policies~~ — operators read the ERROR log

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "documentation/pdp.md", "action": "MODIFY"}
  ],
  "contract_symbols": []
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Replace the bullet — *why*: it states the opposite of the new behaviour.

### `documentation/pdp.md` (MODIFY)
```markdown
# occurrences: 1 (verified: python3 -c "print(open('documentation/pdp.md').read().count('- Policies pre-loaded with `PolicyLoader` do not go through this check.'))")
# REPLACE the line `- Policies pre-loaded with `PolicyLoader` do not go through this check.` (verified: documentation/pdp.md:161) with:
- `PolicyLoader` (and `PolicyEvaluator.load_from_file` / `load_from_directory`, which use it) applies the same rule to YAML files.
  FILL IN: ALLOW with `conditions.context`, other `conditions` keys, `scopes` or an unsupported environment key is not loaded and an
  ERROR is logged; DENY is loaded without the restriction; `day_of_week` on an ALLOW is read as `dow` — bounded by spec `3 Module 2.
```
**Why**: operators who pre-load policies need to know the same rewrite (`users`/`groups` subjects) applies to them.

### FILL IN checklist
- [ ] `documentation/pdp.md` — the behaviour sentence; no setting or command is described that the code does not have

---

## Acceptance Criteria

- [ ] The bullet covers ALLOW, DENY and the entry points, and no longer says pre-loaded policies skip the check.
- [ ] Nothing is described that the code does not do.

---

## Validation Commands

- `pytest tests/test_yaml_storage_double_load.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug fixgroup-4e1f3b339a07 --feature-id FEAT-123`).
2. Read the spec; this task has no dependencies.
3. Verify the Codebase Contract; correct it first if something moved.
4. Implement from the blueprint, complete every `# FILL IN:` marker.
5. Run the Validation Commands, then commit only the file this task lists.
6. Close with `parrot sdd task close TASK-255 fixgroup-4e1f3b339a07 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-255
- Feature: fixgroup-4e1f3b339a07
- Implementation SHA: 8491299d134678d29f4fa22a5a7ea7fa4ad48dd7
- Closed at (UTC): 2026-12-17T00:38:47+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 2 (first stopped: TASK-254 not yet merged) · Duration: 85s · Tokens: n/a |
