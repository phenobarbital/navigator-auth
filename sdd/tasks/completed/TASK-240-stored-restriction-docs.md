# TASK-240: Document unenforceable restrictions and the upgrade check

**Feature**: FEAT-121 — Stored policies fail closed on restrictions the engine cannot enforce
**Spec**: `sdd/specs/fixgroup-a23317ac9485.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:6f0fa4c6b36c`

---

## Context

After FEAT-121 some stored ALLOW policies stop loading. Operators need to find and rewrite them before upgrading.
Implements spec §3 Module 3.

---

## Scope

**Ladder**: R6 · reuses `documentation/pdp.md` · est. 0 LOC

- Add one section to `documentation/pdp.md`.

**NOT in scope**: code, `CHANGELOG.md` (TASK-238).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `documentation/pdp.md` | MODIFY | new section "Restrictions on stored policies" |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
None (documentation only).

### Existing Signatures to Use
- `pgStorage.load_policies` (`navigator_auth/abac/storages/pg.py`) reads `auth.policies` with `enabled = TRUE`; its columns
  include `name, policy_type, effect, context, conditions, scopes, environment`.
- Environment keys the engine enforces: `hour`, `dow`, `is_business_hours`, `is_weekend`, `day_segment` (`adapter.py:310`),
  plus `is_manager` (`adapter.py:314`).

### Does NOT Exist
- ~~A setting to disable the check~~ — do not document one
- ~~A CLI command that lists affected policies~~ — the SQL query is the tool
- ~~DDL for `auth.policies` in this repository~~ — the platform provisions it

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "documentation/pdp.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Insert the section — *why*: it belongs after "Loading the admin policy packs", which explains how storage loads.

### `documentation/pdp.md` (MODIFY)
````markdown
# occurrences: 1 (verified: grep -cF '## Unauthenticated requests and system paths' documentation/pdp.md)
# BEFORE — insert above "## Unauthenticated requests and system paths" (verified: pdp.md:127), with two blank lines around it
## Restrictions on stored policies

The engine decides on resource, action, subject, tenant and a fixed set of environment keys: `hour`, `dow`,
`is_business_hours`, `is_weekend`, `day_segment` and `is_manager`. It does not evaluate `context`, `conditions` (other than
`is_manager` on a `resource` policy) or `scopes`.

FILL IN: a short table of what happens to a policy from the DB or YAML that carries one of them — ALLOW: not loaded, ERROR
log; DENY: loaded without the restriction, so it denies more than written, ERROR log; day_of_week on an ALLOW: read as dow.

### Before upgrading

List the candidates. The query only reads:

```sql
SELECT name, policy_type, effect, context, conditions, scopes, environment
FROM auth.policies
WHERE enabled = TRUE
  AND (COALESCE(context::jsonb, '{}') NOT IN ('{}', 'null')
       OR COALESCE(conditions::jsonb, '{}') NOT IN ('{}', 'null')
       OR COALESCE(scopes::jsonb, '[]') NOT IN ('[]', 'null')
       OR COALESCE(environment::jsonb, '{}') NOT IN ('{}', 'null'));
```

FILL IN: the query lists candidates, since a row with only supported environment keys is fine; the ERROR lines at startup are
authoritative. Show how to rewrite a context of {"username": "alice"} as a subject, and a department as a group. Say that
policies pre-loaded with PolicyLoader do not go through this check.
````
**Why**: the upgrade can remove access, so the check has to be possible before deploying.

### FILL IN checklist
- [ ] Behaviour table
- [ ] Notes after the query

---

## Acceptance Criteria

- [ ] The section covers ALLOW, DENY, the query, the rewrite and the `PolicyLoader` limit.
- [ ] No setting, command or behaviour is described that the code does not have.

---

## Validation Commands

- `pytest tests/test_yaml_storage_double_load.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug fixgroup-a23317ac9485 --feature-id FEAT-121`).
2. Read the spec, then check every `Depends-on` task is `"done"` in `sdd/tasks/index/fixgroup-a23317ac9485.json`.
3. Verify the Codebase Contract before writing code; correct it first if something moved.
4. Implement from the blueprint, complete every `# FILL IN:` marker, and change no signature or path it fixes.
5. Run the Validation Commands, then commit only the files this task lists.
6. Close with `parrot sdd task close TASK-<NNN> fixgroup-a23317ac9485 verified` and fill in the Completion Note.

---

## Completion Note

**Completed by**: sdd-worker (attempt 3, direct) — seats gemini (missing `parrot.clients.google` module) and codex-spark (model unsupported on ChatGPT account) both failed at dispatch.
**Date**: 2026-12-17
**Notes**: Added "Restrictions on stored policies" to `documentation/pdp.md` (behaviour table, listing query, rewrite guidance, `PolicyLoader` limit). Merge-tier validation green (207 passed, 2 skipped). Implementation commit 7b57524.

**Deviations from spec**: none
