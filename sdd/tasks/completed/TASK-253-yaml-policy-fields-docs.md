# TASK-253: Document the fields YAML policies accept

**Feature**: FEAT-124 — YAMLStorage keeps every field that narrows a policy
**Spec**: `sdd/specs/fixgroup-d9f95fc7e120.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:d26745501bcd`

---

## Context

TASK-252 makes YAML policies honour subject, object and tenant fields and skip an ALLOW whose subjects cannot be read.
Operators need to know both. Implements spec §3 Module 2.

---

## Scope

**Ladder**: R6 · reuses `documentation/pdp.md` "Restrictions on stored policies" · est. 0 LOC

- Add one subsection to `documentation/pdp.md`.

**NOT in scope**: code, `CHANGELOG.md` (TASK-252).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `documentation/pdp.md` | MODIFY | subsection "Fields a YAML policy accepts" |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
None (documentation only).

### Existing Signatures to Use
- Subject fields: `groups`, `users`, `roles`, `exclude_groups`, `exclude_users` (`navigator_auth/abac/policies/resources.py:128`).
- An unrestricted tenant is `org_id: 1`, `client_id: 1` (`PolicyAdapter._tenant`).

### Does NOT Exist
- ~~Validation of unknown top-level keys~~ — say they are ignored; do not promise an error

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
1. Insert the subsection — *why*: it belongs with the rules on restrictions that cannot be enforced.

### `documentation/pdp.md` (MODIFY)
````markdown
# occurrences: 1 (verified: grep -cF '### Before upgrading' documentation/pdp.md)
# BEFORE — insert above "### Before upgrading" (verified: pdp.md:143)
### Fields a YAML policy accepts

```yaml
policies:
  - name: reports_team
    policy_type: policy        # resource (default), policy, file or object
    effect: allow
    resources: ["uri:/reports/*"]
    actions: ["uri:read"]
    subjects:
      groups: [reports]
      roles: [analyst]
      exclude_users: [bob]
    org_id: 5                  # optional; without it the policy applies to every tenant
    client_id: 3
```

FILL IN: the five subject fields and how they combine (exclusions win, then any matching group, user or role); object policies use
objects and type; the flat form written by YAMLStorage.save_policy (resource, groups, subject, context, environment) is read too.
Then the fail-closed rule: an unknown subject field, or a blank one when nobody else is included, skips an ALLOW with an ERROR log
and leaves a DENY active. Say that no subjects at all still means everyone, and that unknown top-level keys are ignored.
````
**Why**: "no subjects means everyone" is the fact that made the dropped fields dangerous.

### FILL IN checklist
- [ ] Text after the example

---

## Acceptance Criteria

- [ ] The subsection covers subjects, objects, tenant, the flat form and the fail-closed rule.
- [ ] Nothing is described that the code does not do.

---

## Validation Commands

- `pytest tests/test_yaml_storage_double_load.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug fixgroup-d9f95fc7e120 --feature-id FEAT-124`).
2. Read the spec, then check every `Depends-on` task is `"done"` in `sdd/tasks/index/fixgroup-d9f95fc7e120.json`.
3. Verify the Codebase Contract before writing code; correct it first if something moved.
4. Implement from the blueprint, complete every `# FILL IN:` marker, and change no signature or path it fixes.
5. Run the Validation Commands, then commit only the files this task lists.
6. Close with `parrot sdd task close TASK-<NNN> fixgroup-d9f95fc7e120 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-253
- Feature: fixgroup-d9f95fc7e120
- Implementation SHA: 84c05cf94afd213d488e6257b82df0bbfe3a2e63
- Closed at (UTC): 2026-12-17T00:37:39+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 68s · Tokens: n/a |
