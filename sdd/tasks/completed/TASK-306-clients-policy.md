# TASK-306: clients_admin_access policy

**Feature**: FEAT-133 — Shared tenant clients handler and method-aware exclusions
**Spec**: `sdd/specs/tenant-clients-manager.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4. The guard fails closed when its named policy is not loaded, so the policy ships in a pack that applications already load.

---

## Scope

**Ladder**: R6 · reuses the `groups_admin_access` pattern (`navigator_auth/abac/default_policies/auth_crud_admin_access.yaml:18`) · est. 15 LOC

- Add `clients_admin_access` to the pack.
- Update the pack test: expected actions, groups, resources and count.

**NOT in scope**: `uri:*` grants for the route; a new pack file; a delete action.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml` | MODIFY | New policy |
| `tests/unit/handlers/test_auth_crud_policy_pack.py` | MODIFY | Expect ten policies |

---

## Codebase Contract (Anti-Hallucination)

Verified against `e797f01`.

### Verified Imports
None added.

### Existing Signatures to Use
```python
# tests/unit/handlers/test_auth_crud_policy_pack.py
EXPECTED_ACTIONS, EXPECTED_GROUPS, EXPECTED_RESOURCES   # dicts keyed by policy name
assert len(parsed) == 9                                 # line 69
```

### Does NOT Exist
- ~~`client:delete`~~ — deletion is closed; do not add it.
- ~~`clients_admin_access`~~ — created here.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/default_policies/auth_crud_admin_access.yaml",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_auth_crud_policy_pack.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

Keep the two-space list indentation of the file. The pack test also checks that every policy is `allow`, priority 90 and enforcing.

---

## Implementation Blueprint

### Steps (in order)
1. Add the policy — *why*: the test reads the real file.
2. Update the three dictionaries and the count.

### `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml` (MODIFY)
```yaml
# occurrences: 1 (verified: grep -c '  - name: users_grant_role' <file>)
# BEFORE — insert above `  - name: users_grant_role` (verified: auth_crud_admin_access.yaml:66); do not copy these comment lines
  - name: clients_admin_access
    effect: allow
    description: >-
      Superusers may read, create and update tenant clients. Deletion is closed
      in code, and client_secret is never written or returned.
    resources: ["uri:/api/v1/clients*"]
    actions: ["client:read", "client:create", "client:update"]
    subjects:
      groups: ["superuser"]
    priority: 90
    enforcing: true

```
**Why**: same shape as its neighbours. The actions must equal `ClientManager.superuser_actions`.

### `tests/unit/handlers/test_auth_crud_policy_pack.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '        assert len(parsed) == 9' <file>) — line 69: change 9 to 10
        assert len(parsed) == 10
# In EXPECTED_ACTIONS, below the "permissions_admin_access" entry
    "clients_admin_access": {"client:read", "client:create", "client:update"},
# In EXPECTED_GROUPS, below the "permissions_admin_access" entry
    "clients_admin_access": ["superuser"],
# In EXPECTED_RESOURCES, below the "permissions_admin_access" entry
    "clients_admin_access": ["uri:/api/v1/clients*"],
```
**Why**: the pack test is the contract between the file and the handlers.

### FILL IN checklist
- None: the edits are complete.

---

## Acceptance Criteria

- [ ] `clients_admin_access` is in the pack with exactly the three actions (AC13).
- [ ] The other nine policies are unchanged.
- [ ] The Validation Commands pass.

---

## Validation Commands

- `pytest tests/unit/handlers/test_auth_crud_policy_pack.py -q`

---

## Test Specification

The existing tests cover the new entry through the updated dictionaries.

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug tenant-clients-manager --feature-id FEAT-133`), never on `dev`.
2. Read the spec, and check that every `Depends-on` task is `"done"` in `sdd/tasks/index/tenant-clients-manager.json`.
3. Verify the Codebase Contract before writing code. If something moved, update the contract first.
4. Implement from the blueprint and complete every `FILL IN`. Never change a signature or a path it fixes.
5. Run the Validation Commands with `.venv` active. Do not run the whole suite: it hangs.
6. Commit only the files this task lists, then close with `parrot sdd task close TASK-306 tenant-clients-manager verified`.
7. Fill in the Completion Note and commit the staged SDD state.

---

## Completion Note


- Task: TASK-306
- Feature: tenant-clients-manager
- Implementation SHA: 113388daa4030dc9146c83f1db5623407291d76b
- Closed at (UTC): 2026-12-24T05:02:03+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: glm · Backend: nova · Model: zai.glm-4.7-flash · Attempts: 1 · Duration: 35.4s · Tokens: 216420 in / 3189 out |
