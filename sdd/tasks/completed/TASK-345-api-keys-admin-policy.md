# TASK-345: Default policy api_keys_admin_access

**Feature**: FEAT-138 — Disallow authentication using API keys
**Spec**: `sdd/specs/disallow-auth-using-apikeys.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Implements spec §3 Module 6. `OwnerOrSuperuserGuard` lets a superuser act on another user's row only through a named policy; TASK-348 names this one.

---

## Scope

**Ladder**: R6 · reuses the pack entry shape (`navigator_auth/abac/default_policies/auth_model_admin_access.yaml:28`) · est. 12 LOC

- Append the policy to the pack.
- Extend the pack contract test.

**NOT in scope**: the handler and its `require_policy` registration (TASK-348).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/default_policies/auth_model_admin_access.yaml` | MODIFY | policy entry |
| `tests/unit/handlers/test_auth_model_policy_pack.py` | MODIFY | expectations |

---

## Codebase Contract (Anti-Hallucination)

Verified against efdf383. Re-check an anchor with `grep -c` before using it.

### Verified Imports
```python
from navigator_auth.abac.storages.yaml_storage import YAMLStorage  # verified: tests/unit/handlers/test_auth_model_policy_pack.py
```

### Existing Signatures to Use
```python
# tests/unit/handlers/test_auth_model_policy_pack.py
EXPECTED_ACTIONS: dict[str, set[str]]
EXPECTED_RESOURCES: dict[str, list[str]]
def test_all_three_policies_parse(self, parsed):  # asserts len(parsed) == 3
```

### Does NOT Exist
- ~~`apikey:delete`~~ — DELETE revokes; the action is `apikey:revoke`
- ~~`apikey:update`~~ — a key is not editable

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/default_policies/auth_model_admin_access.yaml",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_auth_model_policy_pack.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

- Async only; `self.logger`; Google-style docstrings; type hints.
- Run each test file on its own with a timeout: the suite hangs in one process. `--timeout` is not available (no pytest-timeout).
- Tests that mint JWTs patch `idp.SECRET_KEY`: the local `env/.env` has a 6-byte secret.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths are fixed.

### Steps (in order)
1. Append the entry at the end of the file.
2. Update the test dictionaries and the count.

### `navigator_auth/abac/default_policies/auth_model_admin_access.yaml` (MODIFY)
```yaml
# occurrences: 1 (verified: grep -c 'name: partner_keys_admin_access' .../auth_model_admin_access.yaml)
# AFTER — append below the partner_keys_admin_access entry (line 28), the last one of the file

  - name: api_keys_admin_access
    effect: allow
    description: >-
      Users manage their own API keys; superusers may read, create and revoke
      the keys of any user. The key is returned once at creation.
    resources: ["uri:/api/v1/api_keys*"]
    actions: ["apikey:read", "apikey:create", "apikey:revoke"]
    subjects:
      groups: ["superuser"]
    priority: 90
    enforcing: true
```
**Why**: Do not copy the two comment lines.

### `tests/unit/handlers/test_auth_model_policy_pack.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '"partner_keys_admin_access": \["uri:/api/v1/partner/tokens\*"\],' <file>)
# EXPECTED_ACTIONS — add after the "partner_keys_admin_access" entry
    "api_keys_admin_access": {
        "apikey:read",
        "apikey:create",
        "apikey:revoke",
    },
# EXPECTED_RESOURCES — add after `"partner_keys_admin_access": [...]` (line 42)
    "api_keys_admin_access": ["uri:/api/v1/api_keys*"],
# test_all_three_policies_parse -> rename to test_every_policy_parses and assert
# len(parsed) == len(EXPECTED_ACTIONS)
```
**Why**: Comparing with the dictionary keeps the count from going stale.

### FILL IN checklist
- [ ] none: every block is complete

---

## Acceptance Criteria

- [ ] The pack parses and declares `api_keys_admin_access` with the three actions (AC 11).
- [ ] The Validation Commands pass; `ruff check` reports nothing new on the changed Python files.
- [ ] No public symbol, file or dependency beyond the spec's Interface Skeletons and Edit Sites.

---

## Validation Commands

- `pytest tests/unit/handlers/test_auth_model_policy_pack.py -q`

---

## Test Specification

The scaffolds for `tests/unit/handlers/test_auth_model_policy_pack.py` are in the blueprint above; test names come from spec §4.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug disallow-auth-using-apikeys --feature-id FEAT-138`).
2. Read the spec; check that every `Depends-on` task is `"done"` in `sdd/tasks/index/disallow-auth-using-apikeys.json`.
3. Verify the Codebase Contract before writing code; correct it first if an anchor moved.
4. Set the task `"in-progress"` in the index and commit only that file.
5. Implement from the blueprint, run the Validation Commands, commit only the files listed above.
6. Close with `parrot sdd task close TASK-345 disallow-auth-using-apikeys verified`, fill in the Completion Note, commit the SDD state.

---

## Completion Note


- Task: TASK-345
- Feature: disallow-auth-using-apikeys
- Implementation SHA: f380c453d80f14c13478593ea6f7697d3f70ab65
- Closed at (UTC): 2026-12-26T18:08:51+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 224s · Tokens: n/a |
