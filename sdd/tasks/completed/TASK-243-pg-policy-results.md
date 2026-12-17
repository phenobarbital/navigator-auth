# TASK-243: Distinguish empty PostgreSQL reads from failures

**Feature**: FEAT-122 — Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload
**Spec**: `sdd/specs/abac-policy-admin-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (1–2h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

A cancelled driver call may return two nulls. Treating that pair as empty could clear the active policies.

## Scope

**Ladder**: R2 · reuses `reload_policies` — `pdp.py:466`; `YAMLStorage.reload` — `yaml_storage.py:88` · est. ~165 LOC

Module 4 estimate covers the whole module. This change is independent.

**NOT in scope**: Schema changes, new dependencies, extra routes or files outside the table.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/storages/pg.py` | MODIFY | Classify both query branches at their common exit to keep tenant and global behavior aligned. |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

navigator_auth.exceptions.ConfigError and typing.Optional.

### Existing Signatures to Use

Existing symbols verified at `26f63e3`. Imports supplied by dependencies must be verified after those tasks land. Recheck anchors after dependencies land.

- `navigator_auth/abac/storages/pg.py` — `pgStorage`, `pgStorage.load_policies`
- `navigator_auth/exceptions.py` — `ConfigError`

#### Call signatures

- `async pgStorage.load_policies(self, org_id: Optional[int]=None, client_id: Optional[int]=None)`

### Does NOT Exist

No driver result classifier exists. Generic storage still permits None.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/storages/pg.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/storages/pg.py#pgStorage",
    "sym:navigator_auth/abac/storages/pg.py#pgStorage.load_policies",
    "sym:navigator_auth/exceptions.py#ConfigError"
  ]
}
```

## Implementation Notes

Follow §2 and the module skeleton in §3. Use the existing interfaces listed above and keep the test boundaries in §4.

## Implementation Blueprint

### Steps (in order)

1. Classify both query branches at their common exit to keep tenant and global behavior aligned.
2. Exercise AC5/6 with the checks below to catch regressions at the boundary.

### `navigator_auth/abac/storages/pg.py` (MODIFY)

- `if error:` (navigator_auth/abac/storages/pg.py:55, occurrences: 1 via grep -Fc)

```python
# Replace the error check through return result in
# async def load_policies(self, org_id: Optional[int] = None,
#                         client_id: Optional[int] = None)
if error == "Data was not found" and (result is None or len(result) == 0):
    return []
# FILL IN: reject any remaining error or absent rows with ConfigError
# including contradictory rows plus error (AC5). Preserve successful rows.
return result
```

**Why** — Classify both query branches at their common exit to keep tenant and global behavior aligned.

### FILL IN checklist

- [ ] Complete `navigator_auth/abac/storages/pg.py` against AC5/6 and verify the behavior below.
- [ ] Resolve every marked decision and remove planning markers before committing.

## Acceptance Criteria

- [ ] Accept successful row collections including empty ones. Normalize only the exact sentinel with absent or empty rows.
- [ ] Reject unexplained nulls, other errors and contradictory results without changing SQL.

## Validation Commands

- `pytest tests/test_tenant_sql_filtering.py -q`

## Test Specification

Exercise connection().query with and without both tenant arguments. Check (None, None), populated rows plus error, the exact empty sentinel and ([], None).

## Agent Instructions

Use the feature worktree and read the approved spec. Check dependencies in `sdd/tasks/index/abac-policy-admin-hardening.json`, verify the contract and mark this task in progress. Commit only declared files. Record validation evidence and use `parrot sdd task finalize` with the implementation HEAD.

## Completion Note


- Task: TASK-243
- Feature: abac-policy-admin-hardening
- Implementation SHA: d355e3688b252e707086278b029b57ef05f010a5
- Closed at (UTC): 2026-12-17T00:46:11+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 124.5s · Tokens: n/a |
