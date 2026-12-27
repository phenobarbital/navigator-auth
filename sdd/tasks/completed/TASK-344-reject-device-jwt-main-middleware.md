# TASK-344: Refuse the device JWT of an API key in the main middleware

**Feature**: FEAT-138 — Disallow authentication using API keys
**Spec**: `sdd/specs/disallow-auth-using-apikeys.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Implements spec §3 Module 7. The JWT stored in `auth.api_keys.token` is a long-lived bearer credential; from now on any `auth.api_keys` row for its `(user_id, device_id)` makes it unusable, revoked or not.

---

## Scope

**Ladder**: R6 · reuses `AuthHandler._device_token_revoked` (`navigator_auth/auth.py:1822`) · est. 6 LOC

- Drop the `revoked` predicate for `auth.api_keys` only.
- Update the docstring and the existing test.

**NOT in scope**: the backend bearer branch (TASK-346); `{schema}.user_devices` keeps the revoked-only check.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | query predicate |
| `tests/test_jti_revocation_failures.py` | MODIFY | expectations |

---

## Codebase Contract (Anti-Hallucination)

Verified against efdf383. Re-check an anchor with `grep -c` before using it.

### Verified Imports
```python
from ..conf import AUTH_DB_SCHEMA  # already imported by navigator_auth/auth.py (used at line 1842)
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
async def _device_token_revoked(self, request: web.Request, payload: dict) -> bool:  # line 1822
# callers: line 1926 (excluded paths, best effort) and line 1955 (401 token_revoked)
# tests/test_jti_revocation_failures.py
def _device_fetchval(tables: set, revoked_in: Optional[str]) -> AsyncMock:  # line 191
async def test_device_token_revoked(tables, revoked_in, status, public) -> None:  # line 223
```

### Does NOT Exist
- ~~`_device_token_disabled`~~ — keep the existing method name and its two callers
- ~~a new error code here~~ — the middleware keeps `token_revoked`

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_jti_revocation_failures.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler._device_token_revoked"
  ]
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
1. Change the SQL.
2. Adapt the fake `fetchval` and the parameters — *why*: a live `auth.api_keys` row now answers 401 where the test expected 200.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'AND device_id::text = $2 AND revoked = TRUE LIMIT 1' navigator_auth/auth.py)
# REPLACE the `sql = (...)` assignment inside _device_token_revoked (auth.py:1845-1847)
                    # FEAT-138: the JWT of an API key is no longer a credential, whatever the row's state.
                    revoked = "" if table == "auth.api_keys" else " AND revoked = TRUE"
                    sql = f"SELECT 1 FROM {table} WHERE user_id = $1 AND device_id::text = $2{revoked} LIMIT 1"
# FILL IN: rewrite the docstring sentence "for a row of (user_id, device_id) with revoked true" to state both
# rules — bounded by AC 15
```
**Why**: `table` comes from a constant tuple, never from the request. When `AUTH_DB_SCHEMA` is `auth` the two table names still differ, so the rule applies only to `auth.api_keys`.

### `tests/test_jti_revocation_failures.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'async def test_device_token_revoked(' tests/test_jti_revocation_failures.py)
# Edit _device_fetchval (line 191): rename `revoked_in` to `row_in` (the table whose query finds a row) and assert
# that the SQL contains "revoked = TRUE" for _DEVICES and does not for "auth.api_keys".
# FILL IN: rename the test parameter, and add the spec test name as a second test:
#   test_device_token_of_api_key_row_rejected — a live auth.api_keys row answers 401 token_revoked
# — bounded by AC 15
```
**Why**: The existing seven parameter rows stay valid once `revoked_in` means "the table that returns a row".

### FILL IN checklist
- [ ] `auth.py` — rewrite the docstring sentence "for a row of (user_id, device_id) with revoked true" to state both
- [ ] `test_jti_revocation_failures.py` — rename the test parameter, and add the spec test name as a second test:

---

## Acceptance Criteria

- [ ] A device JWT with any `auth.api_keys` row answers 401 `token_revoked` (AC 15).
- [ ] `user_devices` keeps the revoked-only predicate; tokens with a `jti` still cost no query.
- [ ] The Validation Commands pass; `ruff check` reports nothing new on the changed Python files.
- [ ] No public symbol, file or dependency beyond the spec's Interface Skeletons and Edit Sites.

---

## Validation Commands

- `pytest tests/test_jti_revocation_failures.py -q`

---

## Test Specification

The scaffolds for `tests/test_jti_revocation_failures.py` are in the blueprint above; test names come from spec §4.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug disallow-auth-using-apikeys --feature-id FEAT-138`).
2. Read the spec; check that every `Depends-on` task is `"done"` in `sdd/tasks/index/disallow-auth-using-apikeys.json`.
3. Verify the Codebase Contract before writing code; correct it first if an anchor moved.
4. Set the task `"in-progress"` in the index and commit only that file.
5. Implement from the blueprint, run the Validation Commands, commit only the files listed above.
6. Close with `parrot sdd task close TASK-344 disallow-auth-using-apikeys verified`, fill in the Completion Note, commit the SDD state.

---

## Completion Note


- Task: TASK-344
- Feature: disallow-auth-using-apikeys
- Implementation SHA: 6fa80a975ad4f05e8e9d21c2fab6745b89211493
- Closed at (UTC): 2026-12-26T18:08:39+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: n/a · Tokens: n/a |
