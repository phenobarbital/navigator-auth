# TASK-476: Narrow the reload reader cancellation boundary

**Feature**: FEAT-158 — Tenant policy reload and decision diagnostics
**Spec**: `sdd/specs/abac-pdp-tech-debt-2.spec.md`
**Status**: done
**Priority**: low
**Estimated effort**: M
**Depends-on**: TASK-475
**Assigned-to**: unassigned
**Discovered-from**: `issue:91d7a01a8b57`

## Context

Reader cleanup currently suppresses every BaseException. The same review requested an explanation of the policy handler JSON error mapping.

## Scope


After cancelling the reader, suppress only asyncio.CancelledError and Exception while draining it. Re-raise caller cancellation and preserve other BaseException subclasses. Add a comment only to the client key parser.

**Out of scope** — Policy selection rules, new configuration, storage formats and changes to the decision API.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/pdp.py` | MODIFY | Limit the suppression tuple and keep the final raise. |
| `navigator_auth/abac/policyhandler.py` | MODIFY | Document why all json_data parse failures map to 400. |
| `tests/test_pdp_reload_atomic.py` | MODIFY | Cover both ordinary and exceptional cleanup outcomes. |

## Codebase Contract

### Verified Imports

- `import contextlib` at `navigator_auth/abac/pdp.py:7`
- `import asyncio` at `navigator_auth/abac/pdp.py:6`
- `import pytest` at `tests/test_pdp_reload_atomic.py:7`

### Existing Signatures to Use

- `PDP.reload_policies` at `navigator_auth/abac/pdp.py:580` — `async def reload_policies(self) -> int:`
- `PolicyHandler._client_keys` at `navigator_auth/abac/policyhandler.py:39` — `async def _client_keys(self) -> frozenset:`
- `test_reload_cancellation` at `tests/test_pdp_reload_atomic.py:377` — `async def test_reload_cancellation(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:`

### Does NOT Exist

No _cancel_reader helper exists. Keep the change local.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/pdp.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/policyhandler.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_pdp_reload_atomic.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP.reload_policies",
    "sym:navigator_auth/abac/policyhandler.py#PolicyHandler._client_keys",
    "sym:tests/test_pdp_reload_atomic.py#test_reload_cancellation"
  ]
}
```

## Implementation Blueprint

### Steps (in order)

1. Limit the suppression tuple and keep the final raise. Cleanup must preserve cancellation without hiding process-level exceptions.
2. Document why all json_data parse failures map to 400. The handler intentionally treats malformed and non-object input alike.
3. Cover both ordinary and exceptional cleanup outcomes. The existing stubborn reader returns normally.

### `navigator_auth/abac/pdp.py` (MODIFY)

```python
# occurrences: 1 (verified with grep -Fc at navigator_auth/abac/pdp.py:630)
# EDIT at `with contextlib.suppress(BaseException):`
with contextlib.suppress(asyncio.CancelledError, Exception):
    await reader
raise
# FILL IN: Limit the suppression tuple and keep the final raise. (AC2)
```

**Why** — Cleanup must preserve cancellation without hiding process-level exceptions.

### `navigator_auth/abac/policyhandler.py` (MODIFY)

```python
# occurrences: 1 (verified with grep -Fc at navigator_auth/abac/policyhandler.py:39)
# EDIT at `async def _client_keys(self) -> frozenset:`
# Every JSON parse failure maps to the same 400 as a non-object body.
# FILL IN: Document why all json_data parse failures map to 400. (AC2)
```

**Why** — The handler intentionally treats malformed and non-object input alike.

### `tests/test_pdp_reload_atomic.py` (MODIFY)

```python
# occurrences: 1 (verified with grep -Fc at tests/test_pdp_reload_atomic.py:377)
# EDIT at `async def test_reload_cancellation(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:`
class ReaderExit(BaseException):
    """Distinguish cleanup failure from ordinary source errors."""
# FILL IN: Cover both ordinary and exceptional cleanup outcomes. (AC2)
```

**Why** — The existing stubborn reader returns normally.

### FILL IN checklist

- [ ] `navigator_auth/abac/pdp.py` — Limit the suppression tuple and keep the final raise.
- [ ] `navigator_auth/abac/policyhandler.py` — Document why all json_data parse failures map to 400.
- [ ] `tests/test_pdp_reload_atomic.py` — Cover both ordinary and exceptional cleanup outcomes.

## Acceptance Criteria

- [ ] AC2 — Cancellation leaves the index and status unchanged, drains the reader and releases the lock. A distinct BaseException raised during cleanup propagates. The policy handler retains its HTTP 400 behavior.
- [ ] Add a controlled reader cleanup failure using a custom BaseException, verify ordinary failures preserve caller cancellation and check successful subsequent reload. Run policy CRUD guard tests.

## Validation Commands

- `pytest tests/test_pdp_reload_atomic.py -q`
- `pytest tests/test_policy_crud_guard.py -q`

## Test Specification

Add a controlled reader cleanup failure using a custom BaseException, verify ordinary failures preserve caller cancellation and check successful subsequent reload. Run policy CRUD guard tests.

## Dependencies

Shares navigator_auth/abac/pdp.py with TASK-475.

## Completion Note

- Task: TASK-476
- Feature: abac-pdp-tech-debt-2
- Implementation SHA: b7e183b5b8c1f737556a43ca84cfaac42fd7df0a
- Closed at (UTC): 2027-01-02T11:40:52+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 78.848s · Tokens: n/a |
