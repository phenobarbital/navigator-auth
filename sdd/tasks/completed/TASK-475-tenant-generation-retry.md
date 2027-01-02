# TASK-475: Bound tenant rebuilds across policy publication

**Feature**: FEAT-158 — Tenant policy reload and decision diagnostics
**Spec**: `sdd/specs/abac-pdp-tech-debt-2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:904ea9f9b022`
**Discovered-from**: `issue:c090f4e5baf3`

## Context

Cold builds already filter the published index and a single publication race is tested. Repeated generation changes can still starve the caller.

## Scope


Allow at most three builds per lookup. On exhaustion use the current shared evaluator without caching a stale result. Preserve the global path, published filtering, strict fallback detection and credential errors. Explain the retry rule alongside the existing LRU documentation.

**Out of scope** — Policy selection rules, new configuration, storage formats and changes to the decision API.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/pdp.py` | MODIFY | Bound the generation loop, document committed snapshots and include org_id and client_id in warnings. |
| `tests/test_pdp_reload_atomic.py` | MODIFY | Extend the publication race coverage with stale failure and exhaustion cases. |

## Codebase Contract

### Verified Imports

- `from .policies.evaluator import PolicyEvaluator, PolicyIndex` at `navigator_auth/abac/pdp.py:26`
- `import asyncio` at `tests/test_pdp_reload_atomic.py:3`
- `import pytest` at `tests/test_pdp_reload_atomic.py:7`

### Existing Signatures to Use

- `PDP._get_tenant_evaluator` at `navigator_auth/abac/pdp.py:406` — `async def _get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:`
- `PDP._build_tenant_evaluator` at `navigator_auth/abac/pdp.py:447` — `async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:`
- `PDP.evaluate_resource` at `navigator_auth/abac/pdp.py:915` — `async def evaluate_resource( self, request: web.Request, ctx: EvalContext, resource_type: Union[ResourceType, str], resource_name: str, action: str, *, user: Any = _CTX_USER, owner_reports_to: Optional[str] = None, require_tenant_evaluator: bool = False, ) -> Tuple[PolicyResponse, PolicyEvaluator]:`
- `test_tenant_build_crosses_publication` at `tests/test_pdp_reload_atomic.py:262` — `async def test_tenant_build_crosses_publication( aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch ) -> None:`
- `test_cold_tenant_after_failed_reload` at `tests/test_pdp_reload_atomic.py:223` — `async def test_cold_tenant_after_failed_reload(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:`

### Does NOT Exist

No _MAX_TENANT_RETRIES setting exists. Keep the bound private.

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
      "path": "tests/test_pdp_reload_atomic.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP._get_tenant_evaluator",
    "sym:navigator_auth/abac/pdp.py#PDP._build_tenant_evaluator",
    "sym:navigator_auth/abac/pdp.py#PDP.evaluate_resource",
    "sym:tests/test_pdp_reload_atomic.py#test_tenant_build_crosses_publication",
    "sym:tests/test_pdp_reload_atomic.py#test_cold_tenant_after_failed_reload"
  ]
}
```

## Implementation Blueprint

### Steps (in order)

1. Bound the generation loop, document committed snapshots and include org_id and client_id in warnings. The caller distinguishes shared fallback by identity.
2. Extend the publication race coverage with stale failure and exhaustion cases. A single successful retry misses starvation.

### `navigator_auth/abac/pdp.py` (MODIFY)

```python
# occurrences: 1 (verified with grep -Fc at navigator_auth/abac/pdp.py:435)
# EDIT at `self.logger.warning("Tenant build failed: %s", exc)`
# Replace the unbounded loop header with
for attempt in range(3):
    # Keep cache hits, generation comparisons and successful publication inside.
    # Include the tenant pair on the existing failure path.
    # On a crossed generation continue to the next attempt.
# After exhaustion, outside the loop
self.logger.warning("Tenant build superseded for (%s, %s)", org_id, client_id)
return self._evaluator
# FILL IN: Bound the generation loop, document committed snapshots and include org_id and client_id in warnings. (AC1)
```

**Why** — The caller distinguishes shared fallback by identity.

### `tests/test_pdp_reload_atomic.py` (MODIFY)

```python
# occurrences: 1 (verified with grep -Fc at tests/test_pdp_reload_atomic.py:262)
# EDIT at `async def test_tenant_build_crosses_publication(`
# In a separate forced-churn case after priming pdp and clearing the LRU
evaluator = await asyncio.wait_for(pdp._get_tenant_evaluator(7, 9), timeout=1)
assert evaluator is pdp.evaluator
assert (7, 9) not in pdp._tenant_evaluators
# FILL IN: Extend the publication race coverage with stale failure and exhaustion cases. (AC1)
```

**Why** — A single successful retry misses starvation.

### FILL IN checklist

- [ ] `navigator_auth/abac/pdp.py` — Bound the generation loop, document committed snapshots and include org_id and client_id in warnings.
- [ ] `tests/test_pdp_reload_atomic.py` — Extend the publication race coverage with stale failure and exhaustion cases.

## Acceptance Criteria

- [ ] AC1 — Failed reloads preserve cold and warm decisions. Neither stale successful nor failed builds poison the cache. Retry exhaustion and ordinary failures warn with both tenant IDs. Strict non-global callers still deny shared fallback.
- [ ] Use event barriers or controlled mock builds for successive generation changes, a crossed exception and exhaustion. Check call counts, cache contents, warning arguments and strict denial. Run both existing cold and crossed-publication regressions.

## Validation Commands

- `pytest tests/test_pdp_reload_atomic.py -q`
- `pytest tests/test_pdp_evaluate_resource.py -q`

## Test Specification

Use event barriers or controlled mock builds for successive generation changes, a crossed exception and exhaustion. Check call counts, cache contents, warning arguments and strict denial. Run both existing cold and crossed-publication regressions.

## Dependencies

Independent edits for Bound tenant rebuilds across policy publication in navigator_auth/abac/pdp.py.

## Completion Note

- Task: TASK-475
- Feature: abac-pdp-tech-debt-2
- Implementation SHA: 724ee4a906b90b847f122f6670efd053b7625874
- Closed at (UTC): 2027-01-02T11:38:35+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 132.893s · Tokens: n/a |
