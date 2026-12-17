# TASK-246: Build tenant evaluators from the published generation

**Feature**: FEAT-122 — Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload
**Spec**: `sdd/specs/abac-policy-admin-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-245
**Assigned-to**: unassigned

## Context

Reading live storage on cache misses can expose a rejected reload to cold tenants.

## Scope

**Ladder**: R2 · reuses `reload_policies` — `pdp.py:466`; `YAMLStorage.reload` — `yaml_storage.py:88` · est. ~165 LOC

Module 4 estimate covers the whole module. TASK-245 supplies PDP._published, _generation and the reload publication in navigator_auth/abac/pdp.py.

**NOT in scope**: Schema changes, new dependencies, extra routes or files outside the table.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/pdp.py` | MODIFY | Capture the index and retry stale builds so cold and warm tenants agree. |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

navigator_auth.abac.policies.evaluator.PolicyEvaluator and aiohttp.web.

### Existing Signatures to Use

Existing symbols verified at `26f63e3`. Imports supplied by dependencies must be verified after those tasks land. Recheck anchors after dependencies land.

- `navigator_auth/abac/pdp.py` — `PDP.on_startup`, `PDP.add_policy`, `PDP._get_tenant_evaluator`, `PDP._build_tenant_evaluator`, `PDP._invalidate_tenant_evaluators`
- `navigator_auth/abac/policies/evaluator.py` — `PolicyIndex.all`, `PolicyEvaluator.load_policies`

#### Call signatures

- `async PDP.on_startup(self, app: web.Application)`
- `PDP.add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]`
- `async PDP._get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator`
- `async PDP._build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator`
- `PDP._invalidate_tenant_evaluators(self) -> int`
- `PolicyIndex.all(self) -> List[ResourcePolicy]`
- `PolicyEvaluator.load_policies(self, policies: List[ResourcePolicy]) -> None`

### Does NOT Exist

There is no separate tenant snapshot store. The shared index already contains registrations.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/pdp.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP.on_startup",
    "sym:navigator_auth/abac/pdp.py#PDP.add_policy",
    "sym:navigator_auth/abac/pdp.py#PDP._get_tenant_evaluator",
    "sym:navigator_auth/abac/pdp.py#PDP._build_tenant_evaluator",
    "sym:navigator_auth/abac/pdp.py#PDP._invalidate_tenant_evaluators",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex.all",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.load_policies"
  ]
}
```

## Implementation Notes

Follow §2 and the module skeleton in §3. Use the existing interfaces listed above and keep the test boundaries in §4.

## Implementation Blueprint

### Steps (in order)

1. Capture the index and retry stale builds so cold and warm tenants agree.
2. Exercise AC9/12 with the checks below to catch regressions at the boundary.

### `navigator_auth/abac/pdp.py` (MODIFY)

- `self._registered.extend(adapted)` (navigator_auth/abac/pdp.py:179, occurrences: 1 via grep -Fc)
- `tenant_ev = await self._build_tenant_evaluator(org_id, client_id)` (navigator_auth/abac/pdp.py:333, occurrences: 1 via grep -Fc)
- `async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:` (navigator_auth/abac/pdp.py:350, occurrences: 1 via grep -Fc)
- `await self._load_policies()` (navigator_auth/abac/pdp.py:446, occurrences: 1 via grep -Fc)

```python
# After await self._load_policies() even for preloaded or empty startup
self._published = True
self._generation += 1
self._invalidate_tenant_evaluators()
# In successful add_policy replace conditional invalidation with the last
# two lines only. Registration alone must leave _published unchanged.

async def _get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:
    '''Retry builds crossing a publication before returning or caching.'''
    # Keep global shortcut.
    while True:
        # FILL IN: run existing LRU lookup on every iteration (AC12).
        generation = self._generation
        try:
            tenant_ev = await self._build_tenant_evaluator(org_id, client_id)
        except Exception as exc:
            if generation != self._generation:
                continue
            self.logger.warning("Tenant build failed: %s", exc)
            return self._evaluator
        if generation != self._generation:
            continue
        # FILL IN: preserve 128-entry eviction, insert and return (AC9).

async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:
    '''Filter the published index or use lazy storage before publication.'''
    if self._published:
        index = self._evaluator._index
        ev = PolicyEvaluator()
        ev.load_policies([policy for policy in index.all()
                          if policy.org_id in (1, org_id)
                          and policy.client_id in (1, client_id)])
        return ev
    # Retain the existing lazy build below.
```

**Why** — Capture the index and retry stale builds so cold and warm tenants agree.

### FILL IN checklist

- [ ] Complete `navigator_auth/abac/pdp.py` against AC9/12 and verify the behavior below.
- [ ] Resolve every marked decision and remove planning markers before committing.

## Acceptance Criteria

- [ ] Keep (1, 1) shared. Preserve duplicates, order, negations and registrations exactly once. Avoid live reads after publication.
- [ ] Invalidate on startup and successful registration even for an empty LRU. Retry both stale results and errors.

## Validation Commands

- `pytest tests/test_tenant_sql_filtering.py tests/test_pdp_registry_hardening.py -q`

## Test Specification

Pause a cold build across registration and reload. Check both axes and preloaded startup. Retain the current-generation fallback and existing tenant suite unchanged.

## Agent Instructions

Use the feature worktree and read the approved spec. Check dependencies in `sdd/tasks/index/abac-policy-admin-hardening.json`, verify the contract and mark this task in progress. Commit only declared files. Record validation evidence and use `parrot sdd task finalize` with the implementation HEAD.

## Completion Note


- Task: TASK-246
- Feature: abac-policy-admin-hardening
- Implementation SHA: 7d28c7083ecc5b16e4e052313bd1e4adbe006eb8
- Closed at (UTC): 2026-12-17T00:54:12+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 144.6s · Tokens: n/a |
