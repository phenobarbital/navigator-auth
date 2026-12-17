# TASK-245: Serialize reloads and publish only complete indexes

**Feature**: FEAT-122 — Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload
**Spec**: `sdd/specs/abac-policy-admin-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-242, TASK-243, TASK-244
**Assigned-to**: unassigned

## Context

Any failed source or index build must leave the last published decisions usable. Only the caller can publish.

## Scope

**Ladder**: R2 · reuses `reload_policies` — `pdp.py:466`; `YAMLStorage.reload` — `yaml_storage.py:88` · est. ~165 LOC

Module 4 estimate covers the whole module. TASK-242 supplies strict YAMLStorage.reload(). TASK-243 supplies pgStorage.load_policies result semantics. TASK-244 supplies the preceding PDP.setup edit in navigator_auth/abac/pdp.py.

**NOT in scope**: Schema changes, new dependencies, extra routes or files outside the table.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/exceptions.py` | MODIFY | Insert a typed failure before ConfigError so HTTP callers can distinguish stale state. |
| `navigator_auth/abac/pdp.py` | MODIFY | Stage reads, adaptation and serialization under one lock to prevent partial publication. |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

asyncio, dataclasses.dataclass, datetime.datetime and timezone, typing.Optional, navigator_auth.exceptions.AuthException and the sibling PolicyReloadError defined below, navigator_auth.abac.storages.yaml_storage.YAMLStorage, navigator_auth.abac.policies.adapter.PolicyAdapter and navigator_auth.abac.policies.evaluator.PolicyIndex.

### Existing Signatures to Use

Existing symbols verified at `26f63e3`. Imports supplied by dependencies must be verified after those tasks land. Recheck anchors after dependencies land.

- `navigator_auth/exceptions.py` — `AuthException`, `ConfigError`
- `navigator_auth/abac/pdp.py` — `PDP`, `PDP.reload_policies`, `PDP._periodic_reload`, `PDP._invalidate_tenant_evaluators`
- `navigator_auth/abac/policies/evaluator.py` — `PolicyIndex`, `PolicyIndex.finalize`, `PolicyEvaluator.swap_index`, `PolicyEvaluator._serialize_policies_from_index`
- `navigator_auth/abac/policies/adapter.py` — `PolicyAdapter.adapt_batch`
- `navigator_auth/abac/storages/yaml_storage.py` — `YAMLStorage.reload`
- `navigator_auth/abac/storages/pg.py` — `pgStorage.load_policies`

#### Call signatures

- `async PDP.reload_policies(self) -> int`
- `async PDP._periodic_reload(self)`
- `PDP._invalidate_tenant_evaluators(self) -> int`
- `PolicyIndex.finalize(self) -> None`
- `PolicyEvaluator.swap_index(self, new_index: PolicyIndex, new_json: str=None) -> None`
- `PolicyEvaluator._serialize_policies_from_index(self, index: PolicyIndex) -> str`
- `PolicyAdapter.adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]`
- `async YAMLStorage.reload(self) -> list[dict]`
- `async pgStorage.load_policies(self, org_id: Optional[int]=None, client_id: Optional[int]=None)`

### Does NOT Exist

PDP has no reload lock, status, publication flag or generation. PolicyReloadError is new.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/exceptions.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/pdp.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/exceptions.py#AuthException",
    "sym:navigator_auth/exceptions.py#ConfigError",
    "sym:navigator_auth/abac/pdp.py#PDP",
    "sym:navigator_auth/abac/pdp.py#PDP.reload_policies",
    "sym:navigator_auth/abac/pdp.py#PDP._periodic_reload",
    "sym:navigator_auth/abac/pdp.py#PDP._invalidate_tenant_evaluators",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex.finalize",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.swap_index",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._serialize_policies_from_index",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.adapt_batch",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.reload",
    "sym:navigator_auth/abac/storages/pg.py#pgStorage.load_policies"
  ]
}
```

## Implementation Notes

Follow §2 and the module skeleton in §3. Use the existing interfaces listed above and keep the test boundaries in §4.

## Implementation Blueprint

### Steps (in order)

1. Insert a typed failure before ConfigError so HTTP callers can distinguish stale state.
2. Stage reads, adaptation and serialization under one lock to prevent partial publication.
3. Exercise AC5–9/11/12 with the checks below to catch regressions at the boundary.

### `navigator_auth/exceptions.py` (MODIFY)

- `class ConfigError(AuthException):` (navigator_auth/exceptions.py:28, occurrences: 1 via grep -Fc)

```python
class PolicyReloadError(AuthException):
    '''A policy reload failed. The previous policies stay in force.'''
    def __init__(self, source: str, cause: BaseException, status: int = 503):
        self.source = source
        super().__init__(f"{source}: {cause}", status=status)
```

**Why** — Insert a typed failure before ConfigError so HTTP callers can distinguish stale state.

### `navigator_auth/abac/pdp.py` (MODIFY)

- `self._reload_task: Optional[asyncio.Task] = None` (navigator_auth/abac/pdp.py:108, occurrences: 1 via grep -Fc)
- `async def reload_policies(self) -> int:` (navigator_auth/abac/pdp.py:466, occurrences: 1 via grep -Fc)

```python
from dataclasses import dataclass
from datetime import datetime, timezone
from navigator_auth.exceptions import PolicyReloadError  # sibling change above

@dataclass(frozen=True)
class ReloadStatus:
    '''Latest reload attempt and last successful publication, in UTC.'''
    last_attempt_at: Optional[datetime] = None
    last_success_at: Optional[datetime] = None
    last_error: Optional[str] = None
    policies: int = 0

# In PDP.__init__ before constructor registrations
self._reload_lock = asyncio.Lock()
self._reload_status = ReloadStatus()
self._generation = 0
self._published = False

# In PDP
@property
def reload_status(self) -> ReloadStatus:
    '''Return the immutable reload record.'''
    return self._reload_status

async def reload_policies(self) -> int:
    '''Reload every source atomically or raise PolicyReloadError.'''
    async with self._reload_lock:
        attempt = datetime.now(timezone.utc)
        async def read_sources() -> list[dict]:
            '''Read both configured slots without touching the live evaluator.'''
            # FILL IN: use isinstance(storage, YAMLStorage) for either slot.
            # Await reload() for YAML, load_policies() otherwise. Ignore generic
            # None or [] and chain source errors with their label (AC5/6).
        reader = asyncio.create_task(read_sources())
        try:
            rows = await asyncio.shield(reader)
            # FILL IN: adapt_batch(rows), retain warnings and collision checks.
            # Append current _registered after last await. Add, finalize and
            # serialize a fresh PolicyIndex, stage count and success status.
        except asyncio.CancelledError:
            reader.cancel()
            # FILL IN: drain reader even on suppressed cancellation or cleanup
            # exception, discard outcome and keep status unchanged (AC11).
            raise
        except Exception as exc:
            self.logger.error("Policy reload failed: %s", exc)
            # FILL IN: retain prior success/count, record attempt and error.
            # Re-raise source error or chain PolicyReloadError("policy index", exc).
        # FILL IN: swap_index(new_index, new_json), assign _policies,
        # set _published, increment _generation, clear tenant LRU and set
        # success status without awaiting (AC5/7/8/12).
        self.logger.info("Hot-reloaded %d policies", count)
        return count
```

**Why** — Stage reads, adaptation and serialization under one lock to prevent partial publication.

### FILL IN checklist

- [ ] Complete `navigator_auth/exceptions.py` against AC5–9/11/12 and verify the behavior below.
- [ ] Complete `navigator_auth/abac/pdp.py` against AC5–9/11/12 and verify the behavior below.
- [ ] Resolve every marked decision and remove planning markers before committing.

## Acceptance Criteria

- [ ] Queued calls reread sources in order. Cancellation while queued or reading leaves no reader, publication or status change.
- [ ] Failures preserve evaluator, compatibility list, generation and LRU. Success advances UTC success time, clears error and counts all loaded policies.

## Validation Commands

- `pytest tests/test_pdp_registry_hardening.py tests/test_yaml_storage_double_load.py tests/test_tenant_sql_filtering.py -q`

## Test Specification

Inject read, adaptation, finalization and serialization failures. Retry after cancellation swallowed by the driver. Keep periodic retries and adapter skips intact. Use swap_index(new_index, new_json=None) with precomputed JSON.

## Agent Instructions

Use the feature worktree and read the approved spec. Check dependencies in `sdd/tasks/index/abac-policy-admin-hardening.json`, verify the contract and mark this task in progress. Commit only declared files. Record validation evidence and use `parrot sdd task finalize` with the implementation HEAD.

## Completion Note


- Task: TASK-245
- Feature: abac-policy-admin-hardening
- Implementation SHA: 2b40fe66ac85a3d6e3644d4a8e905516baa9b151
- Closed at (UTC): 2026-12-17T00:51:11+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 232.3s · Tokens: n/a |
