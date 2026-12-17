# TASK-249: Verify publication, cancellation and tenant consistency

**Feature**: FEAT-122 — Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload
**Spec**: `sdd/specs/abac-policy-admin-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-245, TASK-246, TASK-247
**Assigned-to**: unassigned

## Context

A successful read of one source must never leak a partial snapshot to another tenant.

## Scope

**Ladder**: R2 · reuses `reload_policies` — `pdp.py:466`; `YAMLStorage.reload` — `yaml_storage.py:88` · est. ~165 LOC

Module 4 estimate covers the whole module. TASK-245 supplies reload_status and PolicyReloadError. TASK-246 supplies generation-aware tenant builds. TASK-247 supplies the POST view for stale response checks.

**NOT in scope**: Schema changes, new dependencies, extra routes or files outside the table.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_pdp_reload_atomic.py` | CREATE | Use a real aiohttp_client and evaluator so router, pack and middleware behavior remain observable. |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
import asyncio
from navigator_auth.abac.storages.pg import pgStorage
from navigator_auth.exceptions import ConfigError, PolicyReloadError
```

### Existing Signatures to Use

Existing symbols verified at `26f63e3`. Imports supplied by dependencies must be verified after those tasks land. Recheck anchors after dependencies land.

- `navigator_auth/abac/pdp.py` — `PDP`, `PDP.setup`, `PDP.reload_policies`, `PDP.add_policy`, `PDP._get_tenant_evaluator`, `PDP._build_tenant_evaluator`
- `navigator_auth/abac/storages/yaml_storage.py` — `YAMLStorage`
- `navigator_auth/abac/storages/pg.py` — `pgStorage.load_policies`
- `navigator_auth/abac/policies/evaluator.py` — `PolicyEvaluator.swap_index`, `PolicyIndex.finalize`
- `navigator_auth/exceptions.py` — `ConfigError`

#### Call signatures

- `PDP.setup(self, app: web.Application)`
- `async PDP.reload_policies(self) -> int`
- `PDP.add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]`
- `async PDP._get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator`
- `async PDP._build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator`
- `async pgStorage.load_policies(self, org_id: Optional[int]=None, client_id: Optional[int]=None)`
- `PolicyEvaluator.swap_index(self, new_index: PolicyIndex, new_json: str=None) -> None`
- `PolicyIndex.finalize(self) -> None`

### Does NOT Exist

New test file tests/test_pdp_reload_atomic.py does not exist yet. Keep helpers private to this suite.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_pdp_reload_atomic.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP",
    "sym:navigator_auth/abac/pdp.py#PDP.setup",
    "sym:navigator_auth/abac/pdp.py#PDP.reload_policies",
    "sym:navigator_auth/abac/pdp.py#PDP.add_policy",
    "sym:navigator_auth/abac/pdp.py#PDP._get_tenant_evaluator",
    "sym:navigator_auth/abac/pdp.py#PDP._build_tenant_evaluator",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage",
    "sym:navigator_auth/abac/storages/pg.py#pgStorage.load_policies",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.swap_index",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex.finalize",
    "sym:navigator_auth/exceptions.py#ConfigError"
  ]
}
```

## Implementation Notes

Follow §2 and the module skeleton in §3. Use the existing interfaces listed above and keep the test boundaries in §4.

## Implementation Blueprint

### Steps (in order)

1. Use a real aiohttp_client and evaluator so router, pack and middleware behavior remain observable.
2. Exercise AC5–9/11/12 with the checks below to catch regressions at the boundary.

### `tests/test_pdp_reload_atomic.py` (CREATE)



```python
'''Verify publication, cancellation and tenant consistency.'''
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
import asyncio
from navigator_auth.abac.storages.pg import pgStorage
from navigator_auth.exceptions import ConfigError, PolicyReloadError

pytestmark = pytest.mark.asyncio
PACK = Path(__file__).resolve().parents[1] / "navigator_auth/abac/default_policies/auth_crud_admin_access.yaml"

async def _app(tmp_path: Path, storage: MagicMock) -> tuple[web.Application, PDP]:
    '''Build an isolated app with the actual admin pack.'''
    (tmp_path / PACK.name).write_bytes(PACK.read_bytes())
    app = web.Application()
    # FILL IN: install test session middleware before setup (AC5–9/11/12).
    pdp = PDP(storage=storage, yaml_storage=YAMLStorage(tmp_path))
    pdp.setup(app)
    return app, pdp

async def test_db_failure_keeps_previous_index(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Db failure keeps previous index.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_broken_yaml_keeps_previous_index(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Broken yaml keeps previous index.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_yaml_directory_removed_after_load(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Yaml directory removed after load.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_strict_yaml_document(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Strict yaml document.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_startup_publishes_tolerant_snapshot(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Startup publishes tolerant snapshot.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_cold_tenant_after_failed_reload(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Cold tenant after failed reload.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_tenant_build_crosses_publication(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Tenant build crosses publication.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_index_build_failure_keeps_generation(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Index build failure keeps generation.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_pg_null_is_not_empty(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Pg null is not empty.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_reload_cancellation(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Reload cancellation.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_empty_table_is_success(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Empty table is success.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_success_after_failure_clears_error(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Success after failure clears error.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.

async def test_concurrent_reloads_serialize(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Concurrent reloads serialize.'''
    # FILL IN: AC5–9/11/12, exact assertions in the matching case below.
```

**Why** — Use a real aiohttp_client and evaluator so router, pack and middleware behavior remain observable.

### FILL IN checklist

- [ ] Complete `tests/test_pdp_reload_atomic.py` against AC5–9/11/12 and verify the behavior below.
- [ ] Resolve every marked decision and remove planning markers before committing.

## Acceptance Criteria

- [ ] `test_db_failure_keeps_previous_index` — DB + YAML loaded; storage raises → `PolicyReloadError`; the DB policy's decision is unchanged
- [ ] `test_broken_yaml_keeps_previous_index` — **real `YAMLStorage`**, a file then overwritten with invalid YAML; also an entry without `name`. A stub that raises would hide the defect
- [ ] `test_yaml_directory_removed_after_load` — failure; a directory that never existed → success
- [ ] `test_strict_yaml_document` — Replace a working pack with zero bytes, comments only, null, a non-mapping root, missing or misspelled `policies`, a non-list value or a scalar entry. Each causes 503 `stale`, names the file in diagnostics and preserves the YAML cache and decisions. An explicit `policies: []` then succeeds and removes the old entries
- [ ] `test_startup_publishes_tolerant_snapshot` — A broken file beside a good one leaves the good policy in both shared and cold tenant decisions. With a preloaded evaluator, assert startup skips storage and tenant builds use that index
- [ ] `test_cold_tenant_after_failed_reload` — Enable SQL filtering. Change DB rows and break YAML, then repeat with valid changed YAML and a DB failure. Warm and previously uncached tenants retain prior decisions without live reads. Check both tenant axes, global rows, duplicate names, negations and registrations
- [ ] `test_tenant_build_crosses_publication` — Pause a build with an event while the LRU is empty, publish changed policies by reload or registration, then release the old result or exception. Assert the caller and cache see only the new generation
- [ ] `test_index_build_failure_keeps_generation` — Fail adaptation, finalization or serialization after successful reads. Assert `PolicyReloadError` with source `policy index`, unchanged shared and tenant state, and a successful retry
- [ ] `test_pg_null_is_not_empty` — Exercise both pg query branches with `(None, None)`, unexpected errors and rows plus error. Expect `ConfigError`. Through reload assert 503 `stale`, prior count, decisions and generation
- [ ] `test_reload_cancellation` — Cancel while queued and during a blocked fetch that suppresses cancellation and returns `(None, None)`. Assert `CancelledError`, unchanged status and published state, no pending reader and successful subsequent reload
- [ ] `test_empty_table_is_success` — storage returns `[]`, and both `pgStorage` query branches return `([], None)` or `(None, "Data was not found")`: no error, YAML and registered policies kept
- [ ] `test_success_after_failure_clears_error` — `last_error` set, then `None`; `last_success_at` advances
- [ ] `test_concurrent_reloads_serialize` — `load_policies` blocks on an `asyncio.Event`; the second reload starts reading only after the first swapped

## Validation Commands

- `pytest tests/test_pdp_reload_atomic.py -q`

## Test Specification

Use real temporary YAML and connection doubles for both pgStorage branches. Snapshot decisions, index identity, compatibility list, generation, LRU and status. Use events with bounded waits and drain tasks in cleanup. A swap after DB failure must break the first case. Authorize the endpoint before injecting source failure.

## Agent Instructions

Use the feature worktree and read the approved spec. Check dependencies in `sdd/tasks/index/abac-policy-admin-hardening.json`, verify the contract and mark this task in progress. Commit only declared files. Record validation evidence and use `parrot sdd task finalize` with the implementation HEAD.

## Completion Note


- Task: TASK-249
- Feature: abac-policy-admin-hardening
- Implementation SHA: ab6316959133d5d5819bbeb56cd1a8a2c2965f90
- Closed at (UTC): 2026-12-17T01:02:30+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 358.6s · Tokens: n/a |
