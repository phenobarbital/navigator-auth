# TASK-250: Verify reload HTTP outcomes and recovery

**Feature**: FEAT-122 — Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload
**Spec**: `sdd/specs/abac-policy-admin-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-247
**Assigned-to**: unassigned

## Context

A real router must bind authorized requests, reject other methods and continue authorizing from the prior index after failure.

## Scope

**Ladder**: R2 · reuses `require_action` — verified: `abac/mixin.py:300`; `ABACMixin.abac_policy` — `abac/mixin.py:231` · est. ~30 LOC

Module 3 estimate covers the whole module. TASK-247 supplies PolicyReloadView and POST registration.

**NOT in scope**: Schema changes, new dependencies, extra routes or files outside the table.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_pdp_reload_endpoint.py` | CREATE | Use a real aiohttp_client and evaluator so router, pack and middleware behavior remain observable. |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
```

### Existing Signatures to Use

Existing symbols verified at `26f63e3`. Imports supplied by dependencies must be verified after those tasks land. Recheck anchors after dependencies land.

- `navigator_auth/abac/pdp.py` — `PDP`, `PDP.setup`, `PDP.reload_policies`
- `navigator_auth/abac/storages/yaml_storage.py` — `YAMLStorage`
- `navigator_auth/abac/mixin.py` — `require_action`

#### Call signatures

- `PDP.setup(self, app: web.Application)`
- `async PDP.reload_policies(self) -> int`
- `require_action(action: str) -> Callable`

### Does NOT Exist

New test file tests/test_pdp_reload_endpoint.py does not exist yet. Keep helpers private to this suite.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_pdp_reload_endpoint.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP",
    "sym:navigator_auth/abac/pdp.py#PDP.setup",
    "sym:navigator_auth/abac/pdp.py#PDP.reload_policies",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage",
    "sym:navigator_auth/abac/mixin.py#require_action"
  ]
}
```

## Implementation Notes

Follow §2 and the module skeleton in §3. Use the existing interfaces listed above and keep the test boundaries in §4.

## Implementation Blueprint

### Steps (in order)

1. Use a real aiohttp_client and evaluator so router, pack and middleware behavior remain observable.
2. Exercise AC4/5 with the checks below to catch regressions at the boundary.

### `tests/test_pdp_reload_endpoint.py` (CREATE)



```python
'''Verify reload HTTP outcomes and recovery.'''
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.storages.yaml_storage import YAMLStorage

pytestmark = pytest.mark.asyncio
PACK = Path(__file__).resolve().parents[1] / "navigator_auth/abac/default_policies/auth_crud_admin_access.yaml"

async def _app(tmp_path: Path, storage: MagicMock) -> tuple[web.Application, PDP]:
    '''Build an isolated app with the actual admin pack.'''
    (tmp_path / PACK.name).write_bytes(PACK.read_bytes())
    app = web.Application()
    # FILL IN: install test session middleware before setup (AC4/5).
    pdp = PDP(storage=storage, yaml_storage=YAMLStorage(tmp_path))
    pdp.setup(app)
    return app, pdp

async def test_reload_by_group(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Reload by group.'''
    # FILL IN: AC4/5, exact assertions in the matching case below.

async def test_reload_other_methods_405(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Reload other methods 405.'''
    # FILL IN: AC4/5, exact assertions in the matching case below.

async def test_reload_failure_503_stale(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Reload failure 503 stale.'''
    # FILL IN: AC4/5, exact assertions in the matching case below.
```

**Why** — Use a real aiohttp_client and evaluator so router, pack and middleware behavior remain observable.

### FILL IN checklist

- [ ] Complete `tests/test_pdp_reload_endpoint.py` against AC4/5 and verify the behavior below.
- [ ] Resolve every marked decision and remove planning markers before committing.

## Acceptance Criteria

- [ ] `test_reload_by_group` — `superuser` and `security_admin` → 200 `{"status":"ok","reloaded":n}`; `staff` → 403; anonymous → 401; `reload_policies` not called for the last two
- [ ] `test_reload_other_methods_405` — GET and HEAD → 405
- [ ] `test_reload_failure_503_stale` — a source fails → 503 `stale`; the next reload is still authorized

## Validation Commands

- `pytest tests/test_pdp_reload_endpoint.py -q`

## Test Specification

Use a wrapping AsyncMock on PDP.reload_policies to count calls without replacing the implementation. Check the exact count, error and nullable ISO last_success_at. Repair the source and verify the next POST succeeds.

## Agent Instructions

Use the feature worktree and read the approved spec. Check dependencies in `sdd/tasks/index/abac-policy-admin-hardening.json`, verify the contract and mark this task in progress. Commit only declared files. Record validation evidence and use `parrot sdd task finalize` with the implementation HEAD.

## Completion Note


- Task: TASK-250
- Feature: abac-policy-admin-hardening
- Implementation SHA: ab6316959133d5d5819bbeb56cd1a8a2c2965f90
- Closed at (UTC): 2026-12-17T01:02:31+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: n/a · Tokens: n/a |
