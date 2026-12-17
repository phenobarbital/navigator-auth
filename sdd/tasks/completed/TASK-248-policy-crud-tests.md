# TASK-248: Verify policy CRUD authorization and subtree matching

**Feature**: FEAT-122 — Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload
**Spec**: `sdd/specs/abac-policy-admin-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-244
**Assigned-to**: unassigned

## Context

The bare policies path is a 404. Test the list with its trailing slash and the item path with an ID.

## Scope

**Ladder**: R2 · reuses M1; verb pattern `handlers/permissions.py`; `require_policy` — verified: `abac/required_policies.py` · est. ~110 LOC

Module 2 estimate covers the whole module. TASK-244 supplies guarded PolicyHandler and all three pack entries.

**NOT in scope**: Schema changes, new dependencies, extra routes or files outside the table.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_policy_crud_guard.py` | CREATE | Use a real aiohttp_client and evaluator so router, pack and middleware behavior remain observable. |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
from navigator_auth.decorators import policy_allows
from navigator_auth.handlers.model import ModelHandler
```

### Existing Signatures to Use

Existing symbols verified at `26f63e3`. Imports supplied by dependencies must be verified after those tasks land. Recheck anchors after dependencies land.

- `navigator_auth/abac/pdp.py` — `PDP`, `PDP.setup`, `PDP.reload_policies`
- `navigator_auth/abac/storages/yaml_storage.py` — `YAMLStorage`
- `navigator_auth/abac/policyhandler.py` — `PolicyHandler`
- `navigator_auth/abac/policies/evaluator.py` — `PolicyEvaluator.check_access`
- `navigator_auth/decorators.py` — `policy_allows`
- `navigator_auth/handlers/model.py` — `ModelHandler`

#### Call signatures

- `PDP.setup(self, app: web.Application)`
- `async PDP.reload_policies(self) -> int`
- `PolicyEvaluator.check_access(self, ctx: EvalContext, resource_type: ResourceType, resource_name: str, action: str, env: Environment=None, owner_reports_to: str=None, org_id: int=1, client_id: int=1) -> EvaluationResult`
- `async policy_allows(policy: Union[str, list], request: web.Request, action: str=None, resource: str=None, resource_type: Any=None, require_all: bool=False) -> tuple[bool, str, Any]`

### Does NOT Exist

New test file tests/test_policy_crud_guard.py does not exist yet. Keep helpers private to this suite.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_policy_crud_guard.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP",
    "sym:navigator_auth/abac/pdp.py#PDP.setup",
    "sym:navigator_auth/abac/pdp.py#PDP.reload_policies",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage",
    "sym:navigator_auth/abac/policyhandler.py#PolicyHandler",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.check_access",
    "sym:navigator_auth/decorators.py#policy_allows",
    "sym:navigator_auth/handlers/model.py#ModelHandler"
  ]
}
```

## Implementation Notes

Follow §2 and the module skeleton in §3. Use the existing interfaces listed above and keep the test boundaries in §4.

## Implementation Blueprint

### Steps (in order)

1. Use a real aiohttp_client and evaluator so router, pack and middleware behavior remain observable.
2. Exercise AC1–3/9/13 with the checks below to catch regressions at the boundary.

### `tests/test_policy_crud_guard.py` (CREATE)



```python
'''Verify policy CRUD authorization and subtree matching.'''
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
from navigator_auth.decorators import policy_allows
from navigator_auth.handlers.model import ModelHandler

pytestmark = pytest.mark.asyncio
PACK = Path(__file__).resolve().parents[1] / "navigator_auth/abac/default_policies/auth_crud_admin_access.yaml"

async def _app(tmp_path: Path, storage: MagicMock) -> tuple[web.Application, PDP]:
    '''Build an isolated app with the actual admin pack.'''
    (tmp_path / PACK.name).write_bytes(PACK.read_bytes())
    app = web.Application()
    # FILL IN: install test session middleware before setup (AC1–3/9/13).
    pdp = PDP(storage=storage, yaml_storage=YAMLStorage(tmp_path))
    pdp.setup(app)
    return app, pdp

async def test_security_admin_reads_and_writes(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Security admin reads and writes.'''
    # FILL IN: AC1–3/9/13, exact assertions in the matching case below.

async def test_policy_grants_are_subtree_only(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Policy grants are subtree only.'''
    # FILL IN: AC1–3/9/13, exact assertions in the matching case below.

async def test_superuser_reads_but_cannot_write(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Superuser reads but cannot write.'''
    # FILL IN: AC1–3/9/13, exact assertions in the matching case below.

async def test_broad_uri_grant_is_not_enough(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Broad uri grant is not enough.'''
    # FILL IN: AC1–3/9/13, exact assertions in the matching case below.

async def test_no_uri_grant_is_refused(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''No uri grant is refused.'''
    # FILL IN: AC1–3/9/13, exact assertions in the matching case below.

async def test_superuser_cannot_escalate(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Superuser cannot escalate.'''
    # FILL IN: AC1–3/9/13, exact assertions in the matching case below.

async def test_fails_closed_without_pack(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Fails closed without pack.'''
    # FILL IN: AC1–3/9/13, exact assertions in the matching case below.

async def test_privileged_columns_refused(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Privileged columns refused.'''
    # FILL IN: AC1–3/9/13, exact assertions in the matching case below.

async def test_non_object_body_400(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    '''Non object body 400.'''
    # FILL IN: AC1–3/9/13, exact assertions in the matching case below.
```

**Why** — Use a real aiohttp_client and evaluator so router, pack and middleware behavior remain observable.

### FILL IN checklist

- [ ] Complete `tests/test_policy_crud_guard.py` against AC1–3/9/13 and verify the behavior below.
- [ ] Resolve every marked decision and remove planning markers before committing.

## Acceptance Criteria

- [ ] `test_security_admin_reads_and_writes` — not a superuser; GET, PUT, PATCH, POST, DELETE reach the model
- [ ] `test_policy_grants_are_subtree_only` — For each of the three entries, check a permitted group and action against both the real evaluator and named check. Match `policies/` and `policies/42`, reject `policies-export` and `policies_backup/42`. Exercise matching directly so a router 404 cannot mask an overbroad grant
- [ ] `test_superuser_reads_but_cannot_write` — GET 200; PUT, PATCH, POST, DELETE → 403; no write reaches the model
- [ ] `test_broad_uri_grant_is_not_enough` — `staff` with an application ALLOW on `uri:/**` for every `uri:*` action → 403 from the guard on every verb
- [ ] `test_no_uri_grant_is_refused` — `staff` without it → 428; anonymous → 401
- [ ] `test_superuser_cannot_escalate` — a superuser's PUT of a second `users_grant_role` ALLOW for `superuser` → 403; after a reload `users:grant_role` is still denied to them
- [ ] `test_fails_closed_without_pack` — pack not loaded, application URI grant present → 403; `missing_required_policies(app)` names both policies and their routes
- [ ] `test_privileged_columns_refused` — `security_admin` PUT with `policy_id` / `created_at` / `updated_at` → 403
- [ ] `test_non_object_body_400` — PUT with a JSON list → 400

## Validation Commands

- `pytest tests/test_policy_crud_guard.py -q`

## Test Specification

Use real PDP.setup(app), authenticated sessions and a model boundary spy. Cover HEAD and both POST permissions. Assert exact statuses per §2. Directly exercise check_access(ctx, resource_type, resource_name, action) and await policy_allows(policy, request, action=..., resource=...). Bypassing any verb guard must fail the broad URI case. Use direct PDP.reload_policies() for the escalation check.

## Agent Instructions

Use the feature worktree and read the approved spec. Check dependencies in `sdd/tasks/index/abac-policy-admin-hardening.json`, verify the contract and mark this task in progress. Commit only declared files. Record validation evidence and use `parrot sdd task finalize` with the implementation HEAD.

## Completion Note


- Task: TASK-248
- Feature: abac-policy-admin-hardening
- Implementation SHA: 2b40fe66ac85a3d6e3644d4a8e905516baa9b151
- Closed at (UTC): 2026-12-17T00:51:12+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: n/a · Tokens: n/a |
