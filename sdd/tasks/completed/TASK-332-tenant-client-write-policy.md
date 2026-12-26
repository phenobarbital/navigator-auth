# TASK-332: Remove OAuth2 fields from tenant requests and responses

**Feature**: FEAT-136 — OAuth2 clients in their own table (hard cut from auth.clients)
**Spec**: `sdd/specs/oauth2-clients-table.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (1–2h)
**Depends-on**: TASK-328
**Assigned-to**: unassigned

## Context

M7 closes both admin write paths and proves that tenant rows and schema metadata no longer carry registration details.

## Scope

**Ladder**: R6 · reuses `ClientManager.writable_by_admin` — verified: `navigator_auth/handlers/clients.py:67` · est. ~0 LOC

Remove client_logo_uri and policy_uri from writable_by_admin. Update unit and HTTP fixtures to reflect the platform-only shape.

**NOT in scope**: Changing credential_columns, privileged_columns, route policy, authorization logic or settings for custom models.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/clients.py` | MODIFY | Remove the two anchored members only. |
| `tests/unit/handlers/test_client_manager.py` | MODIFY | Invert both URI assertions and cover refusal on all three hooks. |
| `tests/test_clients_endpoint.py` | MODIFY | Remove stale credential keys from _row and assert HTTP behavior. |

## Codebase Contract (Anti-Hallucination)

Verified on `dev` at `0c50d0b` including PR #698. Recheck dependency outputs before editing.

### Verified Imports

```python
import pytest
from aiohttp.test_utils import TestClient, TestServer
from navigator_auth.handlers.clients import ClientManager
from navigator_auth.models import TenantClient
```

### Existing Signatures to Use

- `navigator_auth/handlers/clients.py:23` · `class ClientManager(OwnerOrSuperuserGuard, GuardedModelViewHooks, ModelHandler):`
- `navigator_auth/handlers/clients.py:67` · `writable_by_admin = frozenset(`
- `navigator_auth/handlers/clients.py:82` · `creatable_by_admin = writable_by_admin | frozenset({"client"})`
- `navigator_auth/handlers/clients.py:51` · `credential_columns = frozenset({"client_secret"})`
- `navigator_auth/handlers/clients.py:83` · `privileged_columns = frozenset({"client_id", "client_uid", "client_secret", "user_id", "created_at", "created_by"})`
- `navigator_auth/models.py:361` · `class TenantClient(Model):`
- `tests/unit/handlers/test_client_manager.py:337` · `def test_writable_by_admin_columns(self):`
- `tests/unit/handlers/test_client_manager.py:415` · `async def test_write_envelope(self, hook, column):`
- `tests/test_clients_endpoint.py:96` · `def _row(**overrides) -> dict:`
- `tests/test_clients_endpoint.py:237` · `async def _request(client, method, path, token=None, body=None):`
- `tests/test_clients_endpoint.py:128` · `def make_app(monkeypatch):`
- `tests/test_clients_endpoint.py:120` · `def _no_secret(payload) -> None:`
- `tests/test_clients_endpoint.py:332` · `async def test_meta_hides_the_credential_column(make_app):`

### Does NOT Exist

No separate creatable field list exists. It is derived from writable_by_admin and client. The strict tenant model after TASK-328 no longer accepts client_secret.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/clients.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_client_manager.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_clients_endpoint.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/clients.py#ClientManager",
    "sym:navigator_auth/handlers/clients.py#ClientManager.writable_by_admin",
    "sym:navigator_auth/handlers/clients.py#ClientManager.creatable_by_admin",
    "sym:navigator_auth/handlers/clients.py#ClientManager.credential_columns",
    "sym:navigator_auth/handlers/clients.py#ClientManager.privileged_columns",
    "sym:navigator_auth/models.py#TenantClient",
    "sym:tests/unit/handlers/test_client_manager.py#TestClientManager.test_writable_by_admin_columns",
    "sym:tests/unit/handlers/test_client_manager.py#TestClientManager.test_write_envelope",
    "sym:tests/test_clients_endpoint.py#_row",
    "sym:tests/test_clients_endpoint.py#_request",
    "sym:tests/test_clients_endpoint.py#make_app",
    "sym:tests/test_clients_endpoint.py#_no_secret",
    "sym:tests/test_clients_endpoint.py#test_meta_hides_the_credential_column"
  ]
}
```

## Implementation Notes

TASK-328 supplies the trimmed TenantClient and updated test_client_manager.py. This task also writes that test file.

Keep the scope within the table. Preserve unrelated behavior and avoid logging credentials or raw database errors. Run each test file in a separate process.

## Implementation Blueprint

### Steps (in order)

1. Delete exactly two allowlist entries so the derived create set narrows as well.
2. Update unit expectations against the new set. Retain the protected names because deployments can override the model.
3. Use genuine tenant fixtures in endpoint tests so failures reflect access policy rather than model validation.

### `navigator_auth/handlers/clients.py` (MODIFY)

```python
# Anchor `            "client_logo_uri",` (navigator_auth/handlers/clients.py:78, occurrences: 1 via grep -Fxc)
# Anchor `            "policy_uri",` (navigator_auth/handlers/clients.py:79, occurrences: 1 via grep -Fxc)
# DELETE both quoted lines from ClientManager.writable_by_admin.
# Keep the existing creatable_by_admin union, credential_columns and
# privileged_columns unchanged.
```

**Why** — The shared allowlist drives both create and update.

### `tests/unit/handlers/test_client_manager.py` (MODIFY)

```python
# Anchor `    def test_writable_by_admin_columns(self):` (tests/unit/handlers/test_client_manager.py:337, occurrences: 1 via grep -Fxc)
# Anchor `    async def test_write_envelope(self, hook, column):` (tests/unit/handlers/test_client_manager.py:415, occurrences: 1 via grep -Fxc)
# INSIDE test_writable_by_admin_columns, replace both positive assertions:
        assert "client_logo_uri" not in ClientManager.writable_by_admin
        assert "policy_uri" not in ClientManager.writable_by_admin
# Add both names to the existing column parameter of test_write_envelope.
# Locate by method name after TASK-328 moves lines.
```

**Why** — Keep the positive tests for permitted fields and superuser rejection on forbidden fields.

### `tests/test_clients_endpoint.py` (MODIFY)

```python
# Anchor `def _row(**overrides) -> dict:` (tests/test_clients_endpoint.py:96, occurrences: 1 via grep -Fxc)
# Anchor `async def test_meta_hides_the_credential_column(make_app):` (tests/test_clients_endpoint.py:332, occurrences: 1 via grep -Fxc)
# In _row remove client_secret, client_type, client_logo_uri and policy_uri.
# Update the fixture docstring and retain adversarial query inputs.
# BEFORE the decorator of test_meta_hides_the_credential_column:
async def test_tenant_endpoint_has_no_oauth_columns(make_app) -> None:
    """Check rows, schema projections and refusal before persistence."""
    app, calls, tokens = make_app(pdp=True)
    async with TestClient(TestServer(app)) as client:
        # FILL IN: AC 14, use _request for GET rows, :meta, :info, :sample
        # and HEAD X-Columns. Exclude all twelve §2 names. Then check each
        # URI on PUT, POST and PATCH as root. No write should be recorded.
```

**Why** — Use existing module-level asyncio marks and check calls so a rejected request cannot silently mutate a row.

### FILL IN checklist

- [ ] `navigator_auth/handlers/clients.py` — Remove the two anchored members only. Verify against AC 14.
- [ ] `tests/unit/handlers/test_client_manager.py` — Invert both URI assertions and cover refusal on all three hooks. Verify against AC 14.
- [ ] `tests/test_clients_endpoint.py` — Remove stale credential keys from _row and assert HTTP behavior. Verify against AC 14.

## Acceptance Criteria

- [ ] AC 14 — Tenant metadata and rows omit all twelve removed columns. Admin writes with either URI are refused and leave storage untouched.
- [ ] Known platform fields remain writable. Custom model credential and privilege protections remain intact.

## Validation Commands

- `pytest tests/unit/handlers/test_client_manager.py -q`
- `pytest tests/test_clients_endpoint.py -q`

## Test Specification

Exercise public and superuser reads, projected fields, metadata, allowed writes and forbidden URI writes. Keep the existing authentication and ABAC middleware enabled.

## Agent Instructions

1. Use the FEAT-136 worktree created by `$sdd-start TASK-332`. Check dependencies in `sdd/tasks/index/oauth2-clients-table.json` and record the in-progress state there.
2. Read the spec and recheck all anchors and imports. Refresh stale contracts before editing. Complete every planning gap within the listed targets.
3. Run the validation commands separately and record evidence, including skips, under `artifacts/logs/`. Commit only declared implementation files.
4. Use `parrot sdd task finalize` with real TaskCompletionEvidence and the implementation HEAD. It owns the state transition and completion note.

## Completion Note


- Task: TASK-332
- Feature: oauth2-clients-table
- Implementation SHA: d156757c13bb0b1eeea4eef7360875423d0bed9f
- Closed at (UTC): 2026-12-26T16:51:37+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 63s · Tokens: 82068 |
