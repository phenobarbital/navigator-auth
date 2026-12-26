# TASK-329: Map PostgreSQL credentials and enforce scope isolation

**Feature**: FEAT-136 — OAuth2 clients in their own table (hard cut from auth.clients)
**Spec**: `sdd/specs/oauth2-clients-table.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-327, TASK-328
**Assigned-to**: unassigned

## Context

M4 maps wire uid, registration PK and tenant FK separately while preserving the availability semantics merged in PR #698.

## Scope

**Ladder**: R7 · reuses `PostgresClientStorage` — verified: `navigator_auth/backends/oauth2/client_backend.py:176`. No code reads the new table: Does NOT Exist `{schema}.oauth_clients` (query: `grep -rn "oauth_clients" navigator_auth/`) · est. ~35 LOC

Update the PostgreSQL reads, writes and stale-registration delete. Cover inactive credentials, independent scopes and lookup failures.

**NOT in scope**: Token table code, provider policy changes, broad exception handling in reads, changing memory/Redis persistence or adding is_active to the wire model.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/client_backend.py` | MODIFY | Update both mappings, inactive handling, docstrings and the reaper target and token join. |
| `tests/test_oauth2_clients_table.py` | CREATE | Test row conversion, save mapping, reaping and two real token-request paths. |

## Codebase Contract (Anti-Hallucination)

Verified on `dev` at `0c50d0b` including PR #698. Recheck dependency outputs before editing.

### Verified Imports

```python
import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from asyncdb.exceptions import NoDataFound
from navigator_auth.backends.oauth2 import client_backend
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.backends.oauth2.client_backend import PostgresClientStorage
from navigator_auth.backends.oauth2.models import OAuthClient
# Existing storage imports
import logging
from typing import Optional
# Supplied by TASK-328
from navigator_auth.models import OAuth2ClientModel as ClientModel
```

### Existing Signatures to Use

- `navigator_auth/backends/oauth2/client_backend.py:176` · `class PostgresClientStorage(ClientStorage):`
- `navigator_auth/backends/oauth2/client_backend.py:198` · `async def _get_client_db(self, client_uid: str) -> Optional[OAuthClient]:`
- `navigator_auth/backends/oauth2/client_backend.py:268` · `async def _save_client_db(self, client: OAuthClient) -> bool:`
- `navigator_auth/backends/oauth2/client_backend.py:323` · `async def reap_unused_dcr_clients( self, ttl: int, *, is_used=None, request: Optional[web.Request] = None, ) -> int:`
- `navigator_auth/backends/oauth2/client_backend.py:184` · `async def get_client( self, client_id: str, request: Optional[web.Request] = None ) -> Optional[OAuthClient]:`
- `navigator_auth/backends/oauth2/models.py:72` · `class OAuthClient(BaseModel):`
- `navigator_auth/backends/oauth2/backend.py:2476` · `async def token_request(self, request):`
- `navigator_auth/backends/oauth2/backend.py:1220` · `def _registered_scopes(client) -> list:`
- `navigator_auth/backends/oauth2/backend.py:1227` · `def _validate_scopes(self, client, scopes: list) -> Optional[web.Response]:`
- `tests/test_oauth2_client_auth_policy.py:49` · `def provider(minted):`
- `tests/test_oauth2_client_auth_policy.py:75` · `async def _token(prov, payload, headers=None):`

### Does NOT Exist

No OAuthClient.is_active exists. The existing test_oauth2_client_uid.py covers client construction and memory lookup only. Put database mocks in the new test file.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/client_backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_clients_table.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/client_backend.py#PostgresClientStorage",
    "sym:navigator_auth/backends/oauth2/client_backend.py#PostgresClientStorage._get_client_db",
    "sym:navigator_auth/backends/oauth2/client_backend.py#PostgresClientStorage._save_client_db",
    "sym:navigator_auth/backends/oauth2/client_backend.py#PostgresClientStorage.reap_unused_dcr_clients",
    "sym:navigator_auth/backends/oauth2/client_backend.py#PostgresClientStorage.get_client",
    "sym:navigator_auth/backends/oauth2/models.py#OAuthClient",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.token_request",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._registered_scopes",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._validate_scopes",
    "sym:tests/test_oauth2_client_auth_policy.py#provider",
    "sym:tests/test_oauth2_client_auth_policy.py#_token"
  ]
}
```

## Implementation Notes

TASK-327 supplies OAuthClient.tenant_id for round trips. TASK-328 supplies OAuth2ClientModel and the ClientModel binding in client_backend.py, also edited here.

Keep the scope within the table. Preserve unrelated behavior and avoid logging credentials or raw database errors. Run each test file in a separate process.

## Implementation Blueprint

### Steps (in order)

1. Read by uid and reject inactive rows before building OAuthClient so revocation affects only one registration.
2. Require a tenant before any database call. Use oauth_client_id for PK lookups so an existing sibling cannot suppress an insert.
3. Update the reaper and drive token_request with distinct credentials because grants and access tokens use different key types.

### `navigator_auth/backends/oauth2/client_backend.py` (MODIFY)

```python
# Anchor `class PostgresClientStorage(ClientStorage):` (navigator_auth/backends/oauth2/client_backend.py:176, occurrences: 1 via grep -Fxc)
# Anchor `    async def _get_client_db(self, client_uid: str) -> Optional[OAuthClient]:` (navigator_auth/backends/oauth2/client_backend.py:198, occurrences: 1 via grep -Fxc)
# Anchor `    async def _save_client_db(self, client: OAuthClient) -> bool:` (navigator_auth/backends/oauth2/client_backend.py:268, occurrences: 1 via grep -Fxc)
# Anchor `        DELETE FROM auth.clients c` (navigator_auth/backends/oauth2/client_backend.py:345, occurrences: 1 via grep -Fxc)
# KEEP the import installed by TASK-328. Update module and class docs.
class PostgresClientStorage(ClientStorage):
    async def _get_client_db(self, client_uid: str) -> Optional[OAuthClient]:
        """Fetch by oauth_clients.client_uid. Return None if absent or inactive."""
        # FILL IN: after to_dict, pop is_active and return None if false.
        # Move client_id to tenant_id BEFORE assigning client_uid to client_id.
        # Move oauth_client_id to client_pk. Keep user/default handling.
        # Preserve NoDataFound -> None and other exceptions -> HTTP 503 (AC 7/9).

    async def _save_client_db(self, client: OAuthClient) -> bool:
        """Insert a new registration only when the tenant is specified."""
        if client.tenant_id is None:
            logging.error("Cannot save OAuth2 registration without tenant_id")
            return False
        # FILL IN: reverse all three mappings. Exclude an unset PK, retain
        # uid generation and user_id conversion. Look up by uid then optional
        # oauth_client_id. Never log the exception payload on failure (AC 7/10).

    async def reap_unused_dcr_clients(
        self, ttl: int, *, is_used=None, request: Optional[web.Request] = None,
    ) -> int:
        """Sweep unused DCR registrations without deleting tenants."""
        # REPLACE only the delete target and token predicate in the existing SQL:
        # DELETE FROM auth.oauth_clients c
        # WHERE t.client_id = c.oauth_client_id
        # Keep g.client_id = c.client_uid, age, source and both NOT EXISTS filters.
```

**Why** — These are method-local edits. Retain the public wrappers and PR #698’s service-unavailable path. The original import at line 26 has already changed.

### `tests/test_oauth2_clients_table.py` (CREATE)

```python
"""Exercise tenant-owned registrations without a shared database."""
import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from asyncdb.exceptions import NoDataFound
from navigator_auth.backends.oauth2 import client_backend
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.backends.oauth2.client_backend import PostgresClientStorage
from navigator_auth.backends.oauth2.models import OAuthClient

@pytest.mark.asyncio
async def test_get_client_maps_columns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Distinguish uid, PK and owning tenant."""
    # FILL IN: patch client_backend.ClientModel, exercise read and write with
    # unequal keys, ensure two registrations can share tenant 1 (AC 7).


@pytest.mark.asyncio
async def test_get_client_inactive_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Treat inactive as absent but preserve service failures."""
    # FILL IN: inactive and NoDataFound vs HTTPServiceUnavailable, AC 9.


@pytest.mark.asyncio
async def test_save_client_without_tenant_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject before any lookup or insert."""
    # FILL IN: assert False and no credential in logs, AC 7.


@pytest.mark.asyncio
async def test_reaper_targets_oauth_clients() -> None:
    """Inspect executed SQL and bound TTL through a fake pool."""
    # FILL IN: check target, grant uid, token PK and deletion count, AC 9.


@pytest.mark.asyncio
async def test_two_clients_one_tenant_different_scopes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify both directions through the provider token endpoint."""
    # FILL IN: route lookup through the PostgreSQL mapping. Record signing
    # calls as in test_oauth2_client_auth_policy.py. Assert each own scope
    # succeeds, cross-scope fails, and inactive returns invalid_client (AC 8/9).
```

**Why** — Use distinct uids, surrogate keys and secrets. Stub persistence and signing while retaining the real scope and client checks.

### FILL IN checklist

- [ ] `navigator_auth/backends/oauth2/client_backend.py` — Update both mappings, inactive handling, docstrings and the reaper target and token join. Verify against AC 7–9.
- [ ] `tests/test_oauth2_clients_table.py` — Test row conversion, save mapping, reaping and two real token-request paths. Verify against AC 7–9.

## Acceptance Criteria

- [ ] AC 7–9 — The three IDs survive read/write, missing tenant causes zero writes, and sibling credentials authorize only their own scopes.
- [ ] Inactive credentials yield invalid_client. Infrastructure faults retain HTTP 503. Reaping can only delete eligible oauth_clients records.

## Validation Commands

- `pytest tests/test_oauth2_clients_table.py -q`
- `pytest tests/test_oauth2_client_uid.py -q`

## Test Specification

Check get(client_uid=...) and fallback get(oauth_client_id=...) separately. Use the existing provider and _token patterns from tests/test_oauth2_client_auth_policy.py:49,75. Run that suite unchanged at feature level.

## Agent Instructions

1. Use the FEAT-136 worktree created by `$sdd-start TASK-329`. Check dependencies in `sdd/tasks/index/oauth2-clients-table.json` and record the in-progress state there.
2. Read the spec and recheck all anchors and imports. Refresh stale contracts before editing. Complete every planning gap within the listed targets.
3. Run the validation commands separately and record evidence, including skips, under `artifacts/logs/`. Commit only declared implementation files.
4. Use `parrot sdd task finalize` with real TaskCompletionEvidence and the implementation HEAD. It owns the state transition and completion note.

## Completion Note


- Task: TASK-329
- Feature: oauth2-clients-table
- Implementation SHA: 64126771dcabded3e3da87768cd5736798dbe238
- Closed at (UTC): 2026-12-26T16:45:18+00:00
- Fix commits: c7f8e7a7743c3c3bf530ccebb05e70628b6442a6

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 503.887s · Tokens: n/a |
