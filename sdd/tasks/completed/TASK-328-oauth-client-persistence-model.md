# TASK-328: Separate OAuth2 and tenant database models

**Feature**: FEAT-136 — OAuth2 clients in their own table (hard cut from auth.clients)
**Spec**: `sdd/specs/oauth2-clients-table.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

M3 removes the old Client completely. navigator_auth imports its backend during package initialization, so the M4 import line must switch atomically with the class.

## Scope

**Ladder**: R7 · reuses `Model`, `Column` — verified: `navigator_auth/models.py:13`. Nothing maps the table: Does NOT Exist `navigator_auth.models.OAuth2ClientModel` (query: `grep -n "OAuth2ClientModel" -r navigator_auth/`) · est. ~40 LOC

**Ladder**: R7 · reuses `PostgresClientStorage` — verified: `navigator_auth/backends/oauth2/client_backend.py:176`. No code reads the new table: Does NOT Exist `{schema}.oauth_clients` (query: `grep -rn "oauth_clients" navigator_auth/`) · est. ~35 LOC

Replace Client, trim the strict TenantClient, update the one backend import and realign model fixtures and assertions in the manager tests.

**NOT in scope**: Storage method changes, tenant write policy, or edits to shared tests/conftest.py. Its fixtures use OAuthClient and retain valid OAuth fields.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/models.py` | MODIFY | Replace Client and remove the twelve OAuth fields from TenantClient. |
| `navigator_auth/backends/oauth2/client_backend.py` | MODIFY | Replace the obsolete Client import only. |
| `tests/unit/handlers/test_client_manager.py` | MODIFY | Replace obsolete default tests and strict tenant fixtures with model separation checks. |

## Codebase Contract (Anti-Hallucination)

Verified on `dev` at `0c50d0b` including PR #698. Recheck dependency outputs before editing.

### Verified Imports

```python
from datetime import datetime
from asyncdb.models import Model, Column
from .conf import AUTH_DB_SCHEMA  # navigator_auth/models.py
from navigator_auth import models  # unit test
from navigator_auth.models import TenantClient
# New in this task, resolve only after defining the class:
from navigator_auth.models import OAuth2ClientModel as ClientModel
```

### Existing Signatures to Use

- `navigator_auth/models.py:319` · `class Client(Model):`
- `navigator_auth/models.py:348` · `def __post_init__(self) -> None:`
- `navigator_auth/models.py:353` · `class Meta:`
- `navigator_auth/models.py:361` · `class TenantClient(Model):`
- `navigator_auth/models.py:397` · `def __post_init__(self) -> None:`
- `navigator_auth/models.py:39` · `class User(Model):`
- `navigator_auth/models.py:316` · `def expiration_date(days=365):`
- `navigator_auth/models.py:413` · `class ClientAccess(Model):`
- `navigator_auth/backends/oauth2/client_backend.py:176` · `class PostgresClientStorage(ClientStorage):`
- `tests/unit/handlers/test_client_manager.py:50` · `def test_tenant_client_default_client_type(self):`
- `tests/unit/handlers/test_client_manager.py:60` · `def test_tenant_client_default_registration_source(self):`
- `tests/unit/handlers/test_client_manager.py:65` · `def test_tenant_client_default_enforce_access_gate(self):`
- `tests/unit/handlers/test_client_manager.py:90` · `def test_tenant_client_default_redirect_uris(self):`
- `tests/unit/handlers/test_client_manager.py:95` · `def test_tenant_client_default_default_scopes(self):`
- `tests/unit/handlers/test_client_manager.py:100` · `def test_tenant_client_default_allowed_grant_types(self):`
- `tests/unit/handlers/test_client_manager.py:105` · `def test_tenant_client_branding_not_in_client_get_columns(self):`
- `tests/unit/handlers/test_client_manager.py:137` · `def test_public_projection_model_row(self):`
- `tests/unit/handlers/test_client_manager.py:168` · `def test_public_projection_fields_excludes_non_public(self):`
- `tests/unit/handlers/test_client_manager.py:356` · `async def test_model_response_redacts_rows(self):`
- `tests/unit/handlers/test_client_manager.py:376` · `async def test_put_response_redacts(self):`
- `tests/unit/handlers/test_client_manager.py:389` · `async def test_post_response_redacts(self):`
- `tests/unit/handlers/test_client_manager.py:401` · `async def test_patch_response_redacts(self):`
- `navigator_auth/conf.py:34` · `AUTH_DB_SCHEMA = config.get("AUTH_DB_SCHEMA", fallback="auth")`

### Does NOT Exist

No OAuth2ClientModel exists on dev. No Client alias survives. The user FK references the existing User class.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/models.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/client_backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_client_manager.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/models.py#Client",
    "sym:navigator_auth/models.py#Client.__post_init__",
    "sym:navigator_auth/models.py#Client.Meta",
    "sym:navigator_auth/models.py#TenantClient",
    "sym:navigator_auth/models.py#TenantClient.__post_init__",
    "sym:navigator_auth/models.py#User",
    "sym:navigator_auth/models.py#expiration_date",
    "sym:navigator_auth/models.py#ClientAccess",
    "sym:navigator_auth/backends/oauth2/client_backend.py#PostgresClientStorage",
    "sym:tests/unit/handlers/test_client_manager.py#TestTenantClientModel.test_tenant_client_default_client_type",
    "sym:tests/unit/handlers/test_client_manager.py#TestTenantClientModel.test_tenant_client_default_registration_source",
    "sym:tests/unit/handlers/test_client_manager.py#TestTenantClientModel.test_tenant_client_default_enforce_access_gate",
    "sym:tests/unit/handlers/test_client_manager.py#TestTenantClientModel.test_tenant_client_default_redirect_uris",
    "sym:tests/unit/handlers/test_client_manager.py#TestTenantClientModel.test_tenant_client_default_default_scopes",
    "sym:tests/unit/handlers/test_client_manager.py#TestTenantClientModel.test_tenant_client_default_allowed_grant_types",
    "sym:tests/unit/handlers/test_client_manager.py#TestTenantClientModel.test_tenant_client_branding_not_in_client_get_columns",
    "sym:tests/unit/handlers/test_client_manager.py#TestClientManager.test_public_projection_model_row",
    "sym:tests/unit/handlers/test_client_manager.py#TestClientManager.test_public_projection_fields_excludes_non_public",
    "sym:tests/unit/handlers/test_client_manager.py#TestClientManager.test_model_response_redacts_rows",
    "sym:tests/unit/handlers/test_client_manager.py#TestClientManager.test_put_response_redacts",
    "sym:tests/unit/handlers/test_client_manager.py#TestClientManager.test_post_response_redacts",
    "sym:tests/unit/handlers/test_client_manager.py#TestClientManager.test_patch_response_redacts",
    "sym:navigator_auth/conf.py#AUTH_DB_SCHEMA"
  ]
}
```

## Implementation Notes

The schema in §2 fixes the model names. Replace the eager client_backend import with the class removal to keep package imports working.

Keep the scope within the table. Preserve unrelated behavior and avoid logging credentials or raw database errors. Run each test file in a separate process.

## Implementation Blueprint

### Steps (in order)

1. Replace the complete Client including its slug hook and nested Meta because OAuth registrations have no tenant slug.
2. Remove exactly the twelve §2 fields from TenantClient while preserving its platform fields, defaults, slug hook and strict mapping.
3. Switch the import in the same commit because the OAuth2 backend loads before pytest collection. Repair stale constructor calls without reducing credential-redaction coverage.

### `navigator_auth/models.py` (MODIFY)

```python
# Anchor `class Client(Model):` (navigator_auth/models.py:319, occurrences: 1 via grep -Fxc)
# Anchor `class TenantClient(Model):` (navigator_auth/models.py:361, occurrences: 1 via grep -Fxc)
# REPLACE class Client up to class TenantClient:
class OAuth2ClientModel(Model):  # Model, Column verified: models.py:13
    """One OAuth2 client registration (``auth.oauth_clients``).

    ``client_id`` is the owning tenant (``auth.clients.client_id``), not the OAuth2 identifier:
    the wire identifier is ``client_uid`` and the internal key is ``oauth_client_id``.
    """
    oauth_client_id: int = Column(required=False, primary_key=True, db_default="auto", repr=False)
    client_uid: str = Column(required=True)
    client_id: int = Column(required=True)
    client_name: str = Column(required=True)
    client_secret: str = Column(required=False, secret=True, repr=False)
    client_type: str = Column(required=True, default="public")
    redirect_uris: list = Column(required=False, default_factory=list)
    policy_uri: str = Column(required=False)
    client_logo_uri: str = Column(required=False)
    user_id: User = Column(required=False, fk="user_id|username")
    default_scopes: list = Column(required=False, default_factory=list)
    allowed_grant_types: list = Column(required=False, default_factory=list)
    token_endpoint_auth_method: str = Column(required=False)
    registration_source: str = Column(required=False, default="static")
    enforce_access_gate: bool = Column(required=False, default=False)
    is_active: bool = Column(required=True, default=True)
    expiration_date: datetime = Column(required=False, default=expiration_date)  # verified: models.py:316
    created_at: datetime = Column(required=False, default=datetime.now)
    updated_at: datetime = Column(required=False, default=datetime.now)

    class Meta:
        name = "oauth_clients"
        schema = AUTH_DB_SCHEMA
        strict = True
        connection = None
        frozen = False

# FILL IN: AC 6, remove only the following declarations from TenantClient
# and describe its platform-only row in the docstring:
# client_secret, client_type, redirect_uris, default_scopes, allowed_grant_types,
# token_endpoint_auth_method, registration_source, enforce_access_gate,
# user_id, expiration_date, policy_uri, client_logo_uri.
```

**Why** — The tenant key is required and nonunique. The new primary key is generated, and the secret stays excluded from repr.

### `navigator_auth/backends/oauth2/client_backend.py` (MODIFY)

```python
# Anchor `from navigator_auth.models import Client as ClientModel` (navigator_auth/backends/oauth2/client_backend.py:26, occurrences: 1 via grep -Fxc)
# REPLACE the anchored import:
from navigator_auth.models import OAuth2ClientModel as ClientModel
```

**Why** — All existing methods bind ClientModel eagerly. Leave their mapping changes to the following storage task.

### `tests/unit/handlers/test_client_manager.py` (MODIFY)

```python
# Anchor `from navigator_auth.models import Client, TenantClient` (tests/unit/handlers/test_client_manager.py:13, occurrences: 1 via grep -Fxc)
# Anchor `class TestTenantClientModel:` (tests/unit/handlers/test_client_manager.py:16, occurrences: 1 via grep -Fxc)
# Anchor `    def test_tenant_client_default_client_type(self):` (tests/unit/handlers/test_client_manager.py:50, occurrences: 1 via grep -Fxc)
# Anchor `    def test_public_projection_model_row(self):` (tests/unit/handlers/test_client_manager.py:137, occurrences: 1 via grep -Fxc)
# Anchor `    async def test_model_response_redacts_rows(self):` (tests/unit/handlers/test_client_manager.py:356, occurrences: 1 via grep -Fxc)
# REPLACE the Client, TenantClient import:
from navigator_auth import models
from navigator_auth.models import TenantClient

# BEFORE TestTenantClientModel:
def test_oauth2_client_model_table_and_fields() -> None:
    """Check the hard cut and both models against the approved column lists."""
    assert not hasattr(models, "Client")
    assert models.OAuth2ClientModel.Meta.name == "oauth_clients"
    # FILL IN: assert all §2 registration columns, missing twelve on TenantClient,
    # retained platform fields, secret repr and branding isolation, AC 6.
# FILL IN: replace obsolete field-default tests. Remove client_secret from
# strict TenantClient constructors. Keep redaction coverage on dict inputs
# and assertions on genuine private tenant fields (AC 6/14).
```

**Why** — Test absence directly because an accidental alias would let old code write to the wrong table.

### FILL IN checklist

- [ ] `navigator_auth/models.py` — Replace Client and remove the twelve OAuth fields from TenantClient. Verify against AC 6.
- [ ] `navigator_auth/backends/oauth2/client_backend.py` — Replace the obsolete Client import only. Verify against AC 6.
- [ ] `tests/unit/handlers/test_client_manager.py` — Replace obsolete default tests and strict tenant fixtures with model separation checks. Verify against AC 6.

## Acceptance Criteria

- [ ] AC 6 — OAuth2ClientModel maps the 19 §2 fields. Client is absent and TenantClient exposes none of the twelve removed fields.
- [ ] Importing navigator_auth succeeds immediately after the change. Tenant slug generation and ClientAccess still work.

## Validation Commands

- `pytest tests/unit/handlers/test_client_manager.py -q`

## Test Specification

Use get_columns() on both models. Check automatic PK, tenant FK field, registration defaults, independent lists, preserved tenant metadata and redaction. Leave write-set assertions to M7.

## Agent Instructions

1. Use the FEAT-136 worktree created by `$sdd-start TASK-328`. Check dependencies in `sdd/tasks/index/oauth2-clients-table.json` and record the in-progress state there.
2. Read the spec and recheck all anchors and imports. Refresh stale contracts before editing. Complete every planning gap within the listed targets.
3. Run the validation commands separately and record evidence, including skips, under `artifacts/logs/`. Commit only declared implementation files.
4. Use `parrot sdd task finalize` with real TaskCompletionEvidence and the implementation HEAD. It owns the state transition and completion note.

## Completion Note


- Task: TASK-328
- Feature: oauth2-clients-table
- Implementation SHA: c819be9b749de888f513f72f7abf7eb23efdb295
- Closed at (UTC): 2026-12-26T16:32:56+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 438.739s · Tokens: n/a |
