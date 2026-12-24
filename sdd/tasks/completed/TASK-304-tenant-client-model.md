# TASK-304: TenantClient model

**Feature**: FEAT-133 — Shared tenant clients handler and method-aware exclusions
**Spec**: `sdd/specs/tenant-clients-manager.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-303
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 2. The OAuth2 `Client` model lacks the tenant columns, and adding them there would affect the OAuth2 server.

---

## Scope

**Ladder**: R7 · reuses the `Client` pattern (`navigator_auth/models.py:319`) and the `AUTH_GROUP_MODEL` pattern (`navigator_auth/conf.py:154`) · est. 60 LOC

- Add `TenantClient` to `navigator_auth/models.py` and `AUTH_TENANT_CLIENT_MODEL` to `navigator_auth/conf.py`.
- Create `tests/unit/handlers/test_client_manager.py` with the model tests.

**NOT in scope**: the handler; changing `Client`; migrations.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/models.py` | MODIFY | `TenantClient` |
| `navigator_auth/conf.py` | MODIFY | `AUTH_TENANT_CLIENT_MODEL` |
| `tests/unit/handlers/test_client_manager.py` | CREATE | Model tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `e797f01`.

### Verified Imports
```python
from uuid import UUID, uuid4                 # verified: navigator_auth/models.py:6
from typing import Optional                  # verified: navigator_auth/models.py:7 (add Union)
from datetime import datetime                # verified: navigator_auth/models.py:8
from slugify import slugify                  # verified: navigator_auth/models.py:11
from asyncdb.models import Model, Column     # verified: navigator_auth/models.py:13
```

### Existing Signatures to Use
```python
# navigator_auth/models.py
class Client(Model):         # line 319; name "clients", schema AUTH_DB_SCHEMA; its __post_init__ (line 348) is the pattern
class ClientAccess(Model):   # line 361
```

### Does NOT Exist
- ~~`TenantClient`~~, ~~`AUTH_TENANT_CLIENT_MODEL`~~ — created here.
- ~~`strict = False` accepting undeclared columns~~ — the constructor raises `TypeError` for one in both modes.
- ~~`client_uid: str` accepting a `UUID` object~~ — it raises `ValidationError`; `Union[str, UUID]` accepts both (checked).

---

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
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_client_manager.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

- Declare every column of the spec skeleton: rows come from `SELECT *`, so a missing one breaks every read.
- Defaults that depend on time or randomness are callables, never values computed at import.

---

## Implementation Blueprint

### Steps (in order)
1. Add the setting, then the model — *why*: the handler of TASK-305 imports both.
2. Write the model tests.

### `navigator_auth/conf.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'AUTH_PERMISSION_MODEL = config.get("AUTH_PERMISSION_MODEL", fallback=None)' navigator_auth/conf.py)
# AFTER — insert below `AUTH_PERMISSION_MODEL = ...` (verified: navigator_auth/conf.py:159; TASK-303 moves it by two lines)

# Tenant (client) Record served by handlers.clients.ClientManager.
AUTH_TENANT_CLIENT_MODEL = config.get("AUTH_TENANT_CLIENT_MODEL", fallback="navigator_auth.models.TenantClient")
```
**Why**: a deployment with extra columns points it to its own model.

### `navigator_auth/models.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'class ClientAccess(Model):' navigator_auth/models.py)
# BEFORE — insert above `class ClientAccess(Model):` (verified: navigator_auth/models.py:361)
class TenantClient(Model):
    """A tenant: the ``clients`` table seen by the platform, not by the OAuth2 server.

    Declares the OAuth2 columns too, because rows are built from ``SELECT *`` and an
    undeclared column makes the row raise.
    """

    client_id: int = Column(required=False, primary_key=True, db_default="auto", repr=False)
    # VARCHAR or UUID, depending on the deployment.
    client_uid: Union[str, UUID] = Column(required=False, default_factory=lambda: str(uuid4()))
    client: str = Column(required=False)
    client_name: str = Column(required=True)
    client_secret: str = Column(required=False, secret=True, repr=False)
    client_type: str = Column(required=False, default="public")
    description: str = Column(required=False)
    auth_backends: Optional[list] = Column(required=False, default_factory=list)
    attributes: Optional[dict] = Column(required=False, default_factory=dict)
    client_slug: str = Column(required=False)
    subdomain_prefix: str = Column(required=False)
    branding: Optional[dict] = Column(required=False, default_factory=dict)
    slideshow: Optional[list] = Column(required=False, default_factory=list)
    client_logo_uri: str = Column(required=False)
    policy_uri: str = Column(required=False)
    redirect_uris: Optional[list] = Column(required=False, default_factory=list)
    default_scopes: Optional[list] = Column(required=False, default_factory=list)
    allowed_grant_types: Optional[list] = Column(required=False, default_factory=list)
    token_endpoint_auth_method: Optional[str] = Column(required=False)
    registration_source: Optional[str] = Column(required=False, default="static")
    enforce_access_gate: Optional[bool] = Column(required=False, default=False)
    user_id: Optional[int] = Column(required=False)
    is_active: bool = Column(required=False, default=True)
    created_at: datetime = Column(required=False, default=datetime.now, repr=False)
    updated_at: datetime = Column(required=False, default=datetime.now, repr=False)
    expiration_date: Optional[datetime] = Column(required=False)
    created_by: Optional[str] = Column(required=False, repr=False)

    def __post_init__(self) -> None:
        super(TenantClient, self).__post_init__()
        # FILL IN: client from client_name, client_slug from client, only when missing — bounded by the spec skeleton

    class Meta:
        name = "clients"
        schema = AUTH_DB_SCHEMA
        strict = True
        connection = None
        frozen = False
```
**Why this shape**: `client_uid` is generated because the migrated column is NOT NULL without a default. Add `Union` to the `typing` import.

### `tests/unit/handlers/test_client_manager.py` (CREATE)
```python
"""Tenant client model and ClientManager."""

from uuid import UUID, uuid4

import pytest

from navigator_auth.conf import AUTH_TENANT_CLIENT_MODEL
from navigator_auth.models import Client, TenantClient


class TestTenantClientModel:
    @pytest.mark.parametrize("uid", ["client_7_abc", uuid4()], ids=["str", "uuid"])
    def test_tenant_client_model(self, uid):
        assert TenantClient(client_name="Acme Corp", client_uid=uid).client_uid == uid

    # FILL IN: generated client_uid, client and client_slug, given values kept, setting default,
    # and `branding` not in Client.get_columns() — bounded by AC4
```

### FILL IN checklist
- [ ] `models.py::TenantClient.__post_init__` — fill missing values; bounded by the spec skeleton
- [ ] `test_client_manager.py::TestTenantClientModel` — remaining cases; bounded by AC4

---

## Acceptance Criteria

- [ ] `TenantClient` accepts a `client_uid` of type `str` and `UUID` (AC4).
- [ ] `client`, `client_slug` and `client_uid` are filled when missing and kept when given.
- [ ] The OAuth2 `Client` model is unchanged (AC4).
- [ ] The Validation Commands pass.

---

## Validation Commands

- `pytest tests/unit/handlers/test_client_manager.py -q`

---

## Test Specification

See the CREATE block above. Remove the `UUID` import if it ends up unused.

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug tenant-clients-manager --feature-id FEAT-133`), never on `dev`.
2. Read the spec, and check that every `Depends-on` task is `"done"` in `sdd/tasks/index/tenant-clients-manager.json`.
3. Verify the Codebase Contract before writing code. If something moved, update the contract first.
4. Implement from the blueprint and complete every `FILL IN`. Never change a signature or a path it fixes.
5. Run the Validation Commands with `.venv` active. Do not run the whole suite: it hangs.
6. Commit only the files this task lists, then close with `parrot sdd task close TASK-304 tenant-clients-manager verified`.
7. Fill in the Completion Note and commit the staged SDD state.

---

## Completion Note


- Task: TASK-304
- Feature: tenant-clients-manager
- Implementation SHA: 7b1f19456169fbdbee9d21b17490cc76c7322456
- Closed at (UTC): 2026-12-24T05:03:38+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: glm · Backend: nova · Model: zai.glm-4.7-flash · Attempts: 1 · Duration: 65.1s · Tokens: 864212 in / 4163 out |
