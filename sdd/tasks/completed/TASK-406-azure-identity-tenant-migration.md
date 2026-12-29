# TASK-406: Migration 011: verified Azure tenant column on user identities

**Feature**: FEAT-144 — Entra resource bearer, Basic-transported API keys and API-key rotation
**Spec**: `sdd/specs/entra-resource-bearer-apikey-rotation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-404
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4 "Verified linking and lookup", first rule (AC7). A resource token is mapped to a user by `(tid, oid)`, but a linked identity stores no tenant. This task adds the protected column; capturing and reading it are TASK-407.

---

## Scope

- Create `navigator_auth/migrations/sql/identity/011_azure_identity_tenant.sql`: idempotently add nullable UUID `azure_tenant_id` to `auth.user_identities` and a lookup index on `(auth_provider, azure_tenant_id, provider_user_id)`.
- Add the 011 postcondition (column and index present) and its checksum entry and tests.
- Add `azure_tenant_id` to the `UserIdentity` model (`repr=False`).
- Add `azure_tenant_id` to `UserIdentityHandler.readonly_columns` and keep it out of `public_columns` and of every writable set.
- Create `tests/test_entra_resource_bearer.py` with the live 011 part of `test_resource_migrations` (legacy rows preserved and left unbound, second run a no-op) and a test that the column cannot be written or read through the handler.

**NOT in scope**: writing the binding during sign-in and the lookup (TASK-407); the verifier (TASK-408).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/migrations/sql/identity/011_azure_identity_tenant.sql` | CREATE | Tenant column and lookup index |
| `navigator_auth/migrations/checks.py` | MODIFY | Postcondition for 011 |
| `navigator_auth/models.py` | MODIFY | UserIdentity.azure_tenant_id |
| `navigator_auth/handlers/userattrs.py` | MODIFY | Read-only, non-public column |
| `tests/unit/migrations/test_checks.py` | MODIFY | Postcondition test |
| `tests/unit/migrations/test_catalog.py` | MODIFY | Checksum entry |
| `tests/test_entra_resource_bearer.py` | CREATE | Migration and protected-column tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `ef5383c` (branch `dev`). Use these imports and signatures verbatim. Verify anything
> not listed here before using it.

### Verified Imports
```python
from navigator_auth.models import UserIdentity                         # verified: navigator_auth/handlers/userattrs.py:375 (model reference)
from navigator_auth.handlers.userattrs import UserIdentityHandler      # verified: navigator_auth/handlers/userattrs.py:367
from navigator_auth.migrations.checks import check_postconditions      # verified: tests/unit/migrations/test_checks.py
```

### Existing Signatures to Use
```python
# navigator_auth/models.py
class UserIdentity(SafeModel):                                         # line 78
    provider_user_id: str = Column(required=False, repr=False)         # line 97
    key_version: int = Column(required=False, repr=False)              # line 108
# navigator_auth/handlers/userattrs.py
class UserIdentityHandler(OwnerOrSuperuserGuard, ModelHandler):        # line 367
    credential_columns = frozenset({"access_token", "refresh_token", "id_token", "key_version"})   # line 381
    public_columns = frozenset({ ... })                                # lines 382-400
    readonly_columns = frozenset(                                      # line 411 — a write naming a member is 400 (see :623-632)
# navigator_auth/migrations/checks.py — after TASK-404: _identity_010_unmet and the 010 branch above the 008 branch
# navigator_auth/migrations/sql/identity/004_identity_base_columns.sql — pattern for adding columns to auth.user_identities (read it)
```

### Does NOT Exist
- ~~`azure_tenant_id` anywhere~~ — added here
- ~~a backfill from `auth_data`, a UPN or current settings~~ — forbidden: legacy rows stay unbound until a verified sign-in or re-link
- ~~a unique constraint on the new index~~ — ambiguity is rejected at lookup time (TASK-407), not by the schema

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/migrations/sql/identity/011_azure_identity_tenant.sql",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/migrations/checks.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/models.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/userattrs.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/migrations/test_checks.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/migrations/test_catalog.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_entra_resource_bearer.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/models.py#UserIdentity",
    "sym:navigator_auth/handlers/userattrs.py#UserIdentityHandler",
    "sym:navigator_auth/migrations/checks.py#check_postconditions"
  ]
}
```

---

## Implementation Notes

- Read migration 004 for how this package guards column additions on `auth.user_identities` (the table is created by this package, unlike `auth.api_keys`) and whether an absent table is an error there; follow it.
- Compute the checksum with `sha256sum` after writing the file; insert the catalog entry after the 010 entry.
- `readonly_columns` rejects the key on write; absence from `public_columns` hides it on read — test both, including for a superuser.

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change
> a signature, class name or file path fixed here.

### Steps (in order)
1. Write the SQL, guarding column and index independently.
2. Add the postcondition branch after the 010 branch.
3. Add the model field and the handler protection.
4. Add checksum and tests.

### `navigator_auth/migrations/sql/identity/011_azure_identity_tenant.sql` (CREATE)
```sql
-- FEAT-144: tenant evidence of a verified Azure sign-in. Set only by a trusted login or explicit link,
-- never inferred; legacy rows stay NULL and cannot authenticate resource tokens until re-verified.
ALTER TABLE auth.user_identities ADD COLUMN IF NOT EXISTS azure_tenant_id uuid;
CREATE INDEX IF NOT EXISTS idx_user_identities_azure_resource
    ON auth.user_identities (auth_provider, azure_tenant_id, provider_user_id);
-- FILL IN: if migration 004 wraps its statements in a DO block or tolerates an absent table, use the
-- same guard here instead of the two plain statements — bounded by "follow the existing identity files".
```
**Why**: Both statements are idempotent on their own, so a partial run is repaired by the next one.

### `navigator_auth/migrations/checks.py` (MODIFY)
```python
# occurrences: 1 after TASK-404 (verify: grep -c '    elif key == ("identity", "010_api_keys_rotation.sql"):' navigator_auth/migrations/checks.py)
# BEFORE — insert above `    elif key == ("identity", "010_api_keys_rotation.sql"):`
    elif key == ("identity", "011_azure_identity_tenant.sql"):
        unmet = await _identity_011_unmet(conn)
# FILL IN: define `async def _identity_011_unmet(conn: Any) -> list[str]` next to `_identity_010_unmet`:
# column auth.user_identities.azure_tenant_id present, index idx_user_identities_azure_resource present
# with the three columns in order.
```
**Why**: Same structure as 010 so the two checks read alike.

### `navigator_auth/models.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '    key_version: int = Column(required=False, repr=False)' navigator_auth/models.py — line 108)
# AFTER — insert below that line (inside `class UserIdentity`)
    # FEAT-144: tenant of the verified Azure sign-in that bound this row; never written through the API.
    azure_tenant_id: Optional[UUID] = Column(required=False, repr=False)
```
**Why**: The store reads and writes the column through this model. `Optional` and `UUID` are already used in this file (lines 79, 93).

### `navigator_auth/handlers/userattrs.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '    readonly_columns = frozenset(' navigator_auth/handlers/userattrs.py — line 411)
# FILL IN: add "azure_tenant_id" to the members of that frozenset (read lines 411-420 first) and confirm
# it is in neither `public_columns` (382-400) nor any writable_by_* set.
```
**Why**: An editable tenant would let a user bind their row to any tenant and impersonate its subjects.

### `tests/unit/migrations/test_catalog.py` (MODIFY)
```python
# occurrences: 1 after TASK-404 (verify: grep -c '("identity", "010_api_keys_rotation.sql"):' tests/unit/migrations/test_catalog.py)
# AFTER — insert below the 010 entry
    ("identity", "011_azure_identity_tenant.sql"): "<FILL IN: sha256 of the committed file>",
```
**Why**: Pins the released file; replace the placeholder with the real digest.

### `tests/unit/migrations/test_checks.py` (MODIFY)
```python
# occurrences: 1 after TASK-404 (verify: grep -c 'async def test_api_keys_rotation_postcondition' tests/unit/migrations/test_checks.py)
# AFTER — append after the end of `test_api_keys_rotation_postcondition`
@pytest.mark.asyncio
async def test_azure_identity_tenant_postcondition(fake_conn):
    """Identity 011 fails when the column or the lookup index is missing."""
    file = _file("identity", "011_azure_identity_tenant.sql")
    # FILL IN: column absent -> MigrationError; index absent -> MigrationError; both present -> passes.
```
**Why**: Mirrors the 010 test.

### FILL IN checklist
- [ ] SQL guard form
- [ ] `_identity_011_unmet`
- [ ] `readonly_columns` member
- [ ] checksum
- [ ] test bodies, including `tests/test_entra_resource_bearer.py`

---

## Acceptance Criteria

- [ ] 011 applies on a database with legacy identity rows, keeps them, leaves `azure_tenant_id` NULL, and is a no-op on a second run.
- [ ] The postcondition rejects a missing column or index.
- [ ] A PUT/PATCH naming `azure_tenant_id` is refused for owner and superuser; no GET, list or metadata response contains it.
- [ ] `tests/unit/handlers/test_user_identity_handler_access.py` and the three migration suites pass; files 001–010 unchanged.
- [ ] `ruff check` passes on every Python file this task touches.

---

## Validation Commands

- `pytest tests/test_entra_resource_bearer.py -q`
- `pytest tests/unit/migrations/test_checks.py -q`
- `pytest tests/unit/migrations/test_catalog.py -q`
- `pytest tests/unit/migrations/test_runner.py -q`
- `pytest tests/unit/handlers/test_user_identity_handler_access.py -q`

---

## Test Specification

```python
# tests/test_entra_resource_bearer.py
import pytest
from navigator_auth.handlers.userattrs import UserIdentityHandler

def test_tenant_column_is_protected():
    assert "azure_tenant_id" in UserIdentityHandler.readonly_columns
    assert "azure_tenant_id" not in UserIdentityHandler.public_columns

@pytest.mark.asyncio
async def test_resource_migrations_011_live():
    ...  # FILL IN: live_admin_dsn(); apply through the runner; legacy row preserved and unbound; repeat is a no-op
```

---

## Agent Instructions

1. Work in the FEAT-144 feature worktree
   (`parrot sdd worktree ensure --slug entra-resource-bearer-apikey-rotation --feature-id FEAT-144`), never on `dev`.
2. Read the spec section named in Context. Check every `Depends-on` task is `done` in
   `sdd/tasks/index/entra-resource-bearer-apikey-rotation.json`.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Implement from the blueprint, complete every `FILL IN`, run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-406 entra-resource-bearer-apikey-rotation verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-406
- Feature: entra-resource-bearer-apikey-rotation
- Implementation SHA: d5386de9984587ff36dd50b3ce8ebbbcce8735dc
- Closed at (UTC): 2026-12-28T16:02:52+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_token_exchange_integration.py (4 tests) :: command=pytest tests/test_token_exchange_integration.py -q :: prerequisite=local PostgreSQL with identity migration 011 applied; tests/test_entra_resource_bearer.py::test_resource_migrations_011_live :: command=pytest tests/test_entra_resource_bearer.py -q :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 716s · Tokens: n/a |
