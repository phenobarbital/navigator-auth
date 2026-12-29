# TASK-404: Migration 010: rotated_from lineage on auth.api_keys

**Feature**: FEAT-144 — Entra resource bearer, Basic-transported API keys and API-key rotation
**Spec**: `sdd/specs/entra-resource-bearer-apikey-rotation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 5, last rule (AC7). Rotation needs a record that one key replaced another and a guarantee that a key has at most one successor. This task ships the schema only; the endpoint is TASK-405.

---

## Scope

- Create `navigator_auth/migrations/sql/identity/010_api_keys_rotation.sql`: nullable UUID `rotated_from` on `auth.api_keys` and the unique partial index `uq_api_keys_rotated_from` on `(rotated_from) WHERE rotated_from IS NOT NULL`. No-op when the table is absent. Column and index guarded independently so a half-applied state is repaired by a re-run.
- Add the 010 postcondition to `check_postconditions`: table present ⇒ column present and the index exists, is unique, and has the expected definition.
- Add the 010 checksum to `RELEASED` in `tests/unit/migrations/test_catalog.py` and a postcondition test next to the 009 one.
- Create `tests/test_apikey_rotation.py` with `test_rotation_migration_sql` (static SQL assertions) and the live part of `test_resource_migrations` for 010 (absent table, column without index, idempotent second run), using `tests/unit/migrations/_live.py`.

**NOT in scope**: the `APIKey` model, `_COLUMNS` and the endpoint (TASK-405); migration 011 (TASK-406). Released migrations 001–009 stay byte-for-byte.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/migrations/sql/identity/010_api_keys_rotation.sql` | CREATE | Lineage column and unique partial index |
| `navigator_auth/migrations/checks.py` | MODIFY | Postcondition for 010 |
| `tests/unit/migrations/test_checks.py` | MODIFY | Postcondition test |
| `tests/unit/migrations/test_catalog.py` | MODIFY | Checksum entry |
| `tests/test_apikey_rotation.py` | CREATE | Migration SQL and live tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `ef5383c` (branch `dev`). Use these imports and signatures verbatim. Verify anything
> not listed here before using it.

### Verified Imports
```python
from navigator_auth.migrations.checks import check_postconditions     # verified: tests/unit/migrations/test_checks.py (used at :318)
from navigator_auth.migrations.errors import MigrationError           # (unverified — check before use: copy the import line from tests/unit/migrations/test_checks.py)
from tests.unit.migrations._live import live_admin_dsn, with_database  # verified: tests/unit/migrations/_live.py:24, :32 — copy the import form other live tests use
```

### Existing Signatures to Use
```python
# navigator_auth/migrations/sql/identity/009_api_keys_expiration.sql — the pattern (DO $$ ... to_regclass('auth.api_keys') IS NULL -> RETURN ...)
# navigator_auth/migrations/checks.py
async def relation_exists(conn: Any, schema: str, name: str) -> bool:                      # line 145
async def column_not_null(conn: Any, schema: str, table: str, column: str) -> bool | None: # line 150 (None = column absent)
async def has_unique_on(conn: Any, schema: str, table: str, column: str) -> bool:          # line 156
async def check_postconditions(conn: Any, file: MigrationFile) -> None:                     # line 314
    elif key == ("identity", "009_api_keys_expiration.sql"):                               # line 335
    elif key == ("identity", "008_vw_users.sql"):                                          # line 342
# tests/unit/migrations/test_checks.py
def _file(migration_set: str, filename: str) -> MigrationFile:                              # line 20
async def test_api_keys_expiration_postcondition(fake_conn):                                # line 332 (fake_conn.relations, fake_conn.respond("pg_attribute", {...}))
# tests/unit/migrations/test_catalog.py
RELEASED = { ... ("identity", "009_api_keys_expiration.sql"): "dff48396...", ("passkey", "001_passkey_credentials.sql"): ... }   # lines 17-42 (ordered: vault, identity, passkey)
```

### Does NOT Exist
- ~~`auth.api_keys.rotated_from`, `uq_api_keys_rotated_from`~~ — added here
- ~~DDL for `auth.api_keys` in this package~~ — the platform owns the table; an absent table is a completed no-op
- ~~a foreign key from `rotated_from` to `device_id`~~ — not specified; do not add one
- ~~an index-definition helper in `checks.py`~~ — `has_unique_on` checks constraints on a column; read it and add a small helper for the partial index if it does not cover one

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/migrations/sql/identity/010_api_keys_rotation.sql",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/migrations/checks.py",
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
      "path": "tests/test_apikey_rotation.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/migrations/checks.py#check_postconditions"
  ]
}
```

---

## Implementation Notes

- After writing the SQL file compute its checksum with `sha256sum navigator_auth/migrations/sql/identity/010_api_keys_rotation.sql` and paste the first field into `RELEASED`; check how `test_catalog.py` computes checksums (raw bytes or normalised) before trusting the tool.
- `RELEASED` is ordered: insert 010 after 009 and before the passkey entry.
- Live tests skip without `NAVAUTH_MIGRATIONS_TEST_DSN`; a skip is not release evidence — say in the Completion Note whether they ran.
- Never touch an existing database: use the helpers that create a throwaway one.

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change
> a signature, class name or file path fixed here.

### Steps (in order)
1. Write the SQL with two independent guards — *why*: a crash between column and index must be repairable.
2. Add the postcondition branch.
3. Compute the checksum and add the catalog entry.
4. Write the unit and live tests.

### `navigator_auth/migrations/sql/identity/010_api_keys_rotation.sql` (CREATE)
```sql
-- FEAT-144: API-key rotation. rotated_from names the key a successor replaced; a key has at most one
-- successor. No-op when the table is absent (it has no DDL in this package). The column and the index
-- are guarded separately, so a partially applied run is completed by the next one.
DO $$
BEGIN
    IF to_regclass('auth.api_keys') IS NULL THEN
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = to_regclass('auth.api_keys') AND attname = 'rotated_from' AND NOT attisdropped
    ) THEN
        ALTER TABLE auth.api_keys ADD COLUMN rotated_from uuid;
    END IF;
    IF to_regclass('auth.uq_api_keys_rotated_from') IS NULL THEN
        CREATE UNIQUE INDEX uq_api_keys_rotated_from
            ON auth.api_keys (rotated_from) WHERE rotated_from IS NOT NULL;
    END IF;
END $$;
```
**Why**: Same shape as 009. The unique partial index is what makes "one successor" hold under concurrent rotations.

### `navigator_auth/migrations/checks.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '    elif key == ("identity", "008_vw_users.sql"):' navigator_auth/migrations/checks.py — line 342)
# BEFORE — insert above `    elif key == ("identity", "008_vw_users.sql"):`
    elif key == ("identity", "010_api_keys_rotation.sql"):
        # An absent table is fine: it belongs to the platform and is optional.
        if await relation_exists(conn, "auth", "api_keys"):
            unmet = await _identity_010_unmet(conn)

# occurrences: 1 (verified: grep -c '^async def _tables_unmet' navigator_auth/migrations/checks.py — line 309)
# BEFORE — insert above `async def _tables_unmet(conn: Any, schema: str, tables: tuple[str, ...]) -> list[str]:`
async def _identity_010_unmet(conn: Any) -> list[str]:
    """Return what migration 010 left undone on an existing ``auth.api_keys``."""
    unmet: list[str] = []
    if await column_not_null(conn, "auth", "api_keys", "rotated_from") is None:
        unmet.append("auth.api_keys.rotated_from is missing")
    # FILL IN: index `uq_api_keys_rotated_from` exists, is unique, covers (rotated_from) and carries the
    # partial predicate — read pg_index/pg_get_indexdef; message "index uq_api_keys_rotated_from is
    # missing or has the wrong definition".
    return unmet
```
**Why**: A wrong or missing index would let two successors exist; the postcondition keeps the file pending until it is right.

### `tests/unit/migrations/test_catalog.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '("identity", "009_api_keys_expiration.sql"): "dff48396' tests/unit/migrations/test_catalog.py — line 40)
# AFTER — insert below that line
    ("identity", "010_api_keys_rotation.sql"): "<FILL IN: sha256 of the committed file>",
```
**Why**: The catalog test pins every released file. Replace the placeholder with the real digest before committing — a placeholder fails the suite.

### `tests/unit/migrations/test_checks.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'file = _file("identity", "009_api_keys_expiration.sql")' tests/unit/migrations/test_checks.py — line 334)
# AFTER — append a new test after the end of `test_api_keys_expiration_postcondition` (its last line is
# `    await check_postconditions(fake_conn, file)` at line 349; insert after the blank lines that follow)
@pytest.mark.asyncio
async def test_api_keys_rotation_postcondition(fake_conn):
    """Identity 010 fails only when the table exists without the column or the unique partial index."""
    file = _file("identity", "010_api_keys_rotation.sql")
    # FILL IN: table absent -> passes; column absent -> MigrationError "rotated_from is missing";
    # column present, index absent or wrong -> MigrationError; both right -> passes. Use fake_conn.respond
    # exactly as the 009 test does.
```
**Why**: Mirrors the 009 test so the fake connection is used the way it already works.

### FILL IN checklist
- [ ] index check in `_identity_010_unmet`
- [ ] checksum value
- [ ] `test_api_keys_rotation_postcondition` body
- [ ] `tests/test_apikey_rotation.py`: `test_rotation_migration_sql` and the live 010 cases

---

## Acceptance Criteria

- [ ] Applying 010 on a database without `auth.api_keys` is a no-op that completes.
- [ ] On an existing table it adds the column and the index; a second run changes nothing.
- [ ] A table that already has the column but no index gets the index.
- [ ] The postcondition rejects a missing column, a missing index and a non-unique or non-partial index.
- [ ] `tests/unit/migrations/test_catalog.py`, `test_checks.py` and `test_runner.py` pass; files 001–009 are unchanged (`git diff --stat` shows none).
- [ ] `ruff check` passes on every Python file this task touches.

---

## Validation Commands

- `pytest tests/test_apikey_rotation.py -q`
- `pytest tests/unit/migrations/test_checks.py -q`
- `pytest tests/unit/migrations/test_catalog.py -q`
- `pytest tests/unit/migrations/test_runner.py -q`

---

## Test Specification

```python
# tests/test_apikey_rotation.py
from pathlib import Path
import pytest

SQL = Path(__file__).resolve().parents[1] / "navigator_auth/migrations/sql/identity/010_api_keys_rotation.sql"

def test_rotation_migration_sql():
    text = SQL.read_text()
    assert "to_regclass('auth.api_keys') IS NULL" in text
    assert "ADD COLUMN rotated_from uuid" in text
    assert "CREATE UNIQUE INDEX uq_api_keys_rotated_from" in text and "WHERE rotated_from IS NOT NULL" in text

@pytest.mark.asyncio
async def test_resource_migrations_010_live():
    ...  # FILL IN: live_admin_dsn(); throwaway database; absent table, existing column without index,
         # idempotent second application, wrong schema rejected by the postcondition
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
   `parrot sdd task close TASK-404 entra-resource-bearer-apikey-rotation verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-404
- Feature: entra-resource-bearer-apikey-rotation
- Implementation SHA: 1c6221752c0f65a21bf2c285f3239456f17648a0
- Closed at (UTC): 2026-12-28T15:49:14+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_apikey_rotation.py::test_resource_migrations_010_live :: command=pytest tests/test_apikey_rotation.py -q :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 128s · Tokens: n/a |
