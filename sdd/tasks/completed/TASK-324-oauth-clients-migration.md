# TASK-324: Migrate OAuth2 registrations to oauth_clients

**Feature**: FEAT-136 — OAuth2 clients in their own table (hard cut from auth.clients)
**Spec**: `sdd/specs/oauth2-clients-table.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

§2 and M1 move registrations out of the platform tenant table. The migration runner wraps each file in one transaction and can continue after an earlier failure.

## Scope

**Ladder**: R7 · reuses `catalog.discover` — verified: `navigator_auth/migrations/catalog.py:62`; `render_sql` — verified: `navigator_auth/migrations/catalog.py:116`. Nothing creates the table: Does NOT Exist `{schema}.oauth_clients` (query: `grep -rn "oauth_clients" navigator_auth/`) · est. ~120 LOC

Implement guarded 002 in the exact five-step order. Update the whole-set live test and cover rollback, key targets and retained tenants in isolated PostgreSQL databases.

**NOT in scope**: Changes to 001, runner, production databases, seed credentials or data transfer.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/migrations/sql/oauth2/002_oauth_clients.sql` | CREATE | Implement the five ordered changes and guard every replay-sensitive operation. |
| `tests/unit/migrations/test_oauth_clients_sql.py` | CREATE | Exercise discovery, rendered SQL and four live scenarios. |
| `tests/unit/migrations/test_oauth2_sql.py` | MODIFY | Correct the expected file sequence and final tenant shape. |

## Codebase Contract (Anti-Hallucination)

Verified on `dev` at `0c50d0b` including PR #698. Recheck dependency outputs before editing.

### Verified Imports

```python
import re

import asyncpg
import pytest

from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from navigator_auth.migrations.catalog import render_sql, set_dir, set_filenames
from navigator_auth.migrations.checks import qualified
from navigator_auth.migrations.runner import get_status, upgrade

from ._live import provision_base_tables, runtime_role, throwaway_database
```

### Existing Signatures to Use

- `navigator_auth/migrations/catalog.py:46` · `def set_dir(migration_set: str) -> Path:`
- `navigator_auth/migrations/catalog.py:57` · `def set_filenames(migration_set: str) -> tuple[str, ...]:`
- `navigator_auth/migrations/catalog.py:62` · `def discover(sets: Iterable[str] | None = None) -> tuple[MigrationFile, ...]:`
- `navigator_auth/migrations/catalog.py:116` · `def render_sql(sql: str) -> str:`
- `navigator_auth/migrations/checks.py:113` · `def qualified(schema: str, name: str) -> str:`
- `navigator_auth/migrations/runner.py:165` · `async def get_status(conn: Any, sets: Iterable[str] | None = None) -> list[MigrationStatus]:`
- `navigator_auth/migrations/runner.py:278` · `async def upgrade( conn: Any, sets: Iterable[str] | None = None, *, runtime_role: str, reapply_changed: bool = False, fail_fast: bool = False, lock_timeout: float = LOCK_TIMEOUT_SECONDS, lock_poll: float = LOCK_POLL_SECONDS, ) -> UpgradeReport:`
- `navigator_auth/migrations/runner.py:224` · `async def _apply_file(conn: Any, file: MigrationFile, runtime_role: str) -> MigrationResult:`
- `tests/unit/migrations/_live.py:44` · `async def throwaway_database() -> AsyncIterator[str]:`
- `tests/unit/migrations/_live.py:73` · `async def runtime_role(admin_conn: asyncpg.Connection) -> AsyncIterator[tuple[str, str]]:`
- `tests/unit/migrations/_live.py:87` · `async def provision_base_tables( conn: asyncpg.Connection, *, legacy_identity: bool = False, with_oauth_base: bool = True, ) -> None:`
- `tests/unit/migrations/test_oauth2_sql.py:81` · `async def test_oauth2_completion_live() -> None:`
- `navigator_auth/conf.py:34` · `AUTH_DB_SCHEMA = config.get("AUTH_DB_SCHEMA", fallback="auth")`
- `navigator_auth/conf.py:35` · `AUTH_USERS_TABLE = config.get("AUTH_USERS_TABLE", fallback="users")`

### Does NOT Exist

There is no oauth_clients table or standalone backend DDL. The grant client_id is a VARCHAR without a tenant FK. See 001 lines 120, 142, 157, 173, 199 and 216.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/migrations/sql/oauth2/002_oauth_clients.sql",
      "action": "CREATE"
    },
    {
      "path": "tests/unit/migrations/test_oauth_clients_sql.py",
      "action": "CREATE"
    },
    {
      "path": "tests/unit/migrations/test_oauth2_sql.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/migrations/catalog.py#set_dir",
    "sym:navigator_auth/migrations/catalog.py#set_filenames",
    "sym:navigator_auth/migrations/catalog.py#discover",
    "sym:navigator_auth/migrations/catalog.py#render_sql",
    "sym:navigator_auth/migrations/checks.py#qualified",
    "sym:navigator_auth/migrations/runner.py#get_status",
    "sym:navigator_auth/migrations/runner.py#upgrade",
    "sym:navigator_auth/migrations/runner.py#_apply_file",
    "sym:tests/unit/migrations/_live.py#throwaway_database",
    "sym:tests/unit/migrations/_live.py#runtime_role",
    "sym:tests/unit/migrations/_live.py#provision_base_tables",
    "sym:tests/unit/migrations/test_oauth2_sql.py#test_oauth2_completion_live",
    "sym:navigator_auth/conf.py#AUTH_DB_SCHEMA",
    "sym:navigator_auth/conf.py#AUTH_USERS_TABLE"
  ]
}
```

## Implementation Notes

The catalog discovers 002 after existing 001. Live tests use unique disposable databases and roles.

Keep the scope within the table. Preserve unrelated behavior and avoid logging credentials or raw database errors. Run each test file in a separate process.

## Implementation Blueprint

### Steps (in order)

1. Guard both prerequisites and preserve the runner transaction so a missing relation cannot allow a partial purge.
2. Use column and relation identities for the four FK replacements because platform constraint names vary. Preserve the textual grant join.
3. Exercise a database at 001 and an empty catalog separately because the runner can continue after 001 fails.

### `navigator_auth/migrations/sql/oauth2/002_oauth_clients.sql` (CREATE)

```sql
-- OAuth2 registration cutover, managed by the catalog.
DO $$
BEGIN
    IF to_regclass('{schema}.clients') IS NULL
       OR to_regclass('{schema}.{users_table}') IS NULL THEN
        RETURN;
    END IF;
    -- FILL IN: AC 4, empty oauth_refresh_tokens, oauth_access_tokens,
    -- oauth_device_codes, oauth_grants, client_access in that order.
    -- Delete only dcr rows while the registration_source column exists.
    CREATE TABLE IF NOT EXISTS {schema}.oauth_clients (
        oauth_client_id            BIGSERIAL PRIMARY KEY,                 -- internal key  → OAuthClient.client_pk
        client_uid                 VARCHAR(255) NOT NULL UNIQUE,          -- wire client_id → OAuthClient.client_id
        client_id                  INTEGER NOT NULL
                                   REFERENCES {schema}.clients(client_id) ON DELETE CASCADE,  -- tenant → OAuthClient.tenant_id
        client_name                VARCHAR(255) NOT NULL,
        client_secret              VARCHAR(255),                          -- NULL for public clients
        client_type                VARCHAR(50)  NOT NULL DEFAULT 'public',
        redirect_uris              JSONB NOT NULL DEFAULT '[]'::jsonb,
        policy_uri                 VARCHAR(255),
        client_logo_uri            VARCHAR(255),
        user_id                    INTEGER REFERENCES {schema}.{users_table}(user_id) ON DELETE CASCADE,
        default_scopes             JSONB NOT NULL DEFAULT '["default"]'::jsonb,
        allowed_grant_types        JSONB NOT NULL DEFAULT '[]'::jsonb,
        token_endpoint_auth_method VARCHAR(64),
        registration_source        VARCHAR(32) NOT NULL DEFAULT 'static',
        enforce_access_gate        BOOLEAN NOT NULL DEFAULT FALSE,
        is_active                  BOOLEAN NOT NULL DEFAULT TRUE,
        expiration_date            TIMESTAMP WITHOUT TIME ZONE,
        created_at                 TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT NOW(),
        updated_at                 TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_oauth_clients_client ON {schema}.oauth_clients (client_id);
    CREATE INDEX IF NOT EXISTS idx_oauth_clients_registration_source
        ON {schema}.oauth_clients (registration_source);
    -- FILL IN: AC 1/5, resolve old client_id FKs through pg_constraint
    -- and pg_attribute on the four integer references. Quote discovered names.
    -- Add each missing <table>_oauth_client_fkey to oauth_clients(oauth_client_id)
    -- ON DELETE CASCADE. Replays must not duplicate keys.
    DROP INDEX IF EXISTS {schema}.idx_clients_registration_source;
    -- FILL IN: AC 3, DROP COLUMN IF EXISTS for precisely the twelve names in §2.
END
$$;
```

**Why** — Keep ON DELETE CASCADE on the declared FKs only. Never cascade DROP or DELETE. Let dependent views or platform references abort the transaction.

### `tests/unit/migrations/test_oauth_clients_sql.py` (CREATE)

```python
"""Verify the managed cutover on disposable databases."""
import re

import asyncpg
import pytest

from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from navigator_auth.migrations.catalog import render_sql, set_dir, set_filenames
from navigator_auth.migrations.checks import qualified
from navigator_auth.migrations.runner import get_status, upgrade

from ._live import provision_base_tables, runtime_role, throwaway_database

SQL_PATH = set_dir("oauth2") / "002_oauth_clients.sql"


def test_002_is_discovered_after_001() -> None:
    """Check ordered discovery."""
    # FILL IN: assert the last two set_filenames entries, AC 2.


def test_002_has_no_literal_schema_and_no_cascade() -> None:
    """Allow cascading FK actions only."""
    # FILL IN: check raw placeholders and rendered statements, AC 1/5.


@pytest.mark.asyncio
async def test_002_live_final_shape() -> None:
    """Verify all columns, indexes, key endpoints and nullability."""
    # FILL IN: use throwaway_database, asyncpg.connect, provision_base_tables,
    # runtime_role and upgrade. Check pending then applied via get_status, AC 1–3.


@pytest.mark.asyncio
async def test_002_live_purges_and_deletes_dcr_rows() -> None:
    """Retain a static tenant while clearing all five dependent tables."""
    # FILL IN: seed the 001 shape before applying 002, AC 4.


@pytest.mark.asyncio
async def test_002_live_is_idempotent() -> None:
    """Replay the rendered SQL twice and verify stable constraints."""
    # FILL IN: exercise actual SQL as well as a ledger-skipped upgrade, AC 5.


@pytest.mark.asyncio
async def test_002_live_fails_when_a_view_depends_on_a_column() -> None:
    """Rollback restores data and leaves 002 pending."""
    # FILL IN: block a dropped column with a view, check rollback and retry, AC 5.
```

**Why** — Exercise the real ledger and transaction behavior. Close connections in finally before disposing the role and database.

### `tests/unit/migrations/test_oauth2_sql.py` (MODIFY)

```python
# Anchor `async def test_oauth2_completion_live() -> None:` (tests/unit/migrations/test_oauth2_sql.py:81, occurrences: 1 via grep -Fxc)
# Anchor `                assert [result.file.filename for result in repaired.applied] == ["001_oauth2_schema.sql"]` (tests/unit/migrations/test_oauth2_sql.py:101, occurrences: 1 via grep -Fxc)
# UPDATE test_oauth2_completion_live. Isolate the intentional 001 failure
# with fail_fast=True. Preserve the pending-ledger and repair assertions.
# FILL IN: require 001 then 002 in repaired.applied and assert the §2 kept
# columns on clients. Keep the 001-only source tests unchanged. Move direct
# replays of 001 to the pre-002 phase or an isolated 001 database (AC 1–5).
```

**Why** — Reapplying 001 after the cutover would recreate the columns and invalidate the final-state check.

### FILL IN checklist

- [ ] `navigator_auth/migrations/sql/oauth2/002_oauth_clients.sql` — Implement the five ordered changes and guard every replay-sensitive operation. Verify against AC 1–5.
- [ ] `tests/unit/migrations/test_oauth_clients_sql.py` — Exercise discovery, rendered SQL and four live scenarios. Verify against AC 1–5.
- [ ] `tests/unit/migrations/test_oauth2_sql.py` — Correct the expected file sequence and final tenant shape. Verify against AC 1–5.

## Acceptance Criteria

- [ ] AC 1–5 — The managed upgrade creates the exact §2 shape, including both new indexes, a nonunique tenant FK, a unique uid and four corrected dependent keys.
- [ ] Keep all seven named tenant columns and platform data. Drop only the twelve specified fields, purge the five tables and remove only DCR tenants.
- [ ] Verify a blocked upgrade restores rows, columns, keys and ledger state. A successful replay produces no duplicate objects.

## Validation Commands

- `pytest tests/unit/migrations/test_oauth_clients_sql.py -q`
- `pytest tests/unit/migrations/test_oauth2_sql.py -q`
- `pytest tests/unit/migrations/test_catalog.py -q`

## Test Specification

Use NAVAUTH_MIGRATIONS_TEST_DSN only through the disposable helpers. Arrange a genuine 001 state by limiting discovery in test setup, then restore discovery before upgrade. Include missing prerequisites, a referencing row and two registrations of one tenant. Report live skips explicitly.

## Agent Instructions

1. Use the FEAT-136 worktree created by `$sdd-start TASK-324`. Check dependencies in `sdd/tasks/index/oauth2-clients-table.json` and record the in-progress state there.
2. Read the spec and recheck all anchors and imports. Refresh stale contracts before editing. Complete every planning gap within the listed targets.
3. Run the validation commands separately and record evidence, including skips, under `artifacts/logs/`. Commit only declared implementation files.
4. Use `parrot sdd task finalize` with real TaskCompletionEvidence and the implementation HEAD. It owns the state transition and completion note.

## Completion Note


- Task: TASK-324
- Feature: oauth2-clients-table
- Implementation SHA: 702bcb2d29abba1478380ac3efebd9599e5488e2
- Closed at (UTC): 2026-12-26T16:32:33+00:00
- Fix commits: 702bcb2d29abba1478380ac3efebd9599e5488e2

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| host_deferred | tests/unit/migrations/test_oauth_clients_sql.py (7 live tests) :: command=pytest tests/unit/migrations/test_oauth_clients_sql.py -q :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN; tests/unit/migrations/test_oauth2_sql.py::test_oauth2_completion_live :: command=pytest tests/unit/migrations/test_oauth2_sql.py -q :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 505.873s · Tokens: n/a |
