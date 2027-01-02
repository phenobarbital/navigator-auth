# TASK-442: Install tenant resources and read-only grants

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

Registration and resource IDs are tenant-local references. Enforce ownership in PostgreSQL so a malformed admin write cannot join different tenants.

M1 · Tenant registry and policy. Spec §§2–4 and AC4, AC8, AC10 govern this slice.

## Scope

**Ladder**: R7 · reuses `_introspection_registry` — verified: `navigator_auth/backends/oauth2/backend.py:217`. Does NOT Exist `oauth_client_resources` (query: `rg 'oauth_client_resources' navigator_auth tests`) · est. ~240 LOC

The estimate covers the entire module. This task covers the following portion.

- Create both registry relations.
- Guard the upgrade and verify catalog shape.
- Grant SELECT through the read-only path.
- Index 003 and describe upgrade checks.
- Extend discovery and 001 upgrade assertions.
- Exercise the live migration with a runtime role.

**NOT in scope** — Policy decisions, new client provisioning and edits to 001 or 002.

**Scheduling** — Apply 003 and its runtime grants only against disposable databases. Shared DDL and role changes require exclusive execution.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/migrations/sql/oauth2/003_oauth_resources.sql` | CREATE | Create both registry relations |
| `navigator_auth/migrations/checks.py` | MODIFY | Guard the upgrade and verify catalog shape |
| `navigator_auth/migrations/access.py` | MODIFY | Grant SELECT through the read-only path |
| `docs/migrations/README.md` | MODIFY | Index 003 and describe upgrade checks |
| `tests/unit/migrations/test_oauth_clients_sql.py` | MODIFY | Extend discovery and 001 upgrade assertions |
| `tests/unit/migrations/test_oauth2_sql.py` | MODIFY | Exercise the live migration with a runtime role |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from typing import Any  # verified: navigator_auth/migrations/cli.py:11
from .catalog import MigrationFile  # verified: navigator_auth/migrations/checks.py:15
from .runner import MigrationError, ledger_name, quote_ident  # verified: navigator_auth/migrations/checks.py:16
```

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/migrations/catalog.py:62` | `discover` | `def discover(sets: Iterable[str] \| None = None) -> tuple[MigrationFile, ...]:` |
| `navigator_auth/migrations/checks.py:194` | `check_prerequisites` | `async def check_prerequisites(conn: Any, file: MigrationFile) -> None:` |
| `navigator_auth/migrations/checks.py:368` | `check_postconditions` | `async def check_postconditions(conn: Any, file: MigrationFile) -> None:` |
| `navigator_auth/migrations/access.py:119` | `grant_runtime_access` | `async def grant_runtime_access(conn: Any, migration_set: str, role: str) -> None:` |
| `navigator_auth/migrations/access.py:175` | `missing_runtime_access` | `async def missing_runtime_access(conn: Any, migration_set: str, role: str) -> list[str]:` |
| `navigator_auth/migrations/access.py:104` | `existing_views` | `async def existing_views(conn: Any, migration_set: str) -> list[tuple[str, str]]:` |
| `tests/unit/migrations/test_oauth_clients_sql.py:38` | `test_002_is_discovered_after_001` | `def test_002_is_discovered_after_001() -> None:` |
| `tests/unit/migrations/test_oauth2_sql.py:81` | `test_oauth2_completion_live` | `async def test_oauth2_completion_live() -> None:` |
| `tests/unit/migrations/test_oauth_clients_sql.py:73` | `_upgrade_from_001` | `async def _upgrade_from_001(conn: asyncpg.Connection, role: str, monkeypatch: pytest.MonkeyPatch) -> None:` |
| `navigator_auth/migrations/access.py:54` | `RUNTIME_VIEWS` | `RUNTIME_VIEWS: dict[str, tuple[tuple[str, str], ...]] = {` |

### Does NOT Exist

- M1 — `oauth_client_resources` (migration, checks and decision). Query `rg 'oauth_client_resources' navigator_auth tests`.
- No read-only OAuth resource entries exist in RUNTIME_VIEWS.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/migrations/sql/oauth2/003_oauth_resources.sql",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/migrations/checks.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/migrations/access.py",
      "action": "MODIFY"
    },
    {
      "path": "docs/migrations/README.md",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/migrations/test_oauth_clients_sql.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/migrations/test_oauth2_sql.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/migrations/catalog.py#discover",
    "sym:navigator_auth/migrations/checks.py#check_prerequisites",
    "sym:navigator_auth/migrations/checks.py#check_postconditions",
    "sym:navigator_auth/migrations/access.py#grant_runtime_access",
    "sym:navigator_auth/migrations/access.py#missing_runtime_access",
    "sym:navigator_auth/migrations/access.py#existing_views",
    "sym:tests/unit/migrations/test_oauth_clients_sql.py#test_002_is_discovered_after_001",
    "sym:tests/unit/migrations/test_oauth2_sql.py#test_oauth2_completion_live",
    "sym:tests/unit/migrations/test_oauth_clients_sql.py#_upgrade_from_001",
    "sym:navigator_auth/migrations/access.py#RUNTIME_VIEWS"
  ]
}
```

## Implementation Notes

Follow the catalog placeholder and quote identifiers through the existing runner. Inspect 002 for registration types. Use the ordered pair (tenant_id, resource_id) for ownership and (client_id, oauth_client_id) on the registration side.

## Implementation Blueprint

### Steps (in order)

1. Create both registry relations. Composite foreign keys reject cross-tenant references even when two tenants use the same URI.
2. Guard the upgrade and verify catalog shape. A same-named table cannot establish a successful cutover.
3. Grant SELECT through the read-only path. The writable table path also grants DML and sequence privileges.
4. Index 003 and describe upgrade checks. The migration README is tested against discovery.
5. Extend discovery and 001 upgrade assertions. The current tail assertion and _upgrade_from_001 both pin the old catalog.
6. Exercise the live migration with a runtime role. A successful catalog entry alone misses excessive grants.

### `navigator_auth/migrations/sql/oauth2/003_oauth_resources.sql` (CREATE)

```sql
CREATE UNIQUE INDEX IF NOT EXISTS oauth_clients_tenant_registration
    ON {schema}.oauth_clients (client_id, oauth_client_id);
CREATE TABLE IF NOT EXISTS {schema}.oauth_resources (
    resource_id bigserial PRIMARY KEY,
    tenant_id integer NOT NULL REFERENCES {schema}.clients(client_id),
    uri text COLLATE "C" NOT NULL,
    name text NOT NULL CHECK (btrim(name) <> ''),
    is_active boolean NOT NULL DEFAULT true,
    allow_device boolean NOT NULL DEFAULT false,
    cleanup_pending boolean NOT NULL DEFAULT false,
    UNIQUE (tenant_id, uri), UNIQUE (tenant_id, resource_id)
);
CREATE TABLE IF NOT EXISTS {schema}.oauth_client_resources (
    tenant_id integer NOT NULL,
    oauth_client_id bigint NOT NULL,
    resource_id bigint NOT NULL,
    status text NOT NULL CHECK (status IN ('granted','denied','revoking')),
    actor text NOT NULL, changed_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (oauth_client_id, resource_id),
    FOREIGN KEY (tenant_id, resource_id)
        REFERENCES {schema}.oauth_resources (tenant_id, resource_id),
    FOREIGN KEY (tenant_id, oauth_client_id)
        REFERENCES {schema}.oauth_clients (client_id, oauth_client_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS oauth_bindings_by_target
    ON {schema}.oauth_client_resources (tenant_id, resource_id);
-- FILL IN: Verify nonempty canonical URIs and immutable ownership under the admin write contract. Replay
--   without changing data or the first two migrations. (AC4, AC8, AC10)
```

**Why** — Composite foreign keys reject cross-tenant references even when two tenants use the same URI.

### `navigator_auth/migrations/checks.py` (MODIFY)

```python
# MODIFY at `OAUTH_CLIENTS_FILE = ("oauth2", "002_oauth_clients.sql")` (verified: navigator_auth/migrations/checks.py:23)
# occurrences: 1 (verified: grep -Fc -- 'OAUTH_CLIENTS_FILE = ("oauth2", "002_oauth_clients.sql")' navigator_auth/migrations/checks.py)
async def check_prerequisites(conn: Any, file: MigrationFile) -> None:
    """Reject 003 before successful 002. Never modify data on prerequisite failure."""

async def check_postconditions(conn: Any, file: MigrationFile) -> None:
    """Reject incomplete tables, tenant keys, constraints or indexes before recording success."""
# FILL IN: Branch on 003. Require the 002 ledger entry and real oauth_clients relation before DDL. Inspect
#   column types, defaults, unique pairs, composite FK order, status constraint and withdrawal index
#   before success. (AC4, AC8, AC10)
```

**Why** — A same-named table cannot establish a successful cutover.

### `navigator_auth/migrations/access.py` (MODIFY)

```python
# MODIFY at `async def grant_runtime_access(conn: Any, migration_set: str, role: str) -> None:` (verified: navigator_auth/migrations/access.py:119)
# occurrences: 1 (verified: grep -Fc -- 'async def grant_runtime_access(conn: Any, migration_set: str, role: str) -> None:' navigator_auth/migrations/access.py)
# Extend RUNTIME_VIEWS beside the existing identity entry
RUNTIME_VIEWS["oauth2"] = (
    (AUTH_DB_SCHEMA, "oauth_resources"),
    (AUTH_DB_SCHEMA, "oauth_client_resources"),
)
# FILL IN: Resolve the runtime schema in existing_views for both grant and missing-access checks. Verify
#   absence of write privileges on each relation without broadening TABLE_PRIVILEGES. (AC4, AC8, AC10)
```

**Why** — The writable table path also grants DML and sequence privileges.

### `docs/migrations/README.md` (MODIFY)

```markdown
<!-- MODIFY at `## Adding a migration` (verified: docs/migrations/README.md:115) -->
<!-- occurrences: 1 (verified: grep -Fc -- '## Adding a migration' docs/migrations/README.md) -->
- `oauth2/003_oauth_resources.sql` adds tenant resources and bindings after 002.
  Grant the runtime role SELECT on both tables. Use an admin connection for writes.
<!-- FILL IN: Place beside 002 before the anchored heading. Include fresh, upgraded, alternate-schema and -->
<!--   reapply checks. (AC4, AC8, AC10) -->
```

**Why** — The migration README is tested against discovery.

### `tests/unit/migrations/test_oauth_clients_sql.py` (MODIFY)

```python
# MODIFY at `def test_002_is_discovered_after_001() -> None:` (verified: tests/unit/migrations/test_oauth_clients_sql.py:38)
# occurrences: 1 (verified: grep -Fc -- 'def test_002_is_discovered_after_001() -> None:' tests/unit/migrations/test_oauth_clients_sql.py)
assert set_filenames("oauth2")[-3:] == (
    "001_oauth2_schema.sql", "002_oauth_clients.sql", "003_oauth_resources.sql",
)
# FILL IN: Assert the upgrade helper applies 002 then 003. Exercise a recorded 002 upgrade twice, missing
#   prerequisite and FK failures without losing existing 002 assertions. (AC4, AC8, AC10)
```

**Why** — The current tail assertion and _upgrade_from_001 both pin the old catalog.

### `tests/unit/migrations/test_oauth2_sql.py` (MODIFY)

```python
# MODIFY at `async def test_oauth2_completion_live() -> None:` (verified: tests/unit/migrations/test_oauth2_sql.py:81)
# occurrences: 1 (verified: grep -Fc -- 'async def test_oauth2_completion_live() -> None:' tests/unit/migrations/test_oauth2_sql.py)
assert [result.file.filename for result in repaired.applied] == [
    "001_oauth2_schema.sql",
    "002_oauth_clients.sql",
    "003_oauth_resources.sql",
]
# FILL IN: Run from clean and alternate schemas, verify SELECT, rejected writes and no-op reapply. Retain the
#   blocked 001 path. (AC4, AC8, AC10)
```

**Why** — A successful catalog entry alone misses excessive grants.

### FILL IN checklist

- [ ] `navigator_auth/migrations/sql/oauth2/003_oauth_resources.sql` — Create both registry relations. Check AC4, AC8, AC10.
- [ ] `navigator_auth/migrations/checks.py` — Guard the upgrade and verify catalog shape. Check AC4, AC8, AC10.
- [ ] `navigator_auth/migrations/access.py` — Grant SELECT through the read-only path. Check AC4, AC8, AC10.
- [ ] `docs/migrations/README.md` — Index 003 and describe upgrade checks. Check AC4, AC8, AC10.
- [ ] `tests/unit/migrations/test_oauth_clients_sql.py` — Extend discovery and 001 upgrade assertions. Check AC4, AC8, AC10.
- [ ] `tests/unit/migrations/test_oauth2_sql.py` — Exercise the live migration with a runtime role. Check AC4, AC8, AC10.

## Acceptance Criteria

- [ ] Missing 002 or a malformed relation prevents recording 003. Cross-tenant inserts fail and the runtime role can read both tables without writing.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/unit/migrations/test_access.py -q`
- `pytest tests/unit/migrations/test_checks.py -q`
- `pytest tests/unit/migrations/test_catalog.py -q`
- `pytest tests/unit/migrations/test_docs_index.py -q`
- `pytest tests/unit/migrations/test_oauth_clients_sql.py -q`
- `pytest tests/unit/migrations/test_oauth2_sql.py -q`

## Test Specification

Run fresh install, recorded 002 upgrade, repeated upgrade and alternate schema using disposable PostgreSQL and the runtime role.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-442
- Feature: oauth2-client-resource-authorization
- Implementation SHA: bec2097c486f7ae91edc9c851cd7b88f13f72830
- Closed at (UTC): 2027-01-01T02:00:53+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/unit/migrations/test_oauth2_sql.py::test_003_runtime_access_live :: command=pytest tests/unit/migrations/test_oauth2_sql.py -q :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN; tests/unit/migrations/test_oauth_clients_sql.py::test_003_live_upgrades_recorded_002 :: command=pytest tests/unit/migrations/test_oauth_clients_sql.py -q :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN |
| seat_summary | Seat: gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol · Attempts: 1 · Duration: 366s · Tokens: n/a |
