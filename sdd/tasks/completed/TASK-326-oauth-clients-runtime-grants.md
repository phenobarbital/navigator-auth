# TASK-326: Grant runtime access and test migration checks

**Feature**: FEAT-136 — OAuth2 clients in their own table (hard cut from auth.clients)
**Spec**: `sdd/specs/oauth2-clients-table.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-325
**Assigned-to**: unassigned

## Context

M2 must grant the runtime role table and owned-sequence privileges after validation and detect partial cutovers.

## Scope

**Ladder**: R7 · reuses `column_not_null` — verified: `navigator_auth/migrations/checks.py:123`; `has_foreign_key` — verified: `navigator_auth/migrations/checks.py:134`. Nothing verifies the new shape: Does NOT Exist `checks._oauth_clients_unmet` (query: `grep -n "_oauth_clients_unmet" navigator_auth/migrations/checks.py`) · est. ~55 LOC

Extend only the oauth2 runtime tuple. Add focused tests for the 002 conditions and runtime scope.

**NOT in scope**: Changing the shared fake, granting unrelated tables or modifying the runner.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/migrations/access.py` | MODIFY | Include oauth_clients in the templated oauth2 scope. |
| `tests/unit/migrations/test_checks.py` | MODIFY | Cover complete, broken and mixed 002 shapes. |
| `tests/unit/migrations/test_access.py` | MODIFY | Pin the OAuth2 scope and exercise the owned sequence. |

## Codebase Contract (Anti-Hallucination)

Verified on `dev` at `0c50d0b` including PR #698. Recheck dependency outputs before editing.

### Verified Imports

```python
import pytest
from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from navigator_auth.migrations.access import scope_for, grant_runtime_access
from navigator_auth.migrations.checks import check_postconditions
from navigator_auth.migrations.runner import MigrationError
```

### Existing Signatures to Use

- `navigator_auth/migrations/access.py:23` · `RUNTIME_TABLES: dict[str, tuple[tuple[str | None, str], ...]] = {`
- `navigator_auth/migrations/access.py:70` · `def scope_for(migration_set: str) -> list[tuple[str, str]]:`
- `navigator_auth/migrations/access.py:118` · `async def grant_runtime_access(conn: Any, migration_set: str, role: str) -> None:`
- `navigator_auth/migrations/access.py:112` · `async def owned_sequences(conn: Any, schema: str, table: str) -> list[tuple[str, str]]:`
- `navigator_auth/migrations/checks.py:239` · `async def check_postconditions(conn: Any, file: MigrationFile) -> None:`
- `tests/unit/migrations/test_checks.py:19` · `def _file(migration_set: str, filename: str) -> MigrationFile:`
- `tests/unit/migrations/test_checks.py:54` · `def _configure_complete_oauth2(fake_conn, broken: str | None = None) -> None:`
- `tests/unit/migrations/test_access.py:15` · `def test_scope_matches_spec_and_excludes_unrelated_tables() -> None:`
- `tests/unit/migrations/test_access.py:61` · `async def test_grants_are_scoped_quoted_and_include_owned_sequences(fake_conn) -> None:`
- `tests/unit/migrations/conftest.py:164` · `def fake_conn() -> FakeConnection:`
- `tests/unit/migrations/conftest.py:61` · `def respond(self, marker: str, value: object) -> None:`

### Does NOT Exist

There is no oauth2 assertion yet in the runtime scope test. The 001 fake cannot represent simultaneous required and forbidden FK checks.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/migrations/access.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/migrations/test_checks.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/migrations/test_access.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/migrations/access.py#RUNTIME_TABLES",
    "sym:navigator_auth/migrations/access.py#scope_for",
    "sym:navigator_auth/migrations/access.py#grant_runtime_access",
    "sym:navigator_auth/migrations/access.py#owned_sequences",
    "sym:navigator_auth/migrations/checks.py#check_postconditions",
    "sym:tests/unit/migrations/test_checks.py#_file",
    "sym:tests/unit/migrations/test_checks.py#_configure_complete_oauth2",
    "sym:tests/unit/migrations/test_access.py#test_scope_matches_spec_and_excludes_unrelated_tables",
    "sym:tests/unit/migrations/test_access.py#test_grants_are_scoped_quoted_and_include_owned_sequences",
    "sym:tests/unit/migrations/conftest.py#fake_conn",
    "sym:tests/unit/migrations/conftest.py#FakeConnection.respond"
  ]
}
```

## Implementation Notes

TASK-325 supplies OAUTH_CLIENTS_FILE and the check_postconditions dispatch exercised by the fake catalog.

Keep the scope within the table. Preserve unrelated behavior and avoid logging credentials or raw database errors. Run each test file in a separate process.

## Implementation Blueprint

### Steps (in order)

1. Extend the configured-schema tuple so existing grant logic discovers the owned sequence.
2. Respond by relation, column and referenced table to distinguish the six expected keys from the four forbidden keys.
3. Remove one condition per case so each failure can be traced to an individual check.

### `navigator_auth/migrations/access.py` (MODIFY)

```python
# Anchor `        (None, "client_access"),` (navigator_auth/migrations/access.py:47, occurrences: 1 via grep -Fxc)
# AFTER client_access inside RUNTIME_TABLES["oauth2"]:
        (None, "oauth_clients"),
```

**Why** — None resolves through AUTH_DB_SCHEMA and existing sequence discovery.

### `tests/unit/migrations/test_checks.py` (MODIFY)

```python
# Anchor `def _configure_complete_oauth2(fake_conn, broken: str | None = None) -> None:` (tests/unit/migrations/test_checks.py:54, occurrences: 1 via grep -Fxc)
# BEFORE _configure_complete_oauth2, leave its 001 responses intact.
@pytest.mark.asyncio
async def test_oauth_clients_complete_passes(fake_conn: object) -> None:
    """Accept all conditions using catalog reads only."""
    # FILL IN: configure relations, pg_attribute, pg_index and pg_constraint.
    await check_postconditions(fake_conn, _file("oauth2", "002_oauth_clients.sql"))


@pytest.mark.asyncio
# FILL IN: parametrize broken and expected for every M2 condition (AC 5).
async def test_oauth_clients_each_unmet_condition_fails(
    fake_conn: object, broken: str, expected: str
) -> None:
    """Identify the missing object without mutating the catalog."""
    # FILL IN: vary one response, assert the object in MigrationError (AC 5).
```

**Why** — Use fake_conn.respond callables for SQL markers. Return a row for a nullable leftover column and None for an absent one.

### `tests/unit/migrations/test_access.py` (MODIFY)

```python
# Anchor `def test_scope_matches_spec_and_excludes_unrelated_tables() -> None:` (tests/unit/migrations/test_access.py:15, occurrences: 1 via grep -Fxc)
# Anchor `async def test_grants_are_scoped_quoted_and_include_owned_sequences(fake_conn) -> None:` (tests/unit/migrations/test_access.py:61, occurrences: 1 via grep -Fxc)
# INSIDE test_scope_matches_spec_and_excludes_unrelated_tables:
    assert (AUTH_DB_SCHEMA, "oauth_clients") in scope_for("oauth2")
    # FILL IN: assert the full ordered oauth2 tuple and exclusions (M2).
# EXTEND the grant test with an independent fake for oauth_clients and
# its pg_depend sequence. Check table DML and sequence USAGE, SELECT.
```

**Why** — Verify the actual generated grants as well as the tuple so the runtime role can insert registrations.

### FILL IN checklist

- [ ] `navigator_auth/migrations/access.py` — Include oauth_clients in the templated oauth2 scope. Verify against AC 2/5.
- [ ] `tests/unit/migrations/test_checks.py` — Cover complete, broken and mixed 002 shapes. Verify against AC 2/5.
- [ ] `tests/unit/migrations/test_access.py` — Pin the OAuth2 scope and exercise the owned sequence. Verify against AC 2/5.

## Acceptance Criteria

- [ ] AC 2/5 — Only existing OAuth2 objects receive access. Both the registration table and its owned sequence are covered.
- [ ] Complete 002 passes. Missing table, missing uid uniqueness, nullable keys, leftover fields, missing or obsolete FKs and absent indexes each fail with the right diagnostic.

## Validation Commands

- `pytest tests/unit/migrations/test_checks.py -q`
- `pytest tests/unit/migrations/test_access.py -q`

## Test Specification

Use one fake per case. Check multiple violations together and assert no writes during postcondition queries. Keep all original 001 checks.

## Agent Instructions

1. Use the FEAT-136 worktree created by `$sdd-start TASK-326`. Check dependencies in `sdd/tasks/index/oauth2-clients-table.json` and record the in-progress state there.
2. Read the spec and recheck all anchors and imports. Refresh stale contracts before editing. Complete every planning gap within the listed targets.
3. Run the validation commands separately and record evidence, including skips, under `artifacts/logs/`. Commit only declared implementation files.
4. Use `parrot sdd task finalize` with real TaskCompletionEvidence and the implementation HEAD. It owns the state transition and completion note.

## Completion Note


- Task: TASK-326
- Feature: oauth2-clients-table
- Implementation SHA: 7d8037c4ea0c4afb3b028dc246f2aaebe0e92d5e
- Closed at (UTC): 2026-12-26T16:51:37+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 258.392s · Tokens: n/a |
