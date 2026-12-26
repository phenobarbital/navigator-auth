# TASK-325: Verify the migration 002 postconditions

**Feature**: FEAT-136 — OAuth2 clients in their own table (hard cut from auth.clients)
**Spec**: `sdd/specs/oauth2-clients-table.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-324
**Assigned-to**: unassigned

## Context

M2 checks the new shape before the runner grants privileges and records success. Keep the high-impact check_postconditions edit in this file alone.

## Scope

**Ladder**: R7 · reuses `column_not_null` — verified: `navigator_auth/migrations/checks.py:123`; `has_foreign_key` — verified: `navigator_auth/migrations/checks.py:134`. Nothing verifies the new shape: Does NOT Exist `checks._oauth_clients_unmet` (query: `grep -n "_oauth_clients_unmet" navigator_auth/migrations/checks.py`) · est. ~55 LOC

Add four constants, the read-only _oauth_clients_unmet and the exact 002 branch. Collect each failed condition with a useful object name.

**NOT in scope**: Access grants, test changes, new query helpers or weakening 001.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/migrations/checks.py` | MODIFY | Check uniqueness, nullability, absent columns, indexes and both directions of FK replacement. |

## Codebase Contract (Anti-Hallucination)

Verified on `dev` at `0c50d0b` including PR #698. Recheck dependency outputs before editing.

### Verified Imports

```python
from typing import Any
from ..conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from .catalog import MigrationFile
from .runner import MigrationError, quote_ident
```

### Existing Signatures to Use

- `navigator_auth/migrations/checks.py:22` · `OAUTH2_FILE = ("oauth2", "001_oauth2_schema.sql")`
- `navigator_auth/migrations/checks.py:239` · `async def check_postconditions(conn: Any, file: MigrationFile) -> None:`
- `navigator_auth/migrations/checks.py:168` · `async def _oauth2_unmet(conn: Any) -> list[str]:`
- `navigator_auth/migrations/checks.py:123` · `async def column_not_null(conn: Any, schema: str, table: str, column: str) -> bool | None:`
- `navigator_auth/migrations/checks.py:129` · `async def has_unique_on(conn: Any, schema: str, table: str, column: str) -> bool:`
- `navigator_auth/migrations/checks.py:134` · `async def has_foreign_key(conn: Any, schema: str, table: str, column: str, ref_table: str) -> bool:`
- `navigator_auth/migrations/checks.py:118` · `async def relation_exists(conn: Any, schema: str, name: str) -> bool:`
- `navigator_auth/migrations/runner.py:224` · `async def _apply_file(conn: Any, file: MigrationFile, runtime_role: str) -> MigrationResult:`
- `navigator_auth/migrations/runner.py:42` · `class MigrationError(Exception):`
- `navigator_auth/conf.py:34` · `AUTH_DB_SCHEMA = config.get("AUTH_DB_SCHEMA", fallback="auth")`
- `navigator_auth/conf.py:35` · `AUTH_USERS_TABLE = config.get("AUTH_USERS_TABLE", fallback="users")`

### Does NOT Exist

No OAUTH_CLIENTS_FILE or _oauth_clients_unmet exists. A nullable column returns False, an absent column returns None.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/migrations/checks.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/migrations/checks.py#OAUTH2_FILE",
    "sym:navigator_auth/migrations/checks.py#check_postconditions",
    "sym:navigator_auth/migrations/checks.py#_oauth2_unmet",
    "sym:navigator_auth/migrations/checks.py#column_not_null",
    "sym:navigator_auth/migrations/checks.py#has_unique_on",
    "sym:navigator_auth/migrations/checks.py#has_foreign_key",
    "sym:navigator_auth/migrations/checks.py#relation_exists",
    "sym:navigator_auth/migrations/runner.py#_apply_file",
    "sym:navigator_auth/migrations/runner.py#MigrationError",
    "sym:navigator_auth/conf.py#AUTH_DB_SCHEMA",
    "sym:navigator_auth/conf.py#AUTH_USERS_TABLE"
  ]
}
```

## Implementation Notes

TASK-324 supplies 002_oauth_clients.sql, its index names and FK targets.

Keep the scope within the table. Preserve unrelated behavior and avoid logging credentials or raw database errors. Run each test file in a separate process.

## Implementation Blueprint

### Steps (in order)

1. Place the constants beside OAUTH2_FILE to keep 001 and 002 expectations distinct.
2. Accumulate violations with the catalog helpers so rollback reports every missing condition.
3. Dispatch after the 001 branch and retain the common MigrationError path to prevent ledger writes.

### `navigator_auth/migrations/checks.py` (MODIFY)

```python
# Anchor `OAUTH2_FILE = ("oauth2", "001_oauth2_schema.sql")` (navigator_auth/migrations/checks.py:22, occurrences: 1 via grep -Fxc)
# Anchor `    elif key == OAUTH2_FILE:` (navigator_auth/migrations/checks.py:262, occurrences: 1 via grep -Fxc)
# AFTER OAUTH2_FILE, add the constants. Place the helper beside _oauth2_unmet.
OAUTH_CLIENTS_FILE = ("oauth2", "002_oauth_clients.sql")
OAUTH_CLIENTS_DROPPED_COLUMNS: tuple[str, ...] = (
    "client_secret", "client_type", "redirect_uris", "default_scopes", "allowed_grant_types",
    "token_endpoint_auth_method", "registration_source", "enforce_access_gate", "user_id",
    "expiration_date", "policy_uri", "client_logo_uri",
)
OAUTH_CLIENTS_FOREIGN_KEYS: tuple[tuple[str, str, str], ...] = (
    ("oauth_clients", "client_id", "clients"),
    ("oauth_clients", "user_id", AUTH_USERS_TABLE),
    ("oauth_refresh_tokens", "client_id", "oauth_clients"),
    ("oauth_access_tokens", "client_id", "oauth_clients"),
    ("oauth_device_codes", "client_id", "oauth_clients"),
    ("client_access", "client_id", "oauth_clients"),
)
OAUTH_CLIENTS_INDEXES: tuple[str, ...] = ("idx_oauth_clients_client", "idx_oauth_clients_registration_source")

async def _oauth_clients_unmet(conn: Any) -> list[str]:
    """Return every unmet condition of oauth2/002.

    Unmet when: oauth_clients is missing; oauth_clients.client_uid has no single-column unique index;
    oauth_clients.client_id or .client_uid is nullable; a column of OAUTH_CLIENTS_DROPPED_COLUMNS still
    exists on clients; a foreign key of OAUTH_CLIENTS_FOREIGN_KEYS is missing; one of the four token
    tables still has a foreign key from client_id to clients; an index of OAUTH_CLIENTS_INDEXES is missing.
    Read-only: catalog queries through column_not_null / has_unique_on / has_foreign_key / relation_exists.
    """
    unmet: list[str] = []
    # FILL IN: implement every condition in the docstring (AC 2/5).
    # Check forbidden legacy FKs on the last four tuples only.
    return unmet

# AFTER the complete OAUTH2_FILE branch in check_postconditions:
    elif key == OAUTH_CLIENTS_FILE:
        unmet = await _oauth_clients_unmet(conn)
```

**Why** — Test absence with is None. Required fields must return True. A second legacy FK can survive even if the new one is present.

### FILL IN checklist

- [ ] `navigator_auth/migrations/checks.py` — Check uniqueness, nullability, absent columns, indexes and both directions of FK replacement. Verify against AC 2/5.

## Acceptance Criteria

- [ ] AC 2/5 — Incomplete 002 raises MigrationError listing all unmet objects. A complete schema passes with catalog reads only.
- [ ] 001 still checks its original shape. Unrelated migration files preserve their behavior.

## Validation Commands

- `pytest tests/unit/migrations/test_checks.py::test_oauth2_complete_passes -q`
- `pytest tests/unit/migrations/test_checks.py::test_oauth2_each_unmet_condition_fails -q`
- `pytest tests/unit/migrations/test_checks.py::test_file_without_rule_passes_and_checks_never_execute -q`

## Test Specification

Use existing read-only and 001 regression tests here. TASK-326 independently supplies the 002 matrix once this branch exists.

## Agent Instructions

1. Use the FEAT-136 worktree created by `$sdd-start TASK-325`. Check dependencies in `sdd/tasks/index/oauth2-clients-table.json` and record the in-progress state there.
2. Read the spec and recheck all anchors and imports. Refresh stale contracts before editing. Complete every planning gap within the listed targets.
3. Run the validation commands separately and record evidence, including skips, under `artifacts/logs/`. Commit only declared implementation files.
4. Use `parrot sdd task finalize` with real TaskCompletionEvidence and the implementation HEAD. It owns the state transition and completion note.

## Completion Note


- Task: TASK-325
- Feature: oauth2-clients-table
- Implementation SHA: 31a99779ac00292ecd010ae21ad6ef9e8f8186d8
- Closed at (UTC): 2026-12-26T16:45:17+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 200.75s · Tokens: n/a |
