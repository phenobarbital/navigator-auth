# TASK-259: Invitation store and migration

**Feature**: FEAT-125 — Auth Event Bus, Welcome Email and First-Access Invitation
**Spec**: `sdd/specs/auth-event-bus.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Implement module M4 of the approved FEAT-125 spec. Exclusive live PostgreSQL DDL application and concurrent consumption test in disposable database.

## Scope

**Ladder**: R7 · reuses migration layout — verified: `migrations/sql/passkey/001_passkey_credentials.sql`; `_hash_token` — `handlers/recovery/store.py:38`; `MIGRATION_SETS` — `migrations/catalog.py:20`; `RUNTIME_TABLES` — `migrations/access.py:23`; `enabled_migration_sets` — `migrations/startup.py:35`; migration index — verified: `docs/migrations/README.md:79`. Nothing stores long-lived single-use tokens in Postgres: Does NOT Exist `user_invitations` (query: `rg -n "invitation" navigator_auth`) · est. ~80 LOC

- The table DDL (§2 Data Models).
  - The three store functions.
  - Register the core migration set `invitations` and its runtime grant.
  - Index the SQL file in the migration README.

Execute only the declared paths. The other modules own their respective delivery, including recovery compatibility and integration wiring.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/invitations/__init__.py` | CREATE | Module deliverable |
| `navigator_auth/invitations/store.py` | CREATE | Module deliverable |
| `navigator_auth/migrations/sql/invitations/001_user_invitations.sql` | CREATE | Module deliverable |
| `navigator_auth/migrations/catalog.py` | MODIFY | Module deliverable |
| `navigator_auth/migrations/access.py` | MODIFY | Module deliverable |
| `navigator_auth/migrations/startup.py` | MODIFY | Module deliverable |
| `tests/unit/migrations/test_catalog.py` | MODIFY | Task regression coverage |
| `tests/unit/migrations/test_startup.py` | MODIFY | Task regression coverage |
| `tests/test_invitations.py` | CREATE | Task regression coverage |
| `docs/migrations/README.md` | MODIFY | Module deliverable |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Existing imports are verified against §6 and the current checkout; new feature imports must be available from the dependency tasks before implementation. Standard-library imports are part of the Python floor.

```python
import secrets
from typing import Any, Optional
from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from navigator_auth.handlers.recovery.store import _hash_token
from navigator_auth.migrations.catalog import discover, render_sql
from navigator_auth.migrations.access import RUNTIME_TABLES
from navigator_auth.migrations.startup import enabled_migration_sets
import pytest
import asyncpg
```

### Existing Signatures to Use

- `navigator_auth/handlers/recovery/store.py:38 — def _hash_token(token: str) -> str:`
- `navigator_auth/migrations/catalog.py:62 — def discover(sets: Iterable[str] | None = None) -> tuple[MigrationFile, ...]:`
- `navigator_auth/migrations/catalog.py:116 — def render_sql(sql: str) -> str:`
- `navigator_auth/migrations/startup.py:19 — def enabled_migration_sets(backends: Sequence[Any] | None = None) -> list[str]:`
- `navigator_auth/migrations/access.py:64 — def scope_for(migration_set: str) -> list[tuple[str, str]]:`

- `tests/unit/migrations/test_docs_index.py:11` — `def test_readme_index_lists_every_sql_file()` checks every discovered migration filename appears in the README.

### Does NOT Exist

- No user_invitations table or navigator_auth.invitations package.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/invitations/__init__.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/invitations/store.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/migrations/sql/invitations/001_user_invitations.sql",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/migrations/catalog.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/migrations/access.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/migrations/startup.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/migrations/test_catalog.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/migrations/test_startup.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_invitations.py",
      "action": "CREATE"
    },
    {
      "path": "docs/migrations/README.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/recovery/store.py#_hash_token",
    "sym:navigator_auth/migrations/catalog.py#discover",
    "sym:navigator_auth/migrations/catalog.py#render_sql",
    "sym:navigator_auth/migrations/startup.py#enabled_migration_sets",
    "sym:navigator_auth/migrations/access.py#scope_for",
    "sym:tests/unit/migrations/test_docs_index.py#test_readme_index_lists_every_sql_file"
  ]
}
```

## Implementation Notes

Follow §7 of the spec, including no secret-bearing logs, the explicit error mapping, and existing async patterns where relevant. Exclusive live PostgreSQL DDL application and concurrent consumption test in disposable database.

## Implementation Blueprint

### Steps (in order)

1. Verify current anchors and prerequisite artifacts — because the spec fixes the interface and shared writers may have shifted line numbers.
2. Implement declared production files in the order shown — because each block describes the local API and its caller wiring.
3. Complete the task tests — because the acceptance criteria must be observable at normal entry points.
4. Run the validation commands and verify the full scope — because downstream tasks consume the resulting contract.

### `navigator_auth/invitations/__init__.py` (CREATE)
```python
"""PostgreSQL-backed first-access invitations."""
```
**Why** — Establish the interface and constraints for this declared deliverable. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/invitations/store.py` (CREATE)
```python
"""Hash-only, single-use PostgreSQL invitation storage."""
import secrets
from typing import Any, Optional
from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.handlers.recovery.store import _hash_token

INVITATIONS = f"{AUTH_DB_SCHEMA}.user_invitations"

async def issue_invitation(conn: Any, user_id: int, *, created_by: Optional[int], ttl: int) -> str:
    """Rotate the user's invitation inside the caller's transaction."""
    token = secrets.token_urlsafe(32)
    await conn.fetchval(
        f"UPDATE {INVITATIONS} SET revoked_at = now() WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL RETURNING user_id",
        user_id,
    )
    # FILL IN: INSERT token digest, user_id, creator and expires_at based on database now() + ttl seconds; use fetchval RETURNING and fail if no row (AC14).
    # No commit; concurrent issue unique violation propagates to caller.
    return token

async def invitation_user(conn: Any, token: str) -> Optional[int]:
    """Return the user for an unused, unrevoked, unexpired token."""
    return await conn.fetchval(
        f"SELECT user_id FROM {INVITATIONS} WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now()",
        _hash_token(token),
    )

async def consume_invitation(conn: Any, token: str) -> Optional[int]:
    """Consume exactly one valid invitation in a single statement."""
    return await conn.fetchval(
        f"UPDATE {INVITATIONS} SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now() RETURNING user_id",
        _hash_token(token),
    )
```
**Why** — The caller owns the transaction, allowing rotation or consumption to roll back with credential updates. The atomic conditional UPDATE returns the winning user ID and the unique partial index enforces one active invitation.

### `navigator_auth/migrations/sql/invitations/001_user_invitations.sql` (CREATE)
```sql
-- navigator_auth/migrations/sql/invitations/001_user_invitations.sql
CREATE SCHEMA IF NOT EXISTS {schema};
CREATE TABLE IF NOT EXISTS {schema}.user_invitations (
    invitation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id integer NOT NULL REFERENCES {schema}.{users_table}(user_id) ON DELETE CASCADE,
    token_hash text NOT NULL UNIQUE,          -- sha256 hex of the raw token; the raw token is never stored
    created_by integer,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    revoked_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS user_invitations_one_active
    ON {schema}.user_invitations (user_id) WHERE used_at IS NULL AND revoked_at IS NULL;
```
**Why** — Establish the interface and constraints for this declared deliverable. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/migrations/catalog.py` (MODIFY)
```python
# Anchor `MIGRATION_SETS: tuple[str, ...] = ("vault", "identity", "passkey", "mfa", "oauth2")` (verified: navigator_auth/migrations/catalog.py:20; occurrences: 1)
MIGRATION_SETS: tuple[str, ...] = ("vault", "identity", "passkey", "mfa", "oauth2", "invitations")
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/migrations/access.py` (MODIFY)
```python
# Anchor `    "oauth2": (` (verified: navigator_auth/migrations/access.py:40; occurrences: 1)
# Within RUNTIME_TABLES after the oauth2 tuple:
"invitations": ((None, "user_invitations"),),
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/migrations/startup.py` (MODIFY)
```python
# Anchor `    sets = ["vault", "identity"]` (verified: navigator_auth/migrations/startup.py:35; occurrences: 1)
sets = ["vault", "identity", "invitations"]
# Update enabled_migration_sets docstring to list invitations as core.
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `tests/unit/migrations/test_catalog.py` (MODIFY)
```python
# Anchor `def test_old_sql_dirs_are_gone() -> None:` (verified: tests/unit/migrations/test_catalog.py:126; occurrences: 1)
# FILL IN: extend existing tests using established fixtures. AC13: `invitations` in `MIGRATION_SETS`, `discover()` finds `001_user_invitations.sql`, `render_sql` substitutes `{schema}`/`{users_table}`
# Preserve existing cases; extend exact expected lists/sets where the new entry changes them.
# Coverage: AC13: `invitations` in `MIGRATION_SETS`, `discover()` finds `001_user_invitations.sql`, `render_sql` substitutes `{schema}`/`{users_table}`
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Assert the task-specific behavior and preserve existing regressions.

### `tests/unit/migrations/test_startup.py` (MODIFY)
```python
# Anchor `async def test_warn_pending_ignores_disabled_sets(caplog, fake_conn, tmp_catalog) -> None:` (verified: tests/unit/migrations/test_startup.py:163; occurrences: 1)
# FILL IN: at test_enabled_migration_sets_follow_backends_and_mfa (line 138) insert invitations immediately after identity in all four expected lists; assert runtime table grant mapping. AC13.
# Preserve existing cases; extend exact expected lists/sets where the new entry changes them.
# Coverage: AC13: `enabled_migration_sets()` always contains `invitations`; `RUNTIME_TABLES["invitations"]`
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Assert the task-specific behavior and preserve existing regressions.

### `tests/test_invitations.py` (CREATE)
```python
import pytest

class TestInvitationStore:
    """Live integration coverage for this task; skip if disposable PostgreSQL is unavailable."""
    @pytest.mark.asyncio
    async def test_hash_only_and_rotation(self):
        """Hash only and rotation."""
        # FILL IN: arrange DB/HTTP fixture, execute and assert outcomes for AC13, AC14, AC15.

    @pytest.mark.asyncio
    async def test_single_use_concurrent_and_expiry(self):
        """Single use concurrent and expiry."""
        # FILL IN: arrange DB/HTTP fixture, execute and assert outcomes for AC13, AC14, AC15.

    @pytest.mark.asyncio
    async def test_migration_idempotence(self):
        """Migration idempotence."""
        # FILL IN: arrange DB/HTTP fixture, execute and assert outcomes for AC13, AC14, AC15.
# FILL IN: use existing live migration fixture patterns in tests/unit/migrations/_live.py and tests/test_password_recovery.py; provision a disposable user and isolate concurrent connections.
# Coverage: AC14–AC18, AC22, AC23: hash-only storage, one active invitation, single-use and concurrent consumption, expiry, GET without consuming, POST success path and its side effects (password, `is_new = false`, generation, revocation, 303), 422 without consuming, rollback on a revocation failure, link mode end to end with actor = the user, raw token absent from captured logs
```
**Why** — Establish the interface and constraints for this declared deliverable. Assert the task-specific behavior and preserve existing regressions.

### `docs/migrations/README.md` (MODIFY)
```text
# Anchor `## Adding a migration` (verified: docs/migrations/README.md:79; occurrences: 1)
# Insert immediately after the final oauth2 table row, before the blank line and heading.
| invitations | `001_user_invitations.sql` | FEAT-125 | Hash-only, single-use user invitations |
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### FILL IN checklist

- [ ] `navigator_auth/invitations/__init__.py` — Complete bounded edits and verify against the module skeleton (AC13, AC14, AC15).
- [ ] `navigator_auth/invitations/store.py` — Complete bounded edits and verify against the module skeleton (AC13, AC14, AC15).
- [ ] `navigator_auth/migrations/sql/invitations/001_user_invitations.sql` — Complete bounded edits and verify against the module skeleton (AC13, AC14, AC15).
- [ ] `navigator_auth/migrations/catalog.py` — Complete bounded edits and verify against the module skeleton (AC13, AC14, AC15).
- [ ] `navigator_auth/migrations/access.py` — Complete bounded edits and verify against the module skeleton (AC13, AC14, AC15).
- [ ] `navigator_auth/migrations/startup.py` — Complete bounded edits and verify against the module skeleton (AC13, AC14, AC15).
- [ ] `tests/unit/migrations/test_catalog.py` — Complete the test observations and fixtures (AC13, AC14, AC15).
- [ ] `tests/unit/migrations/test_startup.py` — Complete the test observations and fixtures (AC13, AC14, AC15).
- [ ] `tests/test_invitations.py` — Complete the test observations and fixtures (AC13, AC14, AC15).

- [ ] `docs/migrations/README.md` — index SQL file with existing table format (AC13).

## Acceptance Criteria

- [ ] **AC13** — Migration set `invitations` is core: listed in `MIGRATION_SETS`, always returned by `enabled_migration_sets()`, granted through `RUNTIME_TABLES`, and applying its SQL twice is a no-op. The migration README indexes `invitations/001_user_invitations.sql` and the existing migration index test passes.
- [ ] **AC14** — An issued invitation stores only the sha256 hex of a `secrets.token_urlsafe(32)` token. Issuing again revokes the previous one, and a user never has two active invitations.
- [ ] **AC15** — An invitation is consumed at most once. A used, revoked or expired one is rejected, and of two concurrent consumptions exactly one succeeds.
- [ ] Task-specific validation commands pass; existing behavior remains supported.

## Validation Commands

- `pytest tests/unit/migrations/test_catalog.py -q`
- `pytest tests/unit/migrations/test_startup.py -q`
- `pytest tests/test_invitations.py::TestInvitationStore -q`

- `pytest tests/unit/migrations/test_docs_index.py -q`

## Test Specification

- `tests/unit/migrations/test_catalog.py` — AC13: `invitations` in `MIGRATION_SETS`, `discover()` finds `001_user_invitations.sql`, `render_sql` substitutes `{schema}`/`{users_table}`
- `tests/unit/migrations/test_startup.py` — AC13: `enabled_migration_sets()` always contains `invitations`; `RUNTIME_TABLES["invitations"]`
- `tests/test_invitations.py::TestInvitationStore` — AC14–AC18, AC22, AC23: hash-only storage, one active invitation, single-use and concurrent consumption, expiry, GET without consuming, POST success path and its side effects (password, `is_new = false`, generation, revocation, 303), 422 without consuming, rollback on a revocation failure, link mode end to end with actor = the user, raw token absent from captured logs

- `tests/unit/migrations/test_docs_index.py` — verify newly indexed migration; preserve current regression.

## Agent Instructions

1. Work in the feature worktree provisioned by sdd-start. Read the spec completely.
2. Confirm dependencies are done in `sdd/tasks/index/auth-event-bus.json` and re-verify the Codebase Contract and anchor counts.
3. Mark this task in progress through the SDD workflow. Implement the declared files and complete every FILL IN marker.
4. Run the Validation Commands and record test logs under artifacts/logs/. Stage only declared files and commit.
5. Finalize using `parrot sdd task finalize` with actual implementation HEAD and completion evidence.

## Completion Note

**Done with issues (verification: partial).** Merged by the engine; lint commit `b320611`.

- Store functions, `invitations` migration set, runtime grant, README row and tests delivered; diff reviewed, no fixes.
- Merge-tier validation: exit 0, only baseline failures.
- The 4 tests in `tests/test_invitations.py` SKIPPED (no PostgreSQL in the sandbox). The SQL has never run
  against a server: AC13 (apply twice, grant), AC14 and AC15 are unverified. Run them with
  `NAVAUTH_MIGRATIONS_TEST_DSN` set to a disposable admin DSN.
- Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1
