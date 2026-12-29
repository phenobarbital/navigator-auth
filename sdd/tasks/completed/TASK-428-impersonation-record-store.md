# TASK-428: Impersonation table, model, open and read

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-427
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1, second part (G3). `{schema}.impersonations` has one row per impersonation: it is the audit entry and
the live state. This task creates the table, registers it in the security-state migration and readiness probe, and adds the
model plus the two functions that never change a row: `open_impersonation` (commit before minting) and
`get_impersonation`. The transitions and the rule come in TASK-429.

---

## Scope

**Ladder**: R7 (M1, part 2 of 3) · reuses the `record_invalidation` pattern (navigator_auth/security_state/invalidation.py:51) · est. ~70 of ~180 LOC

- Create `navigator_auth/security_state/sql/003_impersonations.sql` (DDL of spec §2, verbatim).
- Register the file in `_MIGRATION_FILES` and the relation in `SECURITY_STATE_TABLES`.
- Create `navigator_auth/security_state/impersonation.py` with `Impersonation`, the JWT duration constants, `open_impersonation` and `get_impersonation`.
- Tests: `test_open_fails_closed`, `test_get_refuses_other_ids`, `test_record_migration`.

**NOT in scope**: `impersonation_allowed`, `start_impersonation`, `end_impersonations`, events (TASK-429); any caller of these functions.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/security_state/sql/003_impersonations.sql` | CREATE | table and two partial indexes |
| `navigator_auth/security_state/migrations.py` | MODIFY | register file and relation |
| `navigator_auth/security_state/impersonation.py` | CREATE | model, constants, open and read |
| `tests/test_impersonation_tokens.py` | MODIFY | store tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from pydantic import BaseModel                                                    # verified: navigator_auth/handlers/session_invalidation.py (BaseModel, Field)
from navconfig.logging import logging                                             # verified: navigator_auth/security_state/active.py:6
from navigator_auth.conf import AUTH_DB_SCHEMA                                    # verified: navigator_auth/security_state/migrations.py:7
from navigator_auth.security_state.store import SecurityStateError                # verified: navigator_auth/security_state/store.py:20
from navigator_auth.security_state.migrations import SQL_DIR, _MIGRATION_FILES, ensure_security_state_tables, security_state_tables_present
                                                                                  # verified: tests/test_mfa_review_fixes_revocation.py:24, migrations.py:18, :39
from navigator_auth.mfa.migrations import render_sql                              # verified: navigator_auth/security_state/migrations.py:8
from tests.fixtures.mfa import mfa_db  # noqa: F401                               # verified: tests/test_mfa_review_fixes_transitions.py:31, tests/fixtures/mfa.py:61
import pytest_asyncio                                                             # verified: tests/test_troctoken_impersonation.py:17
```

### Existing Signatures to Use
```python
# navigator_auth/security_state/migrations.py
_MIGRATION_FILES = ("001_security_state.sql", "002_session_invalidation_audit.sql")       # line 14
SECURITY_STATE_TABLES = ("recovery_confirm_consumptions", "oauth_user_generation")       # line 15
async def ensure_security_state_tables(db_pool: Any) -> None:    # renders {schema} with render_sql and runs each file; raises SecurityStateError
async def security_state_tables_present(db_pool: Any) -> bool:   # to_regclass probe over SECURITY_STATE_TABLES
async def setup_security_state_tables(db_pool: Any) -> bool:     # never raises; startup continues when it returns False

# navigator_auth/security_state/invalidation.py:51 — the pattern: fetchval ... RETURNING, None is an error, wrap in SecurityStateError
async def record_invalidation(conn, *, actor_user_id, target_user_id, reason, outcome, detail) -> None:

# pool shape (navigator_auth/security_state/active.py):   async with await app["authdb"].acquire() as conn:
# a jsonb value comes back from conn.fetchval as a dict (run while writing this task); timestamps inside it are ISO strings

# tests/fixtures/mfa.py:61
async def mfa_db():   # live asyncdb pool ("pg", default_dsn) or pytest.skip
```

### Does NOT Exist
- ~~`auth.impersonations`~~ and ~~`navigator_auth.security_state.impersonation`~~ — created by this task
- ~~foreign keys to `auth.users`~~ — deliberately absent: rows outlive the users they name
- ~~an `Impersonation.opened` / `.expired` attribute~~ — only `live` is computed (by the database clock); the other states are read from the timestamps
- ~~a cache of `get_impersonation`~~ — deferred (spec Non-Goals)
- ~~`conn.execute()` raising on a failed INSERT~~ — it returns the error; use `fetchval ... RETURNING`
- ~~an export from `navigator_auth/security_state/__init__.py`~~ — not in the spec; import from the module

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/security_state/sql/003_impersonations.sql",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/security_state/migrations.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/security_state/impersonation.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_impersonation_tokens.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/security_state/migrations.py#ensure_security_state_tables",
    "sym:navigator_auth/security_state/migrations.py#security_state_tables_present"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- No record, no token: `open_impersonation` returns only after the INSERT returned its row; any failure, an absent row or an unreadable row raises `SecurityStateError`.
- `get_impersonation` returns `None` only for a non-canonical UUID string or a confirmed absence; a store failure raises.
- `live` comes from the database (`clock_timestamp()`), never from the application clock.
- UUIDs are bound as `uuid.UUID` objects and serialized as canonical lowercase strings at protocol boundaries.
- The SQL constants below were run against PostgreSQL while writing this task. Do not reword them.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Create the SQL file — *why*: `ensure_security_state_tables` renders `{schema}` and runs every registered file at startup; the DDL is additive and idempotent.
2. Register file and relation in `migrations.py` — *why*: the readiness probe then reports a missing table, and the functions fail closed because their queries fail.
3. Create `impersonation.py` — *why*: one module owns the table name, the row projection and the model, so TASK-429 only adds statements.
4. Add the tests; run the Validation Commands.

### `navigator_auth/security_state/sql/003_impersonations.sql` (CREATE)
```sql
-- FEAT-149: one row per impersonation. It is both the audit entry and the live state.
-- No foreign keys: rows outlive the users they name. Additive and idempotent.
CREATE TABLE IF NOT EXISTS {schema}.impersonations (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind            text        NOT NULL CHECK (kind IN ('troctoken', 'jwt')),
    actor_user_id   bigint      NOT NULL,
    target_user_id  bigint      NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    expires_at      timestamptz NOT NULL,
    ended_at        timestamptz,
    ended_by        bigint,
    end_reason      text CHECK (end_reason IN ('logout', 'deleted', 'revoked', 'issue_failed', 'login_failed')),
    CHECK (actor_user_id > 0 AND target_user_id > 0 AND actor_user_id <> target_user_id),
    CHECK (expires_at > created_at),
    CHECK (started_at IS NULL OR (created_at <= started_at AND started_at < expires_at)),
    CHECK ((ended_at IS NULL AND end_reason IS NULL AND ended_by IS NULL)
        OR (ended_at IS NOT NULL AND end_reason IS NOT NULL
            AND ended_at >= coalesce(started_at, created_at)))
);
CREATE INDEX IF NOT EXISTS impersonations_actor_open_idx
    ON {schema}.impersonations (actor_user_id, expires_at) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS impersonations_target_open_idx
    ON {schema}.impersonations (target_user_id, expires_at) WHERE ended_at IS NULL;
```
**Why this shape**: Spec §2 "Data Models", verbatim. The four table CHECKs make the states of spec §2 mutually exclusive in the database itself.

### `navigator_auth/security_state/migrations.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF '_MIGRATION_FILES = ("001_security_state.sql", "002_session_invalidation_audit.sql")' navigator_auth/security_state/migrations.py)
# REPLACE `_MIGRATION_FILES = ("001_security_state.sql", "002_session_invalidation_audit.sql")` (verified: navigator_auth/security_state/migrations.py:14)
_MIGRATION_FILES = ("001_security_state.sql", "002_session_invalidation_audit.sql", "003_impersonations.sql")

# occurrences: 1 (verified: grep -cF 'SECURITY_STATE_TABLES = ("recovery_confirm_consumptions", "oauth_user_generation")' navigator_auth/security_state/migrations.py)
# REPLACE `SECURITY_STATE_TABLES = ("recovery_confirm_consumptions", "oauth_user_generation")` (verified: navigator_auth/security_state/migrations.py:15)
SECURITY_STATE_TABLES = ("recovery_confirm_consumptions", "oauth_user_generation", "impersonations")
```
**Why**: `tests/test_mfa_review_fixes_revocation.py` derives its expectations from both tuples, so it keeps passing unchanged.

### `navigator_auth/security_state/impersonation.py` (CREATE)
```python
"""Impersonation records: one row is both the audit entry and the live state (FEAT-149)."""

import json
from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from navconfig.logging import logging
from pydantic import BaseModel

from ..conf import AUTH_DB_SCHEMA
from .store import SecurityStateError

logger = logging.getLogger("navigator_auth.security_state")

JWT_DEFAULT_DURATION, JWT_MIN_DURATION, JWT_MAX_DURATION = 900, 60, 3600
_KINDS = ("troctoken", "jwt")
_TABLE = f"{AUTH_DB_SCHEMA}.impersonations"
#: One row as JSON plus ``live``, decided by the database clock. ``r`` is the table alias.
_ROW = (
    "to_jsonb(r) || jsonb_build_object('live', "
    "r.started_at IS NOT NULL AND r.ended_at IS NULL AND r.expires_at > clock_timestamp())"
)
_OPEN = (
    f"INSERT INTO {_TABLE} AS r (kind, actor_user_id, target_user_id, expires_at) "
    f"VALUES ($1, $2, $3, now() + make_interval(secs => $4)) RETURNING {_ROW}"
)
_GET = f"SELECT {_ROW} FROM {_TABLE} AS r WHERE r.id = $1"


class Impersonation(BaseModel):
    """One row of the impersonations table. ``live`` is computed by the database clock."""

    id: UUID
    kind: Literal["troctoken", "jwt"]
    actor_user_id: int
    target_user_id: int
    expires_at: datetime
    started_at: datetime | None
    ended_at: datetime | None
    ended_by: int | None
    end_reason: str | None
    live: bool


def _record(value: Any) -> Impersonation:
    """Build the model from a returned row; an unreadable row is a store failure."""
    try:
        return Impersonation.model_validate(json.loads(value) if isinstance(value, str) else value)
    except Exception as err:  # pylint: disable=W0703
        raise SecurityStateError(f"impersonation record unreadable: {type(err).__name__}") from err


async def _fetch(app: Any, sql: str, *args: Any) -> Any:
    """Run one statement on a pooled connection; any failure is a SecurityStateError."""
    try:
        async with await app["authdb"].acquire() as conn:
            return await conn.fetchval(sql, *args)
    except Exception as err:  # pylint: disable=W0703
        raise SecurityStateError(f"impersonation store failed: {type(err).__name__}") from err


async def open_impersonation(app: Any, *, kind: str, actor_id: int, target_id: int, ttl: int) -> Impersonation:
    """Commit an unstarted row with a finite initial deadline before minting.

    Raise SecurityStateError on failure, an absent row or an unconfirmed commit.
    """
    if kind not in _KINDS or type(ttl) is not int or ttl <= 0:
        raise ValueError("invalid impersonation kind or lifetime")
    value = await _fetch(app, _OPEN, kind, int(actor_id), int(target_id), ttl)
    if value is None:
        raise SecurityStateError("impersonation record was not returned")
    return _record(value)


async def get_impersonation(app: Any, impersonation_id: str) -> Optional[Impersonation]:
    """Return None only for a noncanonical UUID or confirmed absence. Raise SecurityStateError on failure."""
    try:
        record_id = UUID(impersonation_id) if isinstance(impersonation_id, str) else None
    except ValueError:
        record_id = None
    if record_id is None or str(record_id) != impersonation_id:
        return None
    value = await _fetch(app, _GET, record_id)
    return None if value is None else _record(value)
```
**Why this shape**: Signatures and docstrings are spec §3 Module 1. Each call uses its own pooled connection outside a transaction, so the statement is committed when `fetchval` returns: that is the "committed before minting" guarantee. `_fetch`, `_record`, `_TABLE` and `_ROW` are reused by TASK-429; keep their names.

### `tests/test_impersonation_tokens.py` (MODIFY)
```python
# occurrences: 1 (file created by TASK-427 — verify: grep -cF 'async def test_stored_member_binds_the_groups():' tests/test_impersonation_tokens.py)
# AFTER — append at the end of the file, below `test_stored_member_binds_the_groups`. New imports go to the top of the file:
#   import uuid, pytest_asyncio
#   from navigator_auth.conf import AUTH_DB_SCHEMA
#   from navigator_auth.security_state import impersonation
#   from navigator_auth.security_state.migrations import SQL_DIR, ensure_security_state_tables, security_state_tables_present
#   from navigator_auth.security_state.store import SecurityStateError
#   from tests.fixtures.mfa import mfa_db  # noqa: F401
# Synthetic ids no real user has: the table has no foreign keys.
_ACTOR, _TARGET = 2_000_000_007, 2_000_000_042


@pytest_asyncio.fixture
async def store(mfa_db):  # noqa: F811
    """A live application mapping with the table ensured; removes the rows the test opened."""
    await ensure_security_state_tables(mfa_db)
    yield {"authdb": mfa_db}
    async with await mfa_db.acquire() as conn:
        await conn.fetchval(
            f"WITH gone AS (DELETE FROM {AUTH_DB_SCHEMA}.impersonations WHERE actor_user_id = $1 RETURNING 1) "
            "SELECT count(*) FROM gone",
            _ACTOR,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("result, error", [(None, None), ({"id": "not-a-row"}, None), (None, RuntimeError("private"))])
async def test_open_fails_closed(result, error):
    """A missing result, an unreadable row and a database error all prevent minting."""
    with pytest.raises(SecurityStateError):
        await impersonation.open_impersonation(_app(result, error), kind="jwt", actor_id=7, target_id=42, ttl=900)
    # FILL IN: assert ValueError for kind="other", ttl=0 and ttl=True, with fetchval never awaited — bounded by AC12


@pytest.mark.asyncio
async def test_get_refuses_other_ids(store):
    """Only a canonical UUID string reaches the table; an unknown id is None."""
    record = await impersonation.open_impersonation(store, kind="jwt", actor_id=_ACTOR, target_id=_TARGET, ttl=900)
    assert (record.live, record.started_at, record.ended_at) == (False, None, None)
    assert (await impersonation.get_impersonation(store, str(record.id))).id == record.id
    for other in (str(record.id).upper(), str(record.id).replace("-", ""), "", None, 7, str(uuid.uuid4())):
        assert await impersonation.get_impersonation(store, other) is None


@pytest.mark.asyncio
async def test_record_migration(store):
    """The DDL applies twice, the probe reports ready, and the row checks hold."""
    await ensure_security_state_tables(store["authdb"])
    assert await security_state_tables_present(store["authdb"]) is True
    # FILL IN: assert the raw SQL file contains only "{schema}." relation names (no literal "auth.") so a
    #   nondefault schema renders — bounded by spec §4 test_record_migration
    # FILL IN: on one connection, assert each INSERT ... RETURNING id below yields no id (fetchval raises or returns
    #   None): actor = target; kind 'other'; expires_at <= now(); ended_at set without end_reason
    # FILL IN: assert both partial indexes exist: SELECT count(*) FROM pg_indexes WHERE schemaname = $1
    #   AND indexname IN ('impersonations_actor_open_idx', 'impersonations_target_open_idx') == 2
```
**Why**: `_app` (TASK-427) covers the fail-closed paths without a database; `store` is the live fixture every later record test of this file reuses.

### FILL IN checklist
- [ ] `test_open_fails_closed` — invalid kind and lifetime; bounded by AC12 "invalid inputs cannot create a row"
- [ ] `test_record_migration` — schema placeholder, row checks and both indexes; bounded by spec §4 `test_record_migration`

---

## Acceptance Criteria

- [ ] `003_impersonations.sql` applies twice without error and `security_state_tables_present` requires the relation
- [ ] `open_impersonation` returns an unstarted, unended row whose `live` is `False`, or raises `SecurityStateError` (AC4, store half)
- [ ] `get_impersonation` returns `None` for uppercase, undashed, empty, non-string and unknown ids
- [ ] `from navigator_auth.security_state.impersonation import Impersonation, open_impersonation, get_impersonation, JWT_DEFAULT_DURATION, JWT_MIN_DURATION, JWT_MAX_DURATION` works
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_impersonation_tokens.py -q`
- `pytest tests/test_mfa_review_fixes_revocation.py -q`

---

## Test Specification

See the `tests/test_impersonation_tokens.py` block. `tests/test_mfa_review_fixes_revocation.py` runs unchanged and proves the migration runner and the probe accept the third file and relation.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug short-lived-tokens --feature-id FEAT-149`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/short-lived-tokens.json`
4. **Verify the Codebase Contract** before writing any code; if something moved, update the contract first.
   Never reference an import, attribute or method that is not in the contract without verifying it exists
5. **Update status** in `sdd/tasks/index/short-lived-tokens.json` → `"in-progress"` and commit only that index file
6. **Implement** — start from the Implementation Blueprint blocks, complete every `FILL IN` marker, and never
   change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands, one file at a time
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-428 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-428
- Feature: short-lived-tokens
- Implementation SHA: 491ca71485ce7b11df9e996726508dc30386b9ee
- Closed at (UTC): 2026-12-29T01:06:01+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 158s · Tokens: n/a |
