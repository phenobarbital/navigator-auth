# TASK-342: Add duration and expiration columns to auth.api_keys

**Feature**: FEAT-138 — Disallow authentication using API keys
**Spec**: `sdd/specs/disallow-auth-using-apikeys.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Implements spec §3 Module 1. API keys never expire today; the key lookup (TASK-346) and the endpoint (TASK-348) need `expires_at` and `duration_days`. `auth.api_keys` has no DDL in this repository, so the file must be a no-op when the table is absent.

---

## Scope

**Ladder**: R7 · reuses the idempotent DO block (`navigator_auth/migrations/sql/identity/007_public_api_keys_expiration.sql:5`) and the postcondition branch (`navigator_auth/migrations/checks.py:253`) · est. 45 LOC

- Create `009_api_keys_expiration.sql` in the `identity` set.
- Add its postcondition to `check_postconditions`.
- Index the file in the migrations README and in the catalog checksum test.
- Test the postcondition and the file text.

**NOT in scope**: reading the columns (TASK-346), creating keys (TASK-348), `public.api_keys`.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/migrations/sql/identity/009_api_keys_expiration.sql` | CREATE | the migration |
| `navigator_auth/migrations/checks.py` | MODIFY | postcondition branch |
| `docs/migrations/README.md` | MODIFY | index row |
| `tests/unit/migrations/test_catalog.py` | MODIFY | released checksum |
| `tests/unit/migrations/test_checks.py` | MODIFY | postcondition test |
| `tests/unit/identity/test_identity_migrations.py` | MODIFY | the identity set now has 9 files |
| `tests/test_identity_id_token.py` | MODIFY | the identity set now has 9 files |

---

## Codebase Contract (Anti-Hallucination)

Verified against efdf383. Re-check an anchor with `grep -c` before using it.

### Verified Imports
```python
from navigator_auth.migrations.checks import check_postconditions  # verified: tests/unit/migrations/test_checks.py:10
from navigator_auth.migrations.runner import MigrationError  # verified: tests/unit/migrations/test_checks.py:14
```

### Existing Signatures to Use
```python
# navigator_auth/migrations/checks.py
async def relation_exists(conn: Any, schema: str, name: str) -> bool:  # line 118
async def column_not_null(conn: Any, schema: str, table: str, column: str) -> bool | None:  # line 123 (None = column absent)
async def check_postconditions(conn: Any, file: MigrationFile) -> None:  # raises MigrationError
# Live table (2026-12-26): device_id uuid, user_id bigint, name, issuer, token, api_key,
# created_at timestamptz, updated_at timestamptz, created_by, revoked boolean
```

### Does NOT Exist
- ~~any CREATE TABLE for `auth.api_keys`~~ — do not add one
- ~~`auth.api_keys.expiration`~~ — that column belongs to `public.api_keys` (file 007)
- ~~a catalog list to register the file in~~ — `discover()` reads the directory

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/migrations/sql/identity/009_api_keys_expiration.sql",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/migrations/checks.py",
      "action": "MODIFY"
    },
    {
      "path": "docs/migrations/README.md",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/migrations/test_catalog.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/migrations/test_checks.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/identity/test_identity_migrations.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_identity_id_token.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/migrations/checks.py#check_postconditions"
  ]
}
```

---

## Implementation Notes

- Async only; `self.logger`; Google-style docstrings; type hints.
- Run each test file on its own with a timeout: the suite hangs in one process. `--timeout` is not available (no pytest-timeout).
- Tests that mint JWTs patch `idp.SECRET_KEY`: the local `env/.env` has a 6-byte secret.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths are fixed.

### Steps (in order)
1. Write the SQL file — *why*: its bytes fix the checksum used in step 4.
2. Add the postcondition branch before the `008` branch.
3. Add the README row after `008` — *why*: `test_docs_index.py` fails for an unlisted file.
4. Run `sha256sum` on the SQL file and add the entry to `RELEASED` after `008_vw_users.sql` — *why*: the test compares the ordered catalog with this dict.

### `navigator_auth/migrations/sql/identity/009_api_keys_expiration.sql` (CREATE)
```sql
-- FEAT-138: API keys expire. duration_days is the requested life of the key, expires_at its end.
-- Keys that exist when this runs get 180 days from now. No-op when the table is absent (it has no
-- DDL in this package) or already has expires_at.
DO $$
BEGIN
    IF to_regclass('auth.api_keys') IS NULL THEN
        RETURN;
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = to_regclass('auth.api_keys') AND attname = 'expires_at' AND NOT attisdropped
    ) THEN
        RETURN;
    END IF;
    ALTER TABLE auth.api_keys
        ADD COLUMN duration_days integer NOT NULL DEFAULT 180
            CONSTRAINT api_keys_duration_days_range CHECK (duration_days BETWEEN 90 AND 730),
        ADD COLUMN expires_at timestamptz NOT NULL DEFAULT (now() + interval '180 days');
END $$;
```
**Why**: `now()` is stable inside the statement, so the column default fills every existing row with migration time + 180 days (decided, spec §8); no separate UPDATE is needed.

### `navigator_auth/migrations/checks.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'elif key == ("identity", "008_vw_users.sql"):' navigator_auth/migrations/checks.py)
# BEFORE — insert above `    elif key == ("identity", "008_vw_users.sql"):` (verified: checks.py:260)
    elif key == ("identity", "009_api_keys_expiration.sql"):
        # An absent table is fine: it belongs to the platform and is optional.
        if (
            await relation_exists(conn, "auth", "api_keys")
            and await column_not_null(conn, "auth", "api_keys", "expires_at") is None
        ):
            unmet = ["auth.api_keys.expires_at is missing"]
```
**Why**: Same rule as the `007` branch above it.

### `docs/migrations/README.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '008_vw_users.sql' docs/migrations/README.md) — insert below that row (README.md:78) -->
| identity | `009_api_keys_expiration.sql` | FEAT-138 | `duration_days` and `expires_at` on `auth.api_keys` when the table exists without them; existing keys expire 180 days after the migration |
```
**Why**: Do not copy the HTML comment.

### `tests/unit/migrations/test_catalog.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '("identity", "008_vw_users.sql"):' tests/unit/migrations/test_catalog.py)
# AFTER — insert below the `("identity", "008_vw_users.sql"): ...` entry of RELEASED (test_catalog.py:39)
    ("identity", "009_api_keys_expiration.sql"): "",  # FILL IN: sha256sum of the SQL file — bounded by the file bytes
```
**Why**: The checksum is computed from the final file; recompute it after any edit to the SQL.

### `tests/unit/migrations/test_checks.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'async def test_file_without_rule_passes_and_checks_never_execute' tests/unit/migrations/test_checks.py)
# BEFORE — insert above the decorator of that test
@pytest.mark.asyncio
async def test_api_keys_expiration_postcondition(fake_conn):
    """Identity 009 fails only when the table exists without expires_at."""
    file = _file("identity", "009_api_keys_expiration.sql")
    # FILL IN: the three cases of test_identity_007_postcondition with relations {"auth.api_keys"} and
    # match "auth.api_keys.expires_at is missing" — bounded by AC 6


def test_api_keys_expiration_migration_sql():
    """The file guards the absent table and the second run, and adds both columns."""
    # FILL IN: read the packaged SQL file and assert to_regclass guard, attname = 'expires_at' guard,
    # "BETWEEN 90 AND 730" and "interval '180 days'" — bounded by AC 6, AC 12
```
**Why**: Copy the shape of the `007` test directly above.

### Existing tests that count the identity set (amendment approved by the owner, 2026-12-26)
`navigator_auth/identity/migrations.py:23` discovers every file of the set, so 009 makes 9 files.
- `tests/unit/identity/test_identity_migrations.py`: every expected count goes from 8 to 9
  (`await_count`, `1 of 9`, `6 of 9`, `9 of 9`, and the comments that say eight); add the ninth
  statement to the unpacking near line 189 and assert `"ALTER TABLE auth.api_keys"` is in it.
- `tests/test_identity_id_token.py`: `len(executed_sql) == 9` and assert `"auth.api_keys"` is in
  `executed_sql[8]`.

### FILL IN checklist
- [ ] `test_catalog.py` — sha256sum of the SQL file — bounded by the file bytes
- [ ] `test_checks.py` — the three cases of test_identity_007_postcondition with relations {"auth.api_keys"} and
- [ ] `test_checks.py` — read the packaged SQL file and assert to_regclass guard, attname = 'expires_at' guard,

---

## Acceptance Criteria

- [ ] `check_postconditions` passes without the table, fails without the column (AC 6).
- [ ] Values outside 90–730 are refused by the CHECK constraint (AC 12).
- [ ] The Validation Commands pass; `ruff check` reports nothing new on the changed Python files.
- [ ] No public symbol, file or dependency beyond the spec's Interface Skeletons and Edit Sites.

---

## Validation Commands

- `pytest tests/unit/migrations/test_checks.py -q`
- `pytest tests/unit/migrations/test_catalog.py -q`
- `pytest tests/unit/migrations/test_docs_index.py -q`
- `pytest tests/unit/identity/test_identity_migrations.py -q`
- `pytest tests/test_identity_id_token.py -q`

---

## Test Specification

The scaffolds for `tests/unit/migrations/test_catalog.py`, `tests/unit/migrations/test_checks.py` are in the blueprint above; test names come from spec §4.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug disallow-auth-using-apikeys --feature-id FEAT-138`).
2. Read the spec; check that every `Depends-on` task is `"done"` in `sdd/tasks/index/disallow-auth-using-apikeys.json`.
3. Verify the Codebase Contract before writing code; correct it first if an anchor moved.
4. Set the task `"in-progress"` in the index and commit only that file.
5. Implement from the blueprint, run the Validation Commands, commit only the files listed above.
6. Close with `parrot sdd task close TASK-342 disallow-auth-using-apikeys verified`, fill in the Completion Note, commit the SDD state.

---

## Completion Note


- Task: TASK-342
- Feature: disallow-auth-using-apikeys
- Implementation SHA: 27e4431334463a2d210582d67d46553c3594ba26
- Closed at (UTC): 2026-12-26T18:19:33+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | identity/009 live run and CHECK 90-730 enforcement :: command=navauth self upgrade :: prerequisite=PostgreSQL with auth.api_keys |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 53s · Tokens: n/a |

**Host run (2026-12-26, development database)** — the deferred check ran and passed:
- `navauth self upgrade --set identity --fail-fast`: exit 0, `identity/009_api_keys_expiration.sql` applied; `--check` afterwards: 9 applied, 0 pending.
- 16 existing keys got `duration_days = 180` and `expires_at` 180 days after the migration.
- `api_keys_duration_days_range` refused 89 and 731, and accepted 90 and 730 (each update rolled back).
