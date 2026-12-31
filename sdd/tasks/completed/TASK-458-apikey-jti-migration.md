# TASK-458: Migration 012 — `jti` column on `auth.api_keys`

**Feature**: FEAT-153 — API key as a Bearer JWT
**Spec**: `sdd/specs/apikey-bearer-jwt.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 2. The row of a key stores the `jti` of its JWT, so only the issued JWT is valid
(spec Goal 4). The column is nullable: a row created before this release has no JWT. `token` is not
touched.

---

## Scope

**Ladder**: R7 · reuses `column_not_null` (`navigator_auth/migrations/checks.py:163`) · est. 30 LOC

- Create `navigator_auth/migrations/sql/identity/012_api_keys_jti.sql`: add `auth.api_keys.jti text`;
  no-op when the table is absent; re-runnable.
- Add `_identity_012_unmet` and its `check_postconditions` branch in `navigator_auth/migrations/checks.py`.
- Update the three tests that name or count the identity migration files.

**NOT in scope**: any index on `jti` (the lookup is by `(user_id, device_id)`), the model column
(TASK-459), the SELECT in `APIKeyAuth` (TASK-460).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/migrations/sql/identity/012_api_keys_jti.sql` | CREATE | The migration |
| `navigator_auth/migrations/checks.py` | MODIFY | Completion check of 012 |
| `tests/unit/migrations/test_checks.py` | MODIFY | SQL-text test and postcondition test |
| `tests/unit/migrations/test_catalog.py` | MODIFY | Checksum of the new file in `RELEASED` |
| `tests/unit/identity/test_identity_migrations.py` | MODIFY | The identity set now has 12 files |
| `docs/migrations/README.md` | MODIFY | Index row for 012. Added by the orchestrator during execution: `tests/unit/migrations/test_docs_index.py` requires it and the task omitted it |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
# tests/unit/migrations/test_checks.py already imports (lines 3-17):
from pathlib import Path
from navigator_auth.migrations.catalog import MigrationFile, set_dir
from navigator_auth.migrations.checks import check_postconditions
from navigator_auth.migrations.runner import MigrationError
```

### Existing Signatures to Use
```python
# navigator_auth/migrations/checks.py
async def relation_exists(conn: Any, schema: str, name: str) -> bool:                 # line 158
async def column_not_null(conn: Any, schema: str, table: str, column: str) -> bool | None:  # line 163 — None when absent
async def _identity_010_unmet(conn: Any) -> list[str]:                                # line 322 — the model to copy
async def _identity_011_unmet(conn: Any) -> list[str]:                                # line 341
# check_postconditions dispatch (lines 396-401):
#     elif key == ("identity", "011_azure_identity_tenant.sql"):
#         unmet = await _identity_011_unmet(conn)
#     elif key == ("identity", "010_api_keys_rotation.sql"):
#         # An absent table is fine: it belongs to the platform and is optional.
#         if await relation_exists(conn, "auth", "api_keys"):
#             unmet = await _identity_010_unmet(conn)

# navigator_auth/migrations/catalog.py
def set_dir(migration_set: str) -> Path:           # line 46 — directory of a set's .sql files
def discover(sets=None) -> tuple[MigrationFile, ...]:  # line 62 — reads every NNN_*.sql; checksum = sha256 of the file bytes
FILENAME_PATTERN = re.compile(r"^\d{3}_[a-z0-9_]+\.sql$")   # line 21

# tests/unit/migrations/test_checks.py
def _file(migration_set: str, filename: str) -> MigrationFile:   # line 20
# fixture fake_conn (tests/unit/migrations/conftest.py:164): .relations (set of "schema.name"),
#   .respond(marker, row) answers the fetchrow whose SQL contains marker.
```

### Does NOT Exist
- ~~`012_api_keys_jti.sql`~~, ~~`_identity_012_unmet`~~ — this task creates them
- ~~a registry of migration file names in Python~~ — files are discovered from the directory; only
  `check_postconditions` and tests name them
- ~~DDL that creates `auth.api_keys`~~ — the table belongs to the platform; migrations only alter it
- ~~an index on `jti`~~ — not part of this feature

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/migrations/sql/identity/012_api_keys_jti.sql", "action": "CREATE"},
    {"path": "navigator_auth/migrations/checks.py", "action": "MODIFY"},
    {"path": "tests/unit/migrations/test_checks.py", "action": "MODIFY"},
    {"path": "tests/unit/migrations/test_catalog.py", "action": "MODIFY"},
    {"path": "tests/unit/identity/test_identity_migrations.py", "action": "MODIFY"},
    {"path": "docs/migrations/README.md", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/migrations/checks.py#check_postconditions",
    "sym:navigator_auth/migrations/checks.py#column_not_null",
    "sym:navigator_auth/migrations/checks.py#relation_exists"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Copy the shape of `010_api_keys_rotation.sql`: one `DO $$` block, `to_regclass` guard, the column
  guarded through `pg_attribute`. Do not use `ADD COLUMN IF NOT EXISTS` alone: the guard on the absent
  table is what makes the file a no-op where the platform table does not exist.
- The checksum in `test_catalog.py` is the sha256 of the file bytes as committed. Write the SQL file
  first and compute it; never invent it.
- Do not run the migration against any database from the worktree.

### References in Codebase
- `navigator_auth/migrations/sql/identity/010_api_keys_rotation.sql` — pattern to follow
- `tests/unit/migrations/test_checks.py:322-346` (009) — the postcondition test to mirror
- `tests/test_apikey_rotation.py:37-44` — an SQL-text test

---

## Implementation Blueprint

### Steps (in order)
1. Create the SQL file exactly as below — *why*: its bytes define the checksum of step 4.
2. Add `_identity_012_unmet` and the dispatch branch — *why*: the runner refuses a file whose completion it cannot prove.
3. Add the two tests to `test_checks.py`.
4. Compute `sha256sum navigator_auth/migrations/sql/identity/012_api_keys_jti.sql` and add the entry to `RELEASED`.
5. Update the counts in `test_identity_migrations.py`.
6. Run the Validation Commands.

### `navigator_auth/migrations/sql/identity/012_api_keys_jti.sql` (CREATE)
```sql
-- FEAT-153: API key as a Bearer JWT. jti is the id of the JWT issued with a key; NULL means the row
-- has no JWT. No-op when the table is absent (it has no DDL in this package).
DO $$
BEGIN
    IF to_regclass('auth.api_keys') IS NULL THEN
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = to_regclass('auth.api_keys') AND attname = 'jti' AND NOT attisdropped
    ) THEN
        ALTER TABLE auth.api_keys ADD COLUMN jti text;
    END IF;
END $$;
```
**Why this shape**: identical guards to 010, so a partially applied run is completed by the next one.

### `navigator_auth/migrations/checks.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'async def _identity_011_unmet(conn: Any) -> list\[str\]:' navigator_auth/migrations/checks.py)
# BEFORE — insert above `async def _identity_011_unmet(conn: Any) -> list[str]:` (verified: navigator_auth/migrations/checks.py:341)
async def _identity_012_unmet(conn: Any) -> list[str]:
    """Return what migration 012 left undone on an existing ``auth.api_keys``."""
    if await column_not_null(conn, "auth", "api_keys", "jti") is None:
        return ["auth.api_keys.jti is missing"]
    return []


# occurrences: 1 (verified: grep -c '    elif key == ("identity", "011_azure_identity_tenant.sql"):' navigator_auth/migrations/checks.py)
# BEFORE — insert above `    elif key == ("identity", "011_azure_identity_tenant.sql"):` (verified: navigator_auth/migrations/checks.py:396)
    elif key == ("identity", "012_api_keys_jti.sql"):
        # An absent table is fine: it belongs to the platform and is optional.
        if await relation_exists(conn, "auth", "api_keys"):
            unmet = await _identity_012_unmet(conn)
```
**Why**: same contract as the 010 branch; the message text is asserted by the test below.

### `tests/unit/migrations/test_checks.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'async def test_azure_identity_tenant_postcondition(fake_conn):' tests/unit/migrations/test_checks.py)
# BEFORE — insert above the `@pytest.mark.asyncio` decorator of `async def test_azure_identity_tenant_postcondition(fake_conn):`
#          (verified: tests/unit/migrations/test_checks.py:394)
def test_api_keys_jti_migration_sql():
    """Identity 012 guards the absent table, then the column."""
    text = (set_dir("identity") / "012_api_keys_jti.sql").read_text()
    assert "to_regclass('auth.api_keys') IS NULL" in text
    assert "attname = 'jti'" in text
    assert "ADD COLUMN jti text" in text


@pytest.mark.asyncio
async def test_api_keys_jti_postcondition(fake_conn):
    """Identity 012 fails only when the table exists without jti."""
    file = _file("identity", "012_api_keys_jti.sql")
    # FILL IN: three cases, mirroring test_api_keys_expiration_postcondition (lines 322-346):
    #   table present + column absent -> MigrationError matching "auth.api_keys.jti is missing";
    #   table absent -> passes; table present + fake_conn.respond("pg_attribute", {"attnotnull": False}) -> passes.
    raise NotImplementedError
```
**Why**: spec §4 rows `test_migration_012_sql` and `test_identity_012_postcondition` (AC9).

### `tests/unit/migrations/test_catalog.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF '("identity", "011_azure_identity_tenant.sql"): "71e008054904f85c7a1f7675a23953c279dbab2834dd3f9ac31c6befff4f8a82",' tests/unit/migrations/test_catalog.py)
# AFTER — insert below that line (verified: tests/unit/migrations/test_catalog.py:42)
    ("identity", "012_api_keys_jti.sql"): "FILL IN: sha256sum of the committed 012_api_keys_jti.sql",
```
**Why**: `test_discover_orders_sets_then_files` compares `discover()` with `list(RELEASED)` in order, so
the entry goes after 011 and before the `passkey` entry.

### `tests/unit/identity/test_identity_migrations.py` (MODIFY)
```python
# occurrences: 12 lines contain "11" (verified: grep -c "11" tests/unit/identity/test_identity_migrations.py)
# FILL IN: disambiguate — every count of the identity files moves from 11 to 12. The lines are
#   185, 216, 217, 233, 271, 279, 290 (`await_count == 11`), 241 (`"1 of 11"`), 250 (`"7 of 11"`),
#   288 (`match="11 of 11"`). Read each test before editing: a failure count such as "7 of" may also
#   change when 012 joins the files that fail in that scenario. Line 254 names
#   "011_azure_identity_tenant.sql" as the last file of a list: keep it and add
#   "012_api_keys_jti.sql" only if that test lists every auth.api_keys file. Extend the comment
#   block at lines 184-190 with `# FEAT-153: 012 (auth.api_keys jti).`
```
**Why**: these tests count the files of the identity set; they fail as soon as the SQL file exists.

### FILL IN checklist
- [ ] `test_checks.py::test_api_keys_jti_postcondition` — the three cases; AC9
- [ ] `test_catalog.py` — the real sha256 of the committed file
- [ ] `test_identity_migrations.py` — every count, each read in context

---

## Acceptance Criteria

- [ ] The SQL file is idempotent and a no-op without `auth.api_keys` (spec AC9)
- [ ] `check_postconditions` reports `auth.api_keys.jti is missing` when the table exists without the column
- [ ] The checksum in `RELEASED` equals `sha256sum` of the committed file
- [ ] No other migration file, set or check is changed
- [ ] The three Validation Commands pass

---

## Validation Commands

- `pytest tests/unit/migrations/test_checks.py -q`
- `pytest tests/unit/migrations/test_catalog.py -q`
- `pytest tests/unit/identity/test_identity_migrations.py -q`

---

## Test Specification

The scaffolds are the test blocks of the blueprint.

---

## Agent Instructions

1. Work in the FEAT-153 feature worktree
   (`parrot sdd worktree ensure --slug apikey-bearer-jwt --feature-id FEAT-153`), never on `dev`.
2. Read spec §3 Module 2 and §7 Known Risks ("Deploy order").
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Implement from the blueprint, complete every `FILL IN`, run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-458 apikey-bearer-jwt verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-458
- Feature: apikey-bearer-jwt
- Implementation SHA: 9f3d0f609dd1704ef4a4d8aff21d949760d40eee
- Closed at (UTC): 2026-12-31T19:13:54+00:00
- Fix commits: 8cc7ff1109019fb9c7168fbb1d0d5bf3bc4b1625

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| deviation | docs/migrations/README.md index row added by the orchestrator: required by test_docs_index, omitted from the task and spec file lists. Attempt 1 (gpt-6.2-sol) stopped before editing for this reason. |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 2 · Duration: 109s · Tokens: n/a |
