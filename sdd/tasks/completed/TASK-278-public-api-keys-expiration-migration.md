# TASK-278: Migration: expiration column for public.api_keys

**Feature**: FEAT-127 — Invalidate user sessions
**Spec**: `sdd/specs/invalidate-user-sessions.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4, requested by the user on 2026-12-24. `APIKeyStrategy` filters `public.api_keys` by `expiration`, but some databases (the development one included) have a table with `revoked` and no `expiration`. There the strategy's query fails for every key. `navauth self upgrade` must add the column.

---

## Scope

**Ladder**: R7 · reuses `MigrationFile` (`navigator_auth/migrations/catalog.py:28`) · est. ~30 LOC of Module 4's ~110

- Add `identity/007_public_api_keys_expiration.sql`.
- Add its postcondition.
- Index it in the migrations README.
- Update the tests that pin the catalog and add the new ones.

**NOT in scope**: creating `public.api_keys` where it does not exist; changing `APIKeyStrategy`; `auth.api_keys` and `troc.api_keys`; the code that revokes keys (TASK-274); a new migration set. Do not run the migration against the shared development database: that is an operator step.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/migrations/sql/identity/007_public_api_keys_expiration.sql` | CREATE | the migration |
| `navigator_auth/migrations/checks.py` | MODIFY | postcondition |
| `docs/migrations/README.md` | MODIFY | index row |
| `tests/unit/migrations/test_catalog.py` | MODIFY | pinned checksum |
| `tests/unit/migrations/test_checks.py` | MODIFY | postcondition test |
| `tests/unit/migrations/test_runner.py` | MODIFY | live migration test |
| `tests/unit/identity/test_identity_migrations.py` | MODIFY | file counts |

---

## Codebase Contract (Anti-Hallucination)

Verified against `41ab8d9` (`dev`).

### Verified Imports
```python
# checks.py needs no new import
from ._live import provision_base_tables, runtime_role, throwaway_database   # tests/unit/migrations/test_runner.py:372
from navigator_auth.migrations.catalog import set_dir                        # as in tests/test_invitations.py
```

### Existing Signatures to Use
```python
# navigator_auth/migrations/checks.py
async def relation_exists(conn, schema: str, name: str) -> bool
async def column_not_null(conn, schema: str, table: str, column: str) -> bool | None   # None when the column is absent
async def check_postconditions(conn, file: MigrationFile) -> None                      # MigrationError names what is unmet
# navigator_auth/migrations/catalog.py: discover() finds the file by itself; checksum = sha256 of the raw bytes
# navigator_auth/migrations/runner.py
async def upgrade(conn, sets=None, *, runtime_role: str, ...) -> UpgradeReport         # one transaction per file
# navigator_auth/middlewares/strategies.py:88, the reader of the column
#   ... WHERE token = $1 AND (expiration >= extract(epoch from now()) or expiration = 0)
```

### Does NOT Exist
- ~~DDL for `public.api_keys`~~ in this repository — the table belongs to the platform and may be absent.
- ~~A "core" or "api_keys" migration set~~ — `MIGRATION_SETS` is vault, identity, passkey, mfa, oauth2, invitations.
- ~~A registration step for SQL files~~ — the catalog discovers them.
- ~~A `revoked` check in `APIKeyStrategy`~~ — it reads only `expiration`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/migrations/sql/identity/007_public_api_keys_expiration.sql",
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
      "path": "tests/unit/migrations/test_runner.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/identity/test_identity_migrations.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/migrations/checks.py#check_postconditions",
    "sym:navigator_auth/migrations/checks.py#relation_exists",
    "sym:navigator_auth/migrations/checks.py#column_not_null"
  ]
}
```

---

## Implementation Notes

- **Security:** where the column was missing, no key worked with this strategy. After the migration every key that is not revoked works and never expires (`0`). Keys already `revoked` must therefore get `expiration = 1` in the same transaction.
- The `identity` set is always enabled, so the pending migration is reported at startup. The file does not touch `auth.user_identities`; it lives there because no other always-enabled set fits better.
- `RUNTIME_TABLES` is not extended: the table is not created here and its grants belong to the platform.
- An absent table is a completed no-op. Failing instead would leave a permanent error on deployments that do not use these keys.
- This SQL was run at task time in a rolled-back transaction on a temporary table: absent table, second run and the revoked key behaved as stated.

---

## Implementation Blueprint

### Steps (in order)
1. Create the SQL file.
2. Add the postcondition — *why*: the migrations README requires one for any conditional return.
3. Add the README row — *why*: `test_docs_index.py` enforces it.
4. Update the pinned tests, then add the new ones.

### `navigator_auth/migrations/sql/identity/007_public_api_keys_expiration.sql` (CREATE)
```sql
-- FEAT-127: give public.api_keys the expiration column that APIKeyStrategy reads.
-- Epoch seconds; 0 means "never expires". No-op when the table is absent or already has the column.
-- APIKeyStrategy does not read "revoked", so keys already revoked get an expiration in the past:
-- with the default 0 the strategy would accept them again.
DO $$
BEGIN
    IF to_regclass('public.api_keys') IS NULL THEN
        RETURN;
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = to_regclass('public.api_keys') AND attname = 'expiration' AND NOT attisdropped
    ) THEN
        RETURN;
    END IF;
    ALTER TABLE public.api_keys ADD COLUMN expiration bigint NOT NULL DEFAULT 0;
    IF EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = to_regclass('public.api_keys') AND attname = 'revoked' AND NOT attisdropped
    ) THEN
        UPDATE public.api_keys SET expiration = 1 WHERE revoked IS TRUE;
    END IF;
END $$;
```
**Why**: `DEFAULT 0` keeps existing keys valid with the meaning the strategy already gives to `0`.

### `navigator_auth/migrations/checks.py` (MODIFY)
```python
# occurrences: 1 — BEFORE, insert above `elif key == OAUTH2_FILE:` (:226)
    elif key == ("identity", "007_public_api_keys_expiration.sql"):
        # An absent table is fine: it belongs to the platform and is optional.
        if (
            await relation_exists(conn, "public", "api_keys")
            and await column_not_null(conn, "public", "api_keys", "expiration") is None
        ):
            unmet = ["public.api_keys.expiration is missing"]
```

### `docs/migrations/README.md` (MODIFY)
```markdown
<!-- occurrences: 1 — AFTER, insert below the row of 006_identity_drop_legacy_uid.sql (:73) -->
| identity | `007_public_api_keys_expiration.sql` | FEAT-127 | `expiration` column on `public.api_keys` when the table exists without it; revoked keys are expired |
```

### `tests/unit/migrations/test_catalog.py` (MODIFY)
```python
# occurrences: 1 — AFTER, insert below the checksum of 006,
# `): "77d5293158802e84de00a854cc744eca30b503747dfd14b9cf9e46af0eb22a1f",`
    (
        "identity",
        "007_public_api_keys_expiration.sql",
    ): "FILL IN: sha256sum of the committed file",
```
**Why**: released files are pinned so nobody edits them later.

### `tests/unit/identity/test_identity_migrations.py` (MODIFY)
```python
# The legacy runner executes every identity file, now seven. Update each count of six:
# `await_count == 6` (:163, :185, :186, :202, :239, :247, :258), "1 of 6" (:210), "6 of 6" (:219, :256),
# the comment at :201, and the unpacking at :166, which gains a `seventh` name.
# FILL IN: also assert that the seventh statement adds the expiration column
```

### `tests/unit/migrations/test_checks.py` and `tests/unit/migrations/test_runner.py` (MODIFY)
```python
# Append the tests of the Test Specification.
# FILL IN: bodies — bounded by the Test Specification table
```
**Why**: `test_runner.py` already has the live helpers; they create a throwaway database, so the shared one is not touched.

### FILL IN checklist
- [ ] pinned checksum — bounded by `sha256sum` of the final file
- [ ] `test_identity_migrations.py` — every count of six, no other change
- [ ] test bodies — bounded by the Test Specification

---

## Acceptance Criteria

- [ ] `navauth self upgrade` adds `expiration bigint NOT NULL DEFAULT 0` when `public.api_keys` exists without it.
- [ ] A key that was `revoked` is refused by the strategy's condition after the migration; a live one is accepted.
- [ ] An existing `expiration` column and its values are not changed; running the file twice changes nothing.
- [ ] Without the table the file is applied as a no-op.
- [ ] If the column is still missing, the file stays pending with a clear error.

---

## Validation Commands

- `pytest tests/unit/migrations/test_catalog.py -q`
- `pytest tests/unit/migrations/test_checks.py -q`
- `pytest tests/unit/migrations/test_runner.py -q`
- `pytest tests/unit/migrations/test_docs_index.py -q`
- `pytest tests/unit/identity/test_identity_migrations.py -q`

---

## Test Specification

| Test | File | Checks |
|---|---|---|
| `test_public_api_keys_expiration_migration` | `test_runner.py`, live | in a throwaway database with the `revoked` shape: live key accepted, revoked key refused, second run unchanged; with an existing `expiration`, values kept; without the table, applied as a no-op. Skipped when no PostgreSQL is available: say so in the Completion Note |
| `test_identity_007_postcondition` | `test_checks.py` | table without the column raises; table absent or column present passes |

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug invalidate-user-sessions --feature-id FEAT-127`), never on `dev`.
2. Read the spec and check that every `Depends-on` task is `"done"` in `sdd/tasks/index/invalidate-user-sessions.json`.
3. Re-verify the Codebase Contract before writing code; line numbers in a file an earlier task edited will have moved, the anchor text is what counts.
4. Set the task `"in-progress"` in the index, implement from the blueprint, complete every `# FILL IN:` marker.
5. Run the Validation Commands one file at a time and without `--timeout` (the plugin is not installed; the full suite hangs in one process). A short `AUTH_SECRET_KEY` in `env/.env` causes known failures: compare failing test ids with the base before blaming this change.
6. Stage only the files listed here (never `git add .`), commit, then `parrot sdd task close <TASK-ID> invalidate-user-sessions verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-278
- Feature: invalidate-user-sessions
- Implementation SHA: a1f0267650e0beeb11c4911d1c1c1e2aa578bf75
- Closed at (UTC): 2026-12-23T23:59:11+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/unit/migrations/test_runner.py::test_public_api_keys_expiration_migration :: command=pytest tests/unit/migrations/test_runner.py :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN (disposable PostgreSQL) |
| seat_summary | Seat: kimi-k3 · Backend: nova · Model: us.moonshotai.kimi-k3 · Attempts: 1 · Duration: 95s · Tokens: 1153843 in / 8210 out |
