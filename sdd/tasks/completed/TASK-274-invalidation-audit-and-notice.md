# TASK-274: Key revocation, audit table and notification mail

**Feature**: FEAT-127 — Invalidate user sessions
**Spec**: `sdd/specs/invalidate-user-sessions.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4 (goal G5, and the API keys of G2). The endpoint needs three building blocks: disable a user's keys inside its transaction, write a durable audit row, and tell the user by email.

---

## Scope

**Ladder**: R7 · reuses `send_mail` (`navigator_auth/invitations/mail.py:51`) · est. ~80 LOC of Module 4's ~110 (the rest is TASK-278)

- Create `revoke_api_keys()` and `record_invalidation()`.
- Create the audit table migration and register it.
- Add `send_sessions_revoked()` and its three templates.
- Create `tests/test_session_invalidation.py` with the tests below.

**NOT in scope**: calling any of this (TASK-275); adding the table to `SECURITY_STATE_TABLES`; DDL for `auth.api_keys` or `public.api_keys`.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/security_state/invalidation.py` | CREATE | `revoke_api_keys`, `record_invalidation` |
| `navigator_auth/security_state/sql/002_session_invalidation_audit.sql` | CREATE | audit table |
| `navigator_auth/security_state/migrations.py` | MODIFY | register the SQL file |
| `navigator_auth/invitations/mail.py` | MODIFY | `send_sessions_revoked` |
| `navigator_auth/assets/templates/email/sessions_revoked.subject.txt` | CREATE | subject |
| `navigator_auth/assets/templates/email/sessions_revoked.html` | CREATE | HTML body |
| `navigator_auth/assets/templates/email/sessions_revoked.txt` | CREATE | text body |
| `tests/test_session_invalidation.py` | CREATE | unit tests of this module |

---

## Codebase Contract (Anti-Hallucination)

Verified against `41ab8d9` (`dev`).

### Verified Imports
```python
from navigator_auth.conf import AUTH_DB_SCHEMA                      # conf.py:34
from navigator_auth.security_state.store import SecurityStateError  # store.py:20
```

### Existing Signatures to Use
```python
# asyncdb connection: `execute` does NOT raise on a database error; `fetchval` does. The jsonb codec takes a dict
# (same use as mfa/security.py:293).
# navigator_auth/security_state/migrations.py
_MIGRATION_FILES = ("001_security_state.sql",)                      # :14; each file is run on every startup
SECURITY_STATE_TABLES = (...)                                       # :15; readiness probe, leave unchanged
# {schema} in the SQL is replaced by render_sql()
# navigator_auth/invitations/mail.py
def template_parser() -> TemplateParser                             # :37; render_async(name, params)
async def send_mail(to: str, subject: str, html: str, text: str) -> None   # :51; RuntimeError on failure
# navigator_auth/middlewares/strategies.py:88, the query APIKeyStrategy runs
#   SELECT user_id, name from public.api_keys WHERE token = $1
#   AND (expiration >= extract(epoch from now()) or expiration = 0)
```

### Does NOT Exist
- ~~One fixed shape of `public.api_keys`~~ — some databases have `expiration` (epoch seconds, `0` means "never expires"), others have `revoked`. There is no DDL for it here.
- ~~An audit table for session invalidation~~ — this task creates it.
- ~~`security_state` in `MIGRATION_SETS`~~ — this package keeps its own SQL directory.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/security_state/invalidation.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/security_state/sql/002_session_invalidation_audit.sql",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/security_state/migrations.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/invitations/mail.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/assets/templates/email/sessions_revoked.subject.txt",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/assets/templates/email/sessions_revoked.html",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/assets/templates/email/sessions_revoked.txt",
      "action": "CREATE"
    },
    {
      "path": "tests/test_session_invalidation.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/invitations/mail.py#send_mail",
    "sym:navigator_auth/invitations/mail.py#template_parser",
    "sym:navigator_auth/security_state/store.py#SecurityStateError"
  ]
}
```

---

## Implementation Notes

- `revoke_api_keys` runs inside the caller's transaction. A failed statement aborts that transaction in PostgreSQL, so read the catalog first instead of trying and catching.
- **Deviation from the spec skeleton, found at task time:** the spec says `public.api_keys` has no `revoked` flag, taken from the `APIKeyStrategy` query. The development database has the opposite shape: `revoked boolean` and no `expiration`. The strategy's own query fails there until the migration of TASK-278 is applied. Support both shapes, because that migration is an operator step; do not change the strategy.
- The mail and the audit row must not contain a token, `jti` or session id.
- Templates are plain Jinja2, like `invitation.*` in the same directory. `user.first_name` may be empty.

---

## Implementation Blueprint

### Steps (in order)
1. Write the SQL file and register it.
2. Write `invalidation.py`.
3. Add the mail function and templates.
4. Write the tests.

### `navigator_auth/security_state/sql/002_session_invalidation_audit.sql` (CREATE)
```sql
-- FEAT-127: one row per user and request of POST /api/v1/users/sessions/revoke.
-- No foreign keys: rows outlive the users they name. Additive and idempotent.
CREATE TABLE IF NOT EXISTS {schema}.session_invalidation_audit (
    id              bigserial   PRIMARY KEY,
    actor_user_id   bigint      NOT NULL,
    target_user_id  bigint      NOT NULL,
    reason          text,
    outcome         text        NOT NULL,
    detail          jsonb       NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
```
**Why**: exactly the columns of spec §2.

### `navigator_auth/security_state/migrations.py` (MODIFY)
```python
# occurrences: 1 — REPLACE `_MIGRATION_FILES = ("001_security_state.sql",)` (:14)
_MIGRATION_FILES = ("001_security_state.sql", "002_session_invalidation_audit.sql")
```
**Why**: `SECURITY_STATE_TABLES` stays as is, so a missing audit table does not report password reset as unavailable.

### `navigator_auth/security_state/invalidation.py` (CREATE)
```python
"""Database steps of an administrative session invalidation (FEAT-127)."""

from typing import Any

from ..conf import AUTH_DB_SCHEMA
from .store import SecurityStateError

_AUDIT_TABLE = f"{AUTH_DB_SCHEMA}.session_invalidation_audit"
_KEY_TABLES = (f"{AUTH_DB_SCHEMA}.user_devices", "auth.api_keys", "public.api_keys")
_COLUMNS = (
    "SELECT array_agg(attname::text) FROM pg_attribute "
    "WHERE attrelid = to_regclass($1) AND attnum > 0 AND NOT attisdropped"
)
# Column that can disable a key -> UPDATE clause for the live keys of user $1.
_DISABLE = {
    "revoked": "SET revoked = TRUE WHERE user_id = $1 AND revoked IS NOT TRUE",
    "expiration": (
        "SET expiration = 1 WHERE user_id = $1 AND (expiration = 0 OR expiration >= extract(epoch from now()))"
    ),
}


async def revoke_api_keys(conn: Any, user_id: int) -> int:
    """Disable the user's keys in every key table that exists.

    Sets revoked where the table has that column. Where it has an expiration column
    (public.api_keys as APIKeyStrategy reads it), sets expiration = 1 on rows whose
    expiration is 0 or in the future, so the strategy rejects them.

    Runs on the caller's transaction. Raises SecurityStateError on any failure.
    """
    total = 0
    try:
        for table in dict.fromkeys(_KEY_TABLES):
            columns = await conn.fetchval(_COLUMNS, table)
            if columns is None:
                continue  # the table does not exist
            changes = [clause for column, clause in _DISABLE.items() if column in columns]
            if not changes:
                raise ValueError("key table has no column that disables a key")
            counts = []
            for change in changes:
                sql = f"WITH changed AS (UPDATE {table} {change} RETURNING 1) SELECT count(*) FROM changed"
                counts.append(int(await conn.fetchval(sql, int(user_id))))
            total += max(counts)
    except Exception as err:
        raise SecurityStateError(f"API key revocation failed: {type(err).__name__}") from err
    return total


async def record_invalidation(
    conn: Any, *, actor_user_id: int, target_user_id: int, reason: str | None, outcome: str, detail: dict
) -> None:
    """Insert one audit row. Raises SecurityStateError when no id is returned."""
    sql = (
        f"INSERT INTO {_AUDIT_TABLE} (actor_user_id, target_user_id, reason, outcome, detail) "
        "VALUES ($1, $2, $3, $4, $5) RETURNING id"
    )
    # FILL IN: fetchval, raise SecurityStateError on None or on any exception, chaining the cause —
    # same shape as increment_generation in store.py; the message holds only the exception type
```
**Why**: `public.api_keys` exists with two shapes (see Implementation Notes), so the columns decide. With both columns present both are set, because each reader checks only its own; `max` avoids counting a key twice. `int(None)` raises, so a driver that returns nothing fails closed. Counting through the CTE gives the number of rows without relying on `execute`.

### `navigator_auth/invitations/mail.py` (MODIFY)
```python
# occurrences: 1 — BEFORE, insert above `class InvitationMailer:` (:80)
async def send_sessions_revoked(user: Mapping[str, Any]) -> None:
    """Render email/sessions_revoked.* and send it; raises RuntimeError on failure."""
    try:
        parser = template_parser()
        params = {"user": user}
        subject = await parser.render_async("email/sessions_revoked.subject.txt", params)
        html = await parser.render_async("email/sessions_revoked.html", params)
        text = await parser.render_async("email/sessions_revoked.txt", params)
        await send_mail(user["email"], subject, html, text)
    except Exception as exc:
        logger.error("Session notice failed for user %s: %s", user.get("user_id"), type(exc).__name__)
        raise RuntimeError("Unable to render or send session notice") from None


```
**Why**: same error contract as `InvitationMailer.send`.

### `navigator_auth/assets/templates/email/sessions_revoked.subject.txt` (CREATE)
```text
Your sessions were closed
```

### `navigator_auth/assets/templates/email/sessions_revoked.txt` (CREATE)
```text
Hello {{ user.first_name or user.username }},
An administrator closed all your sessions and revoked your access tokens and API keys.
Sign in again to continue. API keys must be created again.
If you did not expect this, contact your administrator.
```

### `navigator_auth/assets/templates/email/sessions_revoked.html` (CREATE)
```html
<!doctype html>
<html lang="en"><body>
<p>Hello {{ user.first_name or user.username }},</p>
<p>An administrator closed all your sessions and revoked your access tokens and API keys.</p>
<p>Sign in again to continue. API keys must be created again.</p>
<p>If you did not expect this, contact your administrator.</p>
</body></html>
```
**Why**: autoescape is on for `.html` only, so user data is safe there without a filter.

### `tests/test_session_invalidation.py` (CREATE)
```python
"""Tests for the administrative session invalidation (FEAT-127)."""

from unittest.mock import AsyncMock

import pytest

from navigator_auth.invitations import mail
from navigator_auth.security_state.invalidation import record_invalidation, revoke_api_keys
from navigator_auth.security_state.store import SecurityStateError

# FILL IN: tests — bounded by the Test Specification table
```
**Why**: TASK-275 and TASK-276 extend this file, so keep fixtures reusable.

### FILL IN checklist
- [ ] `invalidation.py::record_invalidation` body — bounded by its docstring
- [ ] test bodies — bounded by the Test Specification

---

## Acceptance Criteria

- [ ] An absent key table is skipped; any query error raises `SecurityStateError`.
- [ ] After `revoke_api_keys`, no live key of the user remains in any key table, whether it uses `revoked` or `expiration` (including expiration `0`); other users' rows are unchanged.
- [ ] `record_invalidation` raises when no id comes back.
- [ ] The migration is idempotent and `SECURITY_STATE_TABLES` is unchanged.
- [ ] The rendered mail contains the greeting and no secret; a delivery error raises `RuntimeError`.

---

## Validation Commands

- `pytest tests/test_session_invalidation.py -q`
- `pytest tests/test_mfa_review_fixes_revocation.py -q`
- `pytest tests/unit/invitations/test_mail.py -q`

---

## Test Specification

| Test | Checks |
|---|---|
| `test_revoke_api_keys_missing_table` | a `None` column list skips the table; a raising `fetchval`, or a table with neither column, gives `SecurityStateError` |
| `test_revoke_api_keys_follows_table_shape` | with a fake connection: `revoked` only, `expiration` only, and both; the right UPDATE runs and a key is counted once |
| `test_public_api_key_expired` | live PostgreSQL, skipped when unavailable. **Never alter or drop an existing `public.api_keys`.** Inside one transaction that is rolled back, create a temporary table with the strategy's columns, point `_KEY_TABLES` at it with `monkeypatch`, run `revoke_api_keys`, then run the strategy's `WHERE` clause on it: keys with expiration `0` and in the future are refused, another user's key is not |
| `test_record_invalidation_fails_closed` | `fetchval` returning `None` or raising gives `SecurityStateError` |
| `test_sessions_revoked_mail` | patched `mail.send_mail` receives the rendered subject, HTML-escaped name and text; a raising `send_mail` gives `RuntimeError` |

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


- Task: TASK-274
- Feature: invalidate-user-sessions
- Implementation SHA: d1fcf873f8e35cf81f7bad8270b09ca072b72222
- Closed at (UTC): 2026-12-23T23:59:00+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_session_invalidation.py::test_public_api_key_expired :: command=pytest tests/test_session_invalidation.py :: prerequisite=local PostgreSQL |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 230s · Tokens: n/a |
