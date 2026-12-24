# TASK-273: Reject JWTs of revoked devices

**Feature**: FEAT-127 — Invalidate user sessions
**Spec**: `sdd/specs/invalidate-user-sessions.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-271
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 3 (goal G2). `UserDevices` creates a JWT that lives four years, carries `device_id` and has no `jti`. Nothing reads `revoked` for it, so revoking the device does not stop the token.

---

## Scope

**Ladder**: R7 · reuses `UserDevices` (`navigator_auth/models.py:143`) · est. ~40 LOC

- Add `AuthHandler._device_token_revoked()`.
- Call it next to both uses of `_token_is_revoked`.
- Write the tests listed below.

**NOT in scope**: setting `revoked` (TASK-274); the API-key backend, which already filters on it; the strategies in `middlewares/strategies.py` (spec Non-Goal).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | new method and two call sites |
| `tests/test_jti_revocation_failures.py` | MODIFY | revoked, active and outage tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `41ab8d9` (`dev`).

### Verified Imports
```python
from .conf import AUTH_DB_SCHEMA                                    # conf.py:34; not yet imported in auth.py
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
async def _token_is_revoked(self, payload: dict) -> bool                              # :1507
async def _oauth_generation_ok(self, request, payload) -> bool                        # :1531
async def _user_enabled(self, request, payload=None, user=None) -> bool               # :1540; returns True when app has no "authdb"
# asyncdb pool shape, as in backends/api.py:208
async with await request.app["authdb"].acquire() as conn: value = await conn.fetchval(sql, *args)
# navigator_auth/models.py:143  UserDevices: user_id, device_id (UUID), revoked (bool); table {AUTH_DB_SCHEMA}.user_devices
# navigator_auth/backends/api.py:200  auth.api_keys: user_id, device_id, revoked
```

### Does NOT Exist
- ~~DDL for `auth.api_keys`~~ in this repository — probe with `to_regclass` before reading it.
- ~~`jti` in a device token~~.
- ~~A `revoked` check on device JWTs~~ outside `backends/api.py`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_jti_revocation_failures.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler._auth_middleware"
  ]
}
```

---

## Implementation Notes

- Tokens without `device_id`, or with a `jti`, must cost no query.
- `device_id` is a UUID column; compare `device_id::text` so a malformed claim is a non-match and not a database error.
- On an excluded (public) path the 503 is caught by the surrounding `except Exception`, and the request goes on unauthenticated. That is the existing behaviour for revocation outages.

---

## Implementation Blueprint

### Steps (in order)
1. Import `AUTH_DB_SCHEMA`.
2. Add the method above `_oauth_generation_ok`.
3. Add both calls — *why*: excluded paths also authenticate a presented token.
4. Write the tests.

### `navigator_auth/auth.py` (MODIFY)
```python
# (a) occurrences: 1 — BEFORE, insert above the import line `    AUTH_USER_VIEW,` (:64, full-line match)
    AUTH_DB_SCHEMA,

# (b) occurrences: 1 — BEFORE, insert above
# `async def _oauth_generation_ok(self, request: web.Request, payload: Optional[dict]) -> bool:` (:1531)
    async def _device_token_revoked(self, request: web.Request, payload: dict) -> bool:
        """True when a device token belongs to a revoked device.

        Applies only to a payload with device_id and no jti (UserDevices tokens), so
        other requests cost no query. Looks in {schema}.user_devices and auth.api_keys,
        whichever exist, for a row of (user_id, device_id) with revoked true. A token
        with no row is not rejected.

        Raises:
            web.HTTPServiceUnavailable: the database could not be read.
        """
        device_id = payload.get("device_id")
        user_id = payload.get("user_id")
        if not device_id or payload.get("jti") or not str(user_id).isdecimal():
            return False
        pool = request.app.get("authdb")
        if pool is None:
            return False  # no user database configured: there are no device rows
        try:
            async with await pool.acquire() as conn:
                for table in dict.fromkeys((f"{AUTH_DB_SCHEMA}.user_devices", "auth.api_keys")):
                    if await conn.fetchval("SELECT to_regclass($1)::text", table) is None:
                        continue
                    sql = (
                        f"SELECT 1 FROM {table} WHERE user_id = $1 AND device_id::text = $2 AND revoked = TRUE LIMIT 1"
                    )
                    if await conn.fetchval(sql, int(user_id), str(device_id)) is not None:
                        return True
        except Exception as err:
            self.logger.error(f"Auth Middleware: device check failed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
        return False

# (c) occurrences: 1 — AFTER, insert below `and not await self._token_is_revoked(payload)` (:1601)
                        and not await self._device_token_revoked(request, payload)

# (d) occurrences: 1 — BEFORE, insert above `if payload and await self._token_is_revoked(payload):` (:1630)
        if payload and await self._device_token_revoked(request, payload):
            raise self.Unauthorized(reason="Token has been revoked", code="token_revoked")
```
**Why**: the table names are constants from configuration, never request data. The rejection reuses the `token_revoked` code clients already handle.

### `tests/test_jti_revocation_failures.py` (MODIFY)
```python
# Append. Build a fake pool whose acquire() is awaited and returns an async context manager; its conn has an
# AsyncMock fetchval. Put it in app["authdb"] and pass the app to make_mocked_request.
# FILL IN: bodies — bounded by the Test Specification table
```
**Why**: the file already builds the middleware with `_auth()`.

### FILL IN checklist
- [ ] fake pool and test bodies — bounded by the Test Specification

---

## Acceptance Criteria

- [ ] A device token with a `revoked` row in either table gets 401 with code `token_revoked`.
- [ ] A device token with an active row, or no row, passes this check.
- [ ] A database error gives 503 on a protected path.
- [ ] A token with a `jti` or without `device_id` causes no query.

---

## Validation Commands

- `pytest tests/test_jti_revocation_failures.py -q`
- `pytest tests/test_disabled_user.py -q`

---

## Test Specification

| Test | Checks |
|---|---|
| `test_device_token_revoked` | parametrized: revoked row gives 401, active row passes, missing table skipped, `fetchval` raising gives 503 |
| `test_device_check_costs_nothing_for_other_tokens` | `acquire` is not called for a payload with `jti` or without `device_id` |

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


- Task: TASK-273
- Feature: invalidate-user-sessions
- Implementation SHA: 693ece17775f89144fc56b3bfb85849bcd8f2705
- Closed at (UTC): 2026-12-24T00:06:35+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 65s · Tokens: 69000 total |
