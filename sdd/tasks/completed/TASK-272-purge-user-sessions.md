# TASK-272: Delete sessions in the right Redis database and purge by user

**Feature**: FEAT-127 — Invalidate user sessions
**Spec**: `sdd/specs/invalidate-user-sessions.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-271
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 2 (goals G2 and G6). `SessionRevoker` deletes sessions through a pool on `REDIS_AUTH_URL`, but navigator-session stores them at `SESSION_URL`. With the local configuration these are Redis databases 1 and 0, so nothing is deleted. It also finds a session only by `user:{username}`, which misses SSO, API-key and extra sessions.

---

## Scope

**Ladder**: R7 · reuses `SessionRevoker` (`navigator_auth/handlers/recovery/revoke.py:49`) · est. ~80 LOC

- Resolve the session pool from the live session storage, falling back to the constructor pool.
- Add `SessionRevoker.purge_user_sessions()`.
- Make `_revoke_jtis` also use the provider's token storage.
- Write the tests listed below.

**NOT in scope**: the endpoint (TASK-275), changes to the callers of `revoke_user`, legacy `auth:refresh_token:*` records (already rejected with 401), any change in navigator-session.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | pool resolution, scan, provider storage |
| `tests/test_password_recovery.py` | MODIFY | tests next to `TestSessionRevoker` |

---

## Codebase Contract (Anti-Hallucination)

Verified against `41ab8d9` (`dev`).

### Verified Imports
```python
import json
from collections.abc import Collection
import redis.asyncio as aioredis                                    # revoke.py:21
from aiohttp import web
from navigator_auth.conf import AUTH_SESSION_OBJECT                 # conf.py:355, default "session"
from navigator_session.conf import SESSION_URL                      # tests only
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/recovery/revoke.py
class SessionRevoker:                                               # :49
    def __init__(self, session_pool: aioredis.ConnectionPool)       # sets self._session_pool
    async def revoke_user(self, request, user, *, strict: bool = False) -> int   # :55; request may be None
    async def _revoke_session(self, user, failures=None) -> int     # :85
    async def _revoke_jtis(self, request, user, failures=None) -> int   # :128
# navigator_auth/auth.py: request.app["auth"]._session is the SessionHandler; ._session.storage._redis is the
# ConnectionPool (decode_responses=True), created at startup
# Redis rows, written by navigator_session/storages/redis.py
#   session:{sid}   JSON object; SESSION_KEY holds the identity; the auth object is under "session"
#   user:{identity} -> sid
#   auth:refresh_binding:{sha256}  JSON {v, kind, user_id, sid, generation}, same database
```

### Does NOT Exist
- ~~A session lookup by user id~~ — sessions are found only by scanning.
- ~~`SessionHandler.pool`~~ or any public accessor — FEAT-126 also reads `storage._redis`.
- ~~`user_id` in the session index key~~ — it is `user:{identity}`: a username, an SSO id or a device id.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/recovery/revoke.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_password_recovery.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker.revoke_user",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._revoke_session",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._revoke_jtis"
  ]
}
```

---

## Implementation Notes

- Never issue `KEYS`; use `scan_iter`.
- Known limit, do not work around it: a TROC token carries the email in `user_id`, so a session the middleware rebuilt from such a token has no integer id and the scan cannot match it. Its token is still revoked through the index.
- The identity key inside a session row is `navigator_session.SESSION_KEY`; import it from there.
- Do not log keys, ids or exception text: a session id is a credential. The existing warnings in this file print the session id and the `jti`; drop those values from the messages while you are here.
- A user who logs in again during the scan may already own `user:{identity}`. Delete it only when it still points to the deleted sid.

---

## Implementation Blueprint

### Steps (in order)
1. Add the pool resolver and use it in `_revoke_session` — *why*: this alone fixes password reset and recovery.
2. Extend `_revoke_jtis` to the provider's storage.
3. Add `purge_user_sessions` and its matching helper.
4. Write the tests with two different Redis databases — *why*: with one database the original bug is invisible.

### `navigator_auth/handlers/recovery/revoke.py` (MODIFY)
```python
# (a) occurrences: 1 — REPLACE `count += await self._revoke_session(user, failures)` (:73)
        count += await self._revoke_session(user, failures, request)

# (b) occurrences: 1 — REPLACE
# `async def _revoke_session(self, user, failures: Optional[list[str]] = None) -> int:` (:85)
    def _pool_for(self, request) -> aioredis.ConnectionPool:
        """Return the pool of the database that holds the sessions."""
        auth = (getattr(request, "app", None) or {}).get("auth")
        storage = getattr(getattr(auth, "_session", None), "storage", None)
        pool = getattr(storage, "_redis", None)
        return pool if isinstance(pool, aioredis.ConnectionPool) else self._session_pool

    async def _revoke_session(self, user, failures: Optional[list[str]] = None, request=None) -> int:

# (c) occurrences: 1 — REPLACE `async with aioredis.Redis(connection_pool=self._session_pool) as redis:` (:93)
            async with aioredis.Redis(connection_pool=self._pool_for(request)) as redis:

# (d) occurrences: 1 — REPLACE `for backend in getattr(auth_handler, "backends", {}).values():` (:146)
        owners = (*getattr(auth_handler, "backends", {}).values(), getattr(auth_handler, "_idp", None))
        for backend in owners:
```
**Why**: `isinstance` keeps test doubles and an unstarted application on the constructor pool. In (d) the storages normally share one database, so the second one finds an empty index and counts nothing twice.

### `navigator_auth/handlers/recovery/revoke.py` — the scan (MODIFY)
```python
# Append to the end of class SessionRevoker.
    async def purge_user_sessions(
        self, request: web.Request, user_ids: Collection[int], failures: list[str]
    ) -> dict[int, dict[str, int]]:
        """Delete every session and refresh binding of the given users.

        One SCAN pass over the session Redis for all users. A session matches when
        its stored user_id (top level or inside the auth session object) is in
        user_ids; delete session:{sid} and user:{identity} when the index points to
        that sid. A binding auth:refresh_binding:* matches on its user_id. An
        undecodable row is skipped and logged without its key. Scan or delete
        errors append "session_scan" or "session_delete" to failures.

        Returns:
            Per user id, the number of deleted "session" and "refresh_binding" records.
        """
        counts = {uid: {"session": 0, "refresh_binding": 0} for uid in user_ids}
        prefixes = {"session:": "session", "auth:refresh_binding:": "refresh_binding"}
        try:
            async with aioredis.Redis(connection_pool=self._pool_for(request)) as redis:
                async for key in redis.scan_iter(count=1000):
                    kind = next((name for prefix, name in prefixes.items() if key.startswith(prefix)), None)
                    if kind is None:
                        continue
                    row = self._decode_row(await redis.get(key))
                    owner = self._row_owner(row, counts)
                    if owner is None:
                        continue
                    # FILL IN: delete the key and, for a session, user:{identity} when GET returns this sid;
                    # count only a successful delete; on error append "session_delete" once, log the type and
                    # go on with the next key — bounded by "attempt everything" (G4)
        except Exception as exc:  # pylint: disable=W0703
            failures.append("session_scan")
            logger.warning("SessionRevoker: session scan failed: %s", type(exc).__name__)
        return counts

    @staticmethod
    def _decode_row(raw: Optional[str]) -> dict:
        """Return the stored JSON object, or an empty dict when it is missing or undecodable."""
        # FILL IN: json.loads; log a warning without the key when raw is present but unusable

    @staticmethod
    def _row_owner(row: dict, user_ids: Collection[int]) -> Optional[int]:
        """Return the targeted user this row belongs to, or None."""
        # FILL IN: candidates are row["user_id"] and row[AUTH_SESSION_OBJECT]["user_id"] when that is a dict;
        # accept an int or a decimal string, never a bool — bounded by test_purge_matches_only_targets
```
**Why**: an unfiltered `scan_iter` is one pass for both record kinds. Reading rows one at a time keeps memory flat; if the test shows it is slow, batch the reads with `mget`, without changing the signature.

### `tests/test_password_recovery.py` (MODIFY)
```python
# Append a class TestPurgeUserSessions after class TestSessionRevoker.
# FILL IN: bodies — bounded by the Test Specification table
```
**Why**: the file already has `redis_pool`, `revoker`, `access_token_storage` and the unreachable-pool fixture.

### FILL IN checklist
- [ ] `purge_user_sessions` delete step — bounded by G4 and the race note above
- [ ] `_decode_row`, `_row_owner` — bounded by the docstrings
- [ ] test bodies — bounded by the Test Specification

---

## Acceptance Criteria

- [ ] With session and auth data on different Redis databases, `revoke_user` and `purge_user_sessions` delete from the session database.
- [ ] Sessions and bindings of other users survive.
- [ ] A scan or delete error is reported in `failures` and does not raise.
- [ ] `revoke_user(None, user)` and the existing strict-mode tests behave as before.
- [ ] No log line contains a session id, a `jti` or a Redis key.

---

## Validation Commands

- `pytest tests/test_password_recovery.py -q`
- `pytest tests/test_basic_auth.py -q`

---

## Test Specification

| Test | Checks |
|---|---|
| `test_purge_uses_session_database` | constructor pool on one database, `request.app["auth"]._session.storage._redis` on another; rows deleted from the second, also through `revoke_user` |
| `test_purge_matches_only_targets` | matches `user_id` at top level and inside `"session"`, as int and string; another user's session, index and binding stay; `user:{identity}` pointing to a newer sid stays |
| `test_purge_reports_scan_failure` | unreachable pool gives `["session_scan"]` and zero counts |
| `test_revoke_user_uses_provider_storage` | `backends={}` plus `_idp.access_token_storage`: strict mode revokes and does not report `jti_backend_missing` |

Use unique key names and delete them at teardown: these tests run against a shared Redis.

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


- Task: TASK-272
- Feature: invalidate-user-sessions
- Implementation SHA: 23833a49749941e555abbb68b1b518a47b8fb9f5
- Closed at (UTC): 2026-12-24T00:12:04+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: ergo · Backend: nova · Model: us.amazon.ergo-1.0 · Attempts: 1 · Duration: 522s · Tokens: 5577873 in / 120894 out |
