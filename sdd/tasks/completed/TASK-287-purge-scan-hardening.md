# TASK-287: Harden the session purge scan

**Feature**: FEAT-129 — Recovery revoker fixes
**Spec**: `sdd/specs/recovery-revoke-fixes.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:99b1fcec19f0`
**Discovered-from**: `issue:0201c7c6b579`
**Discovered-from**: `issue:e8b73eb9b49c`

---

## Context

Implements spec §3 Module 1. `purge_user_sessions` sends one `GET` per key, decodes with `json.loads` instead of the
session storage's decoder, and one hash or non-UTF-8 key under `session:*` fails the whole scan on every retry.

---

## Scope

**Ladder**: R7 · reuses `SessionRevoker._pool_for` (`revoke.py:93`) and redis-py `NEVER_DECODE` · est. 40 LOC

- Read keys and values as raw bytes: one `SCAN` page, then one `MGET` for its matching keys.
- Decode session rows with `storage._decoder` and refresh bindings with `json.loads`.
- Skip a row that is not a string or cannot be decoded, without adding a failure.
- Add the three regression tests.

**NOT in scope**: `revoke_user`, `_revoke_session`, `_revoke_jtis`, OAuth invalidation (TASK-288 tests it), any change to the
returned counts or failure names.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | Raw paged scan and per-kind decoder |
| `tests/test_password_recovery.py` | MODIFY | Three tests in `TestPurgeUserSessions` |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
import redis.asyncio as aioredis       # revoke.py:25
from redis.client import NEVER_DECODE  # redis 5.2.1; honoured by redis.asyncio Redis.parse_response
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/recovery/revoke.py
class SessionRevoker:                                                                    # line 57
    def _pool_for(self, request) -> aioredis.ConnectionPool:                             # line 93
    async def purge_user_sessions(self, request, user_ids, failures) -> dict:            # line 203
    async def _delete_session_row(self, redis, key, row, failures) -> int
    @staticmethod
    def _decode_row(raw) -> dict
```
`tests/test_password_recovery.py` already imports `json`, `aioredis`, `SESSION_KEY` and `SessionRevoker`;
`TestPurgeUserSessions` provides `purge_pools`, `_request`, `_put_session`, `_put_binding`, `USER_ID` and `OTHER_ID`.

### Does NOT Exist
- ~~`SessionRevoker._scan_rows`~~, ~~`SessionRevoker._session_storage`~~ — this task adds them.
- ~~`RedisStorage.iter_sessions`~~ — `navigator_session` has no API that lists sessions.
- `ParserError` from the storage decoder is not a `ValueError`: `except (TypeError, ValueError)` does not catch it.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/handlers/recovery/revoke.py", "action": "MODIFY"},
    {"path": "tests/test_password_recovery.py", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._pool_for",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker.purge_user_sessions",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._delete_session_row",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._decode_row"
  ]
}
```

---

## Implementation Blueprint

The hunks below ran green against `bbd9ecd` in a prototype tree. Apply them as they are; there is no `FILL IN` gap.

### Steps (in order)
1. Add the three tests and run them — *why*: they must fail on the current code (the `not_json` case already passes).
2. Apply the `revoke.py` hunks — *why*: each one is small and only valid together with the others.
3. Run the Validation Commands.

### `navigator_auth/handlers/recovery/revoke.py` (MODIFY)

```python
# occurrences: 1 (verified: grep -cF 'async for key in redis.scan_iter(count=1000):' navigator_auth/handlers/recovery/revoke.py)
```

Imports, constants and the storage helper:

```diff
@@ -19,12 +19,13 @@
 
 import json
 import logging
-from collections.abc import Collection
-from typing import Optional
+from collections.abc import AsyncIterator, Callable, Collection
+from typing import Any, Optional
 
 import redis.asyncio as aioredis
 from aiohttp import web
 from navigator_session import SESSION_KEY
+from redis.client import NEVER_DECODE
 
 from navigator_auth.conf import AUTH_SESSION_OBJECT
 
@@ -34,6 +35,10 @@
 # imported) to avoid a recovery/ -> backends/ import for a single constant.
 JTI_INDEX_PREFIX = "auth:user:jti:"
 
+# Key prefixes purged by ``purge_user_sessions``. Bytes: the scan reads raw replies.
+_ROW_KINDS = {b"session:": "session", b"auth:refresh_binding:": "refresh_binding"}
+_SCAN_PAGE = 1000
+
 
 def _username_of(user) -> Optional[str]:
     if isinstance(user, dict):
@@ -90,6 +95,12 @@
             raise RevocationError(f"revocation incomplete: {', '.join(sorted(set(failures)))}")
         return count
 
+    @staticmethod
+    def _session_storage(request) -> Any:
+        """Return the ``navigator_session`` storage of the running application, or None."""
+        auth = (getattr(request, "app", None) or {}).get("auth")
+        return getattr(getattr(auth, "_session", None), "storage", None)
+
     def _pool_for(self, request) -> aioredis.ConnectionPool:
         """Return the pool of the database that holds the sessions.
 
@@ -98,9 +109,7 @@
         database. Test doubles and an unstarted application keep the
         constructor pool.
         """
-        auth = (getattr(request, "app", None) or {}).get("auth")
-        storage = getattr(getattr(auth, "_session", None), "storage", None)
-        pool = getattr(storage, "_redis", None)
+        pool = getattr(self._session_storage(request), "_redis", None)
         return pool if isinstance(pool, aioredis.ConnectionPool) else self._session_pool
 
     async def _revoke_session(self, user, failures: Optional[list[str]] = None, request=None) -> int:
```

The purge loop and the scan generator:

```diff
@@ -208,9 +217,11 @@
         One SCAN pass over the session Redis for all users. A session matches when
         its stored user_id (top level or inside the auth session object) is in
         user_ids; delete session:{sid} and user:{identity} when the index points to
-        that sid. A binding auth:refresh_binding:* matches on its user_id. An
-        undecodable row is skipped and logged without its key. Scan or delete
-        errors append "session_scan" or "session_delete" to failures.
+        that sid. A binding auth:refresh_binding:* matches on its user_id. Session
+        rows are decoded with the session storage's own decoder. A row that is not
+        a string, or that cannot be decoded, is not a usable session: it is skipped
+        and never stops the scan. Scan or delete errors append "session_scan" or
+        "session_delete" to failures.
 
         Args:
             request: Current request; its session storage selects the database.
@@ -224,16 +235,15 @@
         if not counts:
             return counts
         targets = set(counts)
-        prefixes = {"session:": "session", "auth:refresh_binding:": "refresh_binding"}
+        # Bindings are written with json.dumps by AuthHandler, not by the session storage.
+        decoders = {
+            "session": getattr(self._session_storage(request), "_decoder", None) or json.loads,
+            "refresh_binding": json.loads,
+        }
         try:
             async with aioredis.Redis(connection_pool=self._pool_for(request)) as redis:
-                async for key in redis.scan_iter(count=1000):
-                    if isinstance(key, bytes):
-                        key = key.decode("utf-8", "replace")
-                    kind = next((name for prefix, name in prefixes.items() if key.startswith(prefix)), None)
-                    if kind is None:
-                        continue
-                    row = self._decode_row(await redis.get(key))
+                async for kind, key, raw in self._scan_rows(redis):
+                    row = self._decode_row(raw, decoders[kind])
                     owner = self._row_owner(row, targets)
                     if owner is None:
                         continue
@@ -251,7 +261,27 @@
             logger.warning("SessionRevoker: session scan failed: %s", type(exc).__name__)
         return counts
 
-    async def _delete_session_row(self, redis, key: str, row: dict, failures: list[str]) -> int:
+    @staticmethod
+    async def _scan_rows(redis: aioredis.Redis) -> AsyncIterator[tuple[str, bytes, bytes]]:
+        """Yield ``(kind, key, value)`` of every session and refresh binding, one MGET per page.
+
+        Replies stay bytes: the pool decodes them as UTF-8, so one bad key or
+        value would fail a whole page. MGET answers nil for an expired key and
+        for a key that is not a string; both are left out.
+        """
+        cursor = 0
+        while True:
+            cursor, keys = await redis.execute_command("SCAN", cursor, "COUNT", _SCAN_PAGE, **{NEVER_DECODE: True})
+            page = [(kind, key) for key in keys for prefix, kind in _ROW_KINDS.items() if key.startswith(prefix)]
+            if page:
+                values = await redis.execute_command("MGET", *(key for _, key in page), **{NEVER_DECODE: True})
+                for (kind, key), raw in zip(page, values):
+                    if raw is not None:
+                        yield kind, key, raw
+            if cursor == 0:
+                return
+
+    async def _delete_session_row(self, redis, key: bytes, row: dict, failures: list[str]) -> int:
         """Delete one ``session:{sid}`` and its index when it still points to it.
 
         A user who logged in again during the scan may already own
```

Row deletion and decoding:

```diff
@@ -259,7 +289,7 @@
         cleanup is reported but does not hide the session deletion.
         """
         deleted = await redis.delete(key)
-        sid = key.split(":", 1)[1]
+        sid = key.split(b":", 1)[1].decode("utf-8", "replace")
         identity = row.get(SESSION_KEY)
         if identity is not None:
             try:
@@ -281,14 +311,12 @@
         )
 
     @staticmethod
-    def _decode_row(raw: Optional[str]) -> dict:
-        """Return the stored JSON object, or an empty dict when it is missing or undecodable."""
-        if raw is None:
-            return {}
+    def _decode_row(raw: bytes, decoder: Callable[[bytes], Any]) -> dict:
+        """Return the stored object, or an empty dict when ``decoder`` cannot read it."""
         try:
-            row = json.loads(raw)
-        except (TypeError, ValueError):
-            row = None
+            row = decoder(raw)
+        except Exception:  # pylint: disable=W0703
+            row = None  # each decoder has its own error type
         if not isinstance(row, dict):
             logger.warning("SessionRevoker: skipping an undecodable session record")
             return {}
```

**Why this shape**: replies stay bytes because the pool decodes as UTF-8 and one bad value would fail its whole page.
`MGET` answers nil for a key that is not a string, so a hash needs no special case. Bindings keep `json.loads` because
`AuthHandler` writes them with `json.dumps` whatever the session encoding is. `_decode_row` catches `Exception` because
each decoder has its own error type. A connection error must still reach the outer `except` and report `session_scan`.

### `tests/test_password_recovery.py` (MODIFY)

```python
# occurrences: 1 (verified: grep -cF 'async def test_purge_reports_scan_failure(self, broken_redis_pool, caplog):' tests/test_password_recovery.py)
```

```diff
@@ -595,6 +595,78 @@
             assert await redis.get("auth:refresh_binding:purge-test-other-binding") is not None
 
     @pytest.mark.asyncio
+    @pytest.mark.parametrize("bad", ["hash_value", "non_utf8_value", "non_utf8_key", "not_json"])
+    async def test_purge_survives_bad_rows(self, purge_pools, bad):
+        """issue:99b1fcec19f0 — one unreadable key neither stops the scan nor reports a failure."""
+        _, session_pool = purge_pools
+        bad_key = b"session:purge-test-\xff" if bad == "non_utf8_key" else b"session:purge-test-bad"
+        async with aioredis.Redis(connection_pool=session_pool) as redis:
+            try:
+                await self._put_session(redis, "purge-test-good", "purge_test_good", self.USER_ID)
+                await self._put_binding(redis, "purge-test-good-binding", self.USER_ID)
+                if bad == "hash_value":
+                    await redis.hset(bad_key, "field", "value")
+                else:
+                    await redis.set(bad_key, b"\xff\xfe" if bad == "non_utf8_value" else b"not json")
+
+                failures = []
+                counts = await SessionRevoker(session_pool).purge_user_sessions(
+                    self._request(session_pool), [self.USER_ID], failures
+                )
+
+                assert failures == []
+                assert counts == {self.USER_ID: {"session": 1, "refresh_binding": 1}}
+                assert await redis.get("session:purge-test-good") is None
+                assert await redis.get("user:purge_test_good") is None
+                assert await redis.exists(bad_key) == 1
+            finally:
+                # The fixture cleanup scans with decoding on, so it cannot see this key.
+                await redis.delete(bad_key)
+
+    @pytest.mark.asyncio
+    async def test_purge_uses_the_storage_decoder(self, purge_pools):
+        """issue:e8b73eb9b49c — a session encoding other than JSON is still matched and deleted."""
+        _, session_pool = purge_pools
+        request = self._request(session_pool)
+        request.app["auth"]._session.storage._decoder = lambda raw: json.loads(bytes(raw)[::-1])
+        async with aioredis.Redis(connection_pool=session_pool) as redis:
+            row = json.dumps({SESSION_KEY: "purge_test_enc", "user_id": self.USER_ID})
+            await redis.set("session:purge-test-enc", row[::-1])
+            await redis.set("user:purge_test_enc", "purge-test-enc")
+            # Bindings are plain JSON whatever the session encoding is.
+            await self._put_binding(redis, "purge-test-enc-binding", self.USER_ID)
+
+            failures = []
+            counts = await SessionRevoker(session_pool).purge_user_sessions(request, [self.USER_ID], failures)
+
+            assert failures == []
+            assert counts == {self.USER_ID: {"session": 1, "refresh_binding": 1}}
+            assert await redis.get("session:purge-test-enc") is None
+            assert await redis.get("user:purge_test_enc") is None
+
+    @pytest.mark.asyncio
+    async def test_purge_reads_pages_not_keys(self, purge_pools, monkeypatch):
+        """issue:0201c7c6b579 — rows of other users cost one MGET per SCAN page and no GET."""
+        _, session_pool = purge_pools
+        commands = []
+        original = aioredis.Redis.execute_command
+
+        async def recording(self, *args, **options):
+            commands.append(args[0])
+            return await original(self, *args, **options)
+
+        async with aioredis.Redis(connection_pool=session_pool) as redis:
+            for number in range(25):
+                await self._put_binding(redis, f"purge-test-page-{number}", self.OTHER_ID)
+        monkeypatch.setattr(aioredis.Redis, "execute_command", recording)
+        failures = []
+        await SessionRevoker(session_pool).purge_user_sessions(self._request(session_pool), [self.USER_ID], failures)
+
+        assert failures == []
+        assert "GET" not in commands
+        assert 1 <= commands.count("MGET") <= commands.count("SCAN")
+
+    @pytest.mark.asyncio
     async def test_purge_reports_scan_failure(self, broken_redis_pool, caplog):
         """An unreachable session Redis appends session_scan and returns zero counts."""
         caplog.set_level(logging.WARNING)
```

**Why**: the non-UTF-8 key is deleted in the test itself, because the fixture cleanup scans with decoding on and fails on it.

### FILL IN checklist
- None.

---

## Acceptance Criteria

- [ ] AC1–AC4 of the spec.
- [ ] The three new tests fail on the unmodified `revoke.py` (except the `not_json` case) and pass after the change.
- [ ] `ruff check navigator_auth/handlers/recovery/revoke.py` is clean.
- [ ] No key, session id or user name in any log line.

---

## Validation Commands

- `pytest tests/test_password_recovery.py -q`
- `pytest tests/test_session_invalidation.py -q`

---

## Test Specification

See the `tests/test_password_recovery.py` hunk in the blueprint.

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug recovery-revoke-fixes --feature-id FEAT-129`).
2. Verify the Codebase Contract and re-run the anchor counts before writing.
3. Set the task to `in-progress` in `sdd/tasks/index/recovery-revoke-fixes.json`.
4. Apply the blueprint, run the Validation Commands, and commit only the files listed above.
5. Close with `parrot sdd task close TASK-287 recovery-revoke-fixes verified`, then fill in the note below.

---

## Completion Note


- Task: TASK-287
- Feature: recovery-revoke-fixes
- Implementation SHA: f366cff1e32a92874c96bf4c48be484efa4f8dfd
- Closed at (UTC): 2026-12-24T02:43:15+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | new TestPurgeUserSessions tests fail on the pre-change revoke.py :: command=pytest tests/test_password_recovery.py -q -k "bad_rows or storage_decoder or pages_not_keys" (with revoke.py from 9c5ec62) :: prerequisite=Redis on localhost:6379 reachable from the worker shell |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 280.8s · Tokens: n/a |
