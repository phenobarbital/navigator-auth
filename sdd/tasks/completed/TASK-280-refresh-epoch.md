# TASK-280: Refresh epoch: revoke non-Basic refresh bindings on revoke_user

**Feature**: FEAT-128 — navigator_auth/auth.py fixes (ledger group a646aac908f8)
**Spec**: `sdd/specs/navigator-auth-auth-fixes.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:a84ca138edb8`

---

## Context

Spec §2 "Refresh epoch (G1)" and §3 Module 1. Password reset, recovery, the user-admin password change and
invitations call only `SessionRevoker.revoke_user(strict=True)`, which leaves `auth:refresh_binding:*` alone. A
non-Basic binding needs no session, so a stolen refresh token keeps minting access tokens after a reset.

---

## Scope

**Ladder**: R7 · reuses `SessionRevoker._pool_for` (revoke.py:93) and the WATCH pipeline (auth.py:793) · est. 45 LOC

- In `revoke.py`: add the two constants, `_mark_refresh_epoch`, and call it first in `revoke_user`.
- In `auth.py`: stamp `"iat": time.time()` on both binding dicts in `finalize_login`; add `_refresh_revoked`;
  make `_unbound_refresh_exchange` refuse a revoked binding before minting and inside the pipeline.
- Write `tests/test_refresh_epoch.py` with the seven M1 tests of spec §4.

**NOT in scope**: the Basic (session-bound) exchange; `purge_user_sessions`; logout (TASK TASK-281); replacing the literal 7776000 in auth.py (TASK-285).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | constants, `_mark_refresh_epoch`, call in `revoke_user` |
| `navigator_auth/auth.py` | MODIFY | `iat` in bindings, `_refresh_revoked`, checks in `_unbound_refresh_exchange` |
| `tests/test_refresh_epoch.py` | CREATE | M1 tests |
| `tests/test_password_recovery.py` | MODIFY | only if an existing test double must accept the new write; do not change any assertion on counts |

---

## Codebase Contract (Anti-Hallucination)

Line numbers were verified at `origin/dev` 354214b. Earlier tasks of this feature edit
`navigator_auth/auth.py`, so find each anchor by its text, not its number.

### Verified Imports
```python
# navigator_auth/handlers/recovery/revoke.py (lines 20-29)
import json
import logging
from collections.abc import Collection
from typing import Optional
import redis.asyncio as aioredis          # revoke.py:25
# NOT imported there yet — add:  import time
# navigator_auth/auth.py already imports (lines 12-28) — add nothing unless stated
import contextlib, hashlib, json, time
from redis.exceptions import WatchError                                   # auth.py:22
from aiohttp import hdrs, web                                             # auth.py:26
from navigator_session import SESSION_KEY, SessionHandler, get_session, SESSION_ID, SESSION_OBJECT  # auth.py:28
# function-local where Redis is used (auth.py:419, 571, 1099) — keep it function-local
import redis.asyncio as aioredis
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/recovery/revoke.py
logger = logging.getLogger(__name__)                                   # line 31
JTI_INDEX_PREFIX = "auth:user:jti:"                                   # line 35
def _user_id_of(user): ...                                             # line 44
class SessionRevoker:                                                  # line 57
    async def revoke_user(self, request, user, *, strict: bool = False) -> int:   # line 63
        failures: Optional[list[str]] = [] if strict else None        # line 79
        count += await self._revoke_session(user, failures, request)  # line 81
    def _pool_for(self, request) -> aioredis.ConnectionPool:           # line 93 (accepts request=None)
    # pattern for a Redis call here: async with aioredis.Redis(connection_pool=self._pool_for(request)) as redis:  (line 114)

# navigator_auth/auth.py
class AuthHandler:
    async def _refresh_user(self, user_id: str) -> Any:                # line 733
    async def _unbound_refresh_exchange(self, conn: Any, binding_key: str, binding: dict) -> web.Response:  # line 774
        user = await self._refresh_user(binding.get("user_id"))        # line 780 (first statement)
        async with conn.pipeline() as pipe:                            # line 793
            await pipe.watch(binding_key)                              # line 794
            if await pipe.get(binding_key) is None:                    # line 795
            pipe.multi()                                               # line 797
            pipe.setex(f"auth:refresh_binding:{new_digest}", 7776000, json.dumps(binding))   # line 799 (keeps the dict, so "iat" survives)
        except WatchError as err: raise self.Unauthorized(...)         # line 804
    async def finalize_login(self, request, userdata) -> web.Response: # line 1000
        binding = {"v": 1, "kind": "basic", "user_id": str(user_id), "sid": session_id, "generation": generation}  # lines 1081-1087
        binding = {"v": 1, "kind": "non-basic", "user_id": str(user_id)}                                        # lines 1089-1093
    def Unauthorized(self, reason, **kwargs) -> web.HTTPError:         # line 1472

# tests to copy patterns from
# tests/test_basic_auth.py:648  test_non_basic_tagged_binding_can_be_exchanged_repeatedly(live_app)  — seeds a non-basic binding and exchanges it
# tests/test_password_recovery.py:520-560 — SessionRevoker against a real Redis
```

### Does NOT Exist
- ~~`auth:refresh_epoch`~~ — no key or constant with this name exists yet; this task creates it
- ~~`AuthHandler._refresh_revoked`~~, ~~`SessionRevoker._mark_refresh_epoch`~~ — created here
- ~~a per-user index of refresh bindings~~ — there is none; do not scan for bindings in `revoke_user`
- ~~`REFRESH_BINDING_TTL`~~ — not in `auth.py` yet (TASK-285 adds it); do not use it here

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
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_refresh_epoch.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_password_recovery.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker.revoke_user",
    "sym:navigator_auth/auth.py#AuthHandler._unbound_refresh_exchange",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Redis access in `auth.py` goes through `aioredis.Redis(connection_pool=self._session.storage._redis)`. Never asyncdb `setex`.
- Log the exception type only; never a token, a digest or a key.
- Google-style docstrings and type hints on every new method.
- Do not add any public symbol, file or dependency this task does not list.
- The epoch is NOT added to the count `revoke_user` returns; existing tests assert exact counts.
- `_mark_refresh_epoch` never raises. In strict mode the failure name is exactly `refresh_epoch`.
- FEAT-129 (another open feature) edits the purge scan in the same `revoke.py`. Keep your edits to the three
  places named below so the two merge cleanly.

---

## Implementation Blueprint

### Steps (in order)
1. Add `import time` and the two constants to `revoke.py` — *why*: the revoker owns the key name; `auth.py` reads it by the same literal prefix.
2. Add `_mark_refresh_epoch` and call it as the first step of `revoke_user` — *why*: a refresh racing the reset must be cut before sessions and jtis are removed.
3. Add `"iat": time.time()` to both binding dicts in `finalize_login` — *why*: the exchange compares it with the epoch; rotation re-serialises the same dict, so it stays the original login time.
4. Add `_refresh_revoked` next to `_unbound_refresh_exchange` and call it twice there — *why*: once before minting (no token, no jti for a revoked binding), once under WATCH (a reset during the rotation aborts it).
5. Write the tests, run the Validation Commands.

### `navigator_auth/handlers/recovery/revoke.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c -F 'logger = logging.getLogger(__name__)' navigator_auth/handlers/recovery/revoke.py)
# AFTER — insert below `logger = logging.getLogger(__name__)` (verified: revoke.py:31); also add `import time` after `import logging`
# Per-user "refresh tokens issued at or before this moment are revoked" marker, read by
# AuthHandler._unbound_refresh_exchange. Lives in the session Redis, next to the bindings.
REFRESH_EPOCH_PREFIX = "auth:refresh_epoch:"
REFRESH_EPOCH_TTL = 7776000  # the lifetime of a refresh binding

# occurrences: 1 (verified: grep -c -F 'count += await self._revoke_session(user, failures, request)' navigator_auth/handlers/recovery/revoke.py)
# BEFORE — insert above `count += await self._revoke_session(user, failures, request)` (verified: revoke.py:81)
        await self._mark_refresh_epoch(request, user, failures)

# new method of SessionRevoker, placed between revoke_user and _pool_for
    async def _mark_refresh_epoch(self, request, user, failures: Optional[list[str]] = None) -> None:
        """Mark every refresh binding issued so far for this user as revoked.

        Args:
            request: Current request; its session storage selects the database.
            user: Mapping or object with user_id.
            failures: Strict-mode list; receives "refresh_epoch" when the write fails.
        """
        user_id = _user_id_of(user)
        if user_id is None:
            return  # the jti step reports user_id_missing
        try:
            async with aioredis.Redis(connection_pool=self._pool_for(request)) as redis:
                await redis.set(f"{REFRESH_EPOCH_PREFIX}{user_id}", str(time.time()), ex=REFRESH_EPOCH_TTL)
        except Exception as exc:  # pylint: disable=W0703
            if failures is not None:
                failures.append("refresh_epoch")
            logger.warning("SessionRevoker: failed to mark the refresh epoch: %s", type(exc).__name__)
```
**Why**: same shape as `_revoke_session` (revoke.py:106-144): best-effort by default, reported in strict mode.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c -F 'async def _unbound_refresh_exchange(self, conn: Any, binding_key: str, binding: dict) -> web.Response:' navigator_auth/auth.py)
# BEFORE — insert above `async def _unbound_refresh_exchange(...)` (verified: auth.py:774)
    async def _refresh_revoked(self, conn: Any, binding: dict) -> bool:
        """Tell whether a refresh binding predates its user's refresh epoch.

        Args:
            conn: A Redis client or a pipeline in immediate mode.
            binding: The decoded binding; "iat" is the login time, absent on old records.

        Returns:
            True when the epoch exists and the binding was issued at or before it, or
            when either value cannot be parsed (fail closed). False without an epoch.
        """
        epoch = await conn.get(f"auth:refresh_epoch:{binding.get('user_id')}")
        if epoch is None:
            return False
        if isinstance(epoch, bytes):
            epoch = epoch.decode("utf-8", "replace")
        try:
            return float(binding.get("iat") or 0) <= float(epoch)
        except (TypeError, ValueError):
            return True

# inside _unbound_refresh_exchange, BEFORE `user = await self._refresh_user(binding.get("user_id"))`:
#   FILL IN: call _refresh_revoked(conn, binding). A Redis exception -> log the type, raise
#   web.HTTPServiceUnavailable(reason="Refresh binding storage unavailable"). True -> delete binding_key
#   with contextlib.suppress(Exception), then raise self.Unauthorized(reason="Invalid or expired refresh token").
# inside the pipeline: change `await pipe.watch(binding_key)` to watch binding_key AND
#   f"auth:refresh_epoch:{binding.get('user_id')}"; after the existing `pipe.get(binding_key) is None` check and
#   before `pipe.multi()`:  if await self._refresh_revoked(pipe, binding): raise self.Unauthorized(same reason)

# inside finalize_login: add  "iat": time.time(),  to BOTH binding dicts (kind "basic" and kind "non-basic")
```
**Why**: the first check keeps a revoked binding from minting a token or recording a jti; the watched re-check
closes the window between that check and the commit. The existing `except WatchError` and
`except web.HTTPException: raise` already map both outcomes; do not add new except clauses around the pipeline.

### `tests/test_refresh_epoch.py` (CREATE)
```python
"""FEAT-128 M1: SessionRevoker.revoke_user revokes non-Basic refresh bindings through a refresh epoch."""

import pytest

# FILL IN: imports and fixtures — reuse the app/redis fixtures the two reference tests use
# (tests/test_basic_auth.py:648 and tests/test_password_recovery.py:520-560); do not invent new fixtures
# when an existing one fits. One test per row of spec §4 for M1:
#   test_revoke_user_marks_refresh_epoch
#   test_revoke_user_strict_reports_refresh_epoch
#   test_non_basic_refresh_refused_after_revoke
#   test_non_basic_refresh_without_iat_refused_after_revoke
#   test_non_basic_refresh_after_new_login_works
#   test_non_basic_refresh_epoch_unparseable_fails_closed
#   test_non_basic_refresh_epoch_store_error_is_503
```
**Why this shape**: the test names are fixed by spec §4; bodies are yours.

### FILL IN checklist
- [ ] `auth.py::_unbound_refresh_exchange` — the early check and its 503/401 mapping; bounded by AC2 and the skeleton in spec §3 M1
- [ ] `auth.py::_unbound_refresh_exchange` — watch both keys and re-check before `multi()`; bounded by AC2
- [ ] `auth.py::finalize_login` — `iat` in both dicts; bounded by AC3
- [ ] `tests/test_refresh_epoch.py` — seven tests; bounded by spec §4

---

## Acceptance Criteria

- [ ] AC1. `revoke_user` writes `auth:refresh_epoch:{user_id}` with a TTL of 7776000 s before it deletes anything.
- [ ] AC2. A non-Basic binding whose `iat` is at or before the epoch, or absent, answers 401 and is deleted; no token is minted and no jti is recorded.
- [ ] AC3. A non-Basic binding created after the epoch is exchanged; the successor binding has the same `iat`.
- [ ] AC4. A user with no epoch key exchanges exactly as before.
- [ ] AC5. Strict `revoke_user` raises `RevocationError` when the epoch cannot be written; the count on success is unchanged.
- [ ] The existing tests in `tests/test_password_recovery.py`, `tests/test_session_invalidation.py` and `tests/test_basic_auth.py` show no new failure against the base.

---

## Validation Commands

- `pytest tests/test_refresh_epoch.py -q`
- `pytest tests/test_password_recovery.py -q`
- `pytest tests/test_session_invalidation.py -q`
- `pytest tests/test_basic_auth.py -q`

---

## Test Specification

See the blueprint block for `tests/test_refresh_epoch.py` and spec §4 Unit Tests (rows M1).

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug navigator-auth-auth-fixes --feature-id FEAT-128`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in
   `sdd/tasks/index/navigator-auth-auth-fixes.json`
4. **Verify the Codebase Contract** before writing any code; line numbers move as earlier tasks land,
   so locate each anchor by its text
5. **Update status** in the index → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** — start from the Implementation Blueprint, complete every `# FILL IN:` marker, and never
   change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands, one test file per pytest process
   (no `--timeout`: pytest-timeout is not installed). The local 6-byte `AUTH_SECRET_KEY` fails a known
   set of tests on `dev`; compare against the base before treating a failure as yours
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-280 navigator-auth-auth-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-280
- Feature: navigator-auth-auth-fixes
- Implementation SHA: a776b17642e48b4d809b0bd6e9e028ce4b63b9e8
- Closed at (UTC): 2026-12-24T02:46:25+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| reuse | Decision R7: reuses SessionRevoker._pool_for, _user_id_of and the existing WATCH pipeline; reuse-first command file absent, bounded fallback used |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 232s · Tokens: n/a |
