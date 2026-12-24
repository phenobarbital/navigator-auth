# TASK-281: Logout without a usable bearer deletes the body refresh binding

**Feature**: FEAT-128 — navigator_auth/auth.py fixes (ledger group a646aac908f8)
**Spec**: `sdd/specs/navigator-auth-auth-fixes.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-280
**Assigned-to**: unassigned
**Discovered-from**: `issue:a84ca138edb8`

---

## Context

Spec §2 "Logout without a bearer (G2)" and §3 Module 2. `api_logout` deletes refresh bindings only when the request
carries a valid bearer with a `jti`. A cookie-only logout, or one whose access token already expired, ignores the
`refresh_token` in the body, so that binding stays exchangeable.

---

## Scope

**Ladder**: R6 · reuses `AuthHandler._drop_refresh_bindings` (auth.py:406) and `get_session_user` (auth.py:1368) · est. 20 LOC

- In the no-`jti` branch of `api_logout`: resolve the session user, drop the body binding, then forget the session.
- Let `_drop_refresh_bindings` work with claims that have no `jti`.
- Add the three M2 tests of spec §4 to `tests/test_basic_auth.py`.

**NOT in scope**: the `jti` branch of `api_logout`; deleting a refresh token without an owner match; the refresh epoch (TASK-280).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | no-jti branch of `api_logout`; `_drop_refresh_bindings` without jti |
| `tests/test_basic_auth.py` | MODIFY | three tests |

---

## Codebase Contract (Anti-Hallucination)

Line numbers were verified at `origin/dev` 354214b. Earlier tasks of this feature edit
`navigator_auth/auth.py`, so find each anchor by its text, not its number.

### Verified Imports
```python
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
# navigator_auth/auth.py
class AuthHandler:
    async def api_logout(self, request: web.Request) -> web.Response:               # line 365
        jti = claims.get("jti") if claims else None                                # line 384
        if not jti:                                                                # line 385  (this text occurs 3 times in the file: use the one inside api_logout)
            try:
                await self._session.storage.forgot(request, response)             # line 387
            except Exception as err: ... raise web.HTTPUnauthorized(reason="Logout Error") from err   # lines 388-390
            return response                                                        # line 391
        # jti branch (lines 392-404): raises web.HTTPServiceUnavailable(reason="Logout temporarily unavailable")
    async def _drop_refresh_bindings(self, request: web.Request, claims: dict) -> None:   # line 406
        index_key = f"auth:refresh_by_jti:{claims['jti']}"                         # line 422
        keys = [index_key]                                                         # line 423
        digest = await conn.get(index_key)                                         # line 424
        owner = claims.get("user_id")                                              # line 445
        await conn.delete(*keys)                                                   # line 449
    async def get_session_user(self, session, name: str = "user"):                 # line 1368 (returns the user or None)
# the cookie-session read used by the middleware (auth.py:1898):
#   session = await get_session(request, None, new=False, ignore_cookie=False)
# tests/test_basic_auth.py:513  async def test_logout_invalidates_refresh(live_app: TestClient):
```

### Does NOT Exist
- ~~a `user_id` argument on `storage.forgot`~~ — `forgot(request, response)` only
- ~~`AuthHandler._session_owner`~~ or any other new helper — none is added; the branch stays inline
- ~~`request.user` on `/logout`~~ — do not rely on it; resolve the user from the cookie session as shown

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
      "path": "tests/test_basic_auth.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.api_logout",
    "sym:navigator_auth/auth.py#AuthHandler._drop_refresh_bindings"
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
- Order is fixed: drop the binding first, then forget the session. A failed drop answers 503 with the session intact.
- A session that cannot be read, or has no user, is not an error: skip the drop and forget as today.
- The owner check stays: only a binding whose `user_id` equals the session user's is deleted.

---

## Implementation Blueprint

### Steps (in order)
1. In `_drop_refresh_bindings`, build `keys` from the jti index only when `claims.get("jti")` is set, and skip `conn.delete` when `keys` is empty — *why*: `DELETE` with no key is a Redis error.
2. In the no-jti branch of `api_logout`, resolve `owner` and call `_drop_refresh_bindings(request, {"user_id": owner})` before `forgot` — *why*: after `forgot` the session that proves ownership is gone, and a retry could not delete the binding.
3. Add the tests.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c -F 'async def api_logout(self, request: web.Request) -> web.Response:' navigator_auth/auth.py)
# Inside api_logout, in the `if not jti:` branch, BEFORE the existing `try: await self._session.storage.forgot(request, response)`
            owner = None
            try:
                session = await get_session(request, None, new=False, ignore_cookie=False)
                user = await self.get_session_user(session) if session else None
                owner = getattr(user, "user_id", None)
            except Exception as err:  # pylint: disable=W0703
                self.logger.warning(f"Logout: session could not be read: {type(err).__name__}")
            if owner is not None:
                try:
                    await self._drop_refresh_bindings(request, {"user_id": owner})
                except Exception as err:
                    self.logger.error(f"Logout: refresh binding could not be deleted: {type(err).__name__}")
                    raise web.HTTPServiceUnavailable(reason="Logout temporarily unavailable") from err

# occurrences: 1 (verified: grep -c -F 'async def _drop_refresh_bindings(self, request: web.Request, claims: dict) -> None:' navigator_auth/auth.py)
# Inside _drop_refresh_bindings:
#   FILL IN: make the three index lines (index_key / keys = [index_key] / digest lookup) apply only when
#   claims.get("jti") is set; otherwise keys = []. Replace `await conn.delete(*keys)` with a guarded call
#   (`if keys:`). Update the docstring: claims needs user_id; jti is optional. Bounded by AC6.
```
**Why**: the body-token owner check already compares `binding["user_id"]` with `claims["user_id"]`, so passing the
session user as the claim reuses it unchanged. Also update the `api_logout` docstring: the "Otherwise" sentence now
says the body refresh token of the session's user is deleted too.

### `tests/test_basic_auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c -F 'async def test_logout_invalidates_refresh(live_app: TestClient):' tests/test_basic_auth.py)
# AFTER — add below the body of `test_logout_invalidates_refresh` (verified: test_basic_auth.py:513), reusing its fixtures
# FILL IN: test_cookie_logout_drops_body_refresh_binding
# FILL IN: test_cookie_logout_ignores_foreign_refresh_token
# FILL IN: test_cookie_logout_binding_delete_failure_is_503   (session still present afterwards)
```
**Why**: names fixed by spec §4.

### FILL IN checklist
- [ ] `auth.py::_drop_refresh_bindings` — optional jti, guarded delete; bounded by AC6
- [ ] `tests/test_basic_auth.py` — three tests; bounded by AC6, AC7

---

## Acceptance Criteria

- [ ] AC6. A logout without a usable bearer deletes the body refresh binding of the session's user and no other.
- [ ] AC7. When that delete fails the answer is 503 and the session is not forgotten.
- [ ] A bearer logout behaves exactly as before (`test_logout_invalidates_refresh` passes unchanged).

---

## Validation Commands

- `pytest tests/test_basic_auth.py -q`

---

## Test Specification

Spec §4 Unit Tests, rows M2. Test names are fixed there.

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
9. **Close the task** with `parrot sdd task close TASK-281 navigator-auth-auth-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-281
- Feature: navigator-auth-auth-fixes
- Implementation SHA: 6f4a91544c56d59f8cbebc701c452e7fde5ad542
- Closed at (UTC): 2026-12-24T02:50:02+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| reuse | Decision R6: reuses _drop_refresh_bindings owner check and the middleware get_session call; reuse-first command file absent, bounded fallback used |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 104s · Tokens: n/a |
