# TASK-284: token/create answers 503 when the session store is down

**Feature**: FEAT-128 — navigator_auth/auth.py fixes (ledger group a646aac908f8)
**Spec**: `sdd/specs/navigator-auth-auth-fixes.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-283
**Assigned-to**: unassigned
**Discovered-from**: `issue:9add3a2eddc0`

---

## Context

Spec §2 "503 on outage (G5)" and §3 Module 5. Inferred in review, not reproduced: with a Basic bearer, when the session
store cannot be read the middleware recreates a session from the token, and `api_create_token` then rejects it as
"Invalid or expired session" (401). The client signs in again instead of retrying.

---

## Scope

**Ladder**: R6 · reuses the 401 site (auth.py:851) · est. 12 LOC

- Add `_require_session_store` and call it before the existing 401 in the bearer branch of `api_create_token`.
- Add `test_token_create_session_store_down_is_503` to `tests/test_basic_auth.py`. First write it against the unchanged
  code and record in the Completion Note whether it reproduced the 401.

**NOT in scope**: the cookie branch (it already answers 503 at auth.py:856-858); the session loader in navigator-session; the middleware.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | `_require_session_store`, call before the 401 |
| `tests/test_basic_auth.py` | MODIFY | one test |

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
    async def api_create_token(self, request: web.Request) -> web.Response:         # line 813
        if mechanism == AUTH_MECHANISM_BEARER:                                      # line 843
                session = request.get(SESSION_OBJECT)                               # line 850
                if session is None or getattr(session, "new", False):               # line 851
                    raise self.Unauthorized(reason="Invalid or expired session")    # line 852
    # the pool: pool = getattr(self._session.storage, "_redis", None)               # as at auth.py:416, 568
    # existing 503 wording for this store: web.HTTPServiceUnavailable(reason="Session storage unavailable")   # auth.py:570
```

### Does NOT Exist
- ~~`storage.ping()`~~ / ~~`storage.is_alive()`~~ — the session storage has no health method; ping through `aioredis.Redis(connection_pool=pool)`
- ~~`AuthHandler._require_session_store`~~ — created here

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
    "sym:navigator_auth/auth.py#AuthHandler.api_create_token"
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
- The probe runs only on the path that is about to answer 401; a healthy request pays nothing.

---

## Implementation Blueprint

### Steps (in order)
1. Add `_require_session_store` above `api_create_token` — *why*: one place for the ping and its 503.
2. Call it on the line before `raise self.Unauthorized(reason="Invalid or expired session")` at the bearer 401 site — *why*: a store that answers the ping really has no such session, so the 401 stands.
3. Add the test.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c -F 'async def api_create_token(self, request: web.Request) -> web.Response:' navigator_auth/auth.py)
# BEFORE — insert above `async def api_create_token(...)` (verified: auth.py:813)
    async def _require_session_store(self) -> None:
        """Check that the session Redis answers.

        Raises:
            web.HTTPServiceUnavailable: the storage has no pool or the ping failed.
        """
        pool = getattr(self._session.storage, "_redis", None)
        try:
            if pool is None:
                raise RuntimeError("session storage has no Redis connection pool")
            import redis.asyncio as aioredis

            await aioredis.Redis(connection_pool=pool).ping()
        except Exception as err:
            self.logger.error(f"Session storage probe failed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Session storage unavailable") from err

# occurrences: 1 (verified: grep -c -F 'if session is None or getattr(session, "new", False):' navigator_auth/auth.py)
# Inside that `if` (verified: auth.py:851), BEFORE its `raise self.Unauthorized(reason="Invalid or expired session")`
                    await self._require_session_store()
```
**Why**: spec §3 M5 fixes the signature and the 503 reason. Add one sentence to the `api_create_token` docstring.

### `tests/test_basic_auth.py` (MODIFY)
```python
# Append at the end of the file.
# FILL IN: test_token_create_session_store_down_is_503 — Basic bearer whose session is missing: ping fails -> 503;
# ping succeeds -> 401 as today. Reuse the fixtures of test_bearer_renew_slides_session_and_keeps_refresh (line 762).
```

### FILL IN checklist
- [ ] `tests/test_basic_auth.py::test_token_create_session_store_down_is_503` — bounded by AC10

---

## Acceptance Criteria

- [ ] AC10. `/api/v1/token/create` with a Basic bearer answers 503 when the session Redis does not answer a ping, and 401 when it does and the session is gone.
- [ ] The Completion Note says whether the 401-on-outage was reproduced before the fix.

---

## Validation Commands

- `pytest tests/test_basic_auth.py -q`

---

## Test Specification

Spec §4 Unit Tests, row M5.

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
9. **Close the task** with `parrot sdd task close TASK-284 navigator-auth-auth-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-284
- Feature: navigator-auth-auth-fixes
- Implementation SHA: 8c004098e3dc5db32d87e7d069634efb06855fa7
- Closed at (UTC): 2026-12-24T02:59:55+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| reproduction | No evidence the test was run against unchanged code, so the inferred 401 on a real store outage was not reproduced; the test simulates a missing session plus a failing ping |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 238.17s · Tokens: n/a |
