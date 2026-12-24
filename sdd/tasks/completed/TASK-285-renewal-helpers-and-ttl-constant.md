# TASK-285: Renewal helpers, binding TTL constant, version 0.30.3

**Feature**: FEAT-128 — navigator_auth/auth.py fixes (ledger group a646aac908f8)
**Spec**: `sdd/specs/navigator-auth-auth-fixes.spec.md`
**Status**: done
**Priority**: low
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-284
**Assigned-to**: unassigned
**Discovered-from**: `issue:26824f2bacd6`

---

## Context

Spec §2 "Helpers (G6)" and §3 Module 6. `api_refresh_token` and `api_create_token` each build the same JWT payload and
each reissue the session cookie with the same code; the literal `7776000` appears four times in `auth.py`.
This task is a refactor: behaviour must not change.

---

## Scope

**Ladder**: R7 · reuses the two duplicated blocks (auth.py:631 and auth.py:911) · est. 30 LOC

- Add `REFRESH_BINDING_TTL`, `_basic_session_claims` and `_reissue_session_cookie`; use them at both sites.
- Replace every literal `7776000` in `auth.py` with the constant.
- Bump `navigator_auth/version.py` to `0.30.3`.
- Add `test_renewal_claims_same_for_refresh_and_create`.

**NOT in scope**: replacing `storage._redis`, `storage._encoder` or `backend._index_user_jti` (they belong to navigator-session and BasicAuth); the constant `REFRESH_EPOCH_TTL` in revoke.py; any behaviour change.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | constant, two helpers, both call sites |
| `navigator_auth/version.py` | MODIFY | 0.30.3 |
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
from .backends.basic import BasicAuth                                     # auth.py:49
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py  (numbers are from before this feature's earlier tasks)
url.setLevel(logging.WARNING)                                              # line 110 — last module-level statement before `class AuthHandler` (line 113)
class AuthHandler:
    async def api_refresh_token(self, request) -> web.Response:            # line 541
        payload = {"user": user.user_id, "username": user.username, username_attribute: identity, "user_id": user.user_id,
                   SESSION_KEY: identity, SESSION_ID: sid, "login_generation": generation}                 # lines 631-639
        payload.update({k: snapshot[k] for k in BasicAuth._JWT_EXTRA_KEYS if k in snapshot})              # line 641
        pipe.setex(f"auth:refresh_binding:{new_digest}", 7776000, new_binding)                            # line 651
        cookie = None
        with contextlib.suppress(Exception): cookie = storage.load_cookie(request)                        # lines 673-676
        if isinstance(cookie, dict) and cookie.get("session_id") == sid:
            cookie_data = storage._encoder({"session_id": sid})
            storage.save_cookie(response, cookie_data=cookie_data, max_age=max(0, int(deadline - time.time())))   # lines 677-679
    async def _unbound_refresh_exchange(...):  pipe.setex(..., 7776000, json.dumps(binding))              # line 799
    async def api_create_token(self, request) -> web.Response:             # line 813
        payload = {... same seven keys, with `account` instead of `user` ...}                              # lines 911-919
        payload.update({k: snapshot[k] for k in BasicAuth._JWT_EXTRA_KEYS if k in snapshot})              # line 921
        # cookie reissue, same five statements                                                            # lines 947-952
    async def finalize_login(...):  await conn.setex(binding_key, 7776000, json.dumps(binding))           # line 1111 (comment on 1110)

# navigator_auth/version.py
__version__ = "0.30.2"  # pragma: no cover                                 # line 7
```

### Does NOT Exist
- ~~`REFRESH_BINDING_TTL`~~, ~~`AuthHandler._basic_session_claims`~~, ~~`AuthHandler._reissue_session_cookie`~~ — created here (query: `grep -rn "_basic_session_claims\|_reissue_session_cookie\|REFRESH_BINDING_TTL" navigator_auth/`, empty at 354214b)
- ~~a public cookie-encoding API on the session storage~~ — only `storage._encoder`; keep using it inside the helper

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
      "path": "navigator_auth/version.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_basic_auth.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.api_refresh_token",
    "sym:navigator_auth/auth.py#AuthHandler.api_create_token",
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
- No behaviour change. Do not edit any existing test to make it pass.
- The helpers are synchronous, as the code they replace.

---

## Implementation Blueprint

### Steps (in order)
1. Add the constant after the last module-level statement before `class AuthHandler` — *why*: one name for the 90-day lifetime.
2. Add the two helpers next to `_refresh_response` — *why*: they sit with the other renewal helpers.
3. Replace both payload blocks and both cookie blocks with calls; replace every literal `7776000` — *why*: AC11.
4. Bump the version, add the test, run the file.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c -F 'url.setLevel(logging.WARNING)' navigator_auth/auth.py)
# AFTER — insert below `url.setLevel(logging.WARNING)` (verified: auth.py:110)
# Lifetime of a refresh binding: 90 days.
REFRESH_BINDING_TTL = 7776000

# occurrences: 1 (verified: grep -c -F 'def _refresh_response(self, token: str, refresh_token: str, exp: int, scheme: str) -> web.Response:' navigator_auth/auth.py)
# BEFORE — insert above `def _refresh_response(...)` (verified: auth.py:682)
    def _basic_session_claims(
        self, account: Any, identity: Any, username_attribute: str, sid: str, generation: Any, snapshot: dict
    ) -> dict:
        """Build the JWT payload of a renewed Basic session.

        Args:
            account: The active user.
            identity: The login stored in the session.
            username_attribute: The claim name BasicAuth indexes sessions by.
            sid: The live session id.
            generation: The login generation of that session.
            snapshot: The stored session; its authentication provenance is copied, never extended.

        Returns:
            The claims both renewals put in the access token.
        """
        payload = {
            "user": account.user_id,
            "username": account.username,
            username_attribute: identity,
            "user_id": account.user_id,
            SESSION_KEY: identity,
            SESSION_ID: sid,
            "login_generation": generation,
        }
        payload.update({k: snapshot[k] for k in BasicAuth._JWT_EXTRA_KEYS if k in snapshot})
        return payload

    def _reissue_session_cookie(
        self, request: web.Request, response: web.Response, storage: Any, sid: str, deadline: float
    ) -> None:
        """Send the session cookie back with the remaining lifetime.

        Only a request that carried the cookie of this session gets one; an
        unreadable cookie is ignored, because the renewal is already committed.
        """
        cookie = None
        with contextlib.suppress(Exception):
            cookie = storage.load_cookie(request)
        if isinstance(cookie, dict) and cookie.get("session_id") == sid:
            cookie_data = storage._encoder({"session_id": sid})
            storage.save_cookie(response, cookie_data=cookie_data, max_age=max(0, int(deadline - time.time())))

# FILL IN: in api_refresh_token and api_create_token replace the payload block with
#   payload = self._basic_session_claims(<user|account>, identity, username_attribute, sid, generation, snapshot)
# and the cookie block with  self._reissue_session_cookie(request, response, storage, sid, deadline)
# FILL IN: replace every literal 7776000 in this file with REFRESH_BINDING_TTL (grep -n 7776000 navigator_auth/auth.py)
```
**Why**: signatures fixed by spec §3 M6; bodies are the existing code moved, not rewritten.

### `navigator_auth/version.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c -F '__version__ = "0.30.2"  # pragma: no cover' navigator_auth/version.py)
# REPLACE that line (verified: version.py:7)
__version__ = "0.30.3"  # pragma: no cover
```
**Why**: bugfix PRs to `dev` carry a version bump.

### `tests/test_basic_auth.py` (MODIFY)
```python
# Append at the end of the file.
# FILL IN: test_renewal_claims_same_for_refresh_and_create — call _basic_session_claims with a snapshot that holds
# one _JWT_EXTRA_KEYS entry and one foreign key; assert the seven fixed keys, the copied extra, and that the foreign
# key is absent.
```

### FILL IN checklist
- [ ] `auth.py` — both payload sites and both cookie sites call the helpers; bounded by AC12
- [ ] `auth.py` — no literal 7776000 left except the constant; bounded by AC11
- [ ] `tests/test_basic_auth.py::test_renewal_claims_same_for_refresh_and_create`

---

## Acceptance Criteria

- [ ] AC11. `grep -c 7776000 navigator_auth/auth.py` prints 1.
- [ ] AC12. The existing renewal and logout tests in `tests/test_basic_auth.py` pass without being edited.
- [ ] `navigator_auth/version.py` says 0.30.3.

---

## Validation Commands

- `pytest tests/test_basic_auth.py -q`

---

## Test Specification

Spec §4 Unit Tests, row M6, plus the existing renewal tests unchanged.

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
9. **Close the task** with `parrot sdd task close TASK-285 navigator-auth-auth-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-285
- Feature: navigator-auth-auth-fixes
- Implementation SHA: 83cddfd0155a12c238b1724525173f4b64eef0a6
- Closed at (UTC): 2026-12-24T03:04:29+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: kimi-k3 · Backend: nova · Model: us.moonshotai.kimi-k3 · Attempts: 1 · Duration: 93.543s · Tokens: 618565 in / 6700 out |
