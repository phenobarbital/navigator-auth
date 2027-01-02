# TASK-467: Refuse ended Basic sessions and allocate fresh fallback ids in auth middleware

**Feature**: FEAT-155 — BasicAuth ended-session enforcement in middleware and credential check
**Spec**: `sdd/specs/backends-basic-fixes-2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:cc3170124a33`

---

## Context

Spec §3 Module 1 (G1, G2). When a bearer token's Redis session has ended (cookie logout, bearer `end_session=true`, or expiry),
`AuthHandler._auth_middleware` (`navigator_auth/auth.py:2547-2558`) calls `get_session(request, payload, new=True)` for any
non-impersonation token. For Basic login tokens (carrying `login_generation`), this revives `session:{old_sid}` and serves
protected routes with `200`. For non-Basic tokens that legitimately use fallback recreation (such as OAuth2 tokens), passing
`payload` directly reuses `payload[SESSION_ID]` and mutates `payload` in place.

---

## Scope

**Ladder**: R6 · reuses `AuthHandler._require_session_store` (`navigator_auth/auth.py:1115`), `AuthHandler.Unauthorized` (`navigator_auth/auth.py:1971`), `get_session` (`navigator_auth/auth.py:2547`) · est. 15 LOC

- In `AuthHandler._auth_middleware`, track whether `get_session(request, payload, new=False)` raised an error.
- When `not session` and `payload.get("login_generation") is not None`:
  - If `get_session` raised an exception, raise `web.HTTPServiceUnavailable(reason="Session storage unavailable")`.
  - Otherwise, if Redis session storage is configured (`getattr(getattr(getattr(self, "_session", None), "storage", None), "_redis", None) is not None`), probe availability via `await self._require_session_store()`.
  - Raise `self.Unauthorized(reason="Session has ended", code="session_ended")`. Never recreate any session key.
- For other non-impersonation tokens (no `act`, no `login_generation`), keep fallback session recreation via `get_session(request, fallback, new=True)` where `fallback` is a shallow copy of `payload` excluding `SESSION_ID` and `"login_generation"`.
- Update `_auth_middleware` docstring to reflect ended Basic session refusal and fresh fallback session ids.
- Add integration tests to `tests/test_basic_auth.py`.

**NOT in scope**: `BasicAuth._live_session` (TASK-468); `wiki/users/session-invalidation.md` (TASK-469); `navigator_session` internals; changing OAuth2 fallback eligibility.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | Refuse ended Basic sessions (`401 session_ended` / `503`) and strip `SESSION_ID`/`login_generation` on fallback in `_auth_middleware` |
| `tests/test_basic_auth.py` | MODIFY | Add integration tests for ended Basic sessions, storage outage (`503`), and fresh fallback session ids |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_session import SESSION_KEY, SessionHandler, get_session, SESSION_ID, SESSION_OBJECT  # verified: navigator_auth/auth.py:27
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
class AuthHandler:
    async def _require_session_store(self) -> None  # line 1115; pings Redis, raises web.HTTPServiceUnavailable(reason="Session storage unavailable")
    def Unauthorized(self, reason: Union[str, dict], **kwargs) -> web.HTTPError  # line 1971; accepts code=...
    async def _auth_middleware(self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]) -> web.StreamResponse  # line 2465
# tests/test_basic_auth.py
SESSION_INFO_URL = "/api/v1/user/session"
async def _login(live_app) -> dict
async def _cookie_login(live_app, monkeypatch) -> tuple[dict, dict]
async def _session_redis(live_app) -> aioredis.Redis
def _bearer(token: str) -> dict
```

### Does NOT Exist
- ~~`AuthHandler._live_session`~~ — lives on `BasicAuth`, not `AuthHandler`
- ~~`session_storage.is_healthy()`~~ — use `await self._require_session_store()` (`navigator_auth/auth.py:1115`)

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
    "sym:navigator_auth/auth.py#AuthHandler._auth_middleware"
  ]
}
```

---

## Implementation Notes

- `RedisStorage.load_session` swallows Redis read errors and returns `None`. Calling `await self._require_session_store()` before raising `401 session_ended` ensures storage outages still return `503` (including `test_token_create_session_store_down_is_503`).
- Stripping `SESSION_ID` and `"login_generation"` into a shallow copy `fallback` prevents `RedisStorage.new_session` from reusing the ended session's id and prevents in-place mutation of `payload` (which is assigned to `request["userdata"]`).
- Never log tokens, session ids, or `login_generation` values.

---

## Implementation Blueprint

### Steps (in order)
1. Re-verify anchor lines in `navigator_auth/auth.py` — *why*: confirm exact line positions before editing.
2. Update `AuthHandler._auth_middleware` docstring and the `if not session:` block — *why*: enforce `401 session_ended` / `503` for Basic tokens and fresh fallback ids for non-Basic tokens.
3. Append integration tests to `tests/test_basic_auth.py` — *why*: cover cookie logout, Redis deletion, storage outage (`503`), and non-Basic fallback recreation.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'A missing session is recreated from the token claims' navigator_auth/auth.py)
# UPDATE docstring lines 2474-2475 of AuthHandler._auth_middleware:
        A missing session is recreated with a fresh session id from the token
        claims, except for impersonation tokens (``act`` claim) and Basic login
        tokens (``login_generation`` claim), which answer 401 ``session_ended``
        (or 503 when session storage is unavailable).
```

```python
# occurrences: 1 (verified: grep -c 'if payload.get("act"):' navigator_auth/auth.py)
# occurrences: 1 (verified: grep -c 'session = await get_session(request, payload, new=True)' navigator_auth/auth.py)
# REPLACE lines 2546-2559 (from `try:` around `get_session(request, payload, new=False)` through `get_session(request, payload, new=True)`) with:
                session_error = None
                try:
                    session = await get_session(request, payload, new=False)
                except Exception as err:
                    self.logger.error(str(err))
                    session = None
                    session_error = err

                if not session:
                    if payload.get("act"):
                        # Rebuilding it would drop the deadline and undo a logout.
                        raise self.Unauthorized(reason="Impersonation session has ended", code="session_ended")
                    if payload.get("login_generation") is not None:
                        # Basic login tokens are bound to their live session; never recreate an ended one.
                        if session_error is not None:
                            raise web.HTTPServiceUnavailable(reason="Session storage unavailable") from session_error
                        if getattr(getattr(getattr(self, "_session", None), "storage", None), "_redis", None) is not None:
                            await self._require_session_store()
                        raise self.Unauthorized(reason="Session has ended", code="session_ended")
                    self.logger.warning("Session Missing or Expired, recreating from Token")
                    try:
                        fallback = {k: v for k, v in payload.items() if k not in (SESSION_ID, "login_generation")}
                        session = await get_session(request, fallback, new=True)
```
**Why this shape**: Keeps the impersonation path intact, fails closed with `503` on Redis outage vs `401 session_ended` on ended Basic sessions, and ensures non-Basic fallback sessions allocate a fresh `session_id` without mutating `payload`.

### `tests/test_basic_auth.py` (MODIFY)
```python
# APPEND at the end of tests/test_basic_auth.py:
async def test_middleware_refuses_basic_token_after_cookie_logout(live_app: TestClient, monkeypatch):
    """After cookie logout, an unrevoked Basic bearer gets 401 session_ended and revives no session."""
    data, cookies = await _cookie_login(live_app, monkeypatch)
    conn = await _session_redis(live_app)
    old_sid = data[SESSION_ID]

    logout_resp = await live_app.post("/api/v1/logout", json={}, cookies=cookies)
    live_app.session.cookie_jar.clear()
    assert logout_resp.status == 202, await logout_resp.text()

    resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(data["token"]))
    assert resp.status == 401, await resp.text()
    assert (await resp.json()).get("code") == "session_ended"
    assert not await conn.exists(f"session:{old_sid}")


async def test_middleware_refuses_basic_token_after_session_deleted(live_app: TestClient):
    """Deleting a Basic session causes protected routes to answer 401 session_ended without recreation."""
    data = await _login(live_app)
    conn = await _session_redis(live_app)
    sid = data[SESSION_ID]
    await conn.delete(f"session:{sid}")

    live_app.session.cookie_jar.clear()
    resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(data["token"]))
    assert resp.status == 401, await resp.text()
    assert (await resp.json()).get("code") == "session_ended"
    assert not await conn.exists(f"session:{sid}")


async def test_middleware_basic_token_session_store_outage_is_503(live_app: TestClient, monkeypatch):
    """A Basic token whose session read sees a Redis outage receives 503, not 401."""
    import redis.asyncio as aioredis

    data = await _login(live_app)
    conn = await _session_redis(live_app)
    await conn.delete(f"session:{data[SESSION_ID]}")
    redis_client = aioredis.Redis

    class _PingFails(redis_client):
        async def ping(self) -> bool:
            raise RuntimeError("simulated outage")

    monkeypatch.setattr(aioredis, "Redis", _PingFails)
    live_app.session.cookie_jar.clear()
    resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(data["token"]))
    assert resp.status == 503, await resp.text()


async def test_middleware_fallback_session_never_reuses_ended_session_id(live_app: TestClient):
    """A non-Basic bearer (no login_generation) recreates a fallback session under a fresh session_id."""
    auth = live_app.server.app["auth"]
    login = await _login(live_app)
    conn = await _session_redis(live_app)
    old_sid = f"ended-{secrets.token_hex(8)}"
    claims = {
        "user": login["user_id"],
        "username": TEST_USERNAME,
        "user_id": login["user_id"],
        SESSION_KEY: TEST_USERNAME,
        SESSION_ID: old_sid,
    }
    token, _, _, _ = auth._idp.create_token(data=claims)
    await conn.delete(f"session:{login[SESSION_ID]}", f"user:{TEST_USERNAME}")

    live_app.session.cookie_jar.clear()
    resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(token))
    assert resp.status == 200, await resp.text()
    assert not await conn.exists(f"session:{old_sid}")
    body = await resp.json()
    new_sid = body.get(SESSION_ID)
    assert new_sid and new_sid != old_sid
    if new_sid:
        await conn.delete(f"session:{new_sid}")
```
**Note**: Verify the JSON shape of `GET /api/v1/user/session` (whether `session_id` is top-level or nested) and assert `not await conn.exists(f"session:{old_sid}")` plus `new_sid != old_sid`.

### FILL IN checklist
- [ ] `tests/test_basic_auth.py::test_middleware_fallback_session_never_reuses_ended_session_id` — verify the response payload structure of `SESSION_INFO_URL` when extracting `new_sid`; bounded by AC3.

---

## Acceptance Criteria

- [ ] AC1: Cookie logout and direct Redis session deletion both cause protected routes to answer `401` (`code="session_ended"`) for Basic tokens and leave no `session:{old_sid}` key in Redis
- [ ] AC2: Session storage outages (`get_session` exception or failed Redis ping) answer `503` for Basic tokens on protected routes
- [ ] AC3: Non-Basic, non-impersonation bearer tokens still recreate a fallback session on protected routes, using a fresh `session_id != old_sid`, without writing `session:{old_sid}` or `login_generation`, and without mutating `payload`
- [ ] AC4: All Validation Commands pass without regression
- [ ] `ruff check` and `ruff format --diff` are clean on changed lines; no file outside the table is modified

---

## Validation Commands

- `pytest tests/test_basic_auth.py -q`
- `pytest tests/test_auth_middleware_exempt_userdata.py -q`
- `pytest tests/test_mfa_review_fixes_oauth2.py -q`
- `pytest tests/test_troctoken_impersonation.py -q`
- `pytest tests/test_session_invalidation.py -q`

---

## Agent Instructions

1. Work in the feature worktree (`feat-FEAT-155-backends-basic-fixes-2`), never on `dev`.
2. Re-verify the Codebase Contract and anchor counts before editing.
3. Implement from the blueprint; run the Validation Commands one file at a time with a shell `timeout`.
4. Commit only the files this task lists, then close with `parrot sdd task close TASK-467 backends-basic-fixes-2 verified`.

---

## Completion Note

Implemented by coder seat `gpt-6.2-sol` (codex) in commit `9fb9255d`, fast-forwarded onto the feature branch outside the
sdd-coder engine with the owner's explicit approval.

- **Why outside the engine**: engine task-tier validation was red (183 passed, 6 skipped, 136 errors, 0 failed; every error a
  refused PostgreSQL connection inside the sandbox), and the same-seat repair crashed with `Argument list too long`
  (`issue:1bc12e4ba782`).
- **Tests**: run by the owner outside the sandbox, with live services, on the same content: `test_basic_auth` 202 passed 1 skipped,
  `test_auth_middleware_exempt_userdata` 2 passed, `test_mfa_review_fixes_oauth2` 17 passed, `test_troctoken_impersonation`
  69 passed, `test_session_invalidation` 34 passed.
- **Lint**: no errors; formatting of `navigator_auth/auth.py` skipped (`out_of_scope`), Ruff not configured.
- **Difference from blueprint**: the session lookup error is logged by exception type only.
- **Review fix (after the owner's run)**: the fallback kept the identity but no session id, so the storage attached the token to
  the user's live session from `user:{identity}`, or created a new row per request without an index. It now sets a session id
  derived from the token (`jti`, else the token). This adds to spec §2, whose key filtering alone does not meet AC3.
  Checked with an in-memory Redis probe. **Host verification pending**: `tests/test_basic_auth.py` and
  `tests/test_mfa_review_fixes_oauth2.py`; prerequisite: PostgreSQL (with Redis). Status is therefore `partial`.
- **Host verification (supersedes "pending" above)**: run by the owner outside the sandbox, with live services, on the feature
  worktree after the review fix: `test_basic_auth` 204 passed 1 skipped, `test_auth_middleware_exempt_userdata` 2 passed,
  `test_mfa_review_fixes_oauth2` 17 passed, `test_troctoken_impersonation` 69 passed, `test_session_invalidation` 34 passed.
