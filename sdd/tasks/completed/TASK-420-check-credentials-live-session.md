# TASK-420: Answer check_credentials only from the live session

**Feature**: FEAT-148 — BasicAuth fixes: login code limits and ended sessions
**Spec**: `sdd/specs/backends-basic-fixes.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:d5b759ac1a69`

---

## Context

Spec §3 Module 2 (G2). The route is on the auth exclude list and calls `remember()` with the token claims. That creates an ended session
again, and rebuilds a live one without its `login_generation` and `renewal_expires_at`.

---

## Scope

**Ladder**: R2 · reuses `get_session` (`navigator_auth/auth.py:2537`) · est. 25 LOC

- Replace the `remember()` tail of `BasicAuth.check_credentials` with a read of the live session.
- Keep the impersonation, revocation and disabled-user refusals.
- Add five tests to `tests/test_basic_auth.py`.

**NOT in scope**: the auth middleware, which also recreates sessions (spec §8); `remember()`; other backends; documentation (TASK-421).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/basic.py` | MODIFY | `check_credentials`, `_live_session`, import |
| `tests/test_basic_auth.py` | MODIFY | Tests and imports |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_session import AUTH_SESSION_OBJECT, SESSION_ID, SESSION_KEY, SessionData, get_session
from navigator_auth.backends import abstract, basic
from navigator_auth.exceptions import FailedAuth, InvalidAuth, TooManyAttempts
```

### Existing Signatures to Use
```python
# navigator_auth/backends/abstract.py
async def _reject_disabled(self, request: web.Request, userdata: dict, record: object) -> None   # raises FailedAuth(403)
def _set_user_request(self, request: web.Request, user: Identity, mechanism: Optional[str] = None)
def Unauthorized(self, reason: Union[str, dict], **kwargs) -> web.HTTPError
# navigator_session: returns None when there is no session and new is False; RuntimeError without a storage
async def get_session(request, userdata=None, new=False, ignore_cookie=True) -> Optional[SessionData]
# tests/test_basic_auth.py
async def _login(live_app) -> dict; async def _session_redis(live_app) -> aioredis.Redis; def _bearer(token) -> dict
```

### Does NOT Exist
- ~~`Unauthorized(..., code=...)` on a backend~~ — only `AuthHandler.Unauthorized` takes `code`; here it is a TypeError
- ~~`session.is_alive`~~ — an ended session is `None`

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/basic.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_basic_auth.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/basic.py#BasicAuth.check_credentials"
  ]
}
```

---

## Implementation Notes

- The session middleware still saves a changed session at the end of the request, so the sliding lifetime of a live session is refreshed as on any
  authenticated request. It never recreates a missing row. Do not try to suppress it.
- The response keeps its shape: `status`, `message`, `username`, `session`.

---

## Implementation Blueprint

### Steps (in order)
1. Merge the two `navigator_session` imports — *why*: three more names are needed.
2. Replace `check_credentials` and add `_live_session` below it — *why*: they are the last methods of the class.
3. Add the tests.

### `navigator_auth/backends/basic.py` (MODIFY)
```python
# REPLACE the two lines `from navigator_session import AUTH_SESSION_OBJECT` and `from navigator_session import SESSION_ID` (:13-14) with
from navigator_session import AUTH_SESSION_OBJECT, SESSION_ID, SESSION_KEY, SessionData, get_session
```

```python
# occurrences: 1 (verified: grep -c 'async def check_credentials(self, request):' navigator_auth/backends/basic.py)
# REPLACE from that line (:701) to the end of the file
    async def check_credentials(self, request):
        """Report the user and the live session of a bearer token.

        A session that ended is never created again, and a live one is not rebuilt from the token.

        Raises:
            web.HTTPUnauthorized: The token is invalid, revoked or an impersonation, its user is
                unknown or disabled, or its session has ended.
            web.HTTPServiceUnavailable: The session storage is not available.
        """
        try:
            token = await self._idp.get_payload(request)
            _, payload = self._idp.decode_token(code=token)
            # An impersonation is not the user's own login, and a revoked token proves nothing.
            if "act" in payload:
                raise InvalidAuth("Not available while impersonating", status=401)
            auth = request.app.get("auth")
            if auth is not None and await auth._token_is_revoked(payload):
                raise InvalidAuth("Token has been revoked", status=401)
            username = payload.get(self.username_attribute)
            user = await self._idp.get_user(username)
            if not user:
                raise UserNotFound(f"User {username} not found")
            await self._reject_disabled(request, {"user_id": user[self.userid_attribute]}, user)
        except UserNotFound as err:
            self.logger.error(f"User Not Found: {err}")
            raise self.Unauthorized(reason="User Not Found") from err
        except web.HTTPException:
            raise
        except Exception as err:
            self.logger.error(f"Auth Middleware: Access Denied: {err}")
            raise self.Unauthorized(reason=err.message) from err
        session = await self._live_session(request, payload)
        if session is None:
            raise self.Unauthorized(reason="Session has ended")
        # User information:
        userdata = self.get_userdata(user=user)
        for key in (SESSION_KEY, SESSION_ID, "created", "last_visit"):
            if key in session:
                userdata[key] = session[key]
        usr = await self.create_user(userdata[AUTH_SESSION_OBJECT])
        usr.id = user[self.userid_attribute]
        usr.set(self.username_attribute, username)
        self._set_user_request(request, usr)
        return JSONResponse(
            {
                "status": "success",
                "message": "User Authenticated",
                "username": username,
                "session": userdata,
            },
            status=200,
        )

    async def _live_session(self, request: web.Request, claims: dict) -> Optional[SessionData]:
        """Return the stored session a token names, or None when it ended or is not that token's.

        Raises:
            web.HTTPServiceUnavailable: The session storage is not available.
        """
        try:
            session = await get_session(request, claims, new=False)
        except RuntimeError as err:
            self.logger.error(f"BasicAuth: session storage unavailable: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
        if not session:
            return None
        # The request may already hold another session, e.g. the one of a cookie.
        same = session.get(SESSION_KEY) == claims.get(SESSION_KEY) and session.session_id == claims.get(SESSION_ID)
        return session if same else None
```
**Why**: `remember()` did three things here: reject a disabled user (kept, now explicit), publish a login event (wrong for a check) and write
the session (the bug). Identity and id are both compared because the request may already hold another session.

### `tests/test_basic_auth.py` (MODIFY)
```python
# imports: add `from unittest.mock import AsyncMock, MagicMock` below `import warnings`;
# change `from navigator_session import SESSION_KEY` to
from navigator_session import SESSION_ID, SESSION_KEY
# add below it
from navigator_auth.backends import abstract, basic
# and change the exceptions import to
from navigator_auth.exceptions import FailedAuth, InvalidAuth, TooManyAttempts

# APPEND at the end of the file, after two blank lines
async def _check_credentials(live_app: TestClient, token: str):
    """Call the credential check with a bearer and without the session cookie."""
    live_app.session.cookie_jar.clear()
    return await live_app.get("/auth/basic/check_credentials", headers=_bearer(token))


async def test_check_credentials_reports_the_live_session(live_app: TestClient, monkeypatch):
    """A live session is reported, not rebuilt from the token, and it is not a new login."""
    login = await _login(live_app)
    publish = MagicMock()
    monkeypatch.setattr(abstract, "publish", publish)
    redis = await _session_redis(live_app)
    storage = live_app.server.app["auth"].session.storage
    key = f"session:{login[SESSION_ID]}"
    before = storage._decoder(await redis.get(key))

    response = await _check_credentials(live_app, login["token"])
    assert response.status == 200, await response.text()
    data = await response.json()
    assert data["username"] == TEST_USERNAME
    assert data["session"][SESSION_ID] == login[SESSION_ID]
    after = storage._decoder(await redis.get(key))
    assert (after["created"], after["login_generation"]) == (before["created"], before["login_generation"])
    publish.assert_not_called()


async def test_check_credentials_never_revives_an_ended_session(live_app: TestClient):
    login = await _login(live_app)
    redis = await _session_redis(live_app)
    await redis.delete(f"session:{login[SESSION_ID]}")

    response = await _check_credentials(live_app, login["token"])
    assert response.status == 401
    assert not await redis.exists(f"session:{login[SESSION_ID]}")


async def test_check_credentials_refuses_the_session_of_another_identity(live_app: TestClient):
    login = await _login(live_app)
    redis = await _session_redis(live_app)
    storage = live_app.server.app["auth"].session.storage
    key = f"session:{login[SESSION_ID]}"
    row = storage._decoder(await redis.get(key))
    row[SESSION_KEY] = "somebody-else"
    await redis.set(key, storage._encoder(row), ex=60)

    assert (await _check_credentials(live_app, login["token"])).status == 401
    await redis.delete(key)


async def test_check_credentials_refuses_a_disabled_user(live_app: TestClient, monkeypatch):
    login = await _login(live_app)
    backend = live_app.server.app["auth"].backends["BasicAuth"]
    refusal = AsyncMock(side_effect=FailedAuth("User account is disabled", status=403))
    monkeypatch.setattr(backend, "_reject_disabled", refusal)
    assert (await _check_credentials(live_app, login["token"])).status == 401


async def test_check_credentials_without_session_storage_is_503(live_app: TestClient, monkeypatch):
    login = await _login(live_app)
    monkeypatch.setattr(basic, "get_session", AsyncMock(side_effect=RuntimeError("down")))
    assert (await _check_credentials(live_app, login["token"])).status == 503
```
**Note**: check first that a later local import or name in the file does not shadow `SESSION_ID`, `abstract` or `basic`.

### FILL IN checklist
- None. The design is complete.

---

## Acceptance Criteria

- [ ] AC-1: an ended session answers 401 and no `session:{sid}` key is created
- [ ] AC-2: a live session answers 200 and keeps `created` and `login_generation`; no login event is published
- [ ] AC-3: the session of another identity and a disabled user answer 401; no session storage answers 503
- [ ] AC-4: the impersonation and revoked-token refusals still pass (`tests/test_troctoken_impersonation.py`)
- [ ] `ruff check` and `ruff format --diff` are clean on the changed lines; no file outside the table is changed

---

## Validation Commands

- `pytest tests/test_basic_auth.py -q`
- `pytest tests/test_troctoken_impersonation.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every dependency is `done` in `sdd/tasks/index/backends-basic-fixes.json`.
2. Re-verify the Codebase Contract and re-run every anchor count before editing.
3. Implement from the blueprint. The blocks were run against dev `6b5b3e7` and pass; never change a signature or path fixed here.
4. Run the Validation Commands, one file at a time and with a shell `timeout` (`pytest-timeout` is not installed).
5. Commit only the files this task lists. Close with `parrot sdd task close TASK-420 backends-basic-fixes verified`.

---

## Completion Note


- Task: TASK-420
- Feature: backends-basic-fixes
- Implementation SHA: 8bf8275443c039efc374d11eceafde4943e97124
- Closed at (UTC): 2026-12-28T23:54:13+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 291s · Tokens: n/a |
