# TASK-417: Redeem impersonation tickets into a capped, marked session

**Feature**: FEAT-146 — TrocToken impersonation
**Spec**: `sdd/specs/troctoken-impersonation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-414, TASK-415, TASK-416
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 2 (G2, G4, G5). Turns the ticket of TASK-414 into a session that names the actor, ends at its deadline and never touches the
target's own session.

---

## Scope

**Ladder**: R7 · reuses `RedisStorage.renew_session` (`navigator-session`) and `TrocToken.authenticate` (`navigator_auth/backends/troc.py:209`) · est. 110 LOC

- Add the impersonation branch to `TrocToken.authenticate` and the `UserImpersonated` event.
- Skip the vault in `finalize_login`; refuse to rebuild an ended impersonation session from its bearer.
- Add the unit and integration tests.

**NOT in scope**: changes to `navigator-session` or to `remember`; the wiki (TASK-418).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/troc.py` | MODIFY | Impersonation branch |
| `navigator_auth/auth.py` | MODIFY | No vault; no session rebuild |
| `navigator_auth/events/types.py` | MODIFY | UserImpersonated |
| `tests/test_troctoken_impersonation.py` | MODIFY | Session tests |
| `tests/test_troctoken_jti.py` | MODIFY | Issuer login test |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_session import AUTH_SESSION_OBJECT, SESSION_STORAGE   # both exported
from ..events import publish                                       # backends/abstract.py:37
from ..events.dispatcher import new_trace                          # backends/abstract.py:38
from ..events.types import UserImpersonated                        # created here
from ..decorators import _check_superuser                          # import inside the method: decorators imports the backends
```

### Existing Signatures to Use
```python
# navigator_auth/backends/abstract.py
async def remember(self, request, identity, userdata, user, record=None)   # :338, returns None when the session failed: it logs and swallows
def _login_fields(userdata: dict, record=None) -> Optional[dict]            # :298
# navigator_auth/backends/troc.py
async def _authorized_user(self, request, userid: int)   # active user, InvalidAuth or 503
async def _consume_token(self, data: dict) -> None       # spends the jti
# navigator_auth/backends/idp/__init__.py
def create_token(self, data=None, issuer=None, expiration=None, audience=None)   # :477 -> (jwt, refresh, exp, scheme)
async def index_token(self, token, user_id, client_id="user")                    # :377, the last call owns the stored record
# navigator_session/storages/redis.py
async def new_session(request, data)          # a session id inside data wins over the user:{identity} index
async def save_session(request, response, session)   # returns False on failure, None on success
async def renew_session(session_id, identity, *, deadline, prepare) -> bool   # caps to storage.max_age
async def load_session(request, userdata, response=None, ...)   # sets the cookie with the remaining seconds
```

### Does NOT Exist
- ~~`UserImpersonated` in `navigator_auth.events`~~ — import it from `events.types`; the package `__init__` is not in this task
- ~~a TTL argument on `new_session` or `remember`~~
- ~~`request.app["auth"].session_storage`~~ — use `request.get(SESSION_STORAGE)`

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/troc.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/events/types.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_impersonation.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_jti.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/troc.py#TrocToken.authenticate",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login",
    "sym:navigator_auth/auth.py#AuthHandler._auth_middleware",
    "sym:navigator_auth/events/types.py#EVENT_TYPES"
  ]
}
```

---

## Implementation Notes

- **Order matters**: save, clear `is_changed`, renew. `renew_session` rewrites the stored row, so a later save of the old snapshot is refused and the user object would be lost.
- The synthetic identity goes in the session, in `userdata` and in the JWT session-key claim. With the username there, a request could reach or overwrite `user:{username}`.
- The bearer must die with its session. Today the middleware rebuilds a missing session from the claims with the full `SESSION_TIMEOUT`; for a token with `act` that would undo both logout and the cap.
- Success callbacks are not run: they record the target's own login (`last_login`). `UserLoggedIn` is still published by `remember`, with `auth_method="impersonation"`.
- Never log tokens or session ids.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN`. Never change a signature or path fixed here.

### Steps (in order)
1. Add the event — *why*: the backend imports it.
2. Add the branch and `_impersonate` — *why*: actor and target are checked before the `jti` is spent, so a refused ticket is not burned by an outage.
3. Edit `auth.py` in the two places.
4. Update the issuer login test, then write the unit tests and the live tests.

### `navigator_auth/events/types.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'EVENT_TYPES: dict' navigator_auth/events/types.py)
# BEFORE — insert above `EVENT_TYPES` (:74); also add UserImpersonated after `ProfileUpdated,` in the tuple (:81)
@dataclass(frozen=True, kw_only=True)
class UserImpersonated(AuthUserEvent):
    """A superuser opened a session as this user."""

    actor_user_id: int
    duration: int
```
**Why**: the snapshot fields describe the target; `actor_user_id` follows `UserUpdated`.

### `navigator_auth/backends/troc.py` (MODIFY)
```python
# Add "act" and "dur" to _EXPECTED_CLAIMS (:37, 1 occurrence). Module constants, below it:
#: Session ids opened by impersonation, per user. Mirrors handlers/recovery/revoke.py (importing it would be circular).
_IMPERSONATION_PREFIX = "auth:impersonation:"
_IMPERSONATION_TTL = 28800  # the longest impersonation

# occurrences: 1 (verified: grep -c 'data, userid = await self.get_token(token, purpose=LOGIN)' navigator_auth/backends/troc.py)
# AFTER — insert below it in authenticate (:220)
        if "act" in data:
            return await self._impersonate(request, data, userid)

# occurrences: 1 (verified: grep -c 'async def check_credentials(self, request: web.Request, userid: int, data: dict):' navigator_auth/backends/troc.py)
# BEFORE — insert above check_credentials (:275)
    async def _impersonate(self, request: web.Request, claims: dict, userid: int):
        """Open the capped session of a superuser acting as another user.

        Returns:
            The login data without refresh token, or a redirect response.

        Raises:
            InvalidAuth: The actor is not an active superuser, or the target is one.
            web.HTTPServiceUnavailable: The session could not be completed; nothing is left behind.
        """
        from ..decorators import _check_superuser  # late: decorators imports the backends

        actor_id = int(claims["act"])
        actor = await self._authorized_user(request, actor_id)
        user = await self._authorized_user(request, userid)
        userdata = self.get_userdata(user)
        if not _check_superuser(self.get_userdata(actor)[AUTH_SESSION_OBJECT]) or _check_superuser(
            userdata[AUTH_SESSION_OBJECT]
        ):
            self.logger.warning(f"TrocToken: impersonation refused: actor={actor_id} target={userid}")
            raise InvalidAuth("Invalid Token")
        await self._consume_token(claims)
        storage, session = request.get(SESSION_STORAGE), None
        try:
            sid = uuid4().hex
            identity = f"impersonation:{sid}"
            username = user[self.username_attribute]
            userdata[self.session_key_property] = identity
            userdata[self.session_id_property] = sid
            userdata["impersonator"] = {"user_id": actor_id, "username": actor[self.username_attribute]}
            userdata["auth_method"] = "impersonation"
            usr = await self.create_user(userdata[AUTH_SESSION_OBJECT])
            usr.id = userid
            usr.set(self.username_attribute, username)
            session = await self.remember(request, identity, userdata, usr)
            if session is None:
                raise RuntimeError("session not created")
            ttl = min(claims["dur"], int(storage.max_age))
            # FILL IN: payload as in authenticate, with identity as the session key claim, sid as the session id
            # claim and "act": {"sub": str(actor_id)}; token, _, exp, scheme = create_token(data=payload,
            # expiration=ttl) — bounded by AC-1 and AC-3
            await self._cap_session(storage, request, session, identity, exp, (userid, actor_id))
            # FILL IN: index_token for actor_id first and userid last (the last call owns the jti record); set the
            # usr and userdata token fields as authenticate does, without refresh_token — bounded by AC-3
            # FILL IN: publish(self._app, UserImpersonated(...)) and log actor, target, ttl — bounded by AC-5
            # FILL IN: with redirect_uri in the query, build uri_redirect, then
            # await storage.load_session(request, userdata, response=response) to set the capped cookie — AC-4
            return {"token": token, **userdata}
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"TrocToken: impersonation failed: {type(err).__name__}")
            if session is not None:
                await storage.invalidate(request, session)
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None

    async def _cap_session(self, storage, request, session, identity: str, deadline: float, owners: tuple) -> None:
        """Save the session, end it at the deadline and register it for revocation."""

        async def no_writes(pipe, row):
            return lambda pipe: None

        if await storage.save_session(request, None, session) is False:
            raise RuntimeError("session not saved")
        session.is_changed = False  # the renewed row is newer than this snapshot
        if not await storage.renew_session(session.session_id, identity, deadline=deadline, prepare=no_writes):
            raise RuntimeError("session not capped")
        async with aioredis.Redis(connection_pool=storage._redis) as redis:
            for owner in owners:
                await redis.sadd(f"{_IMPERSONATION_PREFIX}{owner}", session.session_id)
                await redis.expire(f"{_IMPERSONATION_PREFIX}{owner}", _IMPERSONATION_TTL)
```
**Why**: add `from uuid import uuid4` and the listed imports. The explicit session id stops `new_session` from reusing the target's. The JWT `exp` is the session deadline, so both end together.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '            if session and user_id:' navigator_auth/auth.py)
# REPLACE it in finalize_login (:1495)
            impersonated = isinstance(userdata, dict) and userdata.get("impersonator")
            if session and user_id and not impersonated:

# occurrences: 1 (verified: grep -c 'Session Missing or Expired, recreating from Token' navigator_auth/auth.py)
# BEFORE — insert above that logger line in _auth_middleware (:2536)
                    if payload.get("act"):
                        # Rebuilding it would drop the deadline and undo a logout.
                        raise self.Unauthorized(reason="Impersonation session has ended", code="session_ended")
```
**Why**: no refresh binding is written because `finalize_login` only binds a `refresh_token` present in `userdata`. Update both docstrings.

### `tests/test_troctoken_jti.py` and `tests/test_troctoken_impersonation.py` (MODIFY)
```python
# FILL IN: test_issuer_ticket_logs_in_once_without_leaking (1 occurrence) keeps its response and leak assertions; the
# login and replay of that ticket move to the impersonation file, where the backend knows actor 7 and target 42
# FILL IN: live fixture modelled on `live` in tests/test_session_invalidation.py, with BasicAuth and TrocToken enabled, a
# synthetic TROCTOKEN_KEYRING and TROCTOKEN_ISSUE_BUDGET, its own user names, and cleanup of users and Redis keys
```
**Why**: stubs cannot prove the TTL, cookie and isolation criteria; those tests need the real storage.

### FILL IN checklist
- [ ] JWT payload, token indexing, userdata fields — AC-1, AC-3
- [ ] event and log — AC-5
- [ ] redirect form — AC-4
- [ ] tests and live fixture

---

## Acceptance Criteria

- [ ] AC-1: the session has `impersonator` and the JWT has `act`; the user is the target, with the target's permissions
- [ ] AC-2: a demoted or disabled actor, or a target promoted to superuser, gets 401
- [ ] AC-3: Redis TTL, cookie max-age and JWT `exp` are within the duration, also after a later session save; no refresh token, refresh binding or vault
- [ ] AC-4: the redirect form keeps the session user and sets the capped cookie
- [ ] AC-5: `UserImpersonated` and the log name actor and target
- [ ] AC-6: the target's own session id, data, index and TTL are unchanged
- [ ] AC-7: after logout or revocation the bearer answers 401 and no session is rebuilt
- [ ] AC-8: a failure after the ticket is spent answers 503 and leaves no session
- [ ] `ruff check` passes on the changed Python files; no file outside the table is changed

---

## Validation Commands

- `pytest tests/test_troctoken_impersonation.py -q`
- `pytest tests/test_troctoken_jti.py -q`
- `pytest tests/test_troctoken_claims.py -q`
- `pytest tests/test_basic_auth.py -q`

---

## Test Specification

- `test_redeem_rechecks_actor`, `test_no_refresh_token_no_vault`, `test_failed_cap_leaves_no_session`
- `test_user_session_untouched`, `test_session_expires_at_deadline`, `test_redirect_form_keeps_session`
- `test_bearer_after_session_delete` — 401, and `user:{target username}` is not written
- `test_no_credential_escalation` — `/api/v1/token/create` and `gen_token` answer 403, `/api/v1/auth/token` has nothing to exchange
- `test_revoking_actor_ends_impersonation` — through `SessionRevoker`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every dependency is `done` in `sdd/tasks/index/troctoken-impersonation.json`.
2. Re-verify the Codebase Contract and re-run every anchor count before editing.
3. Implement from the blueprint and complete every FILL IN marker.
4. Run the Validation Commands, one file at a time and with a shell `timeout` (`pytest-timeout` is not installed).
5. Commit only the files this task lists. Close with `parrot sdd task close TASK-417 troctoken-impersonation verified`.

---

## Completion Note


- Task: TASK-417
- Feature: troctoken-impersonation
- Implementation SHA: 7d831737d7c9ae7a83ead4139ac834d32da3c1e7
- Closed at (UTC): 2026-12-28T21:02:30+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 442s · Tokens: n/a |
