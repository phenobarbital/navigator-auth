# TASK-275: POST /api/v1/users/sessions/revoke

**Feature**: FEAT-127 — Invalidate user sessions
**Spec**: `sdd/specs/invalidate-user-sessions.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-272, TASK-274
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 5 and §2 Overview (goals G1, G3, G4). This is the endpoint that joins the previous pieces: a superuser posts a list of users and every credential of each is revoked, with a strict result.

---

## Scope

**Ladder**: R7 · reuses `security_transition` (`navigator_auth/mfa/events.py:36`) · est. ~150 LOC

- Create the handler and its two Pydantic models.
- Register the route before the generic users view.
- Add `AUTH_SESSION_REVOKE_MAX_USERS`.
- Add the unit tests below.

**NOT in scope**: end-to-end tests (TASK-276), the wiki page (TASK-277), blocking the next login, a single-session mode, an "all users" mode, any change to MFA or trusted devices.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/session_invalidation.py` | CREATE | models and handler |
| `navigator_auth/handlers/__init__.py` | MODIFY | import and route |
| `navigator_auth/conf.py` | MODIFY | limit setting |
| `tests/test_session_invalidation.py` | MODIFY | handler unit tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `41ab8d9` (`dev`).

### Verified Imports
```python
from aiohttp import web
from aiohttp_cors import CorsViewMixin                              # handlers/client_access.py:20
from navconfig.logging import logging
from pydantic import BaseModel, Field, StrictInt, ValidationError, field_validator
from navigator_auth import conf as auth_conf
from navigator_auth.decorators import user_session                  # decorators.py:118
from navigator_auth.events.types import user_fields                 # events/types.py:86
from navigator_auth.exceptions import UserNotFound
from navigator_auth.handlers.recovery.handler import PasswordRecoveryHandler
from navigator_auth.mfa.events import security_transition           # mfa/events.py:36
from navigator_auth.responses import JSONResponse, json_error       # responses.py:163
from navigator_auth.security_state.invalidation import record_invalidation, revoke_api_keys   # TASK-274
from navigator_auth.security_state.store import increment_generation
from navigator_auth.invitations.mail import send_sessions_revoked   # INSIDE a function only (import cycle)
```

### Existing Signatures to Use
```python
security_transition(app, user_id, event, *, actor_user_id=None, revoke_devices=True, detail=None, request_id=None)
    # async context manager; yields a connection in one transaction; "global_logout" is an accepted event
async def increment_generation(conn, user_id: int) -> int                               # security_state/store.py:64
PasswordRecoveryHandler.session_revoker() -> SessionRevoker                             # handlers/recovery/handler.py:175
async def SessionRevoker.revoke_user(self, request, user, *, strict=False) -> int       # RevocationError when strict
async def SessionRevoker.purge_user_sessions(self, request, user_ids, failures) -> dict[int, dict[str, int]]   # TASK-272
async def IdentityProvider.user_from_id(self, uid: int, *, conn=None) -> Identity       # UserNotFound | IdentityStoreUnavailable
class GrantStorage:                                                                     # oauth2/code_backend.py:283
    async def list_grants(self, user_id) -> list      # OauthGrant: client_id, revoked; includes revoked ones
    async def revoke_grant(self, user_id, client_id) -> bool
json_error(status: int, message: str) -> NoReturn     # raises the matching aiohttp HTTP error with a JSON body
# request.app["auth"]: .backends (dict; the OAuth2 provider has .grant_storage), ._idp
# @user_session() on a web.View sets self.user and self.session
```

### Does NOT Exist
- ~~An admin route that revokes sessions~~.
- ~~`app["auth"].oauth2`~~ — find `grant_storage` by walking `app["auth"].backends`.
- ~~An "invalidate" method on `AuthHandler`~~.
- ~~A guarantee that `self.user.user_id` is set~~ — for a Basic session it can be missing; the id is then in the session object.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/session_invalidation.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/handlers/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_session_invalidation.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/__init__.py#setup_handlers",
    "sym:navigator_auth/mfa/events.py#security_transition",
    "sym:navigator_auth/security_state/store.py#increment_generation",
    "sym:navigator_auth/handlers/recovery/handler.py#PasswordRecoveryHandler.session_revoker",
    "sym:navigator_auth/backends/oauth2/code_backend.py#GrantStorage",
    "sym:navigator_auth/events/types.py#user_fields",
    "sym:navigator_auth/responses.py#json_error"
  ]
}
```

---

## Implementation Notes

- **Order matters.** Tokens are revoked before sessions are deleted: the auth middleware rebuilds a missing session from any JWT that is still valid.
- **Attempt everything.** Each step has its own `try`; a failed step adds its name to `failed` and the next step still runs.
- Failure names are a fixed vocabulary: `user_lookup`, `credentials`, `tokens`, `oauth2_grants`, `session_scan`, `session_delete`, `audit`. Never put exception text in the response, the audit row or a log line.
- `counts["jti"]` is the number returned by `revoke_user`, which also counts the deleted `user:{username}` entry and its session. Say so in the handler docstring.
- Superuser check: `is True`, as both password endpoints do.
- Send the mail only when the status is `revoked` and the user has an address. A `partial` user is notified by the successful retry. A mail error only leaves `notified` false.
- Self-revocation needs no special case: `RedisStorage.save_session` refuses to write a session whose row was deleted.
- CSRF for cookie calls comes from the existing middleware; add nothing here.

---

## Implementation Blueprint

### Steps (in order)
1. Add the setting.
2. Write the models and the handler.
3. Register the route **above** `UserManager.configure(app, "/api/v1/users")` — *why*: that pattern would capture the path.
4. Write the unit tests with fakes for the revoker, transition, provider and mail.

### `navigator_auth/conf.py` (MODIFY)
```python
# occurrences: 1 — AFTER, insert below `AUTH_DEFAULT_ISSUER = AUTH_TOKEN_ISSUER` (:395)
# Maximum users per call of POST /api/v1/users/sessions/revoke.
AUTH_SESSION_REVOKE_MAX_USERS = config.getint("AUTH_SESSION_REVOKE_MAX_USERS", fallback=100)
```

### `navigator_auth/handlers/__init__.py` (MODIFY)
```python
# occurrences: 1 — AFTER, insert below `from .client_access import ClientAccessHandler` (:21)
from .session_invalidation import SessionInvalidationHandler

# occurrences: 1 — BEFORE, insert above `UserManager.configure(app, "/api/v1/users")` (:40)
    router.add_view("/api/v1/users/sessions/revoke", SessionInvalidationHandler, name="api_users_sessions_revoke")
```
**Why**: keep the import after `.recovery.handler` (:18), which it needs.

### `navigator_auth/handlers/session_invalidation.py` — models and entry point (CREATE)
```python
"""Administrative invalidation of every credential of a list of users (FEAT-127)."""
# FILL IN: imports from Verified Imports, written relative (`from ..mfa.events import ...`)

logger = logging.getLogger("navigator.auth.invalidation")


class InvalidationRequest(BaseModel):
    """Body of POST /api/v1/users/sessions/revoke."""

    user_ids: list[StrictInt] = Field(min_length=1)
    reason: str | None = Field(default=None, max_length=500)

    @field_validator("user_ids")
    @classmethod
    def _unique_and_bounded(cls, value: list[int]) -> list[int]:
        """Drop duplicates, keep the order and enforce the configured maximum."""
        unique = list(dict.fromkeys(value))
        if len(unique) > auth_conf.AUTH_SESSION_REVOKE_MAX_USERS:
            raise ValueError(f"at most {auth_conf.AUTH_SESSION_REVOKE_MAX_USERS} users per call")
        return unique


class UserInvalidationResult(BaseModel):
    """Outcome for one user."""

    user_id: int
    status: Literal["revoked", "partial", "not_found"] = "revoked"
    counts: dict[str, int] = Field(default_factory=dict)
    failed: list[str] = Field(default_factory=list)
    notified: bool = False


@user_session()
class SessionInvalidationHandler(web.View, CorsViewMixin):
    """Superuser endpoint that revokes all credentials of the listed users."""

    def _require_superuser(self) -> int:
        """Return the acting superuser's id, or refuse the request."""
        # FILL IN: self.user may be None, a dict or an object. No user or no id -> json_error(401, ...);
        # superuser/is_superuser is not True -> json_error(403, ...). When the user has no user_id, read it
        # from self.session[AUTH_SESSION_OBJECT]["user_id"], as handlers/mfa.py::_session_user does.

    async def post(self) -> web.Response:
        """Revoke all credentials of the listed users.

        401 unauthenticated, 403 not superuser, 400 bad body or too many ids,
        200 complete, 503 when any user is partial.
        """
        actor = self._require_superuser()
        try:
            body = InvalidationRequest.model_validate(await self.request.json())
        except ValidationError as err:
            json_error(400, f"Invalid request: {err.errors()[0]['msg']}")
        except ValueError:
            json_error(400, "A JSON body is required.")
        results = await self._invalidate(actor, body)
        status = 503 if any(result.status == "partial" for result in results) else 200
        return JSONResponse({"results": [result.model_dump() for result in results]}, status=status)
```
**Why**: Pydantic's `ValidationError` is a `ValueError`, so it must be caught first. The limit is read at call time so it can be configured and tested.

### `navigator_auth/handlers/session_invalidation.py` — the work (same file)
```python
    async def _invalidate(self, actor: int, body: InvalidationRequest) -> list[UserInvalidationResult]:
        """Run every step for every user; a failure never stops the others."""
        results = [UserInvalidationResult(user_id=uid) for uid in body.user_ids]
        users: dict[int, Any] = {}
        idp = self.request.app["auth"]._idp
        for result in results:
            try:
                users[result.user_id] = await idp.user_from_id(result.user_id)
            except UserNotFound:
                result.status = "not_found"
            except Exception as err:  # pylint: disable=W0703
                self._failed(result, "user_lookup", err)
        found = [result for result in results if result.user_id in users]
        for result in found:
            await self._revoke_credentials(actor, result, users[result.user_id])
        if found:
            # After every token is void: a live JWT would rebuild a deleted session.
            failures: list[str] = []
            revoker = PasswordRecoveryHandler.session_revoker()
            purged = await revoker.purge_user_sessions(self.request, [r.user_id for r in found], failures)
            for result in found:
                result.counts.update(purged.get(result.user_id, {}))
                result.failed.extend(dict.fromkeys(failures))
        for result in found:
            await self._audit(actor, result, body.reason)
        await self._notify([(result, users[result.user_id]) for result in found if not result.failed])
        for result in results:
            if result.failed:
                result.status = "partial"
        return results

    def _failed(self, result: UserInvalidationResult, step: str, err: Exception) -> None:
        """Record a failed step; only its name and the exception type are kept."""
        result.failed.append(step)
        logger.error("Session invalidation: %s failed for user_id=%s: %s", step, result.user_id, type(err).__name__)

    async def _revoke_credentials(self, actor: int, result: UserInvalidationResult, user: Any) -> None:
        """Void OAuth2 tokens and API keys, then indexed JWTs, then OAuth2 consents."""
        uid, app = result.user_id, self.request.app
        try:
            async with security_transition(
                app, uid, "global_logout", actor_user_id=actor, revoke_devices=False
            ) as conn:
                await increment_generation(conn, uid)
                keys = await revoke_api_keys(conn, uid)
            result.counts["api_key"] = keys  # only after the commit
        except Exception as err:  # pylint: disable=W0703
            self._failed(result, "credentials", err)
        # FILL IN: revoke_user(self.request, user, strict=True) -> counts["jti"]; on error step "tokens"
        # FILL IN: for each backend with a grant_storage, revoke every grant that is not revoked yet ->
        # counts["oauth2_grant"]; no OAuth2 backend is not a failure; on error step "oauth2_grants"

    async def _audit(self, actor: int, result: UserInvalidationResult, reason: str | None) -> None:
        """Write the audit row of one user."""
        # FILL IN: async with await self.request.app["authdb"].acquire() as conn: record_invalidation(...)
        # outcome "partial" when result.failed else "revoked"; detail {"counts": ..., "failed": ...};
        # on error step "audit"

    async def _notify(self, targets: list[tuple[UserInvalidationResult, Any]]) -> None:
        """Mail each fully revoked user; a failure only leaves `notified` false."""
        # Local import: invitations.store imports handlers.recovery.store (cycle).
        from ..invitations.mail import MAX_CONCURRENT_MAIL, send_sessions_revoked
        # FILL IN: asyncio.gather over targets behind a Semaphore(MAX_CONCURRENT_MAIL), each send wrapped in
        # asyncio.wait_for(..., 10); skip users whose user_fields() is None or has no email; log only the type
```
**Why**: this is the order of spec §2. The bounded wait stops an unreachable SMTP server from holding the request for minutes.

### `tests/test_session_invalidation.py` (MODIFY)
```python
# Append. Call the methods on a handler built with __new__, or mount the view on a small aiohttp app, with
# monkeypatched security_transition, PasswordRecoveryHandler.session_revoker, record_invalidation and mail.
# FILL IN: bodies — bounded by the Test Specification table
```

### FILL IN checklist
- [ ] `_require_superuser` — bounded by the 401/403 criteria
- [ ] `_revoke_credentials` token and grant steps — bounded by G2 and G4
- [ ] `_audit`, `_notify` — bounded by G5
- [ ] test bodies — bounded by the Test Specification

---

## Acceptance Criteria

- [ ] 401 without a user, 403 for a non-superuser, 400 for a bad body, an empty list, a non-integer id or too many ids.
- [ ] Every step runs for every user even when an earlier one fails; any failure gives 503 and names user and step.
- [ ] Repeating the call after the fault is gone gives 200.
- [ ] An unknown user gives `not_found` and does not cause 503; a mail error does not either.
- [ ] Tokens are revoked before `purge_user_sessions` runs, and that runs once per request.
- [ ] One audit row per existing target; no token, `jti` or session id in the response, logs or row.
- [ ] `python -c "import navigator_auth.invitations.mail"` and `python -c "import navigator_auth"` both work (no import cycle).

---

## Validation Commands

- `pytest tests/test_session_invalidation.py -q`
- `pytest tests/test_csrf_middleware.py -q`

---

## Test Specification

| Test | Checks |
|---|---|
| `test_request_validation_and_authz` | parametrized 400, 401, 403; duplicates count once; the limit follows the setting |
| `test_partial_failure_is_503_and_retry_succeeds` | one user's transition fails: 503, that user `partial` with `["credentials"]`, the others `revoked`, later steps still attempted; a second call gives 200 |
| `test_order_tokens_before_purge` | recorded call order; one purge call holding all found ids |
| `test_unknown_user_and_mail_failure_are_not_errors` | 200, `not_found`, `notified` false |
| `test_route_precedes_users_view` | resolving the path reaches `SessionInvalidationHandler` |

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


- Task: TASK-275
- Feature: invalidate-user-sessions
- Implementation SHA: 67e2706fd3fbffffa8b941ec3126fe2e5257bce1
- Closed at (UTC): 2026-12-24T00:19:10+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: ergo · Backend: nova · Model: us.amazon.ergo-1.0 · Attempts: 1 · Duration: 373s · Tokens: 4435106 in / 97473 out |
