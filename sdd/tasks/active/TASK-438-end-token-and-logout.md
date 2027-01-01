# TASK-438: End endpoint and impersonation-aware logout

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: pending
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-431, TASK-437
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4 (end half) and Module 6 "Logout" (G5, AC8, AC9, AC12). An impersonation can be ended three ways by
its participants: `DELETE /api/v2/user/gen_token/{impersonation_id}` by any eligible issuer, and the two logout
routes by whoever holds the credential. All of them end exactly one record through the revoker's id selector and report
success only when the end and the cleanup are confirmed.

---

## Scope

**Ladder**: R7 (M4, part 2 of 2; M6, part 3 of 5) · reuses `SessionRevoker.revoke_impersonations` (navigator_auth/handlers/recovery/revoke.py:153) · est. ~30 of ~110 LOC and ~30 of ~160 LOC

- `UserSession.end_token` and its DELETE route.
- `UserSession.logout` and `AuthHandler.api_logout` handle a verified impersonation before their ordinary path.
- On the excluded v1 route an invalid, expired or malformed bearer is a no-op 202 that does not forget the cookie.
- Tests: `test_end_token_status_codes`; split of `test_logout_cookie_only_forgets_session`; route test update.

**NOT in scope**: validating ticket bearers and cookies on ordinary requests (TASK-439); `sessions/revoke` (already covered through `revoke_user`, TASK-431).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/users/session.py` | MODIFY | `end_token`, `logout` |
| `navigator_auth/handlers/__init__.py` | MODIFY | DELETE route |
| `navigator_auth/auth.py` | MODIFY | `api_logout` |
| `tests/test_jti_revocation_failures.py` | MODIFY | cookie-only versus invalid-bearer logout |
| `tests/test_troctoken_impersonation.py` | MODIFY | `test_end_token_status_codes`, logout cases |
| `tests/test_troctoken_jti.py` | MODIFY | route registration test |
| `tests/unit/test_first_party_only.py` | MODIFY | `SAMPLE["impersonation_id"]` only (owner approved 2027-01-02) |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from ..recovery.handler import PasswordRecoveryHandler            # verified: navigator_auth/handlers/users/session.py:29 — PasswordRecoveryHandler.session_revoker() -> SessionRevoker
from ...security_state.impersonation import get_impersonation     # created by TASK-428
from ...security_state.store import SecurityStateError            # verified: navigator_auth/handlers/users/session.py:28
from .conf import IMPERSONATION_ISSUER                            # in auth.py since TASK-434
from .exceptions import InvalidIssuer                             # in auth.py since TASK-434
from .handlers.recovery.revoke import REFRESH_EPOCH_PREFIX        # verified: navigator_auth/auth.py:122 — add SessionRevoker to this import, or use PasswordRecoveryHandler.session_revoker()
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/recovery/revoke.py (after TASK-431)
async def revoke_impersonations(self, request, user_id=None, failures=None, *, impersonation_id=None,
                                reason="revoked", ended_by=None, conn=None, pending_ends=None) -> int
#   unknown id -> 0 with no failure; database failure -> "impersonation_records"; Redis failure -> "session_delete"

# navigator_auth/handlers/users/session.py
async def _impersonation_issuer(self, request) -> int               # TASK-436: eligible first-party caller id, or 401/403/503
def _ticket_subject(value) -> int                                   # static, line 197
async def logout(self, request)                                     # line 466; today: session.invalidate(), then redirect to router["login"]
# routes (navigator_auth/handlers/__init__.py): logout at lines 93-94; `router.add_post("/api/v2/user/gen_token/{userid:.*}", usr.gen_token)` at line 101

# navigator_auth/auth.py
async def api_logout(self, request) -> web.Response                 # line 429; GET/POST /api/v1/logout (excluded route)
#   line 452: `_, claims = self._idp.decode_token(code=token)` inside `try: ... except Exception: claims = None` (lines 449-454)
#   line 460: cookie fallback `session = await get_session(request, None, new=False, ignore_cookie=False)` then `storage.forgot`
async def _expire_caller_cookie(self, request, response) -> None    # line 505
async def _drop_refresh_bindings(self, request, claims)             # line 629
async def _end_token_session(self, claims: dict) -> bool            # line 550
async def _impersonation_live(...)                                   # TASK-434 — NOT used for logout: a no longer privileged actor may still surrender a credential
```

### Does NOT Exist
- ~~`revoke_user` to end one impersonation~~ — it would end every session of the user
- ~~a UUID parse or lookup before the issuer gate in `end_token`~~ — existence must not be disclosed to an unauthorized caller
- ~~cookie logout after a bearer was presented but failed~~ — a malformed header or an invalid or expired bearer never forgets the cookie
- ~~`_drop_refresh_bindings`, `_expire_caller_cookie`, `_end_token_session`, `forgot` on a dedicated-JWT logout~~ — bypassed: that credential owns no session
- ~~`ended_by` = the impersonated target on logout~~ — it is the actor of the record
- ~~a 404 for an ended or expired row~~ — those answer 200 after (repeatable) cleanup

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/users/session.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_jti_revocation_failures.py",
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
    "sym:navigator_auth/handlers/users/session.py#UserSession.logout",
    "sym:navigator_auth/auth.py#AuthHandler.api_logout",
    "sym:navigator_auth/auth.py#AuthHandler._expire_caller_cookie",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker.revoke_impersonations"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- `end_token`: gate → `get_impersonation` (it returns None for a malformed or non-canonical id → 404; `SecurityStateError` → 503) → revoker by id with `reason="deleted"`, `ended_by=<caller>` and a failure list → any failure 503, else 200 `{"impersonation_id", "status": "ended"}`. `Cache-Control: no-store` on every answer.
- Logout selection: a presented bearer is judged first. Ordinary issuer with `act` + `impersonation_id` = ticket bearer; `InvalidIssuer` then verified under the dedicated issuer = JWT. For cookie-only logout load the session with `ignore_cookie=False` and read its stored `impersonation_id`.
- Before ending by id, the signed bindings (or the stored ticket session) must agree with the row: id, actor, target. A terminal row only triggers the idempotent cleanup.
- Logout ends with `reason="logout"`, `ended_by=record.actor_user_id`. A failure list that is not empty → 503. Success → the route's normal response (202 JSON on v1, redirect on v2).
- Ticket logout expires only the caller's cookie when it belongs to that ticket session; other sessions, refresh bindings and tokens of both users are untouched, also with `end_session=true`.
- v1 route, bearer presented but invalid, expired or malformed: generic 202, nothing forgotten, nothing revoked. An unavailable store is 503, never "invalid credential".
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Add `end_token` and its route — *why*: an administrator must be able to end an impersonation they do not hold the credential of.
2. Add one private selection helper on `AuthHandler` and call it first in `api_logout` — *why*: both logout routes must agree on what counts as an impersonation.
3. Route `UserSession.logout` through the same helper — *why*: v2 logout otherwise invalidates whatever session the cookie names.
4. Change the v1 fallback for a failed bearer — *why*: an invalid credential must not select the cookie session (AC9).
5. Update the tests; run the Validation Commands.

### `navigator_auth/handlers/users/session.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'def _ticket_subject(value) -> int:' navigator_auth/handlers/users/session.py)
# BEFORE — insert above `def _ticket_subject(value) -> int:` (verified: navigator_auth/handlers/users/session.py:197) — insert ABOVE the `@staticmethod` line that decorates it
    @first_party_only()
    async def end_token(self, request: web.Request):
        """Check the same issuer gate before UUID parsing or lookup. Any eligible issuer may end.

        Call M7 with just the id and the actual caller as ended_by. Map unknown ids to 404,
        incomplete cleanup to 503 and completed or already terminal rows to 200.
        """
        headers = {"Cache-Control": "no-store"}
        try:
            caller = await self._impersonation_issuer(request)
            impersonation_id = self.match_parameters(request).get("impersonation_id")
            record = await get_impersonation(request.app, impersonation_id)
            if record is None:
                raise web.HTTPNotFound(reason="Not Found")
            failures: list[str] = []
            await PasswordRecoveryHandler.session_revoker().revoke_impersonations(
                request, None, failures, impersonation_id=impersonation_id, reason="deleted", ended_by=caller)
            if failures:
                raise web.HTTPServiceUnavailable(reason="Impersonation could not be ended")
        except web.HTTPException as err:
            err.headers["Cache-Control"] = "no-store"
            raise
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"Impersonation end failed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Impersonation could not be ended", headers=headers) from None
        self.logger.info(f"Impersonation ended: id={impersonation_id} by={caller}")
        return self.json_response(response={"impersonation_id": impersonation_id, "status": "ended"}, headers=headers)

# occurrences: 1 (verified: grep -cF 'async def logout(self, request: web.Request):' navigator_auth/handlers/users/session.py)
# REPLACE the whole `async def logout(self, request: web.Request):` method (verified: navigator_auth/handlers/users/session.py:611; owner-approved resolution 2027-01-01, see Completion Note)
    async def logout(self, request: web.Request):
        """Route impersonations through M6 before ordinary invalidation or redirect."""
        router = request.app.router
        # keep an application's named "login" route; fall back to the registered "api_login"
        login = router.named_resources().get("login") or router["api_login"]
        response = web.Response(status=302, headers={"Location": str(login.url_for())})
        auth = request.app.get("auth")
        if auth is not None and await auth._logout_impersonation(request, response):
            return response  # only after the end is confirmed; carries the expired ticket cookie
        # FILL IN: the ordinary path as today (session, invalidate, app["session"] = None, the same
        #   ValueError/RuntimeError -> self.critical(..., status=501) handling), then `return response`
```

`BaseHandler` (installed `navigator.views`) has no `redirect()`, and navigator-auth registers no route named `login`
(only `api_login` / `api_login_post`), so the former `self.redirect(router["login"].url_for())` cannot work.
**Why**: `get_impersonation` already returns `None` for a malformed or non-canonical id, so "malformed" and "unknown" are the same 404, and both come after the gate. `_logout_impersonation` is added to `AuthHandler` by the block for `auth.py`; it raises 503 itself when the end is not confirmed.

### `navigator_auth/handlers/__init__.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'router.add_post("/api/v2/user/gen_token/{userid:.*}", usr.gen_token)' navigator_auth/handlers/__init__.py)
# AFTER — insert below `router.add_post("/api/v2/user/gen_token/{userid:.*}", usr.gen_token)` (verified: navigator_auth/handlers/__init__.py:101)
    router.add_delete("/api/v2/user/gen_token/{impersonation_id}", usr.end_token)
```
**Why**: Same path prefix, different method; aiohttp resolves by method, so the POST registration is unaffected.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def _expire_caller_cookie(self, request: web.Request, response: web.StreamResponse) -> None:' navigator_auth/auth.py)
# BEFORE — insert above `async def _expire_caller_cookie(self, request: web.Request, response: web.StreamResponse) -> None:` (verified: navigator_auth/auth.py:505)
    async def _logout_impersonation(self, request: web.Request, response: Optional[web.StreamResponse]) -> bool:
        """End the impersonation the caller's credential belongs to. Return False when it is not one.

        Raises:
            web.HTTPServiceUnavailable: The record or the cleanup could not be confirmed.
            InvalidAuth: A bearer was presented and is not usable (the caller decides what that means).
        """
        # FILL IN: selection — token = await self._idp.get_payload(request); with a token: decode under the ordinary
        #   issuer; on InvalidIssuer decode under IMPERSONATION_ISSUER (kind "jwt"); ordinary claims with "act" and
        #   "impersonation_id" are kind "troctoken"; ordinary claims without them -> return False; any other decode
        #   failure propagates as InvalidAuth. Without a token: session = await get_session(request, None,
        #   new=False, ignore_cookie=False); no session or no stored "impersonation_id" -> return False
        # FILL IN: binding — record = await get_impersonation(request.app, id); None -> return False for a cookie,
        #   InvalidAuth for a bearer; require record.kind, actor and target to equal the signed claims (or the
        #   stored session's "impersonator"/"user_id" and SESSION_KEY "impersonation:{sid}"); mismatch -> InvalidAuth
        # FILL IN: failures = []; await SessionRevoker(...).revoke_impersonations(request, None, failures,
        #   impersonation_id=id, reason="logout", ended_by=record.actor_user_id); SecurityStateError or a non-empty
        #   list -> web.HTTPServiceUnavailable(reason="Logout temporarily unavailable")
        # FILL IN: ticket only — when response is not None and the request's cookie session is that ticket session,
        #   expire the cookie with the storage's forgot_cookie(response); never for kind "jwt"; return True

# occurrences: 2 (verified: grep -cF '_, claims = self._idp.decode_token(code=token)' navigator_auth/auth.py) — unique only together with the PREVIOUS line `if token:` (inside `api_logout`)
# REPLACE `_, claims = self._idp.decode_token(code=token)` (verified: navigator_auth/auth.py:452) — the surrounding `try: ... except Exception: claims = None` (lines 449-454) becomes:
        try:
            if await self._logout_impersonation(request, response):
                return response
        except web.HTTPException:
            raise
        except Exception:  # pylint: disable=W0703
            return response  # a presented bearer that is not usable: generic 202, nothing forgotten or revoked
        claims = None
        try:
            token = await self._idp.get_payload(request)
            if token:
                _, claims = self._idp.decode_token(code=token)
        except Exception:  # pylint: disable=W0703
            return response  # FILL IN: confirm this branch is reached only when a bearer or malformed header was
            #   presented; a request with NO Authorization header must still reach the cookie path below with
            #   claims None — bounded by "Keep true cookie-only logout and valid ordinary tokens unchanged"
```
**Why**: The ordinary path below (jti revocation, refresh bindings, cookie expiry, `end_session`) is unchanged for ordinary tokens and for true cookie-only logout. `Optional` is already imported in `auth.py`. The other occurrence of the anchor text (auth.py:689, in a different method) is not touched.

### `tests/test_jti_revocation_failures.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF '@pytest.mark.parametrize("case", ["no_header", "invalid_token", "no_jti", "malformed_header"])' tests/test_jti_revocation_failures.py)
# REPLACE `@pytest.mark.parametrize("case", ["no_header", "invalid_token", "no_jti", "malformed_header"])` (verified: tests/test_jti_revocation_failures.py:508)
@pytest.mark.parametrize("case", ["no_header", "no_jti"])
# `test_logout_cookie_only_forgets_session` keeps its body for these two cases (verified: tests/test_jti_revocation_failures.py:509).
# ADD below it:
@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["invalid_token", "malformed_header"])
async def test_logout_with_unusable_bearer_is_a_noop(case: str) -> None:
    """A presented bearer that cannot be used answers 202 and never forgets the cookie session."""
    auth = _logout_auth(None, "token")
    if case == "malformed_header":
        auth._idp.get_payload = AsyncMock(side_effect=InvalidAuth("private-header-detail"))
    request = _logout_request()
    response = await auth.api_logout(request)
    assert response.status == 202
    auth._session.storage.forgot.assert_not_awaited()
    auth._idp.access_token_storage.revoke.assert_not_awaited()
# FILL IN: `_logout_auth` (line 316) builds a provider double whose `decode` takes `**kwargs`; make the handler's
#   `_logout_impersonation` work with it (ordinary claims without "act" -> False) so every other logout test of
#   this file passes unchanged
```
**Why**: Spec §6: "split invalid-header cases from cookie-only logout in `tests/test_jti_revocation_failures.py`". This is the one intended behaviour change of the v1 route.

### `tests/test_troctoken_impersonation.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def test_bearer_after_session_delete(live, ending):' tests/test_troctoken_impersonation.py)
# AFTER — insert below `async def test_bearer_after_session_delete(live, ending):` (verified: tests/test_troctoken_impersonation.py:541) — add the new tests after that test, using the `live` fixture and its helpers
# FILL IN: test_end_token_status_codes (spec §4) — DELETE by the actor's bearer: 200 {"impersonation_id",
#   "status": "ended"} with no-store; repeated: 200; unknown uuid, uppercase uuid and "abc": 404; no credentials:
#   401; the target's own bearer and the impersonation bearer itself: 403 — and for those 401/403 the answer is
#   the same for an existing and an unknown id (no existence disclosure); revoker failure (monkeypatch
#   revoke_impersonations to append "session_delete"): 503, then a retry: 200
# FILL IN: ticket logout — POST /api/v1/logout with the impersonation bearer: 202, row ended "logout" with
#   ended_by == actor id, the ticket session and its bearer are refused afterwards, the actor's and the target's
#   own sessions and refresh bindings are untouched, also with ?end_session=true; a second logout is still 202
# FILL IN: GET /api/v2/user/logout with only the ticket cookie ends that row and redirects; with the target's
#   ordinary cookie it behaves as before
# FILL IN: when the end cannot be confirmed (get_impersonation raising SecurityStateError) both routes answer 503
# FILL IN (owner-approved 2027-01-01): exercise the real /api/v2/user/logout route with allow_redirects=False —
#   assert 302 and the Location of the login route ("login" when the app registers it, else api_login); the matching
#   ticket cookie is expired in the response; an unrelated cookie is neither expired nor overwritten
```
**Why**: `test_bearer_after_session_delete` already drives "delete" and "logout" endings for FEAT-146; extend its assertions to the record instead of duplicating its setup.

### `tests/test_troctoken_jti.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def test_issuer_route_is_post_only():' tests/test_troctoken_jti.py)
# AFTER — insert below `async def test_issuer_route_is_post_only():` (verified: tests/test_troctoken_jti.py:470) — the test keeps its name and its GET/HEAD assertions; add at the end of its body:
    delete = await app.router.resolve(make_mocked_request("DELETE", "/api/v2/user/gen_token/42", app=app))
    assert delete.http_exception is None
    assert delete.handler.__name__ == "end_token"
```
**Why**: The route table gains one method on this path; GET and HEAD must stay 405.

### FILL IN checklist
- [ ] `_logout_impersonation` — four stubs: selection, binding, ending, cookie
- [ ] `api_logout` — confirm the no-header path still reaches the cookie branch
- [ ] `test_jti_revocation_failures.py` — keep the other logout tests passing with the new helper
- [ ] `test_troctoken_impersonation.py` — `test_end_token_status_codes` and the three logout cases

---

## Acceptance Criteria

- [ ] DELETE answers 200 for a live, ended or expired row after cleanup, 404 for an unknown or malformed id, 401/403 before any lookup, 503 when the end or cleanup is incomplete (AC12)
- [ ] Both logout routes end the caller's impersonation and only it; unrelated sessions, cookies and refresh bindings survive, also with `end_session=true` and on a repeated logout (AC8)
- [ ] Neither logout route reports success when the end is not confirmed, and a failed bearer never causes cookie logout (AC9)
- [ ] The record keeps its first `end_reason` and `ended_by` across retries
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_jti_revocation_failures.py -q`
- `pytest tests/test_troctoken_impersonation.py -q`
- `pytest tests/test_troctoken_jti.py -q`
- `pytest tests/test_oauth2_userinfo_logout.py -q`
- `pytest tests/test_session_invalidation.py -q`

---

## Test Specification

See the three test blocks. `test_end_token_status_codes` is named in spec §4; the logout cases are the ticket half of `test_every_ending_works_for_both_kinds` and `test_logout_keeps_the_users_session`, completed for the JWT kind in TASK-440.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug short-lived-tokens --feature-id FEAT-149`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/short-lived-tokens.json`
4. **Verify the Codebase Contract** before writing any code; if something moved, update the contract first.
   Never reference an import, attribute or method that is not in the contract without verifying it exists
5. **Update status** in `sdd/tasks/index/short-lived-tokens.json` → `"in-progress"` and commit only that index file
6. **Implement** — start from the Implementation Blueprint blocks, complete every `FILL IN` marker, and never
   change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands, one file at a time
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-438 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note

**Blocker (2026-12-29, orchestrator)**: not implemented. The blueprint calls
`auth._logout_impersonation(request, None)` from `UserSession.logout` but expires the ticket cookie only when a
response is passed, so v2 logout leaves the cookie in place, against spec Module 6. Proposed fix: build the
redirect first, pass it to the helper and return it. Awaiting the owner's decision.

**Resolution (2027-01-01, approved by the owner)**: in `UserSession.logout` build the login redirect first, pass it to
`_logout_impersonation` and return that same response on confirmed success. Redirect construction was checked:
`navigator.views.BaseHandler` has no `redirect()` and only `api_login` is registered, so the method builds an aiohttp
redirect itself, keeping a route named `login` when the application has one and falling back to `api_login`. Normal
logout, failure handling and JWT behaviour are preserved. Test the real v2 route with redirects disabled, the
matching ticket cookie's expiry and that unrelated cookies survive. No new signature or file. The blueprint above is
updated accordingly.

**Second blocker (2027-01-01, reported by the gpt-6.2-sol coder, confirmed by the orchestrator)**: not implemented.
`/api/v2/user/logout` is a protected route, so `AuthHandler._auth_middleware` hands a dedicated JWT to
`_impersonated_request` -> `_impersonation_live` (navigator_auth/auth.py:1145), which answers 401 for an ended or
expired record or an actor who lost eligibility, before `UserSession.logout` runs. This contradicts spec Module 6
"Logout" (no still-privileged actor required; a terminal row only triggers idempotent cleanup) and TASK-440's repeated
v2 logout. TASK-439 will put ticket bearers and cookies behind the same kind of gate. Awaiting the owner's decision.

**Resolution (2027-01-01, owner chose to keep the gate)**: do not change `_auth_middleware`, `_impersonated_request`
or `_impersonation_live`. v2 logout ends a live, still allowed impersonation; a credential the middleware refuses gets
401 there. Repeats, cleanup retries and a no longer privileged actor use v1 logout or DELETE. This overrides the
"Both logout routes" wording of the acceptance criteria for those cases: "on a repeated logout" and terminal-row
cleanup are required of v1 logout and DELETE; a repeated v2 logout with a refused credential answers 401 and changes
nothing.

**Merged, not closed (2027-01-01)**: code merged (attempt 3, gpt-6.2-sol; lint commit c5250af0). The merge-tier run fails
at collection: `tests/unit/test_first_party_only.py` fills each route parameter from `SAMPLE`, which has no
`impersonation_id` for the new DELETE route (`KeyError`). The file is not in this task's table. Proposed fix: add that
one `SAMPLE` entry (a scratch copy with it collects 217 cases). Awaiting the owner's decision.
Live PostgreSQL/Redis checks are pending host verification.


*(Agent fills this in when done)*

**Completed by**:
**Date**:
**Notes**:

**Deviations from spec**: none | describe if any
