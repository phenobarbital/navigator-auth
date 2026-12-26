# TASK-315: POST-only login ticket issuance

**Feature**: FEAT-134 — TrocToken v2 — AES-256-GCM and mandatory key replacement
**Spec**: `sdd/specs/troctoken-v2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-312
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 5, issuance half. `gen_token` is a GET (and HEAD) endpoint that mints an RNCryptor token with
`PARTNER_KEY` and returns it inside a login URL. It becomes a POST that returns a short-lived local login ticket.

---

## Scope

**Ladder**: R7 · reuses issuer `navigator_auth/handlers/users/session.py:78` · est. ~35 LOC for all of M5 (about 30 here)

- Register the route for POST only.
- Resolve an active user through the TrocToken backend and issue with its codec.
- Return `{"token", "expires_at"}` with `no-store` on every outcome.
- Test the issuer boundary and one full issue-then-login round.

**NOT in scope**: The codec (TASK-311), CSRF code (the existing middleware already covers POST) and the version bump (TASK-316).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/__init__.py` | MODIFY | POST route |
| `navigator_auth/handlers/users/session.py` | MODIFY | `gen_token` |
| `tests/test_troctoken_jti.py` | MODIFY | Issuer boundary tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `30d8575` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers in files an earlier task edits will have moved: locate the anchor by its text.

### Verified Imports
```python
from ...backends.abstract import user_is_active            # verified: navigator_auth/backends/abstract.py:46
from ...exceptions import AuthException                    # verified: navigator_auth/handlers/users/session.py:11
from navigator_session import AUTH_SESSION_OBJECT          # verified: navigator_auth/handlers/users/session.py:7
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/users/session.py
async def session(self, request)                  # line 33; returns the session or RAISES HTTPForbidden via self.error
async def gen_token(self, request: web.Request)   # line 78
# navigator.views.BaseHandler
def error(...)       # raises the HTTP exception, it does not return it
def critical(...)    # raises 500 with str(exception) in the body: do not use it here
def json_response(self, response=None, reason=None, headers=None, status=200, ...)
def match_parameters(self, request) -> dict
# navigator_auth/auth.py:537 — AuthHandler.get_token_backend(self); the handler is request.app["auth"]
# navigator_auth/backends/abstract.py:280 — async def validate_user(self, login=None, userid=None)
# TASK-311 — TrocTokenCodec.issue_troc_login(self, user_id: int) -> tuple[str, int]
```

### Does NOT Exist
- ~~a `uri` in the response~~ — removed with TrocToken links
- ~~caller-supplied issuer, purpose, key or lifetime~~ — ignore any request body
- ~~a new superuser decorator~~ — keep the existing session check

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/users/session.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_jti.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/users/session.py#UserSession.gen_token",
    "sym:navigator_auth/handlers/__init__.py#setup_handlers"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Denial is 403, not the current 406. Unknown and inactive targets are 403 too, with the same body.
- `self.error` raises, so an `except Exception` around it would swallow the answer. Catch `web.HTTPException` first.
- `secrets`, `User`, `ValidationError` and `NoDataFound` are still used by other methods. `get_domain` has no other caller in this file; leave the method. Remove only imports that become unused (`time`, `Cipher`, `PARTNER_KEY`, `TROCTOKEN_REDIRECT_URI`).
- Never log the ticket or the target’s profile.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Change the route — *why*: GET and HEAD must stop reaching the issuer.
2. Rewrite `gen_token` — *why*: identity, issuer and purpose now come from trusted state only.
3. Add the tests — *why*: TASK-312 removed the legacy issuer test.

### `navigator_auth/handlers/__init__.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'router.add_get("/api/v2/user/gen_token/{userid:.*}", usr.gen_token, allow_head=True)' navigator_auth/handlers/__init__.py)
# REPLACE `router.add_get("/api/v2/user/gen_token/{userid:.*}", usr.gen_token, allow_head=True)` (verified: navigator_auth/handlers/__init__.py:96)
    router.add_post("/api/v2/user/gen_token/{userid:.*}", usr.gen_token)
```
**Why**: `csrf_middleware` checks every cookie-only POST, so no extra CSRF code is needed.

### `navigator_auth/handlers/users/session.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'async def gen_token(self, request: web.Request):' navigator_auth/handlers/users/session.py)
# REPLACE this method `async def gen_token(self, request: web.Request):` (verified: navigator_auth/handlers/users/session.py:78)
    async def gen_token(self, request: web.Request):
        """Superuser-only active subject issuance. Return no-store JSON, 403 on denial or 503 if unavailable."""
        headers = {"Cache-Control": "no-store"}
        try:
            session = await self.session(request)
            userinfo = session.get(AUTH_SESSION_OBJECT) or {}
            if userinfo.get("superuser") is not True:
                raise web.HTTPForbidden(reason="Access Denied")
            auth = request.app.get("auth")
            backend = auth.get_token_backend() if auth is not None else None
            if backend is None or getattr(backend, "codec", None) is None:
                raise web.HTTPServiceUnavailable(reason="TrocToken issuance unavailable")
            userid = self._ticket_subject(self.match_parameters(request).get("userid"))
            # FILL IN: user = await backend.validate_user(userid=userid); UserNotFound, an id mismatch
            #   or not user_is_active(user) -> HTTPForbidden("Access Denied") — bounded by spec §2 row 1
            token, expires_at = backend.codec.issue_troc_login(userid)
        except web.HTTPException as err:
            err.headers["Cache-Control"] = "no-store"
            raise
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"TrocToken issuance failed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="TrocToken issuance unavailable", headers=headers) from None
        self.logger.info("TrocToken login ticket issued")
        return self.json_response(response={"token": token, "expires_at": expires_at}, headers=headers)

    @staticmethod
    def _ticket_subject(value) -> int:
        """Return a canonical positive user id or refuse with 403."""
        if not isinstance(value, str) or not value.isascii() or not value.isdigit() or value[0] == "0":
            raise web.HTTPForbidden(reason="Access Denied")
        return int(value)
```
**Why**: `ConfigError` from a spent or missing budget falls into the last `except` and becomes 503. Test that `session.get` exists on the navigator-session object; otherwise use `session[AUTH_SESSION_OBJECT]` and treat `KeyError` as 403.

### `tests/test_troctoken_jti.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'async def test_middleware_does_not_spend_token(backend):' tests/test_troctoken_jti.py)
# APPEND after the test that follows (TASK-312 removed the legacy issuer test) `async def test_middleware_does_not_spend_token(backend):` (verified: tests/test_troctoken_jti.py:175)
# FILL IN: an issued ticket logs in once by POST, and the second use is InvalidAuth
# FILL IN: response has exactly token and expires_at (int), no-store, and no "uri"
# FILL IN: router built by setup_handlers -> POST only; GET and HEAD are 405
# FILL IN: non-superuser, no session, unknown, inactive, "0", "042", "abc" -> 403 and no ticket issued
# FILL IN: no backend, codec None, spent budget and store outage -> 503 with no-store
# FILL IN: the ticket is absent from caplog — bounded by spec §4 "Issuer boundary" and AC6
```
**Why**: The `backend` fixture from TASK-312 already has a codec, so the round trip uses the real issuer and reader.

### FILL IN checklist
- [ ] `session.py::gen_token` — target resolution; bounded by spec §2 Integration Points
- [ ] `test_troctoken_jti.py` — six issuer cases; bounded by spec §4 "Issuer boundary"

---

## Acceptance Criteria

- [ ] Only POST issues a ticket, and only for a superuser session and an active stored user.
- [ ] No URL, redirect or legacy cipher remains in `gen_token` (spec AC1, AC6).
- [ ] Every response, including failures, carries `Cache-Control: no-store`.

---

## Validation Commands

- `pytest tests/test_troctoken_jti.py -q`

---

## Test Specification

See the test block. If the route test cannot call `setup_handlers` without a full app, resolve the route on an `AuthHandler` app built like the `auth_app` fixture in `tests/test_mfa_auth_login_integration.py:50`.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug troctoken-v2 --feature-id FEAT-134`).
2. Read the spec §2 and this task's module in §3; check that every Depends-on task is `"done"` in `sdd/tasks/index/troctoken-v2.json`.
3. Re-verify the Codebase Contract, then implement from the blueprint and complete every `# FILL IN:`.
4. `source .venv/bin/activate` before any Python command; run the Validation Commands.
5. Commit only the files listed above; close with `parrot sdd task close TASK-315 troctoken-v2 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-315
- Feature: troctoken-v2
- Implementation SHA: 2412e56b5628bd771cfb0b7d518e797b15a85ccc
- Closed at (UTC): 2026-12-26T16:55:47+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 447.7s · Tokens: n/a |
