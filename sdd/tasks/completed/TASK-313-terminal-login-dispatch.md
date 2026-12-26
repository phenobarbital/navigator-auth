# TASK-313: Terminal TrocToken dispatch in `api_login`

**Feature**: FEAT-134 — TrocToken v2 — AES-256-GCM and mandatory key replacement
**Spec**: `sdd/specs/troctoken-v2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-312
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 3, `auth.py` half. Today a TrocToken can reach `api_login` through `?auth=` or by iterating over
all backends, where a rejection silently moves on to the next one. This task makes a Troc attempt one explicit
path that ends at its first answer.

---

## Scope

**Ladder**: R7 · reuses login `navigator_auth/backends/troc.py:183` · est. ~80 LOC for all of M3 (about 30 here)

- Select the TrocToken path before any other backend selection, and never iterate into it.
- Answer `?auth=` on login with 403, with or without the backend enabled.
- Map rejections to one 401; keep MFA signals, throttling and 503.
- Send `Cache-Control: no-store` on every login response, including failures.

**NOT in scope**: The backend (TASK-312), routes, `finalize_login` and other backends’ behaviour. The GET login route stays, because other backends use it.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | `api_login` and `_login_token` |
| `tests/test_mfa_auth_login_integration.py` | MODIFY | Terminal routing and MFA through the header path |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `30d8575` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers in files an earlier task edits will have moved: locate the anchor by its text.

### Verified Imports
```python
from .backends.troc import extract_troc_v2   # created by TASK-312; same package as navigator_auth/backends/__init__.py:9
from .exceptions import AuthException, IdentityStoreUnavailable, MfaSignal, TooManyAttempts  # verified: navigator_auth/exceptions.py:6,58,163,96
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
def get_auth_backend(self, request: web.Request)                          # line 529, reads X-Auth-Method
def get_token_backend(self)                                               # line 537, None when not enabled
async def _login_token(self, request: web.Request)                        # line 553
async def _backend_auth(self, request: web.Request, backend)              # line 572
async def api_login(self, request: web.Request) -> web.Response           # line 1075
async def finalize_login(self, request, userdata) -> web.Response         # line 1130
```

### Does NOT Exist
- ~~`extract_troc_v2` in `auth.py`~~ — import it, do not write a second parser
- ~~a `TrocToken` redirect response~~ — TASK-312 removes it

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
      "path": "tests/test_mfa_auth_login_integration.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.api_login",
    "sym:navigator_auth/auth.py#AuthHandler._login_token",
    "sym:navigator_auth/auth.py#AuthHandler.get_token_backend"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- `web.HTTPException` is itself a response with mutable headers, so `no-store` can be set on it before re-raising.
- `auth_error(exception=...)` writes `str(exception)` into the `X-ERROR` header. Never pass `exception=` on the Troc path.
- A valid Troc header with the backend disabled answers 403, like `?auth=`.
- Check whether `IdentityStoreUnavailable` and `extract_troc_v2` are already imported before adding them.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Move the current `api_login` body to a private `_dispatch_login` — *why*: a single wrapper can then add `no-store` to every outcome.
2. Add the Troc branch first in `_dispatch_login` — *why*: a later position would let another selector win.
3. Skip `TrocToken` in the loop — *why*: iteration would turn a rejection into a try of the next backend.
4. Rewrite `_login_token` — *why*: its current message includes the exception text.

### `navigator_auth/auth.py` (MODIFY) — `_login_token`
```python
# occurrences: 1 (verified: grep -Fc 'async def _login_token(self, request: web.Request):' navigator_auth/auth.py)
# REPLACE this method `async def _login_token(self, request: web.Request):` (verified: navigator_auth/auth.py:553)
    async def _login_token(self, request: web.Request):
        """Map rejection to 401 and preserve MFA, throttling and 503 without leaking causes."""
        backend = self.get_token_backend()
        if backend is None:
            return None
        try:
            userdata = await backend.authenticate(request)
        except (MfaSignal, TooManyAttempts, web.HTTPException):
            # Terminal outcomes: api_login alone turns the first two into responses.
            raise
        except IdentityStoreUnavailable:
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None
        except AuthException:
            raise self.Unauthorized(reason="Invalid credentials") from None
        except Exception as err:
            self.logger.error(f"TrocToken login failed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None
        if not userdata:
            raise self.ForbiddenAccess(reason="User was not authenticated")
        return userdata
```
**Why**: `MfaSignal` and `TooManyAttempts` are `AuthException` subclasses, so they must be caught first.

### `navigator_auth/auth.py` (MODIFY) — `api_login`
```python
# occurrences: 1 (verified: grep -Fc 'async def api_login(self, request: web.Request) -> web.Response:' navigator_auth/auth.py)
# REPLACE the signature, docstring and first lines through the "elif" branch `async def api_login(self, request: web.Request) -> web.Response:` (verified: navigator_auth/auth.py:1075)
    async def api_login(self, request: web.Request) -> web.Response:
        """Route explicit Troc attempts terminally. No query credentials or implicit Troc iteration."""
        try:
            response = await self._dispatch_login(request)
        except web.HTTPException as err:
            err.headers["Cache-Control"] = "no-store"
            raise
        response.headers["Cache-Control"] = "no-store"
        return response

    async def _dispatch_login(self, request: web.Request) -> web.Response:
        """Authenticate with exactly one selected path, or try every backend except TrocToken."""
        userdata = None
        if "auth" in request.query:
            # Retired transport: refused even when no TrocToken backend is enabled.
            raise self.ForbiddenAccess(reason="Access Denied")
        troc_attempt = extract_troc_v2(request) is not None
        try:
            if troc_attempt:
                userdata = await self._login_token(request)
            elif backend := self.get_auth_backend(request):
                userdata = await self._backend_auth(request, backend)
            else:
                # second: if no backend declared, will iterate over all backends
                for name, backend in self.backends.items():
                    if name == "TrocToken":
                        continue
                    # (unchanged loop body and the rest of the original method follow)
```
**Why**: Everything from the loop’s inner `try` to `return await self.finalize_login(...)` stays as it is, only one level under `_dispatch_login`. The comment about the TROC redirect no longer applies; keep the `StreamResponse` check for other backends. Keep the `elif "auth" in qs` branch out.

### `tests/test_mfa_auth_login_integration.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'async def test_explicit_backend_mfa_response(auth_app):' tests/test_mfa_auth_login_integration.py)
# IN this test, REPLACE the ?auth= request `async def test_explicit_backend_mfa_response(auth_app):` (verified: tests/test_mfa_auth_login_integration.py:123)
    auth.backends["TrocToken"] = SignalBackend(CHALLENGE)
    resp = await auth.api_login(_req(app, headers={"Authorization": "TrocToken opaque"}))
    _assert_envelope(resp)
    auth._session.storage.load_session.assert_not_awaited()


# FILL IN: terminal routing — SignalBackend(InvalidAuth(...)) under "TrocToken" plus an AcceptBackend:
#   401, accept.calls == 0, no-store, and the exception text absent from body and headers
# FILL IN: no Authorization header -> the TrocToken backend is never called by the loop
# FILL IN: ?auth=1 -> 403 with and without the backend; X-Auth-Method conflict -> 403
# FILL IN: HTTPServiceUnavailable and TooManyAttempts stay 503 and 429
# FILL IN: a successful login through another backend is unchanged except for no-store
#   — bounded by spec §4 "Terminal routing", AC1 and AC6
```
**Why**: The MFA guarantee must hold on the new transport. `test_helpers_reraise_mfa_signal` calls `_login_token` directly and keeps passing.

### FILL IN checklist
- [ ] `test_mfa_auth_login_integration.py` — five terminal-routing groups; bounded by AC1 and AC6

---

## Acceptance Criteria

- [ ] A rejected TrocToken never reaches another backend (spec AC1).
- [ ] `?auth=` answers 403 in every configuration.
- [ ] Every login response carries `Cache-Control: no-store` (spec §2 Failures).
- [ ] MFA, throttling and other backends behave as before (spec AC6).

---

## Validation Commands

- `pytest tests/test_mfa_auth_login_integration.py -q`
- `pytest tests/test_login_attempts.py -q`
- `pytest tests/test_jti_revocation_failures.py -q`

---

## Test Specification

See the test block. `tests/test_login_attempts.py::test_auth_query_without_troctoken_is_not_a_500` already expects 403 and must keep passing.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug troctoken-v2 --feature-id FEAT-134`).
2. Read the spec §2 and this task's module in §3; check that every Depends-on task is `"done"` in `sdd/tasks/index/troctoken-v2.json`.
3. Re-verify the Codebase Contract, then implement from the blueprint and complete every `# FILL IN:`.
4. `source .venv/bin/activate` before any Python command; run the Validation Commands.
5. Commit only the files listed above; close with `parrot sdd task close TASK-313 troctoken-v2 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-313
- Feature: troctoken-v2
- Implementation SHA: 1cdcf3072c46332da49d600979a61ae822613184
- Closed at (UTC): 2026-12-26T16:47:36+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 284.6s · Tokens: n/a |
