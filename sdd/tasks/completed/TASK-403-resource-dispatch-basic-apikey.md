# TASK-403: Resource credential dispatch and Basic-transported API key

**Feature**: FEAT-144 — Entra resource bearer, Basic-transported API keys and API-key rotation
**Spec**: `sdd/specs/entra-resource-bearer-apikey-rotation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-401
**Assigned-to**: unassigned

---

## Context

Spec §2 "Dispatch once" and §3 Module 3 (AC1, AC2, AC9). Power BI can only send an API key as the Basic password. Parsing Basic inside `get_payload` is not enough: `APIKeyAuth.auth_middleware` only handles header/query keys and the JWT middleware tries to decode the header first. This task installs one resource middleware ahead of the backend middlewares that selects the credential by the route's markers, and makes a successful key survive the rest of the chain.

---

## Scope

- Add `AuthHandler.resource_middleware` and register it in `setup` before the backend middlewares. It acts only on routes whose resolved handler carries `__allow_basic_apikeys__` (the Entra branch is added by TASK-408) and leaves OPTIONS, excluded and unmarked routes untouched.
- Implement the §2 table for keys: duplicate `Authorization`/`X-API-KEY` headers, an empty explicit key or a repeated `apikey` query parameter → 401 before dispatch; `X-API-KEY` then `?apikey=` take precedence and need `__allow_apikeys__`; Basic on a Basic-key route uses the password only.
- Add `APIKeyAuth._basic_password` (case-insensitive scheme, strict base64, split on the first colon, username discarded) and one shared extraction that returns `(transport, key)` with transport `header`, `query` or `basic`.
- Carry the transport to `_apikey_request` and `_record_usage` (audit field `transport`); decode and load the row once; never store the password or username in request state.
- On a marked route malformed Basic or a non-key password → `401 apikey_invalid`; a selected credential that fails never falls back to a cookie, another credential or a host grant.
- Set a private completion marker after successful resource authentication; `APIKeyAuth.auth_middleware` and `AuthHandler._auth_middleware` pass a completed request through before resetting `request.user`, re-parsing or decoding the Authorization header; `Guardian.get_user` returns the verified request identity before any session read.
- Tests in `tests/test_apikey_basic_transport.py`: `test_basic_key_on_opted_route`, `test_basic_key_needs_its_own_marker`, `test_basic_non_key_untouched`; update the one assertion in `tests/test_apikey_authorization.py` that expects a session read for a key.

**NOT in scope**: Entra tokens (TASK-408), Navigator bearer changes (TASK-409), rotation (TASK-405).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | resource_middleware, registration, completed-request pass-through |
| `navigator_auth/backends/api.py` | MODIFY | Basic parsing, shared extraction, transport provenance |
| `navigator_auth/abac/guardian.py` | MODIFY | Verified request identity before the session |
| `tests/test_apikey_basic_transport.py` | CREATE | Basic transport tests through the real middleware chain |
| `tests/test_apikey_authorization.py` | MODIFY | Guardian no longer reads a session for a key request |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `ef5383c` (branch `dev`). Use these imports and signatures verbatim. Verify anything
> not listed here before using it.

### Verified Imports
```python
import base64, binascii                                        # stdlib
from aiohttp import hdrs, web                                  # verified: navigator_auth/auth.py (hdrs.AUTHORIZATION at :2232)
from navigator_auth.conf import AUTH_MECHANISM_APIKEY, AUTH_MECHANISM_KEY, AUTH_API_KEY_IDENTITY_KEY, AUTH_SESSION_OBJECT   # verified: tests/test_apikey_authorization.py:23-28
from navigator_auth.backends.api import APIKeyAuth, _APIKEY_ROW   # verified: tests/test_apikey_authorization.py:22
from navigator_auth.decorators import allow_apikeys            # verified: tests/test_apikey_authorization.py:30
from navigator_auth.decorators import allow_basic_apikeys      # created by TASK-401
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
def setup(self, app: web.Application) -> web.Application:      # line 1652
        mdl = self.app.middlewares                             # line 1777
        for name, backend in self.backends.items(): ... mdl.append(backend.auth_middleware)   # 1779-1784
        mdl.append(self.auth_middleware)                       # line 1789 ; then csrf, security, version, abac (1792-1803)
async def auth_middleware(self, request, handler)              # line 2197 (adds bearer_challenge to a 401 when the header is absent)
async def _auth_middleware(self, request, handler)             # line 2219
        if await self.verify_exceptions(request):              # line 2228 — then a best-effort JWT decode unless mechanism == apikey (2232)
# self.backends: dict name -> backend instance (the APIKeyAuth instance is one of its values)

# navigator_auth/backends/api.py
class APIKeyAuth(BaseAuthBackend):                             # line 57
    async def get_payload(self, request):                      # line 88 -> [mech, token] ("api" | "bearer" | None)
    def _decode_key(self, token: str) -> Optional[dict]:       # line 182
    async def authorize(self, request: web.Request) -> Optional[dict]:   # line 205 (calls get_payload at 219)
    async def auth_middleware(self, request, handler)          # line 309 ; `request.user = None` at 314 ; key branch 319-325
    async def _apikey_request(self, request, handler, token: str) -> web.StreamResponse:   # line 353 ; marker check at 362
    async def _record_usage(self, request, outcome: str, userdata: Optional[dict], status: int) -> None:   # line 410
    def _refusal(self, status, code, message)                  # used at 364 — read its definition before reuse

# navigator_auth/abac/guardian.py
    async def get_user(self, request: web.Request) -> tuple:   # line 39 ; session read at 41 ; API-key fallback at 45-47
# navigator_auth/backends/abstract.py:465   async def verify_exceptions(self, request: web.Request) -> bool
```

### Does NOT Exist
- ~~Basic parsing in `APIKeyAuth`~~ — `get_payload` reads `X-API-KEY`, `?apikey=` and Bearer only
- ~~a resource middleware~~ — added here
- ~~a session for an API key~~ — a key authorises one request; never call `remember` or create a session
- ~~trusting `request["authenticated"]` alone~~ — the pass-through checks the private marker set by this middleware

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
      "path": "navigator_auth/backends/api.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/guardian.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_apikey_basic_transport.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_apikey_authorization.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.setup",
    "sym:navigator_auth/auth.py#AuthHandler._auth_middleware",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.get_payload",
    "sym:navigator_auth/backends/api.py#APIKeyAuth._apikey_request",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.auth_middleware",
    "sym:navigator_auth/abac/guardian.py#Guardian.get_user"
  ]
}
```

---

## Implementation Notes

- Resolve the handler with `request.match_info.handler`; for a class-based view also look at the method that will serve the request (`getattr(handler, request.method.lower(), None)`) — a marker may sit on either.
- If the `APIKeyAuth` backend is not configured, a key on a marked route is refused (fail closed), never passed on.
- Unmarked routes keep today's behaviour byte for byte, including Basic login through `BasicAuth`.
- The middleware must call the next handler exactly once.
- Audit once per selected key, including refusals and handler exceptions; never log the Authorization header.
- `tests/test_apikey_authorization.py` and `tests/test_apikey_authenticate_bearer.py` are the regression suites: other than the one listed assertion they pass unchanged.

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change
> a signature, class name or file path fixed here.

### Steps (in order)
1. Add `_basic_password` and the shared extraction in `api.py` — *why*: dispatch, `get_payload` and `authorize` must agree on the key.
2. Thread `transport` through `_apikey_request` and `_record_usage` with a default of `"header"` so existing callers are unchanged.
3. Add the completion marker and the two pass-throughs.
4. Add `resource_middleware` and register it.
5. Change `Guardian.get_user`.
6. Write the tests against a real `AuthHandler.setup` application.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '    async def get_payload(self, request):' navigator_auth/backends/api.py — line 88)
# BEFORE — insert above `    async def get_payload(self, request):`
    @staticmethod
    def _basic_password(header: str) -> str | None:
        """Extract a Basic password, returning None for malformed input."""
        # FILL IN: scheme compared case-insensitively, base64.b64decode(..., validate=True), UTF-8,
        # split on the first ":" and return the part after it; None on any error or missing colon.
        raise NotImplementedError

    def resource_key(self, request: web.Request, *, basic: bool) -> tuple[str | None, str | None]:
        """Return (transport, key) for a resource route: "header", "query" or "basic"; (None, None) when absent.

        Raises:
            web.HTTPUnauthorized: Duplicate headers, an empty explicit key or a repeated query key.
        """
        # FILL IN: precedence header > query > basic (basic only when `basic` is True) — bounded by the
        # §2 dispatch table; refusals use self._refusal(401, "apikey_invalid", ...).
        raise NotImplementedError

# occurrences: 1 (verified: grep -c '            if not getattr(request.match_info.handler, "__allow_apikeys__", False):' navigator_auth/backends/api.py — line 362)
# FILL IN: give `_apikey_request` a keyword parameter `transport: str = "header"`; replace the marker
# test at line 362 so that transport "basic" requires `__allow_basic_apikeys__` and the others
# `__allow_apikeys__`; pass `transport` on to `_record_usage` (new keyword, default "header") and add it
# to the audit `fields` dict; make `authorize` reuse a key already extracted for this request.

# occurrences: 1 (verified: grep -c '        request.user = None' navigator_auth/backends/api.py — line 314)
# BEFORE — insert above `        request.user = None` (inside `auth_middleware`)
        if request.get(RESOURCE_AUTH_DONE) is True:
            return await handler(request)
```
**Why**: `RESOURCE_AUTH_DONE` is a module-level private key (define it next to `_APIKEY_ROW`, e.g. `"_navauth_resource_auth_done"`) set only by `resource_middleware` after success, so a forged `authenticated` flag cannot take the shortcut.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '        mdl = self.app.middlewares' navigator_auth/auth.py — line 1777)
# AFTER — insert below `        mdl = self.app.middlewares`
        # FEAT-144: resource credentials are selected once, before any backend middleware.
        mdl.append(self.resource_middleware)

# occurrences: 1 (verified: grep -c '    async def _auth_middleware(' navigator_auth/auth.py — line 2219)
# BEFORE — insert above the decorator of `auth_middleware` (`    @web.middleware` at line 2196; quote lines
# 2196-2197 `    @web.middleware` / `    async def auth_middleware(` to make the anchor unique)
    @web.middleware
    async def resource_middleware(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        """Select the credential of a marked resource route once; a selected credential succeeds or ends the request."""
        if request.method == hdrs.METH_OPTIONS:
            return await handler(request)
        # FILL IN: resolve the serving handler and its markers; no new marker -> return await handler(request).
        # Otherwise apply the §2 table for keys through the configured APIKeyAuth instance
        # (`_apikey_request(request, handler, key, transport=...)`), setting RESOURCE_AUTH_DONE before
        # the downstream call on success — bounded by AC1, AC2.
        raise NotImplementedError

# occurrences: 1 (verified: grep -c '        if await self.verify_exceptions(request):' navigator_auth/auth.py — line 2228)
# BEFORE — insert above `        if await self.verify_exceptions(request):` (inside `_auth_middleware`)
        if request.get(RESOURCE_AUTH_DONE) is True:
            return await handler(request)
```
**Why**: Appending first puts the middleware ahead of every backend middleware, so the selection does not depend on backend registration order. `install_protected_paths` still wraps everything. Import `RESOURCE_AUTH_DONE` from `.backends.api`.

### `navigator_auth/abac/guardian.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '    async def get_user(self, request: web.Request) -> tuple:' navigator_auth/abac/guardian.py — line 39)
# AFTER — insert as the first statements of `get_user`, above its `try:` (line 40)
        if request.get(RESOURCE_AUTH_DONE) is True and request.get(AUTH_MECHANISM_KEY) == AUTH_MECHANISM_APIKEY:
            # FEAT-144: a resource credential never reads a session, even when a cookie is present.
            return (request["userdata"], request.user)
```
**Why**: With a conflicting cookie the session belongs to another user; policy must see the key owner. The existing fallback at line 45 stays for key requests that did not pass through the resource middleware.

### FILL IN checklist
- [ ] `_basic_password` and `resource_key`
- [ ] transport threading through `_apikey_request` / `_record_usage` / `authorize`
- [ ] `resource_middleware` body
- [ ] `tests/test_apikey_basic_transport.py`
- [ ] `tests/test_apikey_authorization.py` line 882: decide whether `get_session.assert_awaited_once_with(served, new=False)` still holds for that test's request (it does when the request did not pass `resource_middleware`); change it only if the test fails, and say so in the Completion Note

---

## Acceptance Criteria

- [ ] A key as the Basic password on a route marked `allow_basic_apikeys` yields exactly the header-key request state (`AUTH_MECHANISM_APIKEY`, `userdata`, `AUTH_API_KEY_IDENTITY_KEY`, authenticated user), with an empty or arbitrary username, one decode, one audit record with `transport=basic` and no session.
- [ ] Basic on a route marked only `allow_apikeys` is not treated as a key; a header key on a route marked only `allow_basic_apikeys` gets `403 apikey_not_allowed`.
- [ ] Malformed Basic or a non-key password on a marked route → `401 apikey_invalid` and the handler is not called, even with a valid cookie or an allowed host.
- [ ] Duplicate `Authorization` or `X-API-KEY` headers, empty key and repeated `apikey` → 401 before dispatch.
- [ ] Basic login on unmarked routes works as before.
- [ ] ABAC evaluates the key owner when a cookie of another user is present.
- [ ] No log or audit record contains the key, the Authorization header or the Basic username.
- [ ] `tests/test_apikey_authorization.py`, `tests/test_apikey_authenticate_bearer.py`, `tests/test_basic_auth.py`, `tests/test_auth_middleware_mechanism.py` pass.
- [ ] `ruff check` passes on every Python file this task touches.

---

## Validation Commands

- `pytest tests/test_apikey_basic_transport.py -q`
- `pytest tests/test_apikey_authorization.py -q`
- `pytest tests/test_apikey_authenticate_bearer.py -q`
- `pytest tests/test_basic_auth.py -q`
- `pytest tests/test_auth_middleware_mechanism.py -q`
- `pytest tests/test_auth_middleware_exempt_userdata.py -q`

---

## Test Specification

```python
# tests/test_apikey_basic_transport.py
# Build the application like tests/test_apikey_authorization.py does (read its fixtures at lines 37-140
# first: SECRET, DEVICE, the fake "authdb" and the AuthHandler setup) and reuse the same shapes.
import base64
import pytest
from navigator_auth.backends.api import APIKeyAuth
from navigator_auth.decorators import allow_apikeys, allow_basic_apikeys

def _basic(password: str, username: str = "") -> dict:
    return {"Authorization": "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()}

def test_basic_password_parsing():
    assert APIKeyAuth._basic_password(_basic("k:with:colons", "u")["Authorization"]) == "k:with:colons"
    assert APIKeyAuth._basic_password("Basic !!!") is None
    assert APIKeyAuth._basic_password("basic " + base64.b64encode(b":k").decode()) == "k"

# FILL IN: test_basic_key_on_opted_route, test_basic_key_needs_its_own_marker (all marker combinations,
# precedence, duplicates, revoked/expired/mismatch), test_basic_non_key_untouched
```

---

## Agent Instructions

1. Work in the FEAT-144 feature worktree
   (`parrot sdd worktree ensure --slug entra-resource-bearer-apikey-rotation --feature-id FEAT-144`), never on `dev`.
2. Read the spec section named in Context. Check every `Depends-on` task is `done` in
   `sdd/tasks/index/entra-resource-bearer-apikey-rotation.json`.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Implement from the blueprint, complete every `FILL IN`, run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-403 entra-resource-bearer-apikey-rotation verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-403
- Feature: entra-resource-bearer-apikey-rotation
- Implementation SHA: cdac6e18b5cd821dde8e97fb9cf8c5cb640b6a9f
- Closed at (UTC): 2026-12-28T16:29:11+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 428s · Tokens: n/a |
