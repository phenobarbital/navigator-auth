# TASK-409: Navigator OAuth2 user tokens on resource routes

**Feature**: FEAT-144 — Entra resource bearer, Basic-transported API keys and API-key rotation
**Spec**: `sdd/specs/entra-resource-bearer-apikey-rotation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-408
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 6 (AC8, QuerySource row NA-5). The Power BI custom connector signs in against the navigator-auth OAuth2 server and calls a third-party resource route with that access token. This task proves, with real issuance and the real middleware, that the token authenticates as the consenting user, and fixes the two defects the review found: the user is looked up by username from a stringified id, and the exception branch returns before the scope baseline.

---

## Scope

- On marked resource routes, send an explicit Navigator Bearer through the full validation path (signature, issuer, expiry, revocation, generation, active user, public-client and baseline checks) before any host/IP or anonymous shortcut.
- Require the `user` audience marker for user access, accepting the issuer's scalar and `[marker, resource]` list shapes; for a list, the resource must match a trusted target supplied by the consuming application; fail closed when none is configured; never derive it from the request Host; an `app` token never gets a user identity.
- Bind request, bearer context and session user to the signed numeric `user_id`: when the session is missing use `self._idp.user_from_id`, never `get_user(str(uid))`; reject a session whose user differs.
- Publish `AUTH_MECHANISM_BEARER` and `AUTH_BEARER_CONTEXT_KEY` before authorisation; make sure `enforce_baseline` runs for these requests.
- Create `tests/test_resource_route_oauth_token.py` (`test_resource_route_oauth_token`): real `AuthHandler.setup`, public authorization-code client with PKCE S256, a test read scope plus `offline_access`, refresh grant; cases: no browser session, another user's cookie, numeric-username collision, disabled owner, expiry, revocation, missing scope (403 `insufficient_scope`), wrong audience, app-only token, undeclared-scope baseline, successful refresh and reuse of the consumed refresh token.

**NOT in scope**: Entra and key credentials (TASK-403, TASK-408), the deployed scope name and client registration (QuerySource FEAT-188 M12), unrelated machine-to-machine endpoints (their behaviour must not change).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | Bearer branch on resource routes: user binding, audience, baseline |
| `tests/test_resource_route_oauth_token.py` | CREATE | End-to-end issuance and resource-route test |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `ef5383c` (branch `dev`). Use these imports and signatures verbatim. Verify anything
> not listed here before using it.

### Verified Imports
```python
from navigator_auth import AuthHandler                                   # verified: tests/test_apikey_authorization.py:16
from navigator_auth.scopes import requires_scopes, enforce_baseline      # verified: navigator_auth/scopes.py:288, :238 ; navigator_auth/auth.py:54
from navigator_auth.conf import AUTH_MECHANISM_BEARER, AUTH_BEARER_CONTEXT_KEY, AUTH_MECHANISM_KEY   # verified: navigator_auth/conf.py:118, :126, :116
from navigator_auth.decorators import allow_entra_bearer, allow_basic_apikeys   # created by TASK-401
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
    def bearer_challenge(self, request: web.Request = None) -> dict:      # line 1887
    async def _token_is_revoked(self, payload: dict) -> bool:             # line 2085
    async def _oauth_generation_ok(self, request, payload: Optional[dict]) -> bool:   # line 2167
    async def _user_enabled(self, request, payload: Optional[dict] = None, user: Any = None) -> bool:   # line 2176
    async def _auth_middleware(self, request, handler)                    # line 2219
        # exception branch 2228-2254: best-effort decode, returns before enforce_baseline
        # main path 2256-2290: decode, revocation, generation, user-enabled checks
        # session recreation 2291-2330: uid from user_attribute / userid_attribute / email, then
        #   `user = await self._idp.get_user(str(uid))` at line 2311   <-- username lookup on a stringified id
        enforce_baseline(request)                                         # line 2408
# navigator_auth/backends/idp/__init__.py
    async def user_from_id(self, uid: int, *, conn: Any = None) -> Identity:   # line 139 (numeric lookup)
    async def get_user(self, login: str) -> Identity:                     # line 179 (by username)
# navigator_auth/backends/oauth2/backend.py:1390
    def _resource_audience(self, marker: str, resource: Optional[str]):   # returns marker, or [marker, resource]
# navigator_auth/scopes.py
def requires_scopes(*scopes: str, any_of: bool = False, first_party: bool = True, content_type: str = "application/json") -> Callable:   # line 288
def enforce_baseline(request: Any, handler: Any = None) -> None:          # line 238
# navigator_auth/conf.py:952  OAUTH_UNDECLARED_HANDLER_SCOPES ; :999 OAUTH_INTROSPECTION_RESOURCES
# existing OAuth2 test patterns: tests/test_oauth2_scope_enforcement.py, tests/test_oauth2_refresh.py, tests/test_resource_server_bearer.py
```

### Does NOT Exist
- ~~a named setting for the consuming application's trusted resource target~~ — the spec requires one but does not name it; see the first Implementation Note
- ~~deriving the audience target from `request.host`~~ — forbidden
- ~~Navigator scopes conferred by an Entra `scp` or by an API key~~ — they confer none
- ~~a browser session requirement for the resource route~~ — the token alone authenticates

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
      "path": "tests/test_resource_route_oauth_token.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler._auth_middleware",
    "sym:navigator_auth/auth.py#AuthHandler.setup",
    "sym:navigator_auth/scopes.py#requires_scopes",
    "sym:navigator_auth/scopes.py#enforce_baseline"
  ]
}
```

---

## Implementation Notes

- **Decide before coding, and report it**: how the consuming application supplies the trusted resource for a list-valued audience. First look for an existing mechanism — `OAUTH_INTROSPECTION_RESOURCES` (`conf.py:999`), the resource metadata behind `bearer_challenge` (`auth.py:1887`), the RFC 8707 handling in `backends/oauth2/backend.py`. Reuse one if it fits. If none does, stop and report instead of inventing a setting name: QuerySource FEAT-188 has to configure the same name.
- Use `first_party=True` on the combined test route after authentication, as the spec states.
- Read `_auth_middleware` in full (2219-2410) before editing; change only what a marked resource route needs, so unmarked routes and machine-to-machine endpoints behave as before.
- A numeric username that equals another user's id is the collision case: build that fixture explicitly.
- The six OAuth2 and middleware regression suites below must pass unchanged.

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change
> a signature, class name or file path fixed here.

### Steps (in order)
1. Write the test file first against current behaviour — *why*: it shows which of the spec's cases already pass and which need the fix.
2. Fix the user binding (`user_from_id`, mismatch rejection).
3. Add the audience-marker rule and the baseline call for marked routes.
4. Re-run the regression suites.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: re-run `grep -n 'user = await self._idp.get_user(str(uid))' navigator_auth/auth.py` — expected 1 (line 2311)
# FILL IN (disambiguate first: quote lines 2300-2313 around that call): when the payload carries the
# signed numeric `user_id`, resolve with `await self._idp.user_from_id(int(user_id))`; keep the
# username path only for tokens without one. After resolving, reject (401) when an existing session's
# user id differs from the token's — bounded by "numeric username collision" and "mismatched session".

# occurrences: 1 after TASK-403 (verify: grep -c '    async def resource_middleware(' navigator_auth/auth.py)
# FILL IN: in `resource_middleware`, for a non-Microsoft Bearer on a marked route: do not short-circuit
# through `verify_exceptions`; run the main validation path; require the `user` audience marker (scalar
# or list with a trusted resource); publish AUTH_MECHANISM_BEARER and AUTH_BEARER_CONTEXT_KEY; call
# `enforce_baseline(request)` before the handler — bounded by AC8.
```
**Why**: Both edits attach to code this task must read in full first; quoting the surrounding lines is required because the session-recreation block has several similar statements.

### `tests/test_resource_route_oauth_token.py` (CREATE)
```python
"""FEAT-144 M6 — a Navigator OAuth2 user token authenticates a third-party resource route (NA-5)."""
import pytest

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")

# FILL IN: fixtures — application built through AuthHandler.setup, a public client with PKCE S256,
# a registered read scope plus offline_access, the refresh grant allowed, and one resource route:
#     @allow_basic_apikeys
#     @allow_entra_bearer
#     @requires_scopes("<test read scope>", first_party=True)
#     async def resource(request): ...
# Reuse the issuance helpers of tests/test_oauth2_refresh.py and tests/test_oauth2_scope_enforcement.py
# (read them first); do not mock the token issuer.


@pytest.mark.asyncio
async def test_resource_route_oauth_token():
    """Real issuance and middleware: user binding, scope, audience, revocation and refresh cases."""
    # FILL IN: the cases listed in the task Scope, one assertion block each.
```
**Why**: The spec demands real issuance; the existing OAuth2 suites already contain the client and token fixtures to copy.

### FILL IN checklist
- [ ] trusted-resource decision (report it)
- [ ] user binding fix
- [ ] bearer branch in `resource_middleware`
- [ ] test fixtures and cases

---

## Acceptance Criteria

- [ ] A user access token reaches the scoped route as the consenting user with no browser session and with another user's cookie present.
- [ ] A token whose signed `user_id` equals another account's username authenticates as the id owner.
- [ ] Missing scope → 403 `insufficient_scope`; invalid, expired or revoked token, inactive user, app-only token → 401.
- [ ] A list-valued audience is accepted only with the trusted resource configured; unconfigured → refused.
- [ ] The undeclared-scope baseline applies; a public client is refused where the baseline says so.
- [ ] Refresh succeeds once; the consumed refresh token is rejected.
- [ ] Entra `scp` and API keys confer no Navigator scopes on the same route.
- [ ] `tests/test_oauth2_scope_enforcement.py`, `test_oauth2_refresh.py`, `test_oauth2_resource_introspection.py`, `test_auth_middleware_mechanism.py`, `test_auth_middleware_exempt_userdata.py`, `test_scope_abac.py` pass unchanged.
- [ ] `ruff check` passes on every Python file this task touches.

---

## Validation Commands

- `pytest tests/test_resource_route_oauth_token.py -q`
- `pytest tests/test_oauth2_scope_enforcement.py -q`
- `pytest tests/test_oauth2_refresh.py -q`
- `pytest tests/test_oauth2_resource_introspection.py -q`
- `pytest tests/test_auth_middleware_mechanism.py -q`
- `pytest tests/test_auth_middleware_exempt_userdata.py -q`

---

## Test Specification

The test file is the deliverable: see the CREATE block above and the case list in Scope. Do not count a skipped case as evidence.

---

## Agent Instructions

1. Work in the FEAT-144 feature worktree
   (`parrot sdd worktree ensure --slug entra-resource-bearer-apikey-rotation --feature-id FEAT-144`), never on `dev`.
2. Read the spec section named in Context. Check every `Depends-on` task is `done` in
   `sdd/tasks/index/entra-resource-bearer-apikey-rotation.json`.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Implement from the blueprint, complete every `FILL IN`, run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-409 entra-resource-bearer-apikey-rotation verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-409
- Feature: entra-resource-bearer-apikey-rotation
- Implementation SHA: b4031ecaee86855b120fa16d65bd781daefe5e96
- Closed at (UTC): 2026-12-28T17:00:31+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 471s · Tokens: n/a |
