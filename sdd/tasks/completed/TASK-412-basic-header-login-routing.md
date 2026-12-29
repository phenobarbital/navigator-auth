# TASK-412: Route Basic-family login headers to BasicAuth only

**Feature**: FEAT-145 — Basic and BasicEncrypted headers for BasicAuth login
**Spec**: `sdd/specs/basicauth-authorization-headers.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-411
**Assigned-to**: unassigned

---
## Context

Spec §3 Module 2, §2 "Dispatch and validation order" steps 1–3 (G3, G4; AC3, AC5–AC7). Without a selector,
`_authenticate_login` tries the backends in order, so a header-only login can end in a redirect or an anonymous
session. This task makes a recognized `Basic` or `BasicEncrypted` attempt terminal: one password backend, one try.

---

## Scope

**Ladder**: R7 · reuses `_backend_auth` (`navigator_auth/auth.py:731`) · est. 20 LOC

- Branch first in `AuthHandler._authenticate_login`, before `extract_troc_v2` and `_presents_password`.
- Refuse with 400: bad framing or method, a repeated or non-`BasicAuth` selector, `X-Token`, `X-API-KEY`, and the
  query keys `auth` and `apikey`, even when empty.
- Answer 401 when `BasicAuth` is not registered or its class overrides `BasicAuth.authenticate`.
- Pass the request once through `_backend_auth`; propagate challenges, throttling and 503 unchanged.
- Tests in `tests/test_login_password_backends.py` (family `test_basic_header_selection`).

**NOT in scope**: decoding or body and query credential checks (TASK-411); audit and finalization code; resource middleware
(FEAT-144); OAuth2 client authentication; new browser challenges.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | Terminal branch at the top of `_authenticate_login` |
| `tests/test_login_password_backends.py` | MODIFY | Routing tests; the `client` fixture exposes its handler |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `063426b` (branch `dev`). Verify anything not listed here before using it.

### Verified Imports
```python
# navigator_auth/auth.py — all already there, add none
from aiohttp import hdrs, web                                 # :25
from .backends.basic import BasicAuth                         # :48
from .backends.troc import extract_troc_v2                    # :51
from .exceptions import InvalidAuth                           # :99-

# tests/test_login_password_backends.py — already there
import json, logging                                          # :7-8
from types import SimpleNamespace                             # :9
from unittest.mock import AsyncMock, MagicMock                # :10
from navigator_auth.auth import AuthHandler                   # :17
from navigator_auth.backends.basic import BasicAuth           # :19
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
class AuthHandler:                                            # :142
    async def _backend_auth(self, request, backend): ...      # :731, maps UserNotFound→401, InvalidAuth/FailedAuth→err.status
    async def _authenticate_login(self, request) -> Any: ...  # :1255
    async def _audit_login_failure(self, request, status_code, kind): ...   # :1297, uses self._auditlog when set
    async def api_login(self, request): ...                   # :1313, sets Cache-Control: no-store on every answer
    def ForbiddenAccess(self, reason, status=403, **kwargs) -> web.HTTPError    # :1916, returned, so `raise` it
    def Unauthorized(self, reason, **kwargs) -> web.HTTPError                   # :1919
# self.backends: dict keyed by class name ("BasicAuth", "AzureAuth", ...)

# navigator_auth/backends/basic.py — created by TASK-411
@staticmethod
def _basic_login_scheme(request: web.Request) -> Optional[str]: ...   # no I/O, recognizes malformed attempts
@staticmethod
def _basic_login_token(request: web.Request) -> str: ...              # InvalidAuth(400) on method or framing

# tests/test_login_password_backends.py
async def client(): ...                                       # :74, AzureAuth double, real BasicAuth (flag off), NoAuth double
USER = "user@example.com"                                     # :27, its password is "good"
# client.external / client.anonymous are the AsyncMocks of the other two backends (:104-105)
```

### Does NOT Exist
- ~~A `BasicEncrypted` backend or an entry for it in `self.backends`~~ — both schemes use `BasicAuth`.
- ~~`client.handler`~~ in the test fixture — this task adds it.
- ~~`AuthHandler.get_basic_backend`~~ — do not add one. `get_auth_backend` echoes the selector and accepts any
  registered name, so it is not used on this path.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/auth.py", "action": "MODIFY"},
    {"path": "tests/test_login_password_backends.py", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler._authenticate_login",
    "sym:navigator_auth/auth.py#AuthHandler._backend_auth",
    "sym:tests/test_login_password_backends.py#client"
  ]
}
```

---

## Implementation Notes

- The order is 400 for transport problems, then 401 for a missing backend, then the backend's own answer.
- Error texts are fixed. Do not echo the selector or any header value.
- FEAT-144 (TASK-403, TASK-408, TASK-409) also edits `navigator_auth/auth.py`, in the resource middleware. Keep this
  change inside `_authenticate_login` so the merge stays trivial.

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change a signature,
> class name or file path fixed here.

### Steps (in order)
1. Insert the branch — *because* `extract_troc_v2` would otherwise claim a request that also carries a TrocToken.
2. Expose the handler in the fixture — *because* the tests replace its backends and its audit log.
3. Write the tests and run the Validation Commands.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cx '        if extract_troc_v2(request) is not None:' navigator_auth/auth.py)
# BEFORE — insert above `        if extract_troc_v2(request) is not None:` (verified: navigator_auth/auth.py:1257)
        if BasicAuth._basic_login_scheme(request) is not None:
            # FEAT-145: terminal. One password backend, one try, no fallback to another credential.
            try:
                BasicAuth._basic_login_token(request)
            except InvalidAuth as err:
                raise self.ForbiddenAccess(reason=err.message, status=err.status) from None
            # FILL IN: conflict = X-Auth-Method values (headers.getall) other than none or exactly ["BasicAuth"], or
            #   "X-Token" / "X-API-KEY" in request.headers, or "auth" / "apikey" in request.query, even if empty
            #   — bounded by §2 step 2 and AC3
            if conflict:
                raise self.ForbiddenAccess(reason="Conflicting login credentials", status=400)
            backend = self.backends.get("BasicAuth")
            if backend is None or type(backend).authenticate is not BasicAuth.authenticate:
                raise self.Unauthorized(reason="Invalid Credentials")
            return await self._backend_auth(request, backend)
```
**Why**: `_backend_auth` already maps every explicit outcome and lets MFA, throttling and 503 through to
`_dispatch_login`. The class check is the one `BasicAuth._owns_handshake` uses, so subclasses such as `PasskeyAuth`
never receive a password. Update the method docstring to name the third path.

### `tests/test_login_password_backends.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '    test_client.anonymous = anonymous.authenticate' — line 105)
# AFTER — insert below `    test_client.anonymous = anonymous.authenticate`
    test_client.handler = handler

# occurrences: 1 (verified: grep -c 'async def test_azure_has_no_password_grant():' — line 152)
# BEFORE — insert above `async def test_azure_has_no_password_grant():`


def _basic(user: str, password: str) -> str:
    """Return the Authorization value of a Basic pair."""
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def _assert_no_fallback(client) -> None:
    """Neither the redirect nor the anonymous backend was tried."""
    client.external.assert_not_awaited()
    client.anonymous.assert_not_awaited()


@pytest.mark.parametrize("selector", [{}, {"X-Auth-Method": "BasicAuth"}])
async def test_basic_header_reaches_basic_only(client, selector):
    """A header login needs no selector and is tried once (AC5)."""
    headers = {"Authorization": _basic(USER, "good"), **selector}
    resp = await client.post(LOGIN, headers=headers, allow_redirects=False)
    assert resp.status == 200
    assert resp.headers["Cache-Control"] == "no-store"
    assert (await resp.json())["token"] == "t"
    client.handler.backends["BasicAuth"].open_session.assert_awaited_once()
    _assert_no_fallback(client)


# FILL IN: test_basic_header_selection_* — see Test Specification; every case ends with _assert_no_fallback(client)
#   — bounded by spec §4 (test_basic_header_selection), AC3, AC5, AC6
```
**Why**: The fixture holds the real `BasicAuth` between a redirect and an anonymous double, so any fallback is
visible. Add `import base64` at the top of the file.

### FILL IN checklist
- [ ] `auth.py::AuthHandler._authenticate_login` — the `conflict` condition; bounded by §2 step 2, AC3
- [ ] `auth.py::AuthHandler._authenticate_login` — docstring
- [ ] `test_login_password_backends.py` — selection, conflict and audit cases; bounded by spec §4, AC3, AC5, AC6

---

## Acceptance Criteria

- [ ] With or without the selector a valid header login reaches `BasicAuth` exactly once (AC5).
- [ ] Malformed, repeated, combined, conflicting and GET attempts are 400 with no lookup, session or fallback (AC3).
- [ ] A missing or overriding `BasicAuth` is 401, never a redirect or an anonymous session.
- [ ] Each refusal produces one audit record without credentials, and `Cache-Control: no-store` (AC6).
- [ ] Requests without these schemes keep their TrocToken, selector, body and redirect routing (AC7).
- [ ] Only the two listed files change.

---

## Validation Commands

- `pytest tests/test_login_password_backends.py -q`
- `pytest tests/test_login_failure_audit.py -q`
- `pytest tests/test_troctoken_jti.py -q`

---

## Test Specification

On the `client` fixture, each asserting the status, `_assert_no_fallback(client)` and no `token` in a refusal:

- Wrong password: 403. Unknown user: 401.
- Malformed: bare `Basic`, bad Base64, two Authorization fields (another scheme first, too), `Bearer x, Basic y`: 400.
- GET with either scheme: 400. `BasicEncrypted v1.a.b.c.d` while the flag is off: 400.
- Selector `AzureAuth`, `TrocToken`, an unknown name, or `BasicAuth` twice: 400, and the name is not in the body.
- `X-Token`, `X-API-KEY`, `?auth=` and `?apikey=`, each also empty: 400.
- `del client.handler.backends["BasicAuth"]`, and a subclass that overrides `authenticate` registered under that
  name: 401, and the override is never awaited.
- `MFARequired` from `BasicAuth._second_factor` or a `TooManyAttempts` from a guard double: the existing 401 payload
  and 429 with `Retry-After`.
- Audit: set `client.handler._auditlog = SimpleNamespace(log_login_failure=AsyncMock())`; one call per refusal, and its
  arguments hold no header value or password.
- `test_login_without_password_still_redirects` (:145) and the rest of the file pass unmodified.

---

## Agent Instructions

1. Work in the FEAT-145 feature worktree
   (`parrot sdd worktree ensure --slug basicauth-authorization-headers --feature-id FEAT-145`), never on `dev`.
2. Read the spec sections named in Context. Check every `Depends-on` task is `done` in
   `sdd/tasks/index/basicauth-authorization-headers.json`.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Set the task to `in-progress` in the index, implement from the blueprint, complete every `FILL IN`,
   and run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-412 basicauth-authorization-headers verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-412
- Feature: basicauth-authorization-headers
- Implementation SHA: ded548afbe0d6400a2ed22d8924075953c25aa57
- Closed at (UTC): 2026-12-28T14:56:33+00:00
- Fix commits: ded548afbe0d6400a2ed22d8924075953c25aa57

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 2 · Duration: 711.3s · Tokens: n/a |
