# TASK-462: Auth middleware fails closed without credentials

**Feature**: FEAT-154 — Auth middleware and logout fixes from the ledger
**Spec**: `sdd/specs/navigator-auth-auth-tech-debt.spec.md`
**Status**: pending
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

**Discovered-from**: `issue:8c37f103abc5`

---

## Context

Spec §3 Module 1, Goal 1. `AuthHandler._auth_middleware` calls the handler of a protected route without
any identity when the request has no bearer token and the handler was built with `secure_cookies=False`:
only the `elif self.secure_cookies is True:` branch answers 401. The owner decided on 2027-01-01 that this
must fail closed with 401 and that the cookie is NOT honoured in that mode.

---

## Scope

**Ladder**: R6 · reuses `self.Unauthorized` (`navigator_auth/auth.py` `_auth_middleware`) and the fixture pattern of `tests/test_auth_middleware_mechanism.py:50` · est. 10 LOC

- Add one check in `_auth_middleware`: no bearer payload and `request.get("authenticated") is not True`
  answers 401, whatever `secure_cookies` is.
- Add tests with an `AuthHandler(secure_cookies=False, …)` app.
- Run every Validation Contract file that builds `AuthHandler(secure_cookies=False)`. A test that relied on
  the old pass-through is corrected to send credentials or to exclude its route — never weakened.
- Add a changelog entry.

**NOT in scope**: honouring the session cookie when `secure_cookies` is False; the logout changes
(TASK-463); any edit to `verify_exceptions` or to the excluded-route early return.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | 401 check in `_auth_middleware` |
| `tests/test_auth_middleware_mechanism.py` | MODIFY | second fixture with `secure_cookies=False` and its tests |
| `CHANGELOG.md` | MODIFY | one entry under the top `## Fixes` |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
# already imported in tests/test_auth_middleware_mechanism.py — add nothing new
from navigator_auth import AuthHandler                     # used inside the fixture, line 57
from navigator_auth.identities import AuthUser             # used inside the fixture, line 58
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
class AuthHandler:
    secure_cookies: bool = True                                                       # L160
    async def _auth_middleware(self, request, handler) -> web.StreamResponse: ...     # L2465
    #   L2476: if request.get(RESOURCE_AUTH_DONE) is True: return await handler(request)
    #   L2480: if not resource and await self.verify_exceptions(request): ... return await handler(request)
    #   L2634: elif self.secure_cookies is True:   (cookie fallback; raises 401 or sets authenticated)
    #   then:  if resource and request.get("authenticated") is not True: raise self.Unauthorized(...)
    #          enforce_baseline(request); return await handler(request)
# backend middlewares are appended BEFORE self.auth_middleware: navigator_auth/auth.py:1834-1841

# tests/test_auth_middleware_mechanism.py
async def mechanism_app(): ...            # L50, module-scoped fixture, yields (client, auth)
async def session_id(mechanism_app): ...  # L105
def _bearer(auth, sid: str, **claims) -> str: ...   # L120
async def test_no_credential_is_unauthorized(mechanism_app): ...   # L139 (secure_cookies=True case)
```

### Does NOT Exist
- ~~a `secure_cookies=False` fixture in `tests/test_auth_middleware_mechanism.py`~~ — you add it
- ~~`pytest --timeout`~~ — `pytest-timeout` is not installed
- ~~`AuthHandler.require_credentials`~~ or any similar setting — no setting is added

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/auth.py", "action": "MODIFY"},
    {"path": "tests/test_auth_middleware_mechanism.py", "action": "MODIFY"},
    {"path": "CHANGELOG.md", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler._auth_middleware"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Security path: the check must not run before the `verify_exceptions` early return (excluded routes stay
  open) nor before the `RESOURCE_AUTH_DONE` early return.
- An identity set by an earlier backend middleware (`request["authenticated"] is True`) is kept.
- Run the contract files one by one; a one-process run of the whole suite hangs.
- A failure that is also present on `origin/dev` is not yours: check it with
  `parrot sdd worktree baseline create --base origin/dev` before touching the test.

### References in Codebase
- `tests/test_token_exchange_integration.py:311` — comment describing the `secure_cookies=False` mode
- `tests/test_protected_paths.py:253`, `tests/test_abac_middleware_order.py:29`,
  `tests/test_disabled_user.py:94`, `tests/test_basic_open_session.py:74` — apps built with
  `secure_cookies=False`

---

## Implementation Blueprint

### Steps (in order)
1. Insert the check in `navigator_auth/auth.py` — *why*: it is the whole fix.
2. Add the fixture and tests — *why*: they pin AC1.
3. Run each file of Validation Commands — *why*: AC2; other suites build `secure_cookies=False` apps and
   may have relied on the pass-through.
4. For each new failure, decide: the test sent no credentials to a protected route → fix the test (send a
   bearer, or `auth.add_exclude_list(...)` when the route is meant to be public). Never relax the check —
   *why*: the pass-through was the vulnerability.
5. Add the changelog entry.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '# An OAuth2 access token is a delegated credential: authenticated is' navigator_auth/auth.py)
# BEFORE — insert above `        # An OAuth2 access token is a delegated credential: authenticated is`
        if not payload and request.get("authenticated") is not True:
            # Fail closed: no bearer and no identity from an earlier backend, whatever secure_cookies is.
            raise self.Unauthorized(reason="There is no Session or Authentication is missing")
```
**Why**: placed after the `try` block, it covers `secure_cookies=False` and leaves the cookie branch
untouched (that branch already raises or sets `authenticated`). `payload` is bound by the `try` at the top
of the protected part. FILL IN: confirm `payload` is always bound here (it is assigned by
`_, payload = self._idp.decode_token(code=token)` before any branch) — bounded by AC1.

### `tests/test_auth_middleware_mechanism.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^async def test_no_credential_is_unauthorized' tests/test_auth_middleware_mechanism.py)
# Append at the end of the file.
@pytest_asyncio.fixture(scope="module")
async def open_cookie_app():
    """The same app as ``mechanism_app`` built with ``secure_cookies=False``."""
    # FILL IN: build it like mechanism_app (L50-102) with secure_cookies=False, the same two routes and
    # the same exclude list; yield (client, auth) and close the client — bounded by AC1


async def test_no_credential_is_unauthorized_without_secure_cookies(open_cookie_app):
    """A protected route without credentials answers 401 when secure_cookies is False."""
    # FILL IN: GET /_test/whoami without headers -> 401 — AC1


async def test_bearer_is_served_without_secure_cookies(open_cookie_app):
    """A valid bearer is still served when secure_cookies is False."""
    # FILL IN: create a session through POST /_test/session, mint a bearer with _bearer(auth, sid),
    # GET /_test/whoami -> 200 and authenticated True — AC1


async def test_excluded_route_stays_open_without_secure_cookies(open_cookie_app):
    """An excluded route needs no credentials."""
    # FILL IN: POST /_test/session without credentials -> 200 — AC1
```
**Why**: a separate fixture keeps the module-scoped `mechanism_app` unchanged. If the two fixtures share
most of their body, extract a private builder taking `secure_cookies`.

### `CHANGELOG.md` (MODIFY)
```markdown
<!-- occurrences: 1 for the first `## Fixes` under `# 1.2.1` (verified: CHANGELOG.md:3) — add as the first bullet -->
- **A request without credentials is now refused on protected routes when `secure_cookies` is False
  (FEAT-154).** Until now `AuthHandler(secure_cookies=False)` let such a request reach the handler. It now
  answers `401`, as it already did with `secure_cookies=True`. Excluded routes are unchanged.
```
**Why**: behaviour change for deployments running without secure cookies.

### FILL IN checklist
- [ ] `auth.py` — `payload` bound at the insertion point; AC1
- [ ] `open_cookie_app` fixture; AC1
- [ ] three tests; AC1
- [ ] each new failure in the contract files triaged per step 4; AC2

---

## Acceptance Criteria

- [ ] With `secure_cookies=False`: protected route without credentials → 401; with a valid bearer → 200;
  excluded route unchanged (AC1)
- [ ] Every file under Validation Commands passes, or fails only with a failure present on `origin/dev`,
  named in the Completion Note (AC2)
- [ ] `CHANGELOG.md` has the entry

---

## Validation Commands

- `pytest tests/test_auth_middleware_mechanism.py -q`
- `pytest tests/test_protected_paths.py -q`
- `pytest tests/test_abac_middleware_order.py -q`
- `pytest tests/test_disabled_user.py -q`
- `pytest tests/test_basic_open_session.py -q`
- `pytest tests/test_token_exchange_integration.py -q`

---

## Test Specification

See the blueprint block for `tests/test_auth_middleware_mechanism.py`.

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug navigator-auth-auth-tech-debt --feature-id FEAT-154`).
2. Read the spec for context; verify the Codebase Contract before writing code.
3. Set the task `in-progress` in `sdd/tasks/index/navigator-auth-auth-tech-debt.json`.
4. Implement from the blueprint, run the Validation Commands, commit only the listed files.
5. Close with `parrot sdd task close TASK-462 navigator-auth-auth-tech-debt verified` and fill in the
   Completion Note.

---

## Completion Note

*(Agent fills this in when done)*

**Completed by**:
**Date**:
**Notes**:

**Deviations from spec**: none
