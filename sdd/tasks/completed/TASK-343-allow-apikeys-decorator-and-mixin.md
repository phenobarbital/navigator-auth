# TASK-343: Opt-in marker: allow_apikeys and AllowAPIKeysMixin

**Feature**: FEAT-138 — Disallow authentication using API keys
**Spec**: `sdd/specs/disallow-auth-using-apikeys.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Implements spec §3 Module 3. API keys are denied by default; a resource opts in with this marker, which the backend middleware (TASK-346) reads from `request.match_info.handler`.

---

## Scope

**Ladder**: R7 · reuses the bare-or-called form of `allow_anonymous` (`navigator_auth/decorators.py:65`) · est. 45 LOC

- Add `allow_apikeys` and `AllowAPIKeysMixin`.
- Make `apikey_required` set the marker and use `backend.authorize()` instead of `backend.authenticate()`.
- Write `tests/unit/test_allow_apikeys.py`.

**NOT in scope**: enforcing the marker or implementing `APIKeyAuth.authorize` (TASK-346).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/decorators.py` | MODIFY | marker, mixin, apikey_required |
| `tests/unit/test_allow_apikeys.py` | CREATE | unit tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against efdf383. Re-check an anchor with `grep -c` before using it.

### Verified Imports
```python
from .exceptions import AuthException, MfaSignal  # verified: navigator_auth/decorators.py:9
from .conf import AUTH_SESSION_OBJECT, AUTH_MECHANISM_KEY  # verified: navigator_auth/decorators.py:10 (add AUTH_MECHANISM_APIKEY, conf.py:118)
from .libs.json import json_encoder  # verified: navigator_auth/models.py:15
```

### Existing Signatures to Use
```python
# navigator_auth/decorators.py
F = TypeVar("F", bound=Callable[..., Any])  # line 33
def get_auth(app) -> Awaitable:  # line 36 (synchronous; HTTPBadRequest when auth is not set up)
def allow_anonymous(handler: F = None) -> F:  # line 65
def apikey_required(content_type: str = "application/json") -> Callable:  # line 667
#   _wrap_function line 670, _wrap_method line 715, _wrapper line 759
# TASK-346 creates: async def APIKeyAuth.authorize(self, request) -> Optional[dict]
#   None = no key; raises AuthException subclasses with .status, .code, .message
```

### Does NOT Exist
- ~~`allow_apikeys`, `AllowAPIKeysMixin`~~ — created here
- ~~`APIKeyAuth.authorize`~~ — created by TASK-346; stub it in tests
- ~~`request.allow_apikeys`~~ — the marker is on the handler, not on the request

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/decorators.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/test_allow_apikeys.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/decorators.py#apikey_required"
  ]
}
```

---

## Implementation Notes

- Async only; `self.logger`; Google-style docstrings; type hints.
- Run each test file on its own with a timeout: the suite hangs in one process. `--timeout` is not available (no pytest-timeout).
- Tests that mint JWTs patch `idp.SECRET_KEY`: the local `env/.env` has a 6-byte secret.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths are fixed.

### Steps (in order)
1. Add the marker, the mixin and the `AUTH_MECHANISM_APIKEY` import.
2. Rewrite the two inner wrappers of `apikey_required` around one helper — *why*: they duplicate the same checks, and both must stop calling `authenticate`, which now refuses keys.
3. Write the tests.

### `navigator_auth/decorators.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'def apikey_required(content_type' navigator_auth/decorators.py)
# BEFORE — insert above `def apikey_required(content_type: str = "application/json") -> Callable:` (decorators.py:667)
def allow_apikeys(handler: F = None) -> F:
    """Mark a function handler or a class-based view as reachable with an API key.

    Sets ``__allow_apikeys__ = True`` on the handler and returns the handler itself, without a
    wrapper. Usable bare or called, like :func:`allow_anonymous`. A decorator applied on top of it
    must use ``functools.wraps``; one that drops the attribute leaves the route closed to API keys.

    Args:
        handler: The function or view class. When omitted, the decorator itself is returned.

    Returns:
        The same handler, marked, or the decorator when used as a factory.
    """

    def _mark(target: F) -> F:
        target.__allow_apikeys__ = True
        return target

    return _mark if handler is None else _mark(handler)


class AllowAPIKeysMixin:
    """Class-based views inheriting this accept API keys."""

    __allow_apikeys__: bool = True


async def _authorize_apikey(request: web.Request, content_type: str) -> None:
    """Require an API key on ``request``; store its userdata when this call authorizes it.

    Raises:
        web.HTTPUnauthorized: no key, or an invalid or expired one.
        web.HTTPForbidden: the key owner is disabled.
        web.HTTPBadRequest: the API key backend is not enabled.
    """
    if request.get(AUTH_MECHANISM_KEY) == AUTH_MECHANISM_APIKEY:
        return  # the backend middleware already authorized this key
    headers = {hdrs.CONTENT_TYPE: content_type, hdrs.CONNECTION: "keep-alive"}
    backend = get_auth(request.app).backends.get("APIKeyAuth")
    if backend is None:
        raise web.HTTPBadRequest(reason="API Key Backend Auth is not enabled.", headers=headers)
    try:
        userdata = await backend.authorize(request)
    except AuthException as err:
        # FILL IN: HTTPUnauthorized when err.status == 401 else HTTPForbidden, built with
        # text=json_encoder({"reason": err.message, "code": err.code}) — bounded by the §2 status table
        raise
    if not userdata:
        raise web.HTTPUnauthorized(reason="Unauthorized: Access Denied to this resource.", headers=headers)
    request["userdata"] = userdata
```
**Why**: The marker is an attribute because the middleware runs before the handler and can only inspect it. `__allow_apikeys__` ends in two underscores, so class name mangling does not apply.

### `navigator_auth/decorators.py` (MODIFY)
```python
# occurrences: 1 — replace the BODY of apikey_required (decorators.py:667-771), keeping its signature
    """Allow only API Keys on Request. Implies :func:`allow_apikeys`."""

    def _wrap_function(handler):
        @wraps(handler)
        async def _wrapped(*args, **kwargs) -> web.StreamResponse:
            # For function-based views, assume request is the last argument.
            request = args[-1]
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {handler!s}")
            if request.method != hdrs.METH_OPTIONS:
                await _authorize_apikey(request, content_type)
            return await handler(*args, **kwargs)

        return _wrapped

    def _wrap_method(method):
        @wraps(method)
        async def _wrapped(self, *args, **kwargs) -> web.StreamResponse:
            if self.request.method != hdrs.METH_OPTIONS:
                await _authorize_apikey(self.request, content_type)
            return await method(self, *args, **kwargs)

        return _wrapped

    # FILL IN: keep the existing _wrapper (class: wrap every HTTP method; else: _wrap_function) and
    # return allow_apikeys(<result>) in both branches — bounded by AC 4
```
**Why**: Behaviour for callers is unchanged: API keys only, 401 without one, 400 when the backend is absent.

### `tests/unit/test_allow_apikeys.py` (CREATE)
```python
"""FEAT-138 — opt-in marker for API keys."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.conf import AUTH_MECHANISM_APIKEY, AUTH_MECHANISM_KEY
from navigator_auth.decorators import AllowAPIKeysMixin, allow_apikeys, apikey_required

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")


def _request(authorize: AsyncMock) -> tuple[web.Request, MagicMock]:
    """A request whose app exposes a stub APIKeyAuth backend."""
    backend = MagicMock(authorize=authorize, authenticate=AsyncMock())
    app = web.Application()
    app["auth"] = MagicMock(backends={"APIKeyAuth": backend})
    return make_mocked_request("GET", "/resource", app=app), backend


@pytest.mark.parametrize("decorator", [allow_apikeys, allow_apikeys()])
def test_allow_apikeys_function_and_class(decorator):
    """Both forms mark functions and classes and return the same object."""
    # FILL IN — bounded by AC 4


def test_allow_apikeys_mixin():
    """A view inheriting the mixin carries the marker; a plain view does not."""
    # FILL IN — bounded by AC 4


@pytest.mark.asyncio
async def test_apikey_required_uses_authorize():
    """authorize() decides; authenticate() is never called; None answers 401; a marked mechanism skips it."""
    # FILL IN: function and class-based view, AuthException 401 and 403 mapping — bounded by AC 4, AC 5
```
**Why**: Tests stub `authorize` because TASK-346 creates it.

### FILL IN checklist
- [ ] `decorators.py` — HTTPUnauthorized when err.status == 401 else HTTPForbidden, built with
- [ ] `decorators.py` — keep the existing _wrapper (class: wrap every HTTP method; else: _wrap_function) and
- [ ] `test_allow_apikeys.py` — — bounded by AC 4
- [ ] `test_allow_apikeys.py` — — bounded by AC 4
- [ ] `test_allow_apikeys.py` — function and class-based view, AuthException 401 and 403 mapping — bounded by AC 4, AC 5

---

## Acceptance Criteria

- [ ] `@allow_apikeys`, `@allow_apikeys()` and the mixin set `__allow_apikeys__` (AC 4).
- [ ] `apikey_required` never calls `authenticate` and still refuses a request without a key (AC 4).
- [ ] The Validation Commands pass; `ruff check` reports nothing new on the changed Python files.
- [ ] No public symbol, file or dependency beyond the spec's Interface Skeletons and Edit Sites.

---

## Validation Commands

- `pytest tests/unit/test_allow_apikeys.py -q`
- `pytest tests/unit/test_first_party_only.py -q`

---

## Test Specification

The scaffolds for `tests/unit/test_allow_apikeys.py` are in the blueprint above; test names come from spec §4.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug disallow-auth-using-apikeys --feature-id FEAT-138`).
2. Read the spec; check that every `Depends-on` task is `"done"` in `sdd/tasks/index/disallow-auth-using-apikeys.json`.
3. Verify the Codebase Contract before writing code; correct it first if an anchor moved.
4. Set the task `"in-progress"` in the index and commit only that file.
5. Implement from the blueprint, run the Validation Commands, commit only the files listed above.
6. Close with `parrot sdd task close TASK-343 disallow-auth-using-apikeys verified`, fill in the Completion Note, commit the SDD state.

---

## Completion Note


- Task: TASK-343
- Feature: disallow-auth-using-apikeys
- Implementation SHA: 8bd4a319fe33264f90a7903671be41893052ebcb
- Closed at (UTC): 2026-12-26T18:04:13+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 282s · Tokens: n/a |
