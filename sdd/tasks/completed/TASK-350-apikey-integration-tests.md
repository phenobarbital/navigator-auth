# TASK-350: Integration tests: login refusal, no session, revocation

**Feature**: FEAT-138 — Disallow authentication using API keys
**Spec**: `sdd/specs/disallow-auth-using-apikeys.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-347, TASK-348, TASK-349
**Assigned-to**: unassigned

---

## Context

The unit tasks stub each other. This one runs the middlewares, the login route and the endpoint together, over a fake key store.

---

## Scope

**Ladder**: no new production code · covers spec §4 Integration Tests

- Add the integration tests of spec §4 to `tests/test_apikey_authorization.py`.

**NOT in scope**: production changes: a defect found here is fixed in the file of the task that owns it, and reported.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_apikey_authorization.py` | MODIFY | integration tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against efdf383. Re-check an anchor with `grep -c` before using it.

### Verified Imports
```python
from navigator_auth import AuthHandler  # verified: tests/test_auth_middleware_mechanism.py
from aiohttp import DummyCookieJar  # verified: tests/test_auth_middleware_mechanism.py
from aiohttp.test_utils import TestClient, TestServer
import pytest_asyncio
```

### Existing Signatures to Use
```python
# tests/test_auth_middleware_mechanism.py
async def mechanism_app():  # real AuthHandler(secure_cookies=True, enable_authdb=False, backends=(...)); needs Redis
# navigator_auth/auth.py
async def api_login(self, request) -> web.Response:  # line 1075; route /api/v1/login
```

### Does NOT Exist
- ~~`app["authdb"]` with `enable_authdb=False`~~ — set the fake pool on the app before startup
- ~~a database in these tests~~ — the key store is an in-memory dict

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_apikey_authorization.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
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
1. Build a module-scoped app fixture.
2. Write the tests.

### `tests/test_apikey_authorization.py` (MODIFY)
```python
# APPEND at the end of the file
class FakeKeyStore:
    """In-memory auth.api_keys behind the asyncdb calls the feature makes."""

    def __init__(self) -> None:
        self.rows: dict[str, dict] = {}

    # FILL IN: acquire() -> async context manager yielding self; fetch_one / fetch_all / fetchval dispatching on
    # INSERT, UPDATE ... revoked, SELECT ... revoked = FALSE — bounded by the SQL of APIKeyAuth._load_key_row and
    # APIKeyHandler


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def apikey_app():
    """AuthHandler with APIKeyAuth, one marked route, one unmarked route and the fake store."""
    # FILL IN: follow mechanism_app (tests/test_auth_middleware_mechanism.py); backends=("navigator_auth.backends.
    # APIKeyAuth",); after setup stub backend.validate_user and set backend.cipher from SECRET — bounded by AC 1-3


# FILL IN one test per name, each marked @pytest.mark.asyncio(loop_scope="module"):
#   test_login_with_apikey_is_refused        header, query and X-Auth-Method: 403, no token, no session cookie (AC 1)
#   test_apikey_request_writes_no_session    200 on the marked route; storage new_session/load_session not called (AC 2)
#   test_revoked_key_refused_on_next_request create and DELETE through the endpoint, then 401 apikey_invalid (AC 13)
#   test_apikey_cannot_manage_keys           403 apikey_not_allowed on /api/v1/api_keys (AC 14)
```
**Why**: Requires Redis, like the file it follows. For the endpoint calls patch `navigator_auth.handlers.guards.get_session` with an owner session.

### FILL IN checklist
- [ ] `test_apikey_authorization.py` — acquire() -> async context manager yielding self; fetch_one / fetch_all / fetchval dispatching on
- [ ] `test_apikey_authorization.py` — follow mechanism_app (tests/test_auth_middleware_mechanism.py); backends=("navigator_auth.backends.
- [ ] `test_apikey_authorization.py` — one test per name, each marked @pytest.mark.asyncio(loop_scope="module"):

---

## Acceptance Criteria

- [ ] The four integration tests of spec §4 pass (AC 1, 2, 13, 14).
- [ ] The Validation Commands pass; `ruff check` reports nothing new on the changed Python files.
- [ ] No public symbol, file or dependency beyond the spec's Interface Skeletons and Edit Sites.

---

## Validation Commands

- `pytest tests/test_apikey_authorization.py -q`
- `pytest tests/test_auth_middleware_mechanism.py -q`
- `pytest tests/test_csrf_middleware.py -q`

---

## Test Specification

The scaffolds for `tests/test_apikey_authorization.py` are in the blueprint above; test names come from spec §4.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug disallow-auth-using-apikeys --feature-id FEAT-138`).
2. Read the spec; check that every `Depends-on` task is `"done"` in `sdd/tasks/index/disallow-auth-using-apikeys.json`.
3. Verify the Codebase Contract before writing code; correct it first if an anchor moved.
4. Set the task `"in-progress"` in the index and commit only that file.
5. Implement from the blueprint, run the Validation Commands, commit only the files listed above.
6. Close with `parrot sdd task close TASK-350 disallow-auth-using-apikeys verified`, fill in the Completion Note, commit the SDD state.

---

## Completion Note


- Task: TASK-350
- Feature: disallow-auth-using-apikeys
- Implementation SHA: 7e1db73674ad1180f8d063f9add8efe99e0d015a
- Closed at (UTC): 2026-12-26T18:42:53+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 469s · Tokens: n/a |
