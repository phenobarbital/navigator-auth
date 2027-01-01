# TASK-470: Preserve password credential checks across passkey and exchange logins

**Feature**: FEAT-156 — Basic credential checks after mixed logins
**Spec**: `sdd/specs/backends-basic-fixes-3.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:9ee62bdec35b`

## Context

The password bearer on the first device names the same stored SID as the second
login. A passkey or token exchange replaces the row without a password generation.
The FEAT-155 reader at 04997368 would reject this real login. At the planning
base, dev accepts even unmarked fallback rows. Cover both cases explicitly.

## Scope

**Ladder**: R6 · reuses BasicAuth.open_session and BasicAuth._live_session in navigator_auth/backends/basic.py:463,757 · est. 18 LOC

Record completed passkey and exchange logins in the stored session only. Require
evidence of a real login when checking a password bearer. Exercise both transitions
with Redis and confirm renewal stays generation-bound.

**NOT in scope**: AuthHandler, other backends, storage, FEAT-155 changes outside
this predicate, refresh policy, new dependencies or public fields.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/basic.py` | MODIFY | Write private login provenance and check the stored row |
| `tests/test_basic_auth.py` | MODIFY | Positive and negative mixed-login regressions |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Already in `navigator_auth/backends/basic.py:11-13` and `tests/test_basic_auth.py:21-27` respectively.

```python
from typing import Optional
from aiohttp import hdrs, web
from navigator_session import AUTH_SESSION_OBJECT, SESSION_ID, SESSION_KEY, SessionData, get_session

import pytest
from aiohttp.test_utils import TestServer, TestClient, make_mocked_request
from navigator_session import SESSION_ID, SESSION_KEY
```

### Existing Signatures to Use

- `BasicAuth._is_password_login(self, extra: Optional[dict]) -> bool` at line 442.
- `async def open_session(self, request: web.Request, user: dict, extra: Optional[dict] = None, expiration: Optional[int] = None) -> dict` at line 463.
- `async def _live_session(self, request: web.Request, claims: dict) -> Optional[SessionData]` at line 757.
- In the test module, use `async def _login(live_app: TestClient) -> dict` (342),
  `async def _session_redis(live_app: TestClient)` (353),
  `async def _refresh(live_app: TestClient, refresh_token, **kwargs)` (504),
  `def _basic_backend(live_app: TestClient) -> BasicAuth` (1189) and
  `async def _check_credentials(live_app: TestClient, token: str)` (2239).

### Does NOT Exist

`_verified_non_password_login` is absent from both targets. There is no password
generation on a normal passkey or exchange login. Never synthesize one.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/backends/basic.py", "action": "MODIFY"},
    {"path": "tests/test_basic_auth.py", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/basic.py#BasicAuth.open_session",
    "sym:navigator_auth/backends/basic.py#BasicAuth._live_session",
    "sym:navigator_auth/backends/basic.py#BasicAuth._is_password_login",
    "sym:tests/test_basic_auth.py#_login",
    "sym:tests/test_basic_auth.py#_session_redis",
    "sym:tests/test_basic_auth.py#_refresh",
    "sym:tests/test_basic_auth.py#_basic_backend",
    "sym:tests/test_basic_auth.py#_check_credentials"
  ]
}
```

## Implementation Notes

Passkey uses method passkey at `navigator_auth/backends/passkey.py:500`.
Exchange uses basic with auth_origin at `navigator_auth/backends/exchange.py:205-216`.
Keep the existing password branch and JWT allowlist. Preserve the SID and
timestamps populated on userdata by storage. Avoid a second Redis write.

## Implementation Blueprint

### Steps (in order)

1. Recheck the reader on the feature base. Add the paired regression first because dev's identity-only check and TASK-468's generation guard fail opposite halves of it.
2. Stamp the stored data in open_session before remember, because new_session replaces the whole Redis row. Separate response data after storage so the private field stays internal.
3. Tighten the reader in one predicate with identity and SID mandatory in every case. Document why credential checks differ from renewal.
4. Run both test files. Report the exact baseline, failures and any interaction with TASK-468. Never edit or merge the other worktree.

### `navigator_auth/backends/basic.py` (MODIFY)

```python
# occurrences: 1 (verified: grep -Fc 'session = await self.remember(request, username, userdata, usr, record=user)' navigator_auth/backends/basic.py)
# BEFORE and AFTER — session = await self.remember(request, username, userdata, usr, record=user) (navigator_auth/backends/basic.py:520)
# FILL IN: derive _verified_non_password_login only from trusted passkey or
# basic with external origin. Ignore any prefilled marker. Keep it private
# when returning userdata, without removing it from storage (AC1, AC3).

# occurrences: 1 (verified: grep -Fc 'return session if same else None' navigator_auth/backends/basic.py)
# BEFORE — return session if same else None (navigator_auth/backends/basic.py:780)
# FILL IN: when claims.get("login_generation") is not None, also require
# a truthy stored generation or the stored marker is True (AC1, AC2, AC4).
```

**Why** — Redis reuses the SID and renewal consumes the generation as proof.
Never copy the previous generation or rely on method claims in the reader.

### `tests/test_basic_auth.py` (MODIFY)

```python
# occurrences: 1 (verified: grep -Fc 'return await live_app.get("/auth/basic/check_credentials", headers=_bearer(token))' tests/test_basic_auth.py)
# AFTER — return await live_app.get("/auth/basic/check_credentials", headers=_bearer(token)) (tests/test_basic_auth.py:2242)
@pytest.mark.parametrize("method", ["passkey", "exchange"])
async def test_check_credentials_after_mixed_login(
    live_app: TestClient, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    """Check the earlier password bearer against a replaced shared session."""
    first = await _login(live_app)
    backend = _basic_backend(live_app)
    original = backend.open_session
    # FILL IN: wrap the second login only as in test_externally_capped_login_cannot_refresh.
    # Drive the actual writer with matching extras, then inspect Redis and
    # both response and JWT. Check the first bearer without cookies (AC1, AC3).
    # FILL IN: strip the marker only, keep method metadata and expect 401
    # (AC2). Isolate destructive refresh assertions from the positive check.
```

**Why** — A real second write exposes SID reuse. A handcrafted row alone
would miss loss of metadata during serialization. Exercise the negative case
with the same SID and identity so it isolates the extra predicate.

### FILL IN checklist

- [ ] Writer and response separation preserve the returned SID and enforce AC3.
- [ ] Reader distinguishes legitimate replacements from fallback rows under AC1 and AC2.
- [ ] Both transitions, failed old refresh, and two password logins have coverage under AC1–AC4.

## Acceptance Criteria

- [ ] AC1. The first bearer returns 200 with the shared SID after either login.
- [ ] AC2. Removing the server marker while keeping method claims yields 401. Missing and mismatched rows remain rejected.
- [ ] AC3. No password generation is issued on the second login, no marker appears in returned data or JWT, and the original refresh cannot renew that row.
- [ ] AC4. Both password devices still pass credential checks after distinct password generations. Existing disabled-user and outage checks pass.

## Validation Commands

- `pytest tests/test_basic_auth.py -q`
- `pytest tests/test_basic_open_session.py -q`

## Test Specification

Use the module's live PostgreSQL and Redis fixtures. Keep existing expiry caps
and clear the cookie jar via _check_credentials. For the password pair, assert
different generations and equal SIDs. Reuse FEAT-155 coverage if present.

## Agent Instructions

Work in the FEAT-156 worktree. Verify imports, anchors and baseline first.
Keep logs under artifacts/logs outside the worktree. Commit only scoped files
and finalize through the SDD task workflow with actual test evidence.
Leave issue closure to verified feature closeout.

## Completion Note

- Task: TASK-470
- Feature: backends-basic-fixes-3
- Implementation SHA: 7f26bd271c342ca751974a8fd7fff50db171aa56
- Closed at (UTC): 2027-01-01T23:41:10+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 134.3s · Tokens: n/a |
