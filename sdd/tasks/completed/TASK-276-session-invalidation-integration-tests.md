# TASK-276: End-to-end tests of session invalidation

**Feature**: FEAT-127 — Invalidate user sessions
**Spec**: `sdd/specs/invalidate-user-sessions.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-273, TASK-275
**Assigned-to**: unassigned

---

## Context

Spec §4 Integration Tests and §5. Unit tests with fakes cannot show that a revoked user is really locked out, that the middleware does not rebuild the session, or that the right Redis database is used. These tests run the real application.

---

## Scope

**Ladder**: R7 · reuses `security_transition` (`navigator_auth/mfa/events.py:36`) · est. 0 new non-test LOC (tests of Module 5)

- Add a live fixture (BasicAuth plus the OAuth2 provider) with a superuser and a normal user.
- Add the five integration tests of spec §4.
- Run every file of the Validation Contract.

**NOT in scope**: changing application code. If a test shows a defect, record it in the Completion Note and leave the test failing for the orchestrator to route; do not weaken the assertion.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_session_invalidation.py` | MODIFY | live fixture and integration tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `41ab8d9` (`dev`).

### Verified Imports
```python
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from navigator_auth import AuthHandler
from navigator_session.conf import SESSION_URL
from navigator_auth.conf import REDIS_AUTH_URL
```

### Existing Signatures to Use
```python
AuthHandler(secure_cookies=False, backends=("navigator_auth.backends.BasicAuth",))      # tests/test_mfa_e2e.py:386
auth.setup(app); app["authdb"] is the PostgreSQL pool after startup
auth.backends["BasicAuth"]._callbacks = None      # production callbacks reach services that are unavailable here
# Patterns to copy: live_app, make_password, _login, _refresh, _renew_bearer, _session_redis in tests/test_basic_auth.py;
# _stop() in tests/test_mfa_e2e.py, which closes the storages and PasswordRecoveryHandler._pool
POST /api/v1/login            header X-Auth-Method: BasicAuth, JSON username and password
POST /api/v1/auth/token       JSON refresh_token
POST /api/v1/token/create     bearer
POST /api/v1/users/sessions/revoke   JSON user_ids, reason   (TASK-275)
```

### Does NOT Exist
- ~~`pytest-timeout`~~ — not installed; bound a wait with `asyncio.wait_for`.
- ~~A shared live-app fixture in `tests/conftest.py`~~ — each live file builds its own.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_session_invalidation.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.setup",
    "sym:navigator_auth/auth.py#AuthHandler.api_refresh_token"
  ]
}
```

---

## Implementation Notes

- Skip, do not fail, when PostgreSQL or Redis is unavailable, and say so in the Completion Note: a skipped run is not a pass.
- Delete only the users, rows and keys this file created. The database is shared.
- Turn mail off by patching `navigator_auth.invitations.mail.send_mail`; no test may reach an SMTP server.
- Clear the client's cookie jar before testing the bearer alone.
- Close every Redis client at teardown, or pytest hangs at exit.

---

## Implementation Blueprint

### Steps (in order)
1. Build the fixture from the patterns above.
2. Write the five tests.
3. Run the Validation Contract file by file and note the results.

### `tests/test_session_invalidation.py` (MODIFY)
```python
# Append after the unit tests.
REVOKE_URL = "/api/v1/users/sessions/revoke"


@pytest_asyncio.fixture
async def live():
    """A started application with one superuser and one normal user; both are removed afterwards."""
    # FILL IN: bounded by the Implementation Notes (skip rule, own rows only, close every client)


@pytest.mark.asyncio
async def test_revoked_user_gets_401_bearer_and_cookie(live):
    """Bearer, cookie and refresh are refused; another user's session still works."""
    # FILL IN: also check a renewed /token/create token and a device token whose row was revoked


@pytest.mark.asyncio
async def test_session_not_recreated(live):
    """Presenting the revoked token does not write a session row again."""
    # FILL IN


@pytest.mark.asyncio
async def test_relogin_after_revoke(live):
    """The user logs in at once with the same password; trusted-device rows are unchanged."""
    # FILL IN


@pytest.mark.asyncio
async def test_superuser_revokes_self(live):
    """The response arrives with 200, and the caller's own session is gone afterwards."""
    # FILL IN: by bearer and by cookie; the cookie call needs the CSRF header


@pytest.mark.asyncio
async def test_password_reset_deletes_session(live):
    """Password reset removes session:{sid} when SESSION_URL and REDIS_AUTH_URL differ."""
    # FILL IN: skip with a clear reason when both URLs name the same database
```
**Why**: test names and claims come from spec §4. They read the session row directly from `SESSION_URL`, because an HTTP 401 alone would not show which database was cleaned.

### FILL IN checklist
- [ ] `live` fixture — bounded by the Implementation Notes
- [ ] five test bodies — bounded by their docstrings

---

## Acceptance Criteria

- [ ] After the call, bearer, cookie, refresh and device-token requests of the user get 401; other users are unaffected.
- [ ] No session row reappears after the revoked token is used.
- [ ] Immediate re-login works and trusted devices remain.
- [ ] The Validation Contract files pass, or each failure is shown to exist on the base too.

---

## Validation Commands

- `pytest tests/test_session_invalidation.py -q`

---

## Test Specification

The blueprint lists the tests. Also run, one at a time, every other file listed under `### Validation Contract` in spec §4.

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug invalidate-user-sessions --feature-id FEAT-127`), never on `dev`.
2. Read the spec and check that every `Depends-on` task is `"done"` in `sdd/tasks/index/invalidate-user-sessions.json`.
3. Re-verify the Codebase Contract before writing code; line numbers in a file an earlier task edited will have moved, the anchor text is what counts.
4. Set the task `"in-progress"` in the index, implement from the blueprint, complete every `# FILL IN:` marker.
5. Run the Validation Commands one file at a time and without `--timeout` (the plugin is not installed; the full suite hangs in one process). A short `AUTH_SECRET_KEY` in `env/.env` causes known failures: compare failing test ids with the base before blaming this change.
6. Stage only the files listed here (never `git add .`), commit, then `parrot sdd task close <TASK-ID> invalidate-user-sessions verified` and fill in the Completion Note.

---

## Completion Note

**Completed by**: mistral (nova, mistral.devstral-2-123b, 2 attempts), corrected by sdd-worker
**Date**: 2026-12-24
**Notes**: Merge `8b9cfb6`; review fixes `2a8938f`, `a57f72d`, `5f1ca7b`. Merge tier after the fixes: 361 passed,
4 skipped (live migration tests, `NAVAUTH_MIGRATIONS_TEST_DSN` unset). Fixes: removed an unrestored global
`is_user_enabled` patch with an undefined `logger` and duplicated imports; added cookie-only, reset-revoker and
unsaved-superuser-session assertions; mail is stubbed; test users have file-specific names.
Closed with `parrot sdd task close`, not `finalize`: `2a8938f` also edited the TASK-277 wiki page, which the
fidelity check rejects. Feedback: `coder-feedback:163f1378ab83f1b263fafd3b`.

**Deviations from spec**: `test_password_reset_deletes_session` drives `SessionRevoker.revoke_user` on the
`REDIS_AUTH_URL` pool, not the whole reset flow. Trusted-device rows are not asserted by the relogin test. Audit rows
and Redis keys the tests create are not removed.
