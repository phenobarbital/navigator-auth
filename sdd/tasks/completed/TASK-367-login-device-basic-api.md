# TASK-367: Apply device protection to BasicAuth and completed API logins

**Feature**: FEAT-140 - Login brute-force protection — device cookie, proof-of-work challenge and e-mail unlock
**Spec**: `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-362, TASK-365, TASK-366
**Assigned-to**: unassigned

## Context

§3 M6. Stop both explicit and fallback dispatch on a proof challenge, and set the cookie only after a completed password session, including the verified MFA path.

## Scope

**Ladder**: R7 · reuses guard call sites — verified: `navigator_auth/backends/basic.py:442`; `_is_password_login` — verified: `navigator_auth/backends/basic.py:290`; transient-key pattern of `finalize_login` — verified: `navigator_auth/auth.py:1308`; `TooManyAttempts` mapping — verified: `navigator_auth/auth.py:1244`. Nothing reads a proof from the login body: Does NOT Exist `BasicAuth._login_proof` (query: `grep -rn "_login_proof|_render_login_challenge" navigator_auth/`) · est. ~70 LOC

- Read bounded strings from POST only. Keep proof fields beside the encrypted envelope.
- Wire BasicAuth, terminal HTTP outcomes, audit and the transient finalization marker. Cover all §4 API cases.

**NOT in scope**: Token paths, MFA gate changes, new routes and changes to existing BasicAuth or MFA tests.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/basic.py` | MODIFY | Read proof fields, invoke the guard and tag password results |
| `navigator_auth/auth.py` | MODIFY | Terminal challenge mapping, audit and device cookie |
| `tests/test_login_device_api.py` | CREATE | JSON, form, encrypted, MFA, audit and backend routing coverage |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from navigator_auth.libs.login_attempts import LoginProof, UNLOCK_FIELD
from navigator_auth.libs.login_pow import POW_FIELD
from navigator_auth.libs.login_device import LOGIN_DEVICE_KEY
from navigator_auth.exceptions import LoginChallengeRequired
from navigator_auth.libs.login_device import LOGIN_DEVICE_KEY, set_device_cookie
import pytest
from unittest.mock import AsyncMock
from navigator_auth import conf as auth_conf
from navigator_auth.backends.basic import BasicAuth
from navigator_auth.libs.login_device import DEVICE_COOKIE, LOGIN_DEVICE_KEY
from tests.test_login_attempts import _guard, _login, login_app, pool, user
from tests.test_login_pow import solve
from tests.test_basic_auth import _envelope, secure_app, SECURE_USERNAME
from aiohttp import web
from navigator_auth.exceptions import FailedAuth, UserNotFound, TooManyAttempts
from navigator_auth.libs.login_attempts import LoginAttemptGuard, SECURITY_LOGGER
```

The proof fields, marker, new exception and helper functions below are upstream M2–M4 outputs. The test solve helper is defined in M3. Keep the existing relative import style in production.

### Existing Signatures to Use

Verified against `5cde441`.

`navigator_auth/backends/basic.py:90,179,212,290,311,427,472` provides on_startup, validate_user(login, password), get_payload(request), _is_password_login(extra), open_session(request, user, extra=None, expiration=None), authenticate(request) and _second_factor(request, user). `navigator_auth/auth.py:725,1235,1249,1291,1317,1394,1799` provides _backend_auth(request, backend), the cached body pattern, _authenticate_login(request), _audit_login_failure(request, status_code, kind), _dispatch_login(request), finalize_login(request, userdata) and auth_error(reason=None, exception=None, status=400, headers=None, content_type="application/json", code=None, **kwargs). `navigator_auth/handlers/mfa.py:121–151` already calls open_session and finalize_login. `tests/test_login_attempts.py:219,259` provides login_app(pool, user) and _login(client, ...). `tests/test_basic_auth.py:146,204,1482` provides secure_app, _envelope(client, password) and a two-argument failure spy.

### Does NOT Exist

- BasicAuth._login_proof and the transient login device marker are absent on the baseline. The handshake has no username.
- login_app mocks open_session. It cannot alone prove that the real method emits the marker.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/basic.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_login_device_api.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/basic.py#BasicAuth.on_startup",
    "sym:navigator_auth/backends/basic.py#BasicAuth.get_payload",
    "sym:navigator_auth/backends/basic.py#BasicAuth.validate_user",
    "sym:navigator_auth/backends/basic.py#BasicAuth._is_password_login",
    "sym:navigator_auth/backends/basic.py#BasicAuth.open_session",
    "sym:navigator_auth/backends/basic.py#BasicAuth.authenticate",
    "sym:navigator_auth/backends/basic.py#BasicAuth._second_factor",
    "sym:navigator_auth/auth.py#AuthHandler._backend_auth",
    "sym:navigator_auth/auth.py#AuthHandler._presents_password",
    "sym:navigator_auth/auth.py#AuthHandler._authenticate_login",
    "sym:navigator_auth/auth.py#AuthHandler._dispatch_login",
    "sym:navigator_auth/auth.py#AuthHandler._dispatch_login.observe_failure",
    "sym:navigator_auth/auth.py#AuthHandler._audit_login_failure",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login",
    "sym:navigator_auth/auth.py#AuthHandler.auth_error",
    "sym:navigator_auth/handlers/mfa.py#MfaHandler.verify",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.check",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.failure",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.success",
    "sym:navigator_auth/exceptions.py#FailedAuth",
    "sym:navigator_auth/exceptions.py#UserNotFound",
    "sym:navigator_auth/exceptions.py#IdentityStoreUnavailable",
    "sym:navigator_auth/exceptions.py#TooManyAttempts",
    "sym:tests/test_login_attempts.py#pool",
    "sym:tests/test_login_attempts.py#user",
    "sym:tests/test_login_attempts.py#login_app",
    "sym:tests/test_login_attempts.py#_guard",
    "sym:tests/test_login_attempts.py#_login",
    "sym:tests/test_basic_auth.py#_guard_failures",
    "sym:tests/test_basic_auth.py#secure_app",
    "sym:tests/test_basic_auth.py#_envelope",
    "sym:navigator_auth/libs/credential_envelope.py#CredentialHandshake.open"
  ]
}
```

## Implementation Notes

TASK-362 supplies LOGIN_DEVICE_KEY and set_device_cookie. TASK-365 supplies LoginProof, admit and LoginChallengeRequired. TASK-366 supplies the extended failure and success methods.

Use the moved AuthHandler sites below. AUTH_BASIC_SECURITY does not change proof placement. Keep IdentityStoreUnavailable as a 503 without incrementing. Match device_mode explicitly when passing extended arguments to preserve the legacy failure spy.

## Implementation Blueprint

### Steps (in order)

1. Parse only POST mappings with cached request readers. Ignore invalid, non-string or oversized (>256) field values so malformed proof cannot trigger a server error.
2. Admit before validate_user. Bind the caught password error and pass unknown_user only for UserNotFound. Complete guard.success before MFA so blind checks never issue sessions.
3. Add the marker to the outgoing dict only after persistence and callbacks. Require _is_password_login(extra) and a live device-mode guard to exclude token and external paths.
4. Propagate the challenge at both catches before AuthException. Audit it once as rejected and raise the 401 from auth_error. Preserve the rate-limit audit and Retry-After on 429.
5. Pop the marker before JSON, session or vault use. Set the cookie on the successful response independently of the MFA device flag.

### `navigator_auth/backends/basic.py` (MODIFY)

```python
# occurrences: 1 (grep -Fc, navigator_auth/backends/basic.py:212) async def get_payload(self, request):
# occurrences: 1 (grep -Fc, navigator_auth/backends/basic.py:290) def _is_password_login(self, extra: Optional[dict]) -> bool:
# occurrences: 1 (grep -Fc, navigator_auth/backends/basic.py:425) return {"token": token, **userdata}
# occurrences: 1 (grep -Fc, navigator_auth/backends/basic.py:442) await guard.check(request, login)  # TooManyAttempts when locked
# occurrences: 1 (grep -Fc, navigator_auth/backends/basic.py:450) await guard.failure(request, login)
# occurrences: 1 (grep -Fc, navigator_auth/backends/basic.py:459) await guard.success(request, login)
from navigator_auth.libs.login_attempts import LoginProof, UNLOCK_FIELD
from navigator_auth.libs.login_pow import POW_FIELD
from navigator_auth.libs.login_device import LOGIN_DEVICE_KEY

# BEFORE get_payload in BasicAuth
async def _login_proof(self, request: web.Request) -> LoginProof:
    """Read bounded proof strings from JSON and form POST bodies."""
    if request.method != "POST":
        return LoginProof()
    # FILL IN: cached readers, supported content types and safe mapping checks (AC 25).
    return LoginProof(pow=work, unlock_code=code)

# REPLACE check inside the existing guard branch of authenticate
admission = await guard.admit(request, login, await self._login_proof(request))
# Bind "except (FailedAuth, UserNotFound) as err" and retain the re-raise.
# FILL IN: retain existing guard-is-present checks and two-argument legacy calls.
if guard.device_mode:
    await guard.failure(request, login, admission, unknown_user=isinstance(err, UserNotFound))
# In the separate correct-password branch, before the second factor:
if guard.device_mode:
    await guard.success(request, login, admission, user=user)

# REPLACE the final return of open_session. Reuse the eligibility rule at line 290.
result = {"token": token, **userdata}
guard = getattr(self, "_login_guard", None)
if guard is not None and guard.device_mode and self._is_password_login(extra):
    result[LOGIN_DEVICE_KEY] = username
return result
```

**Why**: The session may be issued by the MFA callback. Marking only the returned dict keeps the marker out of durable data.

### `navigator_auth/auth.py` (MODIFY)

```python
# occurrences: 2 (grep -Fc, navigator_auth/auth.py:735) disambiguate by context
#         except TooManyAttempts:
#             # Like MfaSignal: api_login alone answers it (429 with Retry-After).
# occurrences: 2 (grep -Fc, navigator_auth/auth.py:1280) disambiguate by context
#             except TooManyAttempts:
#                 # A locked client must not get a second try on the next backend.
# occurrences: 1 (grep -Fc, navigator_auth/auth.py:1357) except TooManyAttempts as err:
# occurrences: 1 (grep -Fc, navigator_auth/auth.py:1421) device = userdata.pop(MFA_DEVICE_TOKEN_KEY, None) if isinstance(userdata, dict) else None
# occurrences: 1 (grep -Fc, navigator_auth/auth.py:1432) if device:
from navigator_auth.exceptions import LoginChallengeRequired
from navigator_auth.libs.login_device import LOGIN_DEVICE_KEY, set_device_cookie

# REPLACE each of the two context-qualified catches with the same re-raise.
except (TooManyAttempts, LoginChallengeRequired):
    raise

# BEFORE the 429 mapping in _dispatch_login
except LoginChallengeRequired as err:
    response = self.auth_error(reason=err.payload(), status=401, code=err.code,
                               headers={"Cache-Control": "no-store"})
    await self._audit_login_failure(request, response.status, "rejected")
    raise response from err
except TooManyAttempts as err:
    reason = {"reason": err.message, "retry_after": err.retry_after}
    if err.unlock:
        reason["unlock"] = err.unlock
    # FILL IN: use reason in the original 429 branch, preserving headers and audit (AC 27).

# BEFORE the MFA pop in finalize_login
login_owner = userdata.pop(LOGIN_DEVICE_KEY, None) if isinstance(userdata, dict) else None
# AFTER the existing if device block, at the same indentation
if login_owner:
    set_device_cookie(response, login_owner)
```

**Why**: The auth_error helper adds status, X-AUTH-CODE and code. Neither a generic backend failure nor a second login attempt may replace the challenge.

### `tests/test_login_device_api.py` (CREATE)

```python
"""Exercise device protection through the BasicAuth HTTP surface."""
import pytest
from unittest.mock import AsyncMock
from navigator_auth import conf as auth_conf
from navigator_auth.backends.basic import BasicAuth
from navigator_auth.libs.login_device import DEVICE_COOKIE, LOGIN_DEVICE_KEY
from tests.test_login_attempts import _guard, _login, login_app, pool, user
from tests.test_login_pow import solve
from tests.test_basic_auth import _envelope, secure_app, SECURE_USERNAME

pytestmark = pytest.mark.asyncio

async def test_login_proof_reads_json_and_form(monkeypatch) -> None:
    """`pow` / `unlock_code` from JSON and form; ignored on GET, non-string or oversized."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_api_login_challenge_flow(login_app, pool, monkeypatch) -> None:
    """5 wrong passwords → `401 challenge_required` (body, `X-AUTH-CODE`, `no-store`); solved proof + right password → `200` with `Set-Cookie: nav_login_device`."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_api_login_lock_and_unlock_flow(login_app, pool, monkeypatch) -> None:
    """10 failures → `429` with `"unlock": "email"`; right password while locked → `429` and one mail; login with `unlock_code` → `200` and a device cookie."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_api_login_owner_device_unaffected(login_app, pool, monkeypatch) -> None:
    """with the user locked for untrusted clients, a request with the user's cookie logs in without proof."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_api_login_cookie_after_mfa_only(login_app, pool, monkeypatch) -> None:
    """2FA on: the challenge answer carries no device cookie; `/auth/mfa/verify` sets it."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_api_login_flag_off_no_cookie_no_challenge(login_app) -> None:
    """default settings: no `nav_login_device`, never `challenge_required`."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

@pytest.mark.asyncio(loop_scope="module")
async def test_api_login_challenge_with_encrypted_credentials(secure_app, monkeypatch) -> None:
    """`AUTH_BASIC_SECURITY` on: `pow` next to the `credentials` envelope is honoured."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_challenge_not_swallowed_by_backend_loop(login_app, pool, monkeypatch) -> None:
    """without `X-Auth-Method` the challenge is the answer; the next backend is not tried."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).
```

**Why**: Use the fake identity store for challenge behavior and exercise the real session marker separately. Use fresh handshakes for encrypted retries.

### FILL IN checklist

- [ ] Verify proof parsing, error mapping, exact body equality, one rejected audit event and zero fallback calls.
- [ ] Check a real open_session result and both finalization paths, no marker persisted, no cookie on MFA challenge, rejection, passkey, TrocToken, token exchange or external sessions.
- [ ] Use controlled user records and mock delivery. Explicitly send Secure cookies in test requests over local HTTP. Exercise the real MFA verify adapter with controlled services.

## Acceptance Criteria

- [ ] AC 20 — Under the lock, a request with a valid proof answers `429` with the same body whether the password was right or wrong, and counts nothing.
- [ ] AC 25 — `POST /api/v1/login` reads `pow` and `unlock_code` from a JSON or form body, also next to the `credentials` envelope; it never reads them from the query string.
- [ ] AC 26 — `challenge_required` is answered as in §2 and is never turned into a 403 or passed to another backend.
- [ ] AC 27 — The `429` of an untrusted lock carries `"unlock": "email"` in device mode.
- [ ] AC 28 — A completed BasicAuth password login sets the device cookie; with a second factor owed it is set by `/auth/mfa/verify` and not by the challenge answer.
- [ ] AC 29 — Passkey, token-exchange, TrocToken and external logins set no device cookie.
- [ ] AC 30 — A login-failure audit record is written for `challenge_required` (kind `rejected`).
- [ ] A blind lock never reaches MFA. With the flag off, encrypted wrong passwords are counted once.
- [ ] AC 38 — Stay within the declared targets and interfaces. The owner authorized §4 test files as edit sites. Add no dependencies.

## Validation Commands

- `pytest tests/test_login_device_api.py -q`
- `pytest tests/test_basic_auth.py::test_wrong_password_in_envelope_counts_once -q`
- `pytest tests/test_mfa_auth_login_integration.py::test_finalize_login_sets_trusted_cookie_and_strips_token -q`

## Test Specification

With the fake login_app replace the guard and prepare a verified session result only for handler assertions. Exercise the original BasicAuth method on a separately prepared backend. Use the module-scoped secure fixture on its module loop. Keep the per-test Redis pool tests on function loops. Check identical visible responses and no cookie deletion for distinct unknown usernames, including the fifth attempt (AC 18).

- `test_login_proof_reads_json_and_form` — `pow` / `unlock_code` from JSON and form; ignored on GET, non-string or oversized
- `test_api_login_challenge_flow` — 5 wrong passwords → `401 challenge_required` (body, `X-AUTH-CODE`, `no-store`); solved proof + right password → `200` with `Set-Cookie: nav_login_device`
- `test_api_login_lock_and_unlock_flow` — 10 failures → `429` with `"unlock": "email"`; right password while locked → `429` and one mail; login with `unlock_code` → `200` and a device cookie
- `test_api_login_owner_device_unaffected` — with the user locked for untrusted clients, a request with the user's cookie logs in without proof
- `test_api_login_cookie_after_mfa_only` — 2FA on: the challenge answer carries no device cookie; `/auth/mfa/verify` sets it
- `test_api_login_flag_off_no_cookie_no_challenge` — default settings: no `nav_login_device`, never `challenge_required`
- `test_api_login_challenge_with_encrypted_credentials` — `AUTH_BASIC_SECURITY` on: `pow` next to the `credentials` envelope is honoured
- `test_challenge_not_swallowed_by_backend_loop` — without `X-Auth-Method` the challenge is the answer; the next backend is not tried

## Agent Instructions

1. Use the FEAT-140 feature worktree. Read `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md` and verify dependencies in `sdd/tasks/index/login-bruteforce-device-cookie-challenge.json`.
2. Recheck anchors, signatures and imports after dependencies land. Follow the SDD start procedure and record in-progress status before edits.
3. Complete the blueprint and remove all planning markers. Run each validation command separately. Save logs under `artifacts/logs/`.
4. Commit only declared files. Use `parrot sdd task finalize` with the implementation HEAD and actual completion evidence. Let it record the completion note and move the task.

## Completion Note


- Task: TASK-367
- Feature: login-bruteforce-device-cookie-challenge
- Implementation SHA: 6b36f4930858ffea6db2fd35151c8d0319b5f3b4
- Closed at (UTC): 2026-12-27T11:13:29+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 3 · Duration: 1020s · Tokens: n/a |
