# TASK-365: Classify devices and redeem challenges before password checks

**Feature**: FEAT-140 - Login brute-force protection — device cookie, proof-of-work challenge and e-mail unlock
**Spec**: `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-361, TASK-362, TASK-363
**Assigned-to**: unassigned

## Context

§3 M4. Both adapters must distinguish a request owing proof from a trusted-device lock and a blind password check. This task owns admission and the corresponding exception payloads.

## Scope

**Ladder**: R7 · reuses `LoginAttemptGuard` and its pool/Lua/fail-open pattern — verified: `navigator_auth/libs/login_attempts.py:57`; `TooManyAttempts` — verified: `navigator_auth/exceptions.py:96`; `_usable_email` — verified: `navigator_auth/mfa/email_otp.py:38`. The guard has no notion of a device, a challenge or a per-user lock: Does NOT Exist `LoginAttemptGuard.admit` (query: `grep -rn "def admit|LoginChallengeRequired|LoginProof|class Admission" navigator_auth/`) · est. ~200 LOC

- Extend TooManyAttempts compatibly and add LoginChallengeRequired. Add frozen LoginProof and Admission models, the guarded mode property and admit.
- Read §2 Redis keys and redeem valid work once. Test these decisions by seeding isolated keys directly.

**NOT in scope**: Counter writes, mail delivery and HTTP response mapping.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/exceptions.py` | MODIFY | Compatible lock signal and challenge payload |
| `navigator_auth/libs/login_attempts.py` | MODIFY | Add admission before existing counter mutations |
| `tests/test_login_attempts.py` | MODIFY | Seed isolated admission states and verify legacy compatibility |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
import hmac
from pydantic import BaseModel, ConfigDict, Field
from navigator_auth.exceptions import LoginChallengeRequired
from navigator_auth.libs.login_device import DEVICE_COOKIE, decode_device_cookie, owner_tag
from navigator_auth.libs.login_pow import POW_TTL, issue_challenge, verify_solution
from navigator_auth.libs.login_attempts import Admission, LoginProof
from aiohttp import web
from typing import Optional
import redis.asyncio as aioredis
from navigator_auth import conf as auth_conf
from navigator_auth.libs.login_attempts import LoginAttemptGuard
from navigator_auth.exceptions import TooManyAttempts
```

Merge imports into the existing groups. The cookie and work helpers come from M2/M3. LoginProof, Admission and LoginChallengeRequired are introduced here.

### Existing Signatures to Use

Verified against `5cde441`.

`navigator_auth/libs/login_attempts.py:32–33,51,57,72,112,127,130` defines SECURITY_LOGGER, KEY_PREFIX, `_digest(*parts: Any) -> str`, `LoginAttemptGuard(pool=None, *, max_attempts=None, window=None, lockout_ttl=None, lockout=None, proxies=None, logger=None)`, enabled, `_skip(username)` and `async check(request, username) -> None`. `navigator_auth/exceptions.py:6,96,105` supplies AuthException(message, status=400, **kwargs) and TooManyAttempts with retry_after clamped to at least one. `tests/test_login_attempts.py:41,47,62,67` supplies `_req(remote, forwarded)`, pool, user and `_guard(pool, **kwargs)`.

### Does NOT Exist

- The guard has no admit method or device mode. The test request helper has no cookies by default.
- No LoginProof, Admission, UNLOCK_FIELD or LoginChallengeRequired exists at baseline.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/exceptions.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/libs/login_attempts.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_login_attempts.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.__init__",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.enabled",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard._skip",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.check",
    "sym:navigator_auth/libs/login_attempts.py#_digest",
    "sym:navigator_auth/libs/login_attempts.py#KEY_PREFIX",
    "sym:navigator_auth/libs/login_attempts.py#SECURITY_LOGGER",
    "sym:navigator_auth/exceptions.py#AuthException.__init__",
    "sym:navigator_auth/exceptions.py#TooManyAttempts.__init__",
    "sym:tests/test_login_attempts.py#_guard",
    "sym:tests/test_login_attempts.py#_req",
    "sym:tests/test_login_attempts.py#pool",
    "sym:tests/test_login_attempts.py#user",
    "sym:navigator_auth/conf.py#SECRET_KEY"
  ]
}
```

## Implementation Notes

TASK-361 supplies AUTH_LOGIN_DEVICE_COOKIE, challenge threshold and difficulty. TASK-362 supplies decode_device_cookie, DEVICE_COOKIE and owner_tag. TASK-363 supplies issue_challenge, POW_TTL and verify_solution.

Keep keys under auth:login:. Use _digest(username) for dU. Match unlock:<dU> against a user-bound keyed hash in constant time. Use a distinct code-derived device id and the same private hash/id convention for issuance and consumption. Never use raw code material as a key or value.

## Implementation Blueprint

### Steps (in order)

1. Define the exceptions before importing them in the guard, retaining the existing 429 code and retry calculation.
2. Separate genuine cookie nonce from owner trust so an unknown-name failure can still contribute to revocation. Check revocation and compare owner tags in constant time.
3. Check device locks first for trusted attempts. Otherwise inspect fail:user and lock:user, validate owed proofs and reserve pow:<id> with SET NX EX 120 so concurrent submissions have one winner.
4. Keep exceptions for normal policy outcomes outside the Redis failure handler so only storage failures allow the request through.

### `navigator_auth/exceptions.py` (MODIFY)

```python
# occurrences: 1 (grep -Fc, navigator_auth/exceptions.py:96) class TooManyAttempts(AuthException):
# occurrences: 1 (grep -Fc, navigator_auth/exceptions.py:105) def __init__(self, message: str = None, retry_after: int = 0, status=429):
# Extend the existing initializer, preserving the original body and code.
class TooManyAttempts(AuthException):
    def __init__(self, message: str = None, retry_after: int = 0, status=429, unlock: Optional[str] = None):
        """`unlock` ("email" or None) tells the client an unlock code can leave the lock."""
        # FILL IN: Keep the original initialization and assign self.unlock (§3 M4).

class LoginChallengeRequired(AuthException):
    """The login must carry a proof-of-work solution; the password was not evaluated."""
    code = "challenge_required"
    def __init__(self, challenge: dict, status: int = 401) -> None:
        super().__init__("Login challenge required", status=status)
        self.challenge = challenge
    def payload(self) -> dict:
        """Return the challenge fields of the HTTP body (§2)."""
        return dict(self.challenge)
```

**Why**: auth_error supplies the HTTP status and code. Pass only challenge fields through payload().

### `navigator_auth/libs/login_attempts.py` (MODIFY)

```python
# occurrences: 1 (grep -Fc, navigator_auth/libs/login_attempts.py:57) class LoginAttemptGuard:
# occurrences: 1 (grep -Fc, navigator_auth/libs/login_attempts.py:72) def __init__(
import hmac
from pydantic import BaseModel, ConfigDict, Field
from navigator_auth.exceptions import LoginChallengeRequired
from navigator_auth.libs.login_device import DEVICE_COOKIE, decode_device_cookie, owner_tag
from navigator_auth.libs.login_pow import POW_TTL, issue_challenge, verify_solution

UNLOCK_FIELD: str = "unlock_code"   #: request body field that carries the unlock code

class LoginProof(BaseModel):
    """What a login request carries besides its credentials (frozen, fields not in repr)."""
    model_config = ConfigDict(frozen=True)
    pow: Optional[str] = Field(default=None, repr=False)
    unlock_code: Optional[str] = Field(default=None, repr=False)

class Admission(BaseModel):
    """How LoginAttemptGuard classified one login attempt (frozen)."""
    model_config = ConfigDict(frozen=True)
    device: Optional[str] = None
    cookie: Optional[str] = None
    locked: bool = False
    retry_after: int = 0

class LoginAttemptGuard:
    def __init__(self, pool=None, *, max_attempts=None, window=None, lockout_ttl=None, lockout=None,
                 proxies=None, logger=None, device_mode: Optional[bool] = None,
                 challenge_attempts: Optional[int] = None) -> None:
        """`device_mode` defaults to AUTH_LOGIN_DEVICE_COOKIE, `challenge_attempts` to
        AUTH_LOGIN_CHALLENGE_ATTEMPTS (clamped to 1..max_attempts)."""
        # FILL IN: Extend existing typed initializer, respect False and zero (AC 2, 12).

    @property
    def device_mode(self) -> bool:
        """Whether the device-cookie rules apply (enabled, and the flag is on)."""
        return self.enabled and self._device_mode

    async def admit(self, request: web.Request, username: str, proof: Optional[LoginProof] = None) -> Admission:
        """Classify the attempt before the password is checked.

        Legacy mode: calls `check` and returns an empty Admission.
        Device mode: applies the first four rows of the §2 decision table.

        Raises:
            TooManyAttempts: a trusted device is locked.
            LoginChallengeRequired: an untrusted client owes a proof of work (missing, invalid,
                expired, for another username, or already redeemed).
        Redis errors are logged and return an empty Admission (fail open).
        """
        if not self.device_mode:
            await self.check(request, username)
            return Admission()
        if self._skip(username):
            return Admission()
        # FILL IN: Classify, check TTL and redeem using §2 rows 1–6 (AC 7, 10–16, 23).
        # Redis error only: self.logger.warning("Login admission failed: %s", type(err).__name__)
        # Return Admission() on that error.
```

**Why**: Keep legacy check callable and preserve existing pool ownership. Do not count an attempt here.

### `tests/test_login_attempts.py` (MODIFY)

```python
# occurrences: 1 (grep -Fc, tests/test_login_attempts.py:82) async def test_locks_client_at_threshold(pool, user):
# Insert before the first guard test. Keep the module asyncio marker.
from navigator_auth.libs.login_attempts import Admission, LoginProof
from navigator_auth.exceptions import LoginChallengeRequired

async def test_legacy_mode_unchanged(pool, user) -> None:
    """flag off: `admit` equals `check`; existing user + IP tests still pass."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_challenge_required_from_fifth_failure(pool, user, monkeypatch) -> None:
    """4 failures: admitted; 5: `LoginChallengeRequired` with `bits` = base; not counted."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_bits_grow_with_failures(pool, user, monkeypatch) -> None:
    """one more bit per failure, capped at base + 5."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_valid_proof_admits_and_is_single_use(pool, user, monkeypatch) -> None:
    """a solved challenge admits once; the replay gets a new challenge."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_device_mode_redis_error_fails_open(user, caplog) -> None:
    """Redis down: empty admission, no exception, warning logged."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).
```

**Why**: Seeding the user count and TTL tests admission independently of the write path. Use unique usernames and short expiries.

### FILL IN checklist

- [ ] Preserve constructor annotations and clamp the challenge threshold for enabled guards. Use the configured threshold as the starting point and cap the increment at five. While locked always use base + 5.
- [ ] Return locked=True and retry_after only for a validly proven untrusted lock. Require fresh proof on a missing, invalid, expired or reused solution. Never reprice an issued challenge.
- [ ] Add cookies to local test requests. Seed 4, 5 and lock cases, exercise a replay race, test safe warning and check repr redaction.

## Acceptance Criteria

- [ ] AC 2 — With `AUTH_LOGIN_DEVICE_COOKIE=false` no device cookie is set, no challenge is ever required and every test of `tests/test_login_attempts.py` that exists today still passes.
- [ ] AC 7 — A challenge is redeemed once; a replay gets a new challenge.
- [ ] AC 11 — The first 4 such failures need no proof.
- [ ] AC 12 — From the 5th, a login without a valid proof answers `401 challenge_required`, does not evaluate the password and is not counted.
- [ ] AC 13 — The required bits start at `AUTH_LOGIN_POW_BITS` and grow by one per failure up to +5.
- [ ] AC 23 — On a Redis error the login goes on without challenge or lock and a warning is logged.
- [ ] A genuine foreign cookie keeps its nonce but supplies no trust. A locked device raises 429 without the email hint. Invalid proof raises a fresh 401 with no failure increment.
- [ ] AC 38 — Stay within the declared targets and interfaces. The owner authorized §4 test files as edit sites. Add no dependencies.

## Validation Commands

- `pytest tests/test_login_attempts.py -q`

## Test Specification

Use module fixtures and small work values (at most eight bits after scaling). Verify a used id has a bounded TTL. Exercise the guard before adapter integration.

- `test_legacy_mode_unchanged` — flag off: `admit` equals `check`; existing user + IP tests still pass
- `test_challenge_required_from_fifth_failure` — 4 failures: admitted; 5: `LoginChallengeRequired` with `bits` = base; not counted
- `test_bits_grow_with_failures` — one more bit per failure, capped at base + 5
- `test_valid_proof_admits_and_is_single_use` — a solved challenge admits once; the replay gets a new challenge
- `test_device_mode_redis_error_fails_open` — Redis down: empty admission, no exception, warning logged

## Agent Instructions

1. Use the FEAT-140 feature worktree. Read `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md` and verify dependencies in `sdd/tasks/index/login-bruteforce-device-cookie-challenge.json`.
2. Recheck anchors, signatures and imports after dependencies land. Follow the SDD start procedure and record in-progress status before edits.
3. Complete the blueprint and remove all planning markers. Run each validation command separately. Save logs under `artifacts/logs/`.
4. Commit only declared files. Use `parrot sdd task finalize` with the implementation HEAD and actual completion evidence. Let it record the completion note and move the task.

## Completion Note


- Task: TASK-365
- Feature: login-bruteforce-device-cookie-challenge
- Implementation SHA: 4b285d42ac68b68bbfd9bcee805b1cfe953746b1
- Closed at (UTC): 2026-12-27T10:36:45+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 510s · Tokens: n/a |
