# TASK-366: Count failures, revoke devices and issue one-time unlock codes

**Feature**: FEAT-140 - Login brute-force protection — device cookie, proof-of-work challenge and e-mail unlock
**Spec**: `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-364, TASK-365
**Assigned-to**: unassigned

## Context

§3 M4. Admission describes the request. The guard must now update exactly one counter and return the same response for both outcomes of a blind check.

## Scope

**Ladder**: R7 · reuses `LoginAttemptGuard` and its pool/Lua/fail-open pattern — verified: `navigator_auth/libs/login_attempts.py:57`; `TooManyAttempts` — verified: `navigator_auth/exceptions.py:96`; `_usable_email` — verified: `navigator_auth/mfa/email_otp.py:38`. The guard has no notion of a device, a challenge or a per-user lock: Does NOT Exist `LoginAttemptGuard.admit` (query: `grep -rn "def admit|LoginChallengeRequired|LoginProof|class Admission" navigator_auth/`) · est. ~200 LOC

- Extend failure, success and close. Initialize the pending mail set in the constructor. Preserve disabled and legacy behavior.
- Extend the existing guard suite after the admission tests. Cover delivery scheduling here and leave template rendering to M5.

**NOT in scope**: HTTP routing, client solving and MFA policy.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/libs/login_attempts.py` | MODIFY | Device-mode writes, unlock lifecycle and cleanup |
| `tests/test_login_attempts.py` | MODIFY | Device counters, revocation, blind outcomes, mail and redemption |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
import asyncio
import secrets
from navigator_auth.backends.abstract import user_is_active
from navigator_auth.mfa.email_otp import _usable_email
from navigator_auth.invitations.mail import send_login_unlock
from navigator_auth.libs.login_device import DEVICE_COOKIE, decode_device_cookie
from unittest.mock import AsyncMock
import pytest
import redis.asyncio as aioredis
from navigator_auth import conf as auth_conf
from navigator_auth.exceptions import TooManyAttempts
from navigator_auth.invitations import mail
from navigator_auth.libs.login_attempts import Admission, LoginAttemptGuard, LoginProof
from navigator_auth.libs.login_device import DEVICE_COOKIE, encode_device_cookie
from typing import Any, Optional
from aiohttp import web
```

Admission, LoginProof and the unlock hash convention are M4 admission outputs. M2 supplies the cookie functions, M5 supplies send_login_unlock. Defer application imports inside the mail path if needed to avoid import cycles.

### Existing Signatures to Use

Verified against `5cde441`.

`navigator_auth/libs/login_attempts.py:33,36,51,72,155,206,223` defines KEY_PREFIX, the legacy three-key Lua script, `_digest(*parts)`, constructor and `async failure(request, username) -> bool`, `async success(request, username) -> None`, `async close() -> None`. `navigator_auth/backends/abstract.py:46` has `user_is_active(user) -> bool`, `navigator_auth/mfa/email_otp.py:38` has `_usable_email(user: Any) -> Optional[str]`. `navigator_auth/invitations/mail.py:49` has `async send_mail(to, subject, html, text)`. Reuse `tests/test_login_attempts.py:41–79` for _req, pool, user and _guard.

### Does NOT Exist

- No pending unlock task set or device-mode Lua write logic exists at baseline. The request fixture lacks cookies. No global device_guard fixture exists.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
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
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.failure",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.success",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.close",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard._skip",
    "sym:navigator_auth/libs/login_attempts.py#_digest",
    "sym:navigator_auth/libs/login_attempts.py#_FAILURE_LUA",
    "sym:navigator_auth/libs/login_attempts.py#KEY_PREFIX",
    "sym:navigator_auth/libs/login_attempts.py#SECURITY_LOGGER",
    "sym:navigator_auth/backends/abstract.py#user_is_active",
    "sym:navigator_auth/mfa/email_otp.py#_usable_email",
    "sym:navigator_auth/invitations/mail.py#send_mail",
    "sym:tests/test_login_attempts.py#pool",
    "sym:tests/test_login_attempts.py#user",
    "sym:tests/test_login_attempts.py#_req",
    "sym:tests/test_login_attempts.py#_guard",
    "sym:navigator_auth/exceptions.py#TooManyAttempts.__init__",
    "sym:navigator_auth/conf.py#SECRET_KEY"
  ]
}
```

## Implementation Notes

TASK-364 supplies send_login_unlock and the three templates. TASK-365 supplies Admission, LoginProof, device_mode, unlock verification and the preceding edits to login_attempts.py and test_login_attempts.py.

Use Redis scripts for atomic counter/expiry/lock transitions and conditional code writes/deletes. Store only digests, nonces, ids and markers, with fixed windows. Respect AUTH_LOGIN_LOCKOUT and the disabled threshold. Use the same user-bound keyed hash and id convention as admission. Never log codes, proofs or cookies.

## Implementation Blueprint

### Steps (in order)

1. Branch on admission.locked before writes so no blind result increments or resets a counter. Return identical TooManyAttempts(retry_after=admission.retry_after, unlock="email") for both outcomes.
2. For a counted failure increment only fail:device:<id> or fail:user:<dU>. Set the corresponding lock at the limit, remove its counter and log a single transition. Do not refresh fixed windows on every failure.
3. On confirmed unknown_user with a genuine nonce, count distinct normalized digests in unknown:device:<nonce> and expire revoked:device:<nonce> at the signed cookie expiry. Re-decode the matching cookie to recover that expiry without extending Admission.
4. For a correct blind password, check activity and address, atomically reserve unlock:sent:<dU> and unlock:<dU> for the configured TTL and schedule only the winner. Keep a strong reference and drain exceptions to avoid delayed sends or leaked tasks.
5. Clear only the trusted counter on normal success. Conditionally delete the matching redeemed code so a stale admission cannot remove a newer one. Keep the sent marker until expiry.

### `navigator_auth/libs/login_attempts.py` (MODIFY)

```python
# occurrences: 1 (grep -Fc, navigator_auth/libs/login_attempts.py:57) class LoginAttemptGuard:
# occurrences: 1 (grep -Fc, navigator_auth/libs/login_attempts.py:72) def __init__(
# occurrences: 1 (grep -Fc, navigator_auth/libs/login_attempts.py:155) async def failure(self, request: web.Request, username: str) -> bool:
# occurrences: 1 (grep -Fc, navigator_auth/libs/login_attempts.py:206) async def success(self, request: web.Request, username: str) -> None:
# occurrences: 1 (grep -Fc, navigator_auth/libs/login_attempts.py:223) async def close(self) -> None:
import asyncio
import secrets
from navigator_auth.backends.abstract import user_is_active
from navigator_auth.mfa.email_otp import _usable_email
from navigator_auth.invitations.mail import send_login_unlock
from navigator_auth.libs.login_device import DEVICE_COOKIE, decode_device_cookie

# Extend __init__ after pool assignment.
self._unlock_tasks: set[asyncio.Task] = set()

# Extend the existing class in place, keeping all legacy branches.
    async def failure(self, request: web.Request, username: str, admission: Optional[Admission] = None,
                      *, unknown_user: bool = False) -> bool:
        """Record one failed password login; True when it set a lock.

        Device mode: counts on the device or on the user; with `unknown_user` and a genuine
        cookie, records the username and revokes the cookie at AUTH_LOGIN_UNKNOWN_USERS.

        Raises:
            TooManyAttempts: `admission.locked` (blind check); nothing is counted.
        """

        # FILL IN: Branch on device_mode, handle blind refusal, atomic count
        # and distinct-unknown revocation (§2, AC 10–20). Preserve legacy eval.

    async def success(self, request: web.Request, username: str, admission: Optional[Admission] = None,
                      *, user: Any = None) -> None:
        """Record a correct password.

        Device mode, trusted device: deletes its counter (and a redeemed unlock code).

        Raises:
            TooManyAttempts: `admission.locked` (blind check). Before raising, when `user` is
                active and has a usable address and no code was mailed within
                AUTH_LOGIN_UNLOCK_TTL, stores a new unlock code and schedules
                `send_login_unlock` as a background task held by the guard.
        """

        # FILL IN: Blind mail reservation and 429, trusted reset, no user reset (AC 20–24).
        # After winning the reservation, with sanitized recipient and TTL in minutes:
        # task = asyncio.create_task(send_login_unlock(recipient, code, minutes))
        # self._unlock_tasks.add(task)
        # FILL IN: Discard completed tasks and observe exceptions safely (AC 21).

    async def close(self) -> None:
        """Also cancels and awaits pending unlock-mail tasks."""
        # FILL IN: Cancel outstanding tasks and await a snapshot with return_exceptions=True
        # before running the existing owned-pool teardown (§3 M4).
```

**Why**: Extending the same guard preserves the existing pool and ensures both password endpoints use identical Redis state.

### `tests/test_login_attempts.py` (MODIFY)

```python
# occurrences: 1 (grep -Fc, tests/test_login_attempts.py:82) async def test_locks_client_at_threshold(pool, user):
# Insert before that test after admission coverage. Merge imports at the top.
from unittest.mock import AsyncMock
import pytest
import redis.asyncio as aioredis
from navigator_auth import conf as auth_conf
from navigator_auth.exceptions import TooManyAttempts
from navigator_auth.invitations import mail
from navigator_auth.libs.login_attempts import Admission, LoginAttemptGuard, LoginProof
from navigator_auth.libs.login_device import DEVICE_COOKIE, encode_device_cookie

# Keep the existing module marker.

@pytest.fixture
def device_guard(pool, monkeypatch) -> LoginAttemptGuard:
    """Use short windows and low work for local tests."""
    monkeypatch.setattr(auth_conf, "AUTH_LOGIN_POW_BITS", 3)
    return _guard(pool, device_mode=True, max_attempts=4, challenge_attempts=2)

async def test_untrusted_failures_count_per_user_across_ips(device_guard, pool, user) -> None:
    """failures from different addresses add up on one user."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_tenth_failure_locks_untrusted_only(pool, user, caplog) -> None:
    """`lock:user` set, warning logged; a trusted device of that user is still admitted."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_trusted_device_has_its_own_counter_and_lock(device_guard, pool, user) -> None:
    """10 failures with the cookie lock that cookie; `fail:user` unchanged."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_cookie_of_another_user_is_untrusted(device_guard, pool, user) -> None:
    """a genuine cookie of A logging in as B counts on B's user counter."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_five_unknown_usernames_revoke_the_cookie(device_guard, pool, user) -> None:
    """4 different unknown usernames keep it; the 5th revokes; the same name 5 times does not."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_revoked_cookie_is_untrusted(device_guard, pool, user) -> None:
    """after revocation the owner's login is classified untrusted."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_blind_check_always_429(device_guard, pool, user) -> None:
    """locked + valid proof: wrong and right password both raise `TooManyAttempts` with `unlock="email"`; nothing counted."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_unlock_mail_only_for_right_password_once_per_ttl(device_guard, pool, user, monkeypatch) -> None:
    """wrong password: no mail; right: one mail; right again within the TTL: none; inactive user or no address: none."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_unlock_code_admits_as_trusted_and_is_consumed(device_guard, pool, user, monkeypatch) -> None:
    """right code: trusted admission; success deletes it; wrong code: untrusted."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_no_raw_username_or_code_in_redis(device_guard, pool, user, monkeypatch) -> None:
    """keys and values hold digests only."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

```

**Why**: Use real Redis isolation and fake delivery. Exercise the exact ten-attempt boundary with an explicit 5/10 guard as well as fast 2/4 fixtures.

### FILL IN checklist

- [ ] Implement atomic TTL, lock, revocation and keyed unlock operations. Warn by exception type on Redis failure. A failed side effect must never turn a blind outcome into a session.
- [ ] Generate secrets.token_urlsafe(9), pass only a usable recipient mapping and the TTL in minutes, and cancel and await outstanding tasks on close.
- [ ] Test concurrent sends, expired/wrong-user codes, repeated typos, known usernames, trusted resets, cleanup, Redis outages and non-blocking delivery with a captured sender.

## Acceptance Criteria

- [ ] AC 10 — Failures of clients without the user's cookie are counted per user, whatever the client address.
- [ ] AC 14 — The 10th failure locks untrusted clients for that user for `AUTH_LOGIN_LOCKOUT_TTL` and logs one warning on `navigator_auth.security`.
- [ ] AC 15 — While that lock is on, a client with the user's valid cookie logs in normally.
- [ ] AC 16 — A trusted device has its own counter; its 10th failure locks only that device.
- [ ] AC 17 — A non-existent username is counted and challenged exactly like an existing one.
- [ ] AC 18 — Five different non-existent usernames tried with one genuine cookie revoke it; the HTTP answers are identical to those without a cookie and the cookie is not cleared.
- [ ] AC 19 — A revoked cookie is untrusted until the user logs in again and receives a new one.
- [ ] AC 20 — Under the lock, a request with a valid proof answers `429` with the same body whether the password was right or wrong, and counts nothing.
- [ ] AC 21 — An unlock code is mailed only when the password was right, the user is active and has a usable address, and at most once per `AUTH_LOGIN_UNLOCK_TTL` per user; the send never delays the response.
- [ ] AC 22 — The unlock code is stored as a keyed hash, works for its user only, admits the client as a trusted device and is deleted by the successful login.
- [ ] AC 23 — On a Redis error the login goes on without challenge or lock and a warning is logged.
- [ ] AC 24 — Redis holds no raw username, cookie, challenge solution or unlock code.
- [ ] A successful untrusted login leaves the attack count untouched. Mail scheduling returns before delivery and close leaves no pending sends.
- [ ] AC 38 — Stay within the declared targets and interfaces. The owner authorized §4 test files as edit sites. Add no dependencies.

## Validation Commands

- `pytest tests/test_login_attempts.py -q`

## Test Specification

Use controlled Admissions for write-only tests and exercise admit again after state changes. Scope key inspections to the fixture ids. Never flush a shared Redis database.

- `test_untrusted_failures_count_per_user_across_ips` — failures from different addresses add up on one user
- `test_tenth_failure_locks_untrusted_only` — `lock:user` set, warning logged; a trusted device of that user is still admitted
- `test_trusted_device_has_its_own_counter_and_lock` — 10 failures with the cookie lock that cookie; `fail:user` unchanged
- `test_cookie_of_another_user_is_untrusted` — a genuine cookie of A logging in as B counts on B's user counter
- `test_five_unknown_usernames_revoke_the_cookie` — 4 different unknown usernames keep it; the 5th revokes; the same name 5 times does not
- `test_revoked_cookie_is_untrusted` — after revocation the owner's login is classified untrusted
- `test_blind_check_always_429` — locked + valid proof: wrong and right password both raise `TooManyAttempts` with `unlock="email"`; nothing counted
- `test_unlock_mail_only_for_right_password_once_per_ttl` — wrong password: no mail; right: one mail; right again within the TTL: none; inactive user or no address: none
- `test_unlock_code_admits_as_trusted_and_is_consumed` — right code: trusted admission; success deletes it; wrong code: untrusted
- `test_no_raw_username_or_code_in_redis` — keys and values hold digests only

## Agent Instructions

1. Use the FEAT-140 feature worktree. Read `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md` and verify dependencies in `sdd/tasks/index/login-bruteforce-device-cookie-challenge.json`.
2. Recheck anchors, signatures and imports after dependencies land. Follow the SDD start procedure and record in-progress status before edits.
3. Complete the blueprint and remove all planning markers. Run each validation command separately. Save logs under `artifacts/logs/`.
4. Commit only declared files. Use `parrot sdd task finalize` with the implementation HEAD and actual completion evidence. Let it record the completion note and move the task.

## Completion Note


- Task: TASK-366
- Feature: login-bruteforce-device-cookie-challenge
- Implementation SHA: 0524b785c0ef29d3b46b4c5672af5b5554eade02
- Closed at (UTC): 2026-12-27T10:50:35+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 2 · Duration: 711s · Tokens: n/a |
