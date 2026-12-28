# TASK-363: Issue and verify signed login challenges

**Feature**: FEAT-140 - Login brute-force protection — device cookie, proof-of-work challenge and e-mail unlock
**Spec**: `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

§3 M3. Both login paths need bounded verification of a username-bound challenge. The caller owns single-use redemption.

## Scope

**Ladder**: R7 · reuses `hashlib`, `hmac`, `secrets` (stdlib); `b64url_encode` — verified: `navigator_auth/libs/b64url.py:6`. No challenge of any kind exists: Does NOT Exist `navigator_auth.libs.login_pow` (query: `grep -rniE "hashcash|proof.of.work|altcha|captcha" navigator_auth/`) · est. ~70 LOC

- Implement only the three constants and three functions of M3.
- Test boundary bits, signatures, username binding, expiry and malformed input.

**NOT in scope**: Redis, replay tracking, network calls and client retry behavior.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/libs/login_pow.py` | CREATE | Stateless challenge issuance and verification |
| `tests/test_login_pow.py` | CREATE | Challenge boundaries and verification |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
import hashlib
import hmac
import secrets
import time
from typing import Optional
from navigator_auth import conf as auth_conf
from navigator_auth.libs.b64url import b64url_encode
from navigator_auth.libs.login_pow import issue_challenge, leading_zero_bits, verify_solution
```

The new test imports the §3 M3 functions created here.

### Existing Signatures to Use

Verified against `5cde441`.

`navigator_auth/conf.py:366–369` gives a str or bytes SECRET_KEY. Follow `navigator_auth/libs/csrf.py:21–30` for `_key(secret: Union[bytes, str]) -> bytes` and `_sign(secret, session_id, nonce) -> str`. `navigator_auth/libs/b64url.py:6` defines `b64url_encode(data: bytes) -> str`.

### Does NOT Exist

- There is no login_pow module or server-side challenge store in the package.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/libs/login_pow.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_login_pow.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/conf.py#SECRET_KEY",
    "sym:navigator_auth/libs/csrf.py#_key",
    "sym:navigator_auth/libs/csrf.py#_sign",
    "sym:navigator_auth/libs/b64url.py#b64url_encode"
  ]
}
```

## Implementation Notes

Uses existing SECRET_KEY and b64url_encode. The caller supplies bits, so no new setting is needed here.

Use the domain navigator-auth/login-pow/v1 and a 12-byte random id. Sign the ASCII prefix v1.id.bits.exp followed by "|" and the stripped lowercase UTF-8 username. Bind work to the entire ASCII solution including the decimal counter.

## Implementation Blueprint

### Steps (in order)

1. Use the full digest width so an all-zero digest returns its bit length.
2. Clamp difficulty during issue. Authenticate the embedded difficulty on verification so a previously valid challenge survives a later counter increase.
3. Bound all input before conversion or hashing to keep verification independent of the requested work.

### `navigator_auth/libs/login_pow.py` (CREATE)

```python
"""Bounded proof-of-work checks for password logins."""
import hashlib
import hmac
import secrets
import time
from typing import Optional
from navigator_auth import conf as auth_conf
from navigator_auth.libs.b64url import b64url_encode

POW_FIELD: str = "pow"        #: request body field that carries the solution
POW_TTL: int = 120            #: seconds a challenge can be redeemed
POW_ALGORITHM: str = "SHA-256"

def leading_zero_bits(digest: bytes) -> int:
    """Count the zero bits at the start of `digest`."""
    # FILL IN: Use bit_length with the original byte width (AC 6).

def issue_challenge(username: str, bits: int, *, now: Optional[float] = None) -> dict:
    """Return `{"challenge", "algorithm", "bits", "expires_in"}` for a login on `username`.

    `bits` is clamped to 1..32.
    """
    # FILL IN: Issue v1.id.bits.exp.sig and the four §2 response fields (AC 6).

def verify_solution(username: str, solution: Optional[str], *, now: Optional[float] = None) -> Optional[str]:
    """Return the challenge id when `solution` is `<challenge>.<counter>` and holds for `username`.

    Checks, in order: type and length (<= 256 chars), five challenge parts plus a 1-16 digit
    counter, signature (constant-time, bound to the normalized username), expiry, and the leading
    zero bits of SHA-256 over the ASCII solution. Returns None otherwise; never raises.
    Single use is enforced by the caller (LoginAttemptGuard) with the returned id.
    """
    # FILL IN: Reject noncanonical fields and invalid counters before constant-time MAC
    # comparison. Check expiry then one digest and return only the id on success (AC 6, 8).
```

**Why**: No Redis dependency or counter search belongs in the server verifier.

### `tests/test_login_pow.py` (CREATE)

```python
"""Verify the server challenge format at small test difficulties."""
import hashlib
from navigator_auth.libs.login_pow import issue_challenge, leading_zero_bits, verify_solution

def solve(challenge: dict) -> str:
    """Find a bounded test solution for at most eight bits."""
    # FILL IN: Use a bounded fixture search independent of verify_solution (§4).

def test_leading_zero_bits() -> None:
    """boundaries: all-zero digest, first set bit in each of the first two bytes."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

def test_solution_accepted_and_bound_to_username() -> None:
    """a brute-forced counter verifies; the same solution for another username does not."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

def test_solution_rejects_low_work_expired_tampered() -> None:
    """too few zero bits, past `exp`, changed `bits`, non-digit counter, oversized string → `None`."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).
```

**Why**: A separate test calculation detects a verifier that accepts too little work.

### FILL IN checklist

- [ ] Check exact version, lengths, unpadded id, 1–32 bits, 120-second expiry, ASCII counter of 1–16 digits and 256-character total limit.
- [ ] Cover zero, byte boundaries, clamping, expiry equality, wrong user and signed-field mutations.

## Acceptance Criteria

- [ ] AC 6 — A challenge verifies only for the username it was issued for, before its expiry, with the required zero bits.
- [ ] AC 8 — Verifying a solution costs one HMAC and one SHA-256; no input makes it loop or raise.
- [ ] AC 9 — No package is added to `pyproject.toml`.
- [ ] The returned id can be used as the single-use key. Repeated verification alone has no side effects.
- [ ] AC 38 — Stay within the declared targets and interfaces. The owner authorized §4 test files as edit sites. Add no dependencies.

## Validation Commands

- `pytest tests/test_login_pow.py -q`

## Test Specification

Freeze time with now. Check both clamping extremes without solving high-difficulty challenges.

- `test_leading_zero_bits` — boundaries: all-zero digest, first set bit in each of the first two bytes
- `test_solution_accepted_and_bound_to_username` — a brute-forced counter verifies; the same solution for another username does not
- `test_solution_rejects_low_work_expired_tampered` — too few zero bits, past `exp`, changed `bits`, non-digit counter, oversized string → `None`

## Agent Instructions

1. Use the FEAT-140 feature worktree. Read `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md` and verify dependencies in `sdd/tasks/index/login-bruteforce-device-cookie-challenge.json`.
2. Recheck anchors, signatures and imports after dependencies land. Follow the SDD start procedure and record in-progress status before edits.
3. Complete the blueprint and remove all planning markers. Run each validation command separately. Save logs under `artifacts/logs/`.
4. Commit only declared files. Use `parrot sdd task finalize` with the implementation HEAD and actual completion evidence. Let it record the completion note and move the task.

## Completion Note


- Task: TASK-363
- Feature: login-bruteforce-device-cookie-challenge
- Implementation SHA: 85589d813bfdcc28a01802a7ef5515ccfb105116
- Closed at (UTC): 2026-12-27T10:20:42+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 333s · Tokens: n/a |
