# TASK-362: Sign, verify and set user-bound device cookies

**Feature**: FEAT-140 - Login brute-force protection — device cookie, proof-of-work challenge and e-mail unlock
**Spec**: `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-361
**Assigned-to**: unassigned

## Context

§3 M2. A returning browser needs a private owner tag and an independent nonce. The cookie conveys no session or second-factor assurance.

## Scope

**Ladder**: R7 · reuses `b64url_encode` — verified: `navigator_auth/libs/b64url.py:6`; `trusted_cookie_kwargs` — verified: `navigator_auth/mfa/types.py:160`; signed-token pattern of `libs/csrf.py` — verified: `navigator_auth/libs/csrf.py:26`. Nothing signs a login device cookie: Does NOT Exist `navigator_auth.libs.login_device` (query: `grep -rn "login_device|DeviceCookie|nav_login_device" navigator_auth/`) · est. ~80 LOC

- Use the §2 v1 encoding, a frozen model and an injectable clock.
- Exercise tampering, malformed values, owner separation and response attributes.

**NOT in scope**: Redis revocation, MFA device storage and response routing.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/libs/login_device.py` | CREATE | DeviceCookie and four pure cookie helpers |
| `tests/test_login_device.py` | CREATE | Cookie format, owner and attributes |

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
from aiohttp import web
from pydantic import BaseModel, ConfigDict
from navigator_auth.mfa.types import trusted_cookie_kwargs
from navigator_auth.libs.login_device import (
    DEVICE_COOKIE, decode_device_cookie, encode_device_cookie, owner_tag, set_device_cookie,
)
```

The test imports are the local §3 M2 deliverable. The TTL comes from M1.

### Existing Signatures to Use

Verified against `5cde441`.

`navigator_auth/conf.py:366–369` gives a str or bytes SECRET_KEY. Follow `navigator_auth/libs/csrf.py:21–30` for `_key(secret: Union[bytes, str]) -> bytes` and `_sign(secret, session_id, nonce) -> str`. `navigator_auth/libs/b64url.py:6` defines `b64url_encode(data: bytes) -> str`. `navigator_auth/mfa/types.py:160` defines `trusted_cookie_kwargs(max_age: int) -> dict` for positive lifetimes.

### Does NOT Exist

- No login_device module, DeviceCookie or nav_login_device exists. The existing nav_mfa_device has a different purpose.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/libs/login_device.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_login_device.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/conf.py#SECRET_KEY",
    "sym:navigator_auth/libs/csrf.py#_key",
    "sym:navigator_auth/libs/csrf.py#_sign",
    "sym:navigator_auth/libs/b64url.py#b64url_encode",
    "sym:navigator_auth/mfa/types.py#trusted_cookie_kwargs"
  ]
}
```

## Implementation Notes

TASK-361 supplies AUTH_LOGIN_DEVICE_TTL in conf.py.

Normalize usernames with strip().lower() and UTF-8. Use raw HMAC-SHA256 digest bytes for the derived key. Encode binary fields as unpadded base64url and expiry as decimal Unix seconds.

## Implementation Blueprint

### Steps (in order)

1. Derive the key with the exact navigator-auth/login-device/v1 label to keep the signature domain separate.
2. Authenticate the version and first four fields before trusting any values. Reject invalid ASCII, lengths and timestamps safely.
3. Assert the cookie flags on a real aiohttp response to catch mistakes in the setter.

### `navigator_auth/libs/login_device.py` (CREATE)

```python
"""Issue and validate login device cookies independently of MFA."""
import hashlib
import hmac
import secrets
import time
from typing import Optional
from navigator_auth import conf as auth_conf
from navigator_auth.libs.b64url import b64url_encode
from aiohttp import web
from pydantic import BaseModel, ConfigDict
from navigator_auth.mfa.types import trusted_cookie_kwargs

DEVICE_COOKIE: str = "nav_login_device"
LOGIN_DEVICE_KEY: str = "_login_device"  #: transient userdata key, popped by finalize_login

class DeviceCookie(BaseModel):
    """A verified device cookie: owner tag, nonce and expiry (frozen)."""
    model_config = ConfigDict(frozen=True)
    owner: str
    nonce: str
    expires_at: int

def owner_tag(username: str) -> str:
    """Return the keyed, unpadded base64url tag of a normalized username (16 bytes)."""
    # FILL IN: HMAC the owner| prefix plus normalized name, truncate before encoding (AC 3).

def encode_device_cookie(username: str, *, now: Optional[float] = None) -> str:
    """Return a new `v1.<owner>.<nonce>.<exp>.<sig>` value valid for AUTH_LOGIN_DEVICE_TTL seconds."""
    # FILL IN: 16 fresh random bytes, integer expiry and full HMAC of the unsigned ASCII prefix (AC 3).

def decode_device_cookie(value: Optional[str], *, now: Optional[float] = None) -> Optional[DeviceCookie]:
    """Return the cookie when its format, signature (constant-time) and expiry hold; None otherwise.

    Never raises: any malformed, oversized (> 512 chars), tampered or expired value is None.
    """
    # FILL IN: Bound input first, check canonical fields and compare_digest, require now < exp (AC 4).

def set_device_cookie(response: web.StreamResponse, username: str) -> None:
    """Set DEVICE_COOKIE for `username` with trusted_cookie_kwargs(AUTH_LOGIN_DEVICE_TTL)."""
    # trusted_cookie_kwargs verified: navigator_auth/mfa/types.py:160
    response.set_cookie(DEVICE_COOKIE, encode_device_cookie(username),
                        **trusted_cookie_kwargs(auth_conf.AUTH_LOGIN_DEVICE_TTL))
```

**Why**: The only I/O boundary is applying cookie attributes to the caller’s response. The guard determines revocation.

### `tests/test_login_device.py` (CREATE)

```python
"""Device cookie contract at deterministic times."""
from aiohttp import web
from navigator_auth import conf as auth_conf
from navigator_auth.libs.login_device import (
    DEVICE_COOKIE, decode_device_cookie, encode_device_cookie, owner_tag, set_device_cookie,
)

def test_cookie_round_trip_and_owner() -> None:
    """an encoded cookie decodes to the owner tag of its username (case and spaces normalized)."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

def test_cookie_rejects_tampered_expired_malformed() -> None:
    """changed part, past `exp`, wrong part count, oversized value → `None`, no exception."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

def test_set_device_cookie_attributes() -> None:
    """`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, `Max-Age` = TTL."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).
```

**Why**: A fixed clock makes boundary expiry reproducible. Different nonces must still be generated at the same timestamp.

### FILL IN checklist

- [ ] Check owner tags on normalized Unicode names, fresh nonces and full signatures against §2.
- [ ] Test expiry equality, malformed and oversized (>512) input, changed fields and cookie flags.

## Acceptance Criteria

- [ ] AC 3 — The device cookie has the format and attributes of §2 and carries neither a username nor a session.
- [ ] AC 4 — A tampered, expired, malformed or oversized cookie is treated as no cookie and raises nothing.
- [ ] AC 5 — A cookie is trusted only for the username it was issued for.
- [ ] Repeated issuance for one owner yields independent nonces and no clear username.
- [ ] AC 38 — Stay within the declared targets and interfaces. The owner authorized §4 test files as edit sites. Add no dependencies.

## Validation Commands

- `pytest tests/test_login_device.py -q`

## Test Specification

Use explicit times, including zero. Assert rejection as None without exception, even for malformed non-ASCII input.

- `test_cookie_round_trip_and_owner` — an encoded cookie decodes to the owner tag of its username (case and spaces normalized)
- `test_cookie_rejects_tampered_expired_malformed` — changed part, past `exp`, wrong part count, oversized value → `None`, no exception
- `test_set_device_cookie_attributes` — `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, `Max-Age` = TTL

## Agent Instructions

1. Use the FEAT-140 feature worktree. Read `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md` and verify dependencies in `sdd/tasks/index/login-bruteforce-device-cookie-challenge.json`.
2. Recheck anchors, signatures and imports after dependencies land. Follow the SDD start procedure and record in-progress status before edits.
3. Complete the blueprint and remove all planning markers. Run each validation command separately. Save logs under `artifacts/logs/`.
4. Commit only declared files. Use `parrot sdd task finalize` with the implementation HEAD and actual completion evidence. Let it record the completion note and move the task.

## Completion Note


- Task: TASK-362
- Feature: login-bruteforce-device-cookie-challenge
- Implementation SHA: b2b4750f345d589a3d5b1d1d9214ef9e403f0e4c
- Closed at (UTC): 2026-12-27T10:26:39+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 259s · Tokens: n/a |
