# TASK-457: API-key JWT codec

**Feature**: FEAT-153 — API key as a Bearer JWT
**Spec**: `sdd/specs/apikey-bearer-jwt.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1. Every other code task of the feature signs or verifies the API-key JWT through this
module, so its names and return shapes are fixed here and are not renegotiable. The module holds no
request, database or backend state.

---

## Scope

**Ladder**: R7 · reuses `_independent_secret` (`navigator_auth/libs/hmac_keys.py:72`), PyJWT (`pyproject.toml:44`) · est. 55 LOC

- Create `navigator_auth/libs/apikey_jwt.py` with three constants and four functions (blueprint below).
- The signing key is `HMAC-SHA256(AUTH_DEVICE_API_KEY, b"navigator-auth:apikey-jwt")`. Never `SECRET_KEY`.
- The token: header `{"alg": "HS256", "typ": "apikey+jwt"}`; claims exactly `user_id`, `device_id`,
  `jti`, `exp`, `aud` (`"apikey"`).
- `decode_apikey_jwt` returns `None` for anything invalid and never raises on attacker-supplied text.
- Write `tests/test_apikey_jwt_codec.py`.

**NOT in scope**: reading a request header (TASK-460), the model and the endpoints (TASK-459), the
`jti` column (TASK-458). No setting is added.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/libs/apikey_jwt.py` | CREATE | The codec |
| `tests/test_apikey_jwt_codec.py` | CREATE | Unit tests |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
import jwt                                            # PyJWT; same import as navigator_auth/backends/token.py:10
from .hmac_keys import _independent_secret            # verified: navigator_auth/libs/hmac_keys.py:72
from navigator_auth import conf                       # tests: conf.SECRET_KEY (conf.py:382), conf.AUTH_DEVICE_API_KEY (conf.py:445)
from navigator_auth.exceptions import InvalidTokenSignature   # verified: navigator_auth/exceptions.py:149
from navigator_auth.backends.idp import IdentityProvider      # verified: navigator_auth/backends/idp/__init__.py:56
```

### Existing Signatures to Use
```python
# navigator_auth/libs/hmac_keys.py:72
def _independent_secret(name: str) -> str:
    """Return the conf secret *name*, required and shared with no other setting.
    Reads getattr(conf, name) at call time. Raises ConfigError."""
    # For "AUTH_DEVICE_API_KEY": exactly 32 ASCII bytes.

# navigator_auth/backends/idp/__init__.py:536
def decode_token(self, code: str, issuer: str = None, audience=None):   # raises InvalidTokenSignature on a bad signature
# It uses only self._verification_key (line 454), self.key_registry (property, line 425) and self.logger.

# PyJWT
jwt.encode(payload, key, algorithm="HS256", headers={"typ": ...}) -> str
jwt.decode(token, key, algorithms=[...], audience=..., options={"require": [...], "verify_exp": False}) -> dict
jwt.get_unverified_header(token) -> dict              # raises jwt.exceptions.DecodeError for non-JWT text
```

### Does NOT Exist
- ~~`navigator_auth.libs.apikey_jwt`~~ — this task creates it
- ~~`AUTH_APIKEY_JWT_SECRET`~~ or any setting for this feature — none is added
- ~~`derived_key()` for this purpose~~ — it derives from `SECRET_KEY` (`hmac_keys.py:58`); do not call it
- ~~`conf.AUTH_JWT_ALGORITHM` in this module~~ — the algorithm is the literal `"HS256"`

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/libs/apikey_jwt.py", "action": "CREATE"},
    {"path": "tests/test_apikey_jwt_codec.py", "action": "CREATE"}
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Synchronous, pure functions: no I/O, no logging of tokens or claims.
- `algorithms=[APIKEY_JWT_ALGORITHM]` pins the algorithm; a token with `alg` `none` or `HS512` must be `None`.
- `expired` is computed here and not by PyJWT (`verify_exp` off), because the caller needs the claims of
  an expired token to answer `apikey_expired` instead of `apikey_invalid`. No leeway.
- `device_id` is normalised with `str(UUID(...))` (lower-case), as `APIKeyAuth._decode_key` does
  (`navigator_auth/backends/api.py:273`).

### References in Codebase
- `navigator_auth/backends/api.py:269-275` — the "any failure means not a key" pattern
- `tests/test_apikey_authorization.py:600-651` — how tests patch `navigator_auth.conf.AUTH_DEVICE_API_KEY`

---

## Implementation Blueprint

### Steps (in order)
1. Create `navigator_auth/libs/apikey_jwt.py` from the block — *why*: TASK-459 and TASK-460 import these exact names.
2. Complete the two `FILL IN` markers in `decode_apikey_jwt` — *why*: they are the fail-closed checks of AC3/AC4.
3. Create `tests/test_apikey_jwt_codec.py` and complete its stubs — *why*: the rejection table is the security contract.
4. Run the Validation Commands.

### `navigator_auth/libs/apikey_jwt.py` (CREATE)
```python
"""API-key JWT (FEAT-153): the bearer form of a row of ``auth.api_keys``.

Signed with a key derived from ``AUTH_DEVICE_API_KEY``, never with ``SECRET_KEY``: no session,
OAuth2 or partner verifier can accept it, and this codec accepts nothing they sign.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone
from uuid import UUID

import jwt

from .hmac_keys import _independent_secret

APIKEY_JWT_TYP: str = "apikey+jwt"
APIKEY_JWT_AUDIENCE: str = "apikey"
APIKEY_JWT_ALGORITHM: str = "HS256"

_KEY_LABEL: bytes = b"navigator-auth:apikey-jwt"


def apikey_jwt_key() -> bytes:
    """Return the signing key: HMAC-SHA256 of ``AUTH_DEVICE_API_KEY`` over a fixed label.

    Raises:
        ConfigError: The secret is missing, malformed or shared with another setting.
    """
    secret = _independent_secret("AUTH_DEVICE_API_KEY").encode("utf-8")
    return hmac.new(secret, _KEY_LABEL, hashlib.sha256).digest()


def is_apikey_jwt(token: str) -> bool:
    """Tell whether the unverified JOSE header of ``token`` has typ ``APIKEY_JWT_TYP``.

    False for anything that is not a JWT. It proves nothing: it only selects the verifier.
    """
    try:
        return jwt.get_unverified_header(token).get("typ") == APIKEY_JWT_TYP
    except Exception:  # pylint: disable=W0703  # attacker-supplied text
        return False


def encode_apikey_jwt(*, user_id: int, device_id: UUID | str, jti: str, expires_at: datetime) -> str:
    """Sign the JWT of one key.

    Raises:
        ValueError: ``expires_at`` is None or naive, or ``jti`` is empty.
    """
    if expires_at is None or expires_at.tzinfo is None or not jti:
        raise ValueError("an API-key JWT needs a jti and an aware expiration")
    claims = {
        "user_id": int(user_id),
        "device_id": str(device_id),
        "jti": jti,
        "exp": expires_at,
        "aud": APIKEY_JWT_AUDIENCE,
    }
    return jwt.encode(claims, apikey_jwt_key(), algorithm=APIKEY_JWT_ALGORITHM, headers={"typ": APIKEY_JWT_TYP})


def decode_apikey_jwt(token: str) -> dict | None:
    """Return ``{"user_id": int, "device_id": str, "jti": str, "expired": bool}``, or None.

    None unless the signature verifies with ``apikey_jwt_key()`` and HS256 only, typ and aud are the
    API-key ones, and exp, jti, user_id and device_id are present and well formed. ``expired`` is True
    when exp is not in the future (no leeway). Never raises on attacker-supplied text.
    """
    if not is_apikey_jwt(token):
        return None
    try:
        claims = jwt.decode(
            token,
            apikey_jwt_key(),
            algorithms=[APIKEY_JWT_ALGORITHM],
            audience=APIKEY_JWT_AUDIENCE,
            options={"require": ["exp", "jti", "aud"], "verify_exp": False},
        )
        # FILL IN: reject (return None) unless claims["user_id"] is an int and not a bool, claims["jti"]
        #   is a non-empty str, and claims["device_id"] parses with UUID(str(...)) — bounded by AC3.
        # FILL IN: compute `expired` from claims["exp"] (a number of seconds since the epoch) against
        #   datetime.now(timezone.utc).timestamp(); expired when exp <= now — bounded by spec §2 Verification.
        raise NotImplementedError
    except Exception:  # pylint: disable=W0703  # attacker-supplied text: any failure means "not a key"
        return None
```
**Why this shape**: the constants and the four signatures are spec §3 Module 1. `ConfigError` from
`apikey_jwt_key()` inside `decode_apikey_jwt` is swallowed by the broad `except` on purpose: a
misconfigured secret must refuse the token, and `APIKeyAuth.on_startup` already fails at startup for the
same setting. Replace the `raise NotImplementedError` with the return of the dict; do not add a logger.

### `tests/test_apikey_jwt_codec.py` (CREATE)
```python
"""FEAT-153 — the API-key JWT codec: what it signs and everything it refuses."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import jwt
import pytest

from navigator_auth import conf
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.exceptions import InvalidTokenSignature
from navigator_auth.libs.apikey_jwt import (
    APIKEY_JWT_AUDIENCE,
    APIKEY_JWT_TYP,
    apikey_jwt_key,
    decode_apikey_jwt,
    encode_apikey_jwt,
    is_apikey_jwt,
)

SECRET = "0123456789abcdef0123456789abcdef"
DEVICE = "11111111-2222-3333-4444-555555555555"


@pytest.fixture(autouse=True)
def device_secret():
    """The codec reads the setting at call time."""
    with patch("navigator_auth.conf.AUTH_DEVICE_API_KEY", SECRET):
        yield


def _token(**overrides) -> str:
    values = {"user_id": 7, "device_id": DEVICE, "jti": "j-1", "expires_at": datetime.now(timezone.utc) + timedelta(days=1)}
    return encode_apikey_jwt(**{**values, **overrides})


def _forged(claims: dict, *, key=None, algorithm="HS256", typ=APIKEY_JWT_TYP) -> str:
    """Sign arbitrary claims the way an attacker (or another issuer) would."""
    return jwt.encode(claims, key or apikey_jwt_key(), algorithm=algorithm, headers={"typ": typ})


def test_codec_round_trip():
    token = _token()
    assert jwt.get_unverified_header(token) == {"alg": "HS256", "typ": APIKEY_JWT_TYP}
    assert decode_apikey_jwt(token) == {"user_id": 7, "device_id": DEVICE, "jti": "j-1", "expired": False}
    # FILL IN: assert the unverified claims are exactly {user_id, device_id, jti, exp, aud} — AC3


def test_codec_rejects():
    # FILL IN: parametrize; each case must decode to None — spec §4 row `test_codec_rejects`:
    #   signed with conf.SECRET_KEY; signed with another key; typ "JWT"; aud missing; aud "user";
    #   missing jti / exp / user_id / device_id; alg "HS512"; an unsigned token (alg "none");
    #   user_id "7" (str) and True (bool); device_id "not-a-uuid"; "garbage"; "".
    raise NotImplementedError


def test_codec_expired_flag():
    token = _token(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    assert decode_apikey_jwt(token)["expired"] is True


def test_is_apikey_jwt():
    assert is_apikey_jwt(_token()) is True
    # FILL IN: False for a session-style JWT (typ "JWT"), an opaque string and "" — spec §4


def test_encode_requires_aware_expiration_and_jti():
    # FILL IN: ValueError for expires_at=None, a naive datetime, and jti="" — skeleton docstring
    raise NotImplementedError


def test_session_decoder_refuses_apikey_jwt():
    idp = object.__new__(IdentityProvider)   # pattern: tests/test_login_attempts.py:932
    idp.logger = MagicMock()
    with pytest.raises(InvalidTokenSignature):
        idp.decode_token(_token())
```
**Why**: the rejection table is spec §4 `test_codec_rejects`; `test_session_decoder_refuses_apikey_jwt`
is AC4. If `decode_token` needs more attributes on the bare instance, set them on the instance; do not
build a full `IdentityProvider`.

### FILL IN checklist
- [ ] `apikey_jwt.py::decode_apikey_jwt` — type checks of `user_id`, `jti`, `device_id`; bounded by AC3
- [ ] `apikey_jwt.py::decode_apikey_jwt` — `expired`, no leeway; bounded by spec §2 Verification
- [ ] `test_apikey_jwt_codec.py::test_codec_round_trip` — exact claim set; AC3
- [ ] `test_apikey_jwt_codec.py::test_codec_rejects` — every listed case
- [ ] `test_apikey_jwt_codec.py::test_is_apikey_jwt` — the three false cases
- [ ] `test_apikey_jwt_codec.py::test_encode_requires_aware_expiration_and_jti`

---

## Acceptance Criteria

- [ ] `from navigator_auth.libs.apikey_jwt import APIKEY_JWT_TYP, APIKEY_JWT_AUDIENCE, APIKEY_JWT_ALGORITHM, apikey_jwt_key, is_apikey_jwt, encode_apikey_jwt, decode_apikey_jwt` works
- [ ] A token signed with `conf.SECRET_KEY` decodes to `None`; `IdentityProvider.decode_token` raises `InvalidTokenSignature` for an API-key JWT (spec AC4)
- [ ] Header and claim set are exactly those of spec AC3
- [ ] No symbol beyond the seven names above is public in the module
- [ ] `pytest tests/test_apikey_jwt_codec.py -q` passes; `darker` and the repository's linters report nothing on the two files

---

## Validation Commands

- `pytest tests/test_apikey_jwt_codec.py -q`

---

## Test Specification

The scaffold is the `tests/test_apikey_jwt_codec.py` block of the blueprint.

---

## Agent Instructions

1. Work in the FEAT-153 feature worktree
   (`parrot sdd worktree ensure --slug apikey-bearer-jwt --feature-id FEAT-153`), never on `dev`.
2. Read spec §2 Overview and §3 Module 1.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Implement from the blueprint, complete every `FILL IN`, run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-457 apikey-bearer-jwt verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-457
- Feature: apikey-bearer-jwt
- Implementation SHA: 2db4562b51f6fdb913b05899e6f3945c74a5e340
- Closed at (UTC): 2026-12-31T19:12:23+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 116s · Tokens: n/a |
