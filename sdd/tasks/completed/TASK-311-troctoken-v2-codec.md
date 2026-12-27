# TASK-311: `TrocTokenCodec`: closed JWE profile and claim validation

**Feature**: FEAT-134 — TrocToken v2 — AES-256-GCM and mandatory key replacement
**Spec**: `sdd/specs/troctoken-v2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-310
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 2 and the §2 "Wire profile". One pure, synchronous codec opens and issues the only accepted wire
format. Login (TASK-312) and both middleware paths (TASK-312, TASK-314) share it, so a rule enforced here holds everywhere.

---

## Scope

**Ladder**: R7 · reuses AESGCM `pyproject.toml:60` and `navigator_auth/libs/token_age.py:19` · est. ~155 LOC

- Create `TrocTokenCodec` with `issue_troc_login` and `open`.
- Enforce the closed profile: size bound, five segments, canonical encodings, exact protected header, one key by `kid`, authentication before claims.
- Validate claims against the trusted record: issuer, audience, purpose, subject policy, times, retiring cutoff, `jti`.
- Test against the independent `jwcrypto` vectors below and against a second AES-GCM implementation.

**NOT in scope**: HTTP, Redis and user lookup (TASK-312). Any general JOSE API, algorithm negotiation or compression.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/libs/troctoken.py` | CREATE | The codec |
| `tests/test_troctoken_iat.py` | MODIFY | Interoperability, bounds and claim contract |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `30d8575` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers in files an earlier task edits will have moved: locate the anchor by its text.

### Verified Imports
```python
from cryptography.exceptions import InvalidTag                       # cryptography>=41.0, pyproject.toml:60
from cryptography.hazmat.primitives.ciphers.aead import AESGCM       # cryptography>=41.0, pyproject.toml:60
from .. import conf                                                  # verified: navigator_auth/libs/hmac_keys.py:14
from ..exceptions import AuthException, ConfigError, InvalidAuth     # verified: navigator_auth/exceptions.py:6,45,78
from .token_age import check_issued_at                               # verified: navigator_auth/libs/token_age.py:19
from .troc_keys import LOGIN, TrocKeyRing, _b64url_decode, _b64url_encode, _strict_json  # created by TASK-310
from Crypto.Cipher import AES   # tests only, second implementation; verified: navigator_auth/libs/cipher.pyx:7
```

### Existing Signatures to Use
```python
# navigator_auth/libs/token_age.py:19
def check_issued_at(payload, max_age, leeway=ISSUED_AT_LEEWAY, now=None) -> float
#   accepts numeric strings and floats: check for a strict int BEFORE calling it. Raises AuthExpired or InvalidAuth.
# navigator_auth/libs/troc_keys.py (TASK-310)
class TrocKeyRing:
    def issuing(self) -> tuple[str, bytes]
    def resolve(self, kid: str, purpose: str, now: int) -> tuple[str, bytes, frozenset[int] | None]
    def _issue_cutoff(self, kid: str) -> int | None
    _audience: str
    _local_issuer: str
```

### Does NOT Exist
- ~~`TrocTokenCodec`~~ — created here
- ~~`jwcrypto`, `authlib`, `python-jose`~~ — not installed and not to be added; the vectors were made outside this environment
- ~~a deterministic-nonce parameter~~ — must never exist in the production API

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/libs/troctoken.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_troctoken_iat.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/libs/token_age.py#check_issued_at"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Every rejection is the same `InvalidAuth("Invalid Token")` raised `from None`. The caller must not learn which check failed.
- The AAD is the protected segment exactly as received, as ASCII bytes. Never re-serialize it.
- `type(x) is int` is the integer check: `isinstance(True, int)` is true.
- Take one clock sample per `open` call.
- Display claims are limited to the fixed three names even if `TROCTOKEN_ALLOWED_CLAIMS` lists more.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Write `_split` and the header check — *why*: nothing may reach a key lookup before the shape is bounded.
2. Write `open` — *why*: authentication must come before any claim is trusted.
3. Write `issue_troc_login` — *why*: it reuses the same constants, so issuer and reader cannot drift.
4. Add the vectors and negative tests — *why*: a round trip alone cannot show interoperability.

### `navigator_auth/libs/troctoken.py` (CREATE) — framing and issuance
```python
"""TrocToken v2: JWE Compact, ``dir`` + ``A256GCM``, one closed profile."""

from __future__ import annotations

import json
import os
import re
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import conf
from ..exceptions import AuthException, ConfigError, InvalidAuth
from .token_age import check_issued_at
from .troc_keys import LOGIN, TrocKeyRing, _b64url_decode, _b64url_encode, _strict_json

_MAX_TOKEN = 4096
_MAX_LIFETIME = 300
_SKEW = 30
_IV_BYTES, _TAG_BYTES, _JTI_BYTES = 12, 16, 16
_HEADER = {"alg": "dir", "enc": "A256GCM", "typ": "troctoken-v2"}
_SUBJECT = re.compile(r"[1-9][0-9]{0,18}", re.ASCII)
_MAX_USER_ID = 2**63 - 1
_DISPLAY_CLAIMS = frozenset({"firstName", "lastName", "timestamp"})


def _split(token: str) -> tuple[bytes, dict, bytes, bytes]:
    """Return AAD, protected header, IV and ciphertext+tag; ``ValueError`` on any other framing."""
    if not isinstance(token, str) or len(token) > _MAX_TOKEN or not token.isascii():
        raise ValueError("size or charset")
    protected, encrypted_key, iv, ciphertext, tag = token.split(".")
    if encrypted_key:
        raise ValueError("encrypted key must be empty")
    header = _strict_json(_b64url_decode(protected))
    if header.keys() != _HEADER.keys() | {"kid"} or any(header[k] != v for k, v in _HEADER.items()):
        raise ValueError("header")
    if not isinstance(header["kid"], str):
        raise ValueError("kid")
    raw_iv, raw_tag = _b64url_decode(iv), _b64url_decode(tag)
    if len(raw_iv) != _IV_BYTES or len(raw_tag) != _TAG_BYTES:
        raise ValueError("iv or tag length")
    return protected.encode("ascii"), header, raw_iv, _b64url_decode(ciphertext) + raw_tag


class TrocTokenCodec:
    """Validate the closed §2 profile, independent of HTTP and storage."""

    def __init__(self, ring: TrocKeyRing, max_age: int):
        """Reject lifetimes outside 1..300 seconds before service starts."""
        if type(max_age) is not int or not 1 <= max_age <= _MAX_LIFETIME:
            raise ConfigError("TROCTOKEN_MAX_AGE must be between 1 and 300 seconds")
        self._ring = ring
        self._max_age = max_age

    def issue_troc_login(self, user_id: int) -> tuple[str, int]:
        """Issue for one validated local user. Return compact ticket and exp or fail closed."""
        if type(user_id) is not int or not 1 <= user_id <= _MAX_USER_ID:
            raise InvalidAuth("Invalid subject")
        kid, key = self._ring.issuing()
        now = int(time.time())
        claims = {
            "iss": self._ring._local_issuer, "aud": self._ring._audience, "purpose": LOGIN,
            "sub": str(user_id), "iat": now, "exp": now + self._max_age,
            "jti": _b64url_encode(os.urandom(_JTI_BYTES)),
        }
        protected = _b64url_encode(json.dumps({**_HEADER, "kid": kid}, separators=(",", ":")).encode())
        iv = os.urandom(_IV_BYTES)
        sealed = AESGCM(key).encrypt(iv, json.dumps(claims, separators=(",", ":")).encode(), protected.encode())
        parts = (protected, "", _b64url_encode(iv), _b64url_encode(sealed[:-_TAG_BYTES]),
                 _b64url_encode(sealed[-_TAG_BYTES:]))
        return ".".join(parts), claims["exp"]
```
**Why**: `token.split(".")` unpacked into five names raises `ValueError` for any other count. The budget unit is spent by `issuing()` before encryption, so a failure still counts.

### `navigator_auth/libs/troctoken.py` (CREATE) — open (method of `TrocTokenCodec`)
```python
    def open(self, token: str, *, purpose: str) -> dict:
        """Authenticate once, enforce issuer, audience, subject, purpose and time, project safe fields or raise InvalidAuth."""
        now = time.time()
        try:
            aad, header, iv, sealed = _split(token)
            issuer, key, subjects = self._ring.resolve(header["kid"], purpose, int(now))
            claims = _strict_json(AESGCM(key).decrypt(iv, sealed, aad))
            self._check_claims(claims, issuer, purpose, subjects, header["kid"], now)
        except (AuthException, InvalidTag, ValueError, TypeError, KeyError, RecursionError):
            raise InvalidAuth("Invalid Token") from None
        required = ("iss", "aud", "purpose", "sub", "iat", "exp", "jti")
        safe = {name: claims[name] for name in required}
        for name in _DISPLAY_CLAIMS & conf.TROCTOKEN_ALLOWED_CLAIMS:
            if isinstance(claims.get(name), str):
                safe[name] = claims[name]
        return safe

    def _check_claims(self, claims: dict, issuer: str, purpose: str, subjects, kid: str, now: float) -> None:
        """Raise unless the authenticated claims match the trusted record."""
        if (claims["iss"], claims["aud"], claims["purpose"]) != (issuer, self._ring._audience, purpose):
            raise ValueError("context")
        sub, iat, exp = claims["sub"], claims["iat"], claims["exp"]
        if type(iat) is not int or type(exp) is not int:
            raise ValueError("times")
        check_issued_at(claims, self._max_age, leeway=_SKEW, now=now)
        # FILL IN: iat < exp <= iat + self._max_age and now < exp, with no skew after expiry — spec §2 wire rule 4
        # FILL IN: sub is a str matching _SUBJECT, int(sub) <= _MAX_USER_ID and in subjects when that is not None
        # FILL IN: jti decodes with _b64url_decode to exactly _JTI_BYTES bytes
        # FILL IN: with a retiring key, iat <= self._ring._issue_cutoff(kid) + _SKEW — spec "Planned v2 rotation"
```
**Why**: Catching `AuthException` covers both `AuthExpired` from the age helper and `InvalidAuth` from `resolve`, so expiry looks the same as any other failure.

### `tests/test_troctoken_iat.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'def test_default_max_age_is_30_days():' tests/test_troctoken_iat.py)
# INSERT ABOVE the "backend" fixture that follows `def test_default_max_age_is_30_days():` (verified: tests/test_troctoken_iat.py:62)
# Produced with jwcrypto 1.6.4 on 2026-12-26, outside this environment. Throwaway keys:
# bytes 0..31 (login) and 32..63 (access). iat=1800000000, exp=1800000300, sub="42",
# aud="navigator-auth-test", jti="AAECAwQFBgcICQoLDA0ODw".
LOGIN_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"  # kid test-login-1, iss navigator-test
LOGIN_VECTOR = (
    "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoidHJvY3Rva2VuLXYyIiwia2lkIjoidGVzdC1sb2dpbi0xIn0."
    ".-eYFs-SjUbtKebRf.imIRThUHmFg9MHryzOHAOR9Xmsmn7Vy_b9XqLes3p5i1ql50ZXGAlL7FYYtoJxz56fbTgv4AETwv_a"
    "5QiBeChl7FzJD6HsJBx6faXCiDxNrk4nzUuIgAgE-bz4_4mwL902j1_aj_UMSEUYXtO7CJ4ulvXvaRCyXN3tth5lT4ev8mGo"
    "bhT1_k5tUVuEEze4B3D6I.wQ_BiPQAVTCNeQuBqzvNxg"
)
ACCESS_KEY = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"  # kid test-access-1, iss partner-test
ACCESS_VECTOR = (
    "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoidHJvY3Rva2VuLXYyIiwia2lkIjoidGVzdC1hY2Nlc3MtMSJ9"
    "..l3zKORlyEf7zEpTl.9tLkyz6PUViOmVklMWAyYyp1kkjwjhySMzetFqEwwRelbtR_GxptKXnbQSSt7UXN3AI9EEbTegysB"
    "dG_P6xpbT1XXV0B4AuT66dbqlLzZmeE9EBJ72WVj6-F9Ymy22cpFMCPKALs1oTcVX9VWetNNIguT7FkE-5Y2oTdRega5wVvx"
    "_zeukXubeyVeXj1opZ5vg.q1uu00dm5dIytmmxIN49_A"
)

# FILL IN: codec fixture — patch conf.TROCTOKEN_KEYRING/TROCTOKEN_ISSUE_BUDGET with both keys (access
#   subjects [42]), build TrocTokenCodec(TrocKeyRing.from_config(), 300), freeze troctoken.time.time at NOW + 10
# FILL IN: both vectors open with their own purpose and fail with the other
# FILL IN: a locally issued ticket decrypts with Crypto.Cipher.AES.new(key, AES.MODE_GCM, nonce=iv), AAD = segment 0
# FILL IN: two tickets have different IVs and jti; the encrypted-key segment is empty
# FILL IN: negative framing — 4097 chars, 4/6 segments, padding, noncanonical trailing bits, upper-cased token,
#   duplicate/extra/missing header member, changed header, IV, ciphertext and tag
# FILL IN: negative claims — iss, aud, purpose, sub ("0", "042", 42, 2**63, not listed), iat/exp as bool, float, str,
#   exp == now, lifetime 301, iat == now + 31, jti of 15 bytes, duplicate member, retiring cutoff + 31
# FILL IN: "superuser" and "groups" never appear in the result, even when TROCTOKEN_ALLOWED_CLAIMS lists them
# — bounded by spec §4 "Interoperability and bounds", "Claim contract", AC2, AC4
```
**Why**: TASK-309 renames the anchor test to `test_default_max_age_is_300_seconds`; insert after that test. `NOW` in this file is already 1800000000. The vectors come from another implementation, which is the interoperability evidence AC2 asks for.

### FILL IN checklist
- [ ] `troctoken.py::_check_claims` — expiry, subject, jti and cutoff rules; bounded by spec §2 wire rule 4
- [ ] `test_troctoken_iat.py` — fixture, interoperability, framing and claim cases; bounded by AC2 and AC4

---

## Acceptance Criteria

- [ ] Both `jwcrypto` vectors open, and a second AES-GCM implementation opens local output (spec AC2).
- [ ] Any changed byte in header, IV, ciphertext or tag is rejected with the same error as every other failure.
- [ ] No claim outside the seven protocol fields and the three display fields is returned.
- [ ] A `max_age` of 0, 301 or 2592000 raises `ConfigError`.

---

## Validation Commands

- `pytest tests/test_troctoken_iat.py -q`

---

## Test Specification

See the `tests/test_troctoken_iat.py` block. To seal invalid claims, write a test-only helper around `AESGCM`; never add a hook to the codec.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug troctoken-v2 --feature-id FEAT-134`).
2. Read the spec §2 and this task's module in §3; check that every Depends-on task is `"done"` in `sdd/tasks/index/troctoken-v2.json`.
3. Re-verify the Codebase Contract, then implement from the blueprint and complete every `# FILL IN:`.
4. `source .venv/bin/activate` before any Python command; run the Validation Commands.
5. Commit only the files listed above; close with `parrot sdd task close TASK-311 troctoken-v2 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-311
- Feature: troctoken-v2
- Implementation SHA: 3d4ab9038d8ea2045792ed58f19a012b28da3927
- Closed at (UTC): 2026-12-26T16:23:43+00:00
- Fix commits: 3d4ab9038d8ea2045792ed58f19a012b28da3927

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| host_deferred | tests/test_troctoken_jti.py and tests/test_session_invalidation.py Redis tests :: command=pytest tests/test_troctoken_jti.py tests/test_session_invalidation.py -q :: prerequisite=reachable Redis server |
| review_feedback | coder-feedback:ac4555d998727f6b8edab9bf (oversized iat now uniform InvalidAuth; fix 3d4ab90; 56 tests pass) |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 396.9s · Tokens: n/a |
