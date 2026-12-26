# TASK-319: CredentialHandshake: single-use keys and encrypted envelopes

**Feature**: FEAT-135 — BasicAuth — hard cut of plaintext GET and encrypted credentials
**Spec**: `sdd/specs/basicauth-hardcut-get-encrypted-credentials.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 2 and §2 (handshake, envelope). This module owns the cryptography and the single-use key store. It knows nothing about HTTP or `BasicAuth`. The wire format is a contract: TASK-321 and TASK-322 implement the other side of it in JavaScript.

---

## Scope

**Ladder**: R7 · reuses `cryptography` (`pyproject.toml:60`), pool ownership of `LoginAttemptGuard` (`navigator_auth/libs/login_attempts.py:104`), `InvalidAuth` (`navigator_auth/exceptions.py:78`) · est. 110 LOC

- Create `CredentialHandshake` with `create()`, `open()`, `close()` and the four public constants.
- Create its tests, with the `make_envelope` helper that TASK-320 imports.

**NOT in scope**: routes, rate limit, status 503 mapping (TASK-320).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/libs/credential_envelope.py` | CREATE | Handshake store and envelope opening |
| `tests/test_credential_envelope.py` | CREATE | Unit tests and the `make_envelope` helper |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `a193a89` (dev). Use these names verbatim and verify anything not listed before using it.

### Verified Imports
```python
import redis.asyncio as aioredis                                   # verified: navigator_auth/libs/login_attempts.py:23
from .. import conf as auth_conf                                   # verified: navigator_auth/libs/login_attempts.py:26
from ..exceptions import InvalidAuth                               # verified: navigator_auth/exceptions.py:78
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF           # all four run in the project venv (cryptography 51.0.1)
```

### Existing Signatures to Use
```python
# navigator_auth/exceptions.py:78
class InvalidAuth(AuthException):
    def __init__(self, message: str = None, status=401): ...       # exposes .message and .status

# navigator_auth/conf.py:358
REDIS_AUTH_URL

# navigator_auth/libs/login_attempts.py:104-110 — the pool pattern to copy
self._owns_pool = pool is None and self.enabled
pool = aioredis.ConnectionPool.from_url(auth_conf.REDIS_AUTH_URL, decode_responses=True, encoding="utf-8")
# :223 close() disconnects the pool only when owned
```

### Does NOT Exist
- ~~`navigator_auth.libs.credential_envelope`~~ — created here
- ~~`navigator_auth.libs.cipher.Cipher` for this~~ — no key agreement, no authenticated encryption; do not use it
- ~~`fakeredis`~~ — not installed; the tests use the configured Redis
- ~~`pytest-timeout`~~ — not installed; never pass `--timeout`

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/libs/credential_envelope.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_credential_envelope.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/exceptions.py#InvalidAuth"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- The module below was run at task time against Redis 7: round trip, replay, tampering of each part, malformed input and TTL all behave as specified.
- Read-and-delete uses `GET` + `DEL` in one `MULTI`, not `GETDEL`, because it works on every Redis version (spec §7).
- `base64.urlsafe_b64decode` silently drops invalid characters, so `_unb64url` checks the alphabet first.
- Never log the envelope, the plaintext or the record (AC 12). `from None` keeps the cause out of tracebacks (AC 7).
- **New symbols allowed**: only those the spec §3 skeletons declare, plus underscore-private helpers.

---

## Implementation Blueprint

### Steps (in order)
1. Write the module from its three blocks — *why*: they are consecutive parts of one file, split only for size.
2. Write the test file, then complete its `FILL IN` tests — *why*: TASK-320 imports `make_envelope` from it.
3. Run the validation command with Redis up.

### `navigator_auth/libs/credential_envelope.py` (CREATE) — part 1 of 3
```python
"""Encrypted BasicAuth credentials: single-use handshake keys and envelopes.

The server publishes an ephemeral P-256 public key (:meth:`CredentialHandshake.create`).
The client derives a shared key (ECDH + HKDF-SHA256), encrypts username and
password with AES-256-GCM and sends one string::

    v1.<kid>.<epk>.<iv>.<ciphertext>

:meth:`CredentialHandshake.open` consumes the private key and decrypts it. Every
part is base64url without padding. This is not a replacement for TLS: the
handshake response is not authenticated.
"""

import base64
import json
import re
import secrets
from typing import Optional

import redis.asyncio as aioredis
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .. import conf as auth_conf
from ..exceptions import InvalidAuth

ENVELOPE_FIELD: str = "credentials"  #: request field that carries the envelope
HANDSHAKE_TTL: int = 120  #: seconds a handshake key can be used
HANDSHAKE_KEY_PREFIX: str = "auth:basic:handshake:"
ENVELOPE_MAX_LENGTH: int = 4096

_ALG = "ECDH-P256+HKDF-SHA256+A256GCM"
_VERSION = "v1"
_HKDF_INFO = b"navigator-auth/basic-login/v1"
_KID_BYTES = 16
_POINT_BYTES = 65
_IV_BYTES = 12
_B64URL = re.compile(r"[A-Za-z0-9_-]+")


def _b64url(data: bytes) -> str:
    """Encode as base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64url(text: str) -> bytes:
    """Decode unpadded base64url, refusing characters the stdlib would skip."""
    if not _B64URL.fullmatch(text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _refused() -> InvalidAuth:
    """Build the only error an envelope failure produces, whatever the cause."""
    return InvalidAuth("Invalid encrypted credentials", status=400)
```
**Why this shape**: the four public constants and their values are fixed by spec §3. `_refused()` is the single place that builds the error, so no failure can be told apart (AC 7).

### `navigator_auth/libs/credential_envelope.py` — part 2 of 3 (append, two blank lines before)
```python
class CredentialHandshake:
    """Single-use ECDH P-256 handshake keys and AES-256-GCM credential envelopes.

    Args:
        pool: Redis connection pool. When omitted, one is created from
            ``REDIS_AUTH_URL`` and closed by :meth:`close`.
    """

    def __init__(self, pool: Optional[aioredis.ConnectionPool] = None) -> None:
        self._owns_pool = pool is None
        if pool is None:
            pool = aioredis.ConnectionPool.from_url(
                auth_conf.REDIS_AUTH_URL, decode_responses=True, encoding="utf-8"
            )
        #: Public: BasicAuth shares it with the handshake rate limiter.
        self.pool: aioredis.ConnectionPool = pool

    async def create(self) -> dict:
        """Generate a key pair and store the private key for ``HANDSHAKE_TTL`` seconds.

        Returns:
            ``{"kid", "alg", "public_key", "expires_in"}`` for the client.

        Raises:
            redis.exceptions.RedisError: The store is unavailable.
        """
        private_key = ec.generate_private_key(ec.SECP256R1())
        kid = _b64url(secrets.token_bytes(_KID_BYTES))
        record = base64.b64encode(
            private_key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        ).decode("ascii")
        async with aioredis.Redis(connection_pool=self.pool) as redis:
            await redis.set(f"{HANDSHAKE_KEY_PREFIX}{kid}", record, ex=HANDSHAKE_TTL)
        point = private_key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return {"kid": kid, "alg": _ALG, "public_key": _b64url(point), "expires_in": HANDSHAKE_TTL}
```
**Why this shape**: `pool` is public because `BasicAuth` shares it with the rate limiter. A `RedisError` is not caught: the caller answers 503.

### `navigator_auth/libs/credential_envelope.py` — part 3 of 3 (append inside the class)
```python
    async def open(self, envelope: str, fields: tuple[str, str]) -> tuple[str, str]:
        """Consume the handshake key and decrypt an envelope.

        The key is read and deleted atomically before decryption, so a ``kid``
        works once even when decryption then fails.

        Args:
            envelope: The ``v1.<kid>.<epk>.<iv>.<ciphertext>`` string.
            fields: Username and password attribute names expected in the plaintext.

        Returns:
            The username and password, both non-empty strings.

        Raises:
            InvalidAuth: Status 400 and one generic message for any invalid envelope.
            redis.exceptions.RedisError: The store is unavailable.
        """
        if not isinstance(envelope, str) or len(envelope) > ENVELOPE_MAX_LENGTH:
            raise _refused()
        parts = envelope.split(".")
        if len(parts) != 5 or parts[0] != _VERSION:
            raise _refused()
        kid = parts[1]
        try:
            kid_raw, epk, iv, ciphertext = (_unb64url(part) for part in parts[1:])
        except ValueError:
            raise _refused() from None
        if (len(kid_raw), len(epk), len(iv)) != (_KID_BYTES, _POINT_BYTES, _IV_BYTES):
            raise _refused()
        record = await self._consume(kid)
        if not record:
            raise _refused()
        try:
            private_key = serialization.load_der_private_key(base64.b64decode(record), password=None)
            client_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), epk)
            key = HKDF(
                algorithm=hashes.SHA256(), length=32, salt=kid.encode("utf-8"), info=_HKDF_INFO
            ).derive(private_key.exchange(ec.ECDH(), client_key))
            aad = ".".join(parts[:3]).encode("utf-8")
            payload = json.loads(AESGCM(key).decrypt(iv, ciphertext, aad))
        except (InvalidTag, ValueError, TypeError, RecursionError):
            raise _refused() from None
        if not isinstance(payload, dict):
            raise _refused()
        username, password = (payload.get(field) for field in fields)
        if not (isinstance(username, str) and username and isinstance(password, str) and password):
            raise _refused()
        return username, password

    async def _consume(self, kid: str) -> Optional[str]:
        """Read and delete a handshake record in one MULTI transaction."""
        key = f"{HANDSHAKE_KEY_PREFIX}{kid}"
        async with aioredis.Redis(connection_pool=self.pool) as redis:
            async with redis.pipeline(transaction=True) as pipe:
                record, _ = await pipe.get(key).delete(key).execute()
        return record

    async def close(self) -> None:
        """Disconnect the pool when this instance created it."""
        if self._owns_pool:
            await self.pool.disconnect()
```
**Why this shape**: the order matters. Shape checks come first and do not touch Redis; then the key is consumed; only then is the point parsed and the tag checked. A tampered envelope therefore burns its `kid` (AC 6). The additional data is the first three parts exactly as sent.

### `tests/test_credential_envelope.py` (CREATE) — part 1 of 2
```python
"""CredentialHandshake: single-use handshake keys and encrypted BasicAuth envelopes."""

import base64
import json
import os

import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from navigator_auth.exceptions import InvalidAuth
from navigator_auth.libs.credential_envelope import (
    ENVELOPE_MAX_LENGTH,
    HANDSHAKE_KEY_PREFIX,
    HANDSHAKE_TTL,
    CredentialHandshake,
)

FIELDS = ("username", "password")


def b64url(data: bytes) -> str:
    """Encode as base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text: str) -> bytes:
    """Decode unpadded base64url."""
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def seal(handshake: dict, plaintext: bytes) -> str:
    """Play the client: encrypt raw plaintext bytes for a handshake."""
    private = ec.generate_private_key(ec.SECP256R1())
    server = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64url(handshake["public_key"]))
    kid = handshake["kid"]
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=kid.encode(), info=b"navigator-auth/basic-login/v1"
    ).derive(private.exchange(ec.ECDH(), server))
    point = private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    header = f"v1.{kid}.{b64url(point)}"
    iv = os.urandom(12)
    return f"{header}.{b64url(iv)}.{b64url(AESGCM(key).encrypt(iv, plaintext, header.encode()))}"


def make_envelope(handshake: dict, username: str, password: str) -> str:
    """Build the envelope of a login. Imported by the other test modules."""
    return seal(handshake, json.dumps({"username": username, "password": password}).encode())
```

### `tests/test_credential_envelope.py` — part 2 of 2 (append)
```python
@pytest_asyncio.fixture
async def store():
    """A CredentialHandshake on the configured Redis (REDIS_AUTH_URL)."""
    handshake = CredentialHandshake()
    yield handshake
    await handshake.close()


async def assert_refused(store: CredentialHandshake, envelope) -> None:
    """The envelope is refused with the one generic 400 error."""
    with pytest.raises(InvalidAuth) as info:
        await store.open(envelope, FIELDS)
    assert info.value.status == 400
    assert info.value.message == "Invalid encrypted credentials"


@pytest.mark.asyncio
async def test_roundtrip_returns_username_and_password(store):
    envelope = make_envelope(await store.create(), "ana", "contraseña ✓")
    assert await store.open(envelope, FIELDS) == ("ana", "contraseña ✓")


@pytest.mark.asyncio
@pytest.mark.parametrize("index", [1, 2, 3, 4], ids=["kid", "epk", "iv", "ciphertext"])
async def test_tampered_ciphertext_or_aad_is_rejected(store, index):
    envelope = make_envelope(await store.create(), "ana", "secret")
    parts = envelope.split(".")
    raw = bytearray(unb64url(parts[index]))
    raw[-1] ^= 1
    parts[index] = b64url(bytes(raw))
    await assert_refused(store, ".".join(parts))
    if index != 1:  # a modified kid names another key; the original one is untouched
        await assert_refused(store, envelope)


# FILL IN: test_kid_is_single_use — the second open() of one envelope is refused; bounded by AC 5
# FILL IN: test_expired_or_unknown_kid_is_rejected — delete HANDSHAKE_KEY_PREFIX + kid through store.pool, then open; bounded by AC 5
# FILL IN: test_malformed_envelope_is_rejected — parametrize: None, 7, "", wrong version, 4 parts, a character outside
#          base64url, longer than ENVELOPE_MAX_LENGTH, and a 65-byte epk that is not on the curve; bounded by AC 7
# FILL IN: test_plaintext_must_be_object_with_both_fields — seal() with b"[]", b"{", a missing field, an empty password
#          and b"\xff"; bounded by the open() docstring
# FILL IN: test_handshake_record_has_ttl — 0 < ttl <= HANDSHAKE_TTL; bounded by AC 3
```
**Why**: `seal()` takes raw bytes so the malformed-plaintext test can reuse it. Tampering flips a *decoded* byte: changing the last base64 character may only change unused bits, and the test would then fail at random.

### FILL IN checklist
- [ ] `tests/test_credential_envelope.py` — five tests; bounded by the AC named in each marker

---

## Acceptance Criteria

- [ ] Spec AC 5, AC 6 and AC 7 hold at this level.
- [ ] The stored key has a TTL of at most 120 s (AC 3).
- [ ] No log call in the module (AC 12).
- [ ] All seven tests of spec §4 for M2 exist and pass.
- [ ] `ruff check navigator_auth/libs/credential_envelope.py` is clean.

---

## Validation Commands

- `pytest tests/test_credential_envelope.py -q`

---

## Test Specification

See the blueprint. Redis must be reachable at `REDIS_AUTH_URL`; without it the store tests fail with `ConnectionError`.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug basicauth-hardcut-get-encrypted-credentials --feature-id FEAT-135`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/basicauth-hardcut-get-encrypted-credentials.json`
4. **Verify the Codebase Contract** before writing any code; if a line number moved, re-locate the anchor and update the contract first
5. **Update status** in `sdd/tasks/index/basicauth-hardcut-get-encrypted-credentials.json` → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** from the Implementation Blueprint; complete every `# FILL IN:` marker; never change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-319 basicauth-hardcut-get-encrypted-credentials verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-319
- Feature: basicauth-hardcut-get-encrypted-credentials
- Implementation SHA: 6915fcc3a552f7332ff7567605d340ef994f9d8e
- Closed at (UTC): 2026-12-26T16:40:58+00:00
- Fix commits: 6915fcc3a552f7332ff7567605d340ef994f9d8e

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 3 · Duration: 782s · Tokens: n/a |
