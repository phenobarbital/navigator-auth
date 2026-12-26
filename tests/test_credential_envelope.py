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
        algorithm=hashes.SHA256(),
        length=32,
        salt=kid.encode(),
        info=b"navigator-auth/basic-login/v1",
    ).derive(private.exchange(ec.ECDH(), server))
    point = private.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    header = f"v1.{kid}.{b64url(point)}"
    iv = os.urandom(12)
    return f"{header}.{b64url(iv)}.{b64url(AESGCM(key).encrypt(iv, plaintext, header.encode()))}"


def make_envelope(handshake: dict, username: str, password: str) -> str:
    """Build the envelope of a login. Imported by the other test modules."""
    return seal(handshake, json.dumps({"username": username, "password": password}).encode())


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


@pytest.mark.asyncio
async def test_non_canonical_ciphertext_spelling_is_rejected(store):
    """Another spelling of the same ciphertext bytes is a modified envelope."""
    # {"username": "ana", "password": "secret"} plus the tag is 57 + extra bytes;
    # pick a password that leaves unused bits in the last base64url character.
    for password in ("secret", "secret1", "secret12"):
        envelope = make_envelope(await store.create(), "ana", password)
        head, ciphertext = envelope.rsplit(".", 1)
        if len(ciphertext) % 4:
            break
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    other = ciphertext[:-1] + alphabet[alphabet.index(ciphertext[-1]) ^ 1]
    assert other != ciphertext
    assert unb64url(other) == unb64url(ciphertext)
    await assert_refused(store, f"{head}.{other}")


@pytest.mark.asyncio
async def test_kid_is_single_use(store):
    envelope = make_envelope(await store.create(), "ana", "secret")
    assert await store.open(envelope, FIELDS) == ("ana", "secret")
    await assert_refused(store, envelope)


@pytest.mark.asyncio
async def test_expired_or_unknown_kid_is_rejected(store):
    handshake = await store.create()
    async with aioredis.Redis(connection_pool=store.pool) as redis:
        await redis.delete(f"{HANDSHAKE_KEY_PREFIX}{handshake['kid']}")
    await assert_refused(store, make_envelope(handshake, "ana", "secret"))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "envelope",
    [
        None,
        7,
        "",
        "v2.a.b.c.d",
        "v1.a.b.c",
        "v1.a!.b.c.d",
        "x" * (ENVELOPE_MAX_LENGTH + 1),
        "off_curve_epk",
    ],
)
async def test_malformed_envelope_is_rejected(store, envelope):
    if envelope == "off_curve_epk":
        handshake = await store.create()
        envelope = ".".join(
            [
                "v1",
                handshake["kid"],
                b64url(b"\x04" + b"\0" * 64),  # uncompressed form of (0, 0), not on P-256
                b64url(b"i" * 12),
                b64url(b"ciphertext"),
            ]
        )
    await assert_refused(store, envelope)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "plaintext",
    [
        b"[]",
        b"{",
        json.dumps({"username": "ana"}).encode(),
        json.dumps({"username": "ana", "password": ""}).encode(),
        b"\xff",
    ],
)
async def test_plaintext_must_be_object_with_both_fields(store, plaintext):
    await assert_refused(store, seal(await store.create(), plaintext))


@pytest.mark.asyncio
async def test_handshake_record_has_ttl(store):
    handshake = await store.create()
    async with aioredis.Redis(connection_pool=store.pool) as redis:
        ttl = await redis.ttl(f"{HANDSHAKE_KEY_PREFIX}{handshake['kid']}")
        await redis.delete(f"{HANDSHAKE_KEY_PREFIX}{handshake['kid']}")
    assert 0 < ttl <= HANDSHAKE_TTL
