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
from .b64url import b64url_encode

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


def _unb64url(text: str) -> bytes:
    """Decode unpadded base64url in its one canonical spelling.

    Refuses characters the stdlib would skip, and unused trailing bits that
    would let a modified string decode to the same bytes.
    """
    if not _B64URL.fullmatch(text):
        raise ValueError("not base64url")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64url_encode(data) != text:
        raise ValueError("not canonical base64url")
    return data


def _refused() -> InvalidAuth:
    """Build the only error an envelope failure produces, whatever the cause."""
    return InvalidAuth("Invalid encrypted credentials", status=400)


class CredentialHandshake:
    """Single-use ECDH P-256 handshake keys and AES-256-GCM credential envelopes.

    Args:
        pool: Redis connection pool. When omitted, one is created from
            ``REDIS_AUTH_URL`` and closed by :meth:`close`.
    """

    def __init__(self, pool: Optional[aioredis.ConnectionPool] = None) -> None:
        self._owns_pool = pool is None
        if pool is None:
            pool = aioredis.ConnectionPool.from_url(auth_conf.REDIS_AUTH_URL, decode_responses=True, encoding="utf-8")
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
        kid = b64url_encode(secrets.token_bytes(_KID_BYTES))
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
        return {
            "kid": kid,
            "alg": _ALG,
            "public_key": b64url_encode(point),
            "expires_in": HANDSHAKE_TTL,
        }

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
        if (len(kid_raw), len(epk), len(iv)) != (
            _KID_BYTES,
            _POINT_BYTES,
            _IV_BYTES,
        ):
            raise _refused()
        record = await self._consume(kid)
        if not record:
            raise _refused()
        try:
            private_key = serialization.load_der_private_key(base64.b64decode(record), password=None)
            client_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), epk)
            key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=kid.encode("utf-8"),
                info=_HKDF_INFO,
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
