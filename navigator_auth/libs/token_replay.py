"""Single-use check for partner tokens that carry a ``jti`` claim.

The ``jti`` is a random identifier chosen by the issuer. It says nothing about
who issued the token (the cipher's HMAC does that); recording it on first use is
what stops a copied token from opening a second session.
"""

import hashlib
import math
import time
from collections.abc import Mapping
from typing import Any, Optional

import redis.asyncio as aioredis

from ..exceptions import InvalidAuth

#: Redis key prefix of the spent identifiers.
JTI_KEY_PREFIX: str = "auth:troctoken:jti:"
#: Longest accepted ``jti``, in characters.
JTI_MAX_LENGTH: int = 256
#: Seconds a spent identifier is kept after its token has expired.
JTI_TTL_MARGIN: int = 60


def get_jti(payload: Mapping[str, Any], required: bool = False) -> Optional[str]:
    """Return the validated ``jti`` claim of a token payload.

    Args:
        payload: The decoded token payload.
        required: Reject a payload without ``jti``.

    Returns:
        The identifier, or ``None`` when it is absent and not required.

    Raises:
        InvalidAuth: ``jti`` is required and missing, or it is not a non-empty
            string of at most ``JTI_MAX_LENGTH`` characters.
    """
    if "jti" not in payload:
        if required:
            raise InvalidAuth("Invalid Token: missing 'jti' claim")
        return None
    jti = payload["jti"]
    if not isinstance(jti, str) or not jti.strip() or len(jti) > JTI_MAX_LENGTH:
        raise InvalidAuth("Invalid Token: malformed 'jti' claim")
    return jti


async def claim_jti(
    pool: aioredis.ConnectionPool,
    jti: str,
    issued_at: float,
    max_age: int,
    now: Optional[float] = None,
) -> bool:
    """Atomically record the first use of a token identifier.

    The record outlives the token, so an identifier can only be claimed again
    once the age check already rejects its token.

    Args:
        pool: Redis connection pool.
        jti: The token identifier.
        issued_at: The token's validated ``iat``.
        max_age: Maximum accepted token age in seconds.
        now: Current UNIX epoch; defaults to ``time.time()``.

    Returns:
        ``True`` on first use, ``False`` when it was already claimed.

    Raises:
        redis.exceptions.RedisError: The store is unavailable. Callers must
            refuse the login.
    """
    current = time.time() if now is None else now
    ttl = max(math.ceil(issued_at + max_age - current), 0) + JTI_TTL_MARGIN
    digest = hashlib.sha256(jti.encode("utf-8", "surrogatepass")).hexdigest()
    async with aioredis.Redis(connection_pool=pool) as redis:
        return bool(await redis.set(f"{JTI_KEY_PREFIX}{digest}", "1", nx=True, ex=ttl))
