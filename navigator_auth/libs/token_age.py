"""Age check for partner tokens that carry an ``iat`` claim.

A TrocToken is an encrypted JSON object with no expiry of its own: neither
RNCryptor nor AES-CFB records when the message was produced. The issuer
therefore states the issue time in an ``iat`` claim (UNIX epoch, seconds) and
this module bounds how long such a token stays usable.
"""
import math
import time
from collections.abc import Mapping
from typing import Any, Optional

from ..exceptions import AuthExpired, InvalidAuth

#: Tolerated clock difference, in seconds, for an ``iat`` ahead of this host.
ISSUED_AT_LEEWAY: int = 60


def check_issued_at(
    payload: Any,
    max_age: int,
    leeway: int = ISSUED_AT_LEEWAY,
    now: Optional[float] = None,
) -> float:
    """Reject a token payload whose ``iat`` is absent, malformed or too old.

    A payload without ``iat`` is treated as expired: tokens issued before the
    claim existed have no provable age, so they cannot be trusted to be recent.

    Args:
        payload: The decoded token payload (a JSON object).
        max_age: Maximum accepted age in seconds.
        leeway: Seconds an ``iat`` may lie in the future (clock skew).
        now: Current UNIX epoch; defaults to ``time.time()``.

    Returns:
        The validated ``iat`` as a float.

    Raises:
        InvalidAuth: The payload is not an object, or ``iat`` is not a finite
            number, or it lies further in the future than ``leeway``.
        AuthExpired: ``iat`` is missing, or older than ``max_age``.
    """
    if not isinstance(payload, Mapping):
        raise InvalidAuth("Token payload is not an object")
    raw = payload.get("iat")
    if raw is None:
        raise AuthExpired("Token expired: missing 'iat' claim", status=401)
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        raise InvalidAuth("Token 'iat' claim is not a number")
    try:
        issued_at = float(raw)
    except ValueError as err:
        raise InvalidAuth("Token 'iat' claim is not a number") from err
    if not math.isfinite(issued_at):
        raise InvalidAuth("Token 'iat' claim is not a number")
    current = time.time() if now is None else now
    if issued_at > current + leeway:
        raise InvalidAuth("Token 'iat' claim is in the future")
    if current - issued_at > max_age:
        raise AuthExpired("Token expired", status=401)
    return issued_at
