"""Bounded proof-of-work checks for password logins."""

import hashlib
import hmac
import secrets
import time
from typing import Optional

from navigator_auth.libs.b64url import b64url_encode, is_b64url
from navigator_auth.libs.hmac_keys import derived_key

POW_FIELD: str = "pow"  #: request body field that carries the solution
POW_TTL: int = 120  #: seconds a challenge can be redeemed
POW_ALGORITHM: str = "SHA-256"

_ID_LENGTH = 16
_SIGNATURE_LENGTH = 43


def _signature(prefix: str, username: str) -> str:
    """Sign the challenge fields for one normalized username."""
    return b64url_encode(
        hmac.new(
            derived_key(b"navigator-auth/login-pow/v1"),
            f"{prefix}|{username.strip().lower()}".encode("utf-8"),
            hashlib.sha256,
        ).digest()
    )


def leading_zero_bits(digest: bytes) -> int:
    """Count the zero bits at the start of ``digest``."""
    width = len(digest) * 8
    return width if not digest else width - int.from_bytes(digest, "big").bit_length()


def issue_challenge(username: str, bits: int, *, now: Optional[float] = None) -> dict:
    """Return a signed proof-of-work challenge for a login on ``username``.

    ``bits`` is clamped to 1..32.
    """
    difficulty = max(1, min(32, bits))
    expires_at = int(time.time() if now is None else now) + POW_TTL
    challenge_id = b64url_encode(secrets.token_bytes(12))
    prefix = f"v1.{challenge_id}.{difficulty}.{expires_at}"
    return {
        "challenge": f"{prefix}.{_signature(prefix, username)}",
        "algorithm": POW_ALGORITHM,
        "bits": difficulty,
        "expires_in": POW_TTL,
    }


def verify_solution(username: str, solution: Optional[str], *, now: Optional[float] = None) -> Optional[str]:
    """Return a valid challenge id from ``<challenge>.<counter>``, or ``None``.

    Single use is enforced by the caller with the returned challenge id.
    """
    if not isinstance(username, str) or not isinstance(solution, str):
        return None
    if len(solution) > 256 or not solution.isascii():
        return None

    parts = solution.split(".")
    if len(parts) != 6:
        return None
    version, challenge_id, bits_text, expires_text, signature, counter = parts
    if version != "v1" or not is_b64url(challenge_id, _ID_LENGTH) or not is_b64url(signature, _SIGNATURE_LENGTH):
        return None
    if not bits_text.isdecimal() or not expires_text.isdecimal():
        return None
    difficulty = int(bits_text)
    expires_at = int(expires_text)
    if not 1 <= difficulty <= 32 or str(difficulty) != bits_text or str(expires_at) != expires_text:
        return None
    if not 1 <= len(counter) <= 16 or not counter.isdecimal():
        return None

    try:
        expected_signature = _signature(".".join(parts[:4]), username)
    except UnicodeError:
        return None
    if not hmac.compare_digest(expected_signature, signature):
        return None

    current_time = time.time() if now is None else now
    try:
        if expires_at <= current_time:
            return None
    except TypeError:
        return None
    digest = hashlib.sha256(solution.encode("ascii")).digest()
    if leading_zero_bits(digest) < difficulty:
        return None
    return challenge_id
