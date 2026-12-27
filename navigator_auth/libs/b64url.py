"""Unpadded base64url (RFC 7515 section 2)."""

import base64

_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def b64url_encode(data: bytes) -> str:
    """Encode as base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def is_b64url(value: str, length: int) -> bool:
    """Whether ``value`` has exactly ``length`` characters, all of the base64url alphabet."""
    return len(value) == length and _ALPHABET.issuperset(value)
