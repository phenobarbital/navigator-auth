"""TrocToken v2: JWE Compact, ``dir`` + ``A256GCM``, one closed profile."""

from __future__ import annotations

import json
import os
import re
import time
from uuid import UUID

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
#: Login ticket that opens an impersonation session. A replica that does not know it refuses the ticket.
_IMPERSONATION_TYPE = "troctoken-v2-imp"
_DEFAULT_DURATION, _MIN_DURATION, _MAX_DURATION = 3600, 60, 28800
#: Redis set of the session ids opened by impersonation, per target and per actor. Lives ``_MAX_DURATION``.
_IMPERSONATION_PREFIX = "auth:impersonation:"
_SUBJECT = re.compile(r"[1-9][0-9]{0,18}", re.ASCII)
_MAX_USER_ID = 2**63 - 1
_DISPLAY_CLAIMS = frozenset({"firstName", "lastName", "timestamp"})


def _canonical_uuid(value) -> bool:
    """True for a string that is exactly the canonical form of a UUID."""
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value
    except ValueError:
        return False


def _split(token: str) -> tuple[bytes, dict, bytes, bytes]:
    """Return AAD, protected header, IV and ciphertext+tag; ``ValueError`` on any other framing."""
    if not isinstance(token, str) or len(token) > _MAX_TOKEN or not token.isascii():
        raise ValueError("size or charset")
    protected, encrypted_key, iv, ciphertext, tag = token.split(".")
    if encrypted_key:
        raise ValueError("encrypted key must be empty")
    header = _strict_json(_b64url_decode(protected))
    if header.keys() != _HEADER.keys() | {"kid"} or any(header[k] != _HEADER[k] for k in ("alg", "enc")):
        raise ValueError("header")
    if header["typ"] not in (_HEADER["typ"], _IMPERSONATION_TYPE):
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
        return self._issue(user_id, _HEADER["typ"], {})

    def issue_impersonation(self, user_id: int, actor_id: int, duration: int, impersonation_id: str) -> tuple[str, int]:
        """Issue a login ticket with typ troctoken-v2-imp, act, dur and imp (the impersonation record id).

        Same budget and lifetime as a login ticket.
        """
        if type(actor_id) is not int or not 1 <= actor_id <= _MAX_USER_ID:
            raise InvalidAuth("Invalid actor")
        if type(duration) is not int or not _MIN_DURATION <= duration <= _MAX_DURATION:
            raise InvalidAuth("Invalid duration")
        if not _canonical_uuid(impersonation_id):
            raise InvalidAuth("Invalid impersonation")
        return self._issue(
            user_id, _IMPERSONATION_TYPE, {"act": str(actor_id), "dur": duration, "imp": impersonation_id}
        )

    def _issue(self, user_id: int, typ: str, extra: dict) -> tuple[str, int]:
        """Seal one login ticket of the given header type."""
        if type(user_id) is not int or not 1 <= user_id <= _MAX_USER_ID:
            raise InvalidAuth("Invalid subject")
        kid, key = self._ring.issuing()
        now = int(time.time())
        claims = {
            "iss": self._ring._local_issuer,
            "aud": self._ring._audience,
            "purpose": LOGIN,
            "sub": str(user_id),
            "iat": now,
            "exp": now + self._max_age,
            "jti": _b64url_encode(os.urandom(_JTI_BYTES)),
            **extra,
        }
        header = {**_HEADER, "typ": typ, "kid": kid}
        protected = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
        iv = os.urandom(_IV_BYTES)
        sealed = AESGCM(key).encrypt(iv, json.dumps(claims, separators=(",", ":")).encode(), protected.encode())
        parts = (
            protected,
            "",
            _b64url_encode(iv),
            _b64url_encode(sealed[:-_TAG_BYTES]),
            _b64url_encode(sealed[-_TAG_BYTES:]),
        )
        return ".".join(parts), claims["exp"]

    def open(self, token: str, *, purpose: str) -> dict:
        """Authenticate once, enforce issuer, audience, subject, purpose and time, project safe fields or raise InvalidAuth."""
        now = time.time()
        try:
            aad, header, iv, sealed = _split(token)
            issuer, key, subjects = self._ring.resolve(header["kid"], purpose, int(now))
            claims = _strict_json(AESGCM(key).decrypt(iv, sealed, aad))
            self._check_claims(claims, issuer, purpose, subjects, header["kid"], now)
            extra = self._impersonation_claims(claims, issuer, purpose) if header["typ"] == _IMPERSONATION_TYPE else {}
        except (AuthException, InvalidTag, ValueError, TypeError, KeyError, RecursionError, OverflowError):
            raise InvalidAuth("Invalid Token") from None
        required = ("iss", "aud", "purpose", "sub", "iat", "exp", "jti")
        safe = {name: claims[name] for name in required}
        for name in _DISPLAY_CLAIMS & conf.TROCTOKEN_ALLOWED_CLAIMS:
            if isinstance(claims.get(name), str):
                safe[name] = claims[name]
        return {**safe, **extra}

    def _impersonation_claims(self, claims: dict, issuer: str, purpose: str) -> dict:
        """Return act, dur and imp of a local impersonation ticket; ``ValueError`` on anything else."""
        act, dur = claims["act"], claims["dur"]
        if purpose != LOGIN or issuer != self._ring._local_issuer:
            raise ValueError("impersonation context")
        if not isinstance(act, str) or not _SUBJECT.fullmatch(act) or int(act) > _MAX_USER_ID:
            raise ValueError("actor")
        if type(dur) is not int or not _MIN_DURATION <= dur <= _MAX_DURATION:
            raise ValueError("duration")
        imp = claims["imp"]
        if not _canonical_uuid(imp):
            raise ValueError("impersonation id")
        return {"act": act, "dur": dur, "imp": imp}

    def _check_claims(self, claims: dict, issuer: str, purpose: str, subjects, kid: str, now: float) -> None:
        """Raise unless the authenticated claims match the trusted record."""
        if (claims["iss"], claims["aud"], claims["purpose"]) != (issuer, self._ring._audience, purpose):
            raise ValueError("context")
        sub, iat, exp = claims["sub"], claims["iat"], claims["exp"]
        if type(iat) is not int or type(exp) is not int:
            raise ValueError("times")
        check_issued_at(claims, self._max_age, leeway=_SKEW, now=now)
        if not iat < exp <= iat + self._max_age or not now < exp:
            raise ValueError("expiry")
        if not isinstance(sub, str) or not _SUBJECT.fullmatch(sub):
            raise ValueError("subject")
        subject_id = int(sub)
        if subject_id > _MAX_USER_ID or subjects is not None and subject_id not in subjects:
            raise ValueError("subject")
        if len(_b64url_decode(claims["jti"])) != _JTI_BYTES:
            raise ValueError("jti")
        cutoff = self._ring._issue_cutoff(kid)
        if cutoff is not None and iat > cutoff + _SKEW:
            raise ValueError("issue cutoff")
