"""TrocToken v2 key ring: an immutable, validated snapshot of ``TROCTOKEN_KEYRING``."""

from __future__ import annotations

import base64
import json
import os
import re
import threading
from dataclasses import dataclass
from typing import Any

from .. import conf
from ..exceptions import ConfigError, InvalidAuth
from .hmac_keys import _SECRET_SETTINGS, _secret_bytes

LOGIN, ACCESS = "login", "access"
_KID = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_B64URL = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)
_MAX_KEYS = 64
_KEY_BYTES = 32
_MAX_OVERLAP = 330  # 300 s lifetime + 30 s skew
_MAX_BUDGET = 2**32 - 1  # NIST SP 800-38D §8, random 96-bit IVs
_MAX_USER_ID = 2**63 - 1


def _b64url_encode(raw: bytes) -> str:
    """Return *raw* as unpadded base64url."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: Any) -> bytes:
    """Decode canonical unpadded base64url; ``ValueError`` for any other form."""
    if not isinstance(text, str) or not _B64URL.fullmatch(text):
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64url_encode(raw) != text:
        raise ValueError("not canonical base64url")
    return raw


def _unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build an object, refusing duplicate members."""
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("duplicate JSON member")
    return members


def _refuse_constant(name: str) -> None:
    """Refuse ``NaN`` and ``Infinity``."""
    raise ValueError("non-finite number")


def _strict_json(raw: bytes) -> dict[str, Any]:
    """Parse a UTF-8 JSON object; ``ValueError`` on duplicates, non-finite numbers or another type."""
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_members, parse_constant=_refuse_constant)
    if not isinstance(value, dict):
        raise ValueError("not a JSON object")
    return value


@dataclass(frozen=True, slots=True, repr=False)
class _KeyRecord:
    """One accepted key. ``repr`` is the default object form, so it shows no key."""

    kid: str
    issuer: str
    purpose: str
    key: bytes
    subjects: frozenset[int] | None
    issue_cutoff: int | None = None
    accept_until: int | None = None


class TrocKeyRing:
    """Hold only validated keys and issuer policy. Redact secrets in every diagnostic."""

    def __init__(self, audience: str, local_issuer: str, records: dict[str, _KeyRecord], budget: int) -> None:
        self._audience = audience
        self._local_issuer = local_issuer
        self._records = records
        self._remaining = budget
        self._lock = threading.Lock()
        self._pid = os.getpid()

    @classmethod
    def from_config(cls) -> "TrocKeyRing":
        """Reject invalid enabled configuration with a secret-free ConfigError."""
        if not conf.TROCTOKEN_KEYRING:
            raise ConfigError("TROCTOKEN_KEYRING is not configured")
        try:
            document = _strict_json(_secret_bytes(conf.TROCTOKEN_KEYRING))
            audience, issuer, records = _parse_document(document)
        except (ValueError, TypeError, KeyError, RecursionError):
            raise ConfigError("TROCTOKEN_KEYRING is not valid") from None
        return cls(audience, issuer, records, _parse_budget(conf.TROCTOKEN_ISSUE_BUDGET))

    def issuing(self) -> tuple[str, bytes]:
        """Reserve one local login encryption and return active kid and key, or fail closed."""
        record = next(
            (
                record
                for record in self._records.values()
                if record.issuer == self._local_issuer and record.purpose == LOGIN and record.accept_until is None
            ),
            None,
        )
        with self._lock:
            if record is None or self._remaining <= 0 or os.getpid() != self._pid:
                raise ConfigError("TrocToken issuance is unavailable", status=503)
            self._remaining -= 1
        return record.kid, record.key

    def resolve(self, kid: str, purpose: str, now: int) -> tuple[str, bytes, frozenset[int] | None]:
        """Return trusted issuer, key and subject policy for one accepted entry or raise InvalidAuth."""
        record = self._records.get(kid)
        if (
            record is None
            or record.purpose != purpose
            or (record.accept_until is not None and now >= record.accept_until)
        ):
            raise InvalidAuth("Invalid Token")
        return record.issuer, record.key, record.subjects

    def _issue_cutoff(self, kid: str) -> int | None:
        """Return the last issue time of a retiring key, ``None`` for an active one."""
        return self._records[kid].issue_cutoff


def _parse_budget(value: Any) -> int:
    """Return the per-process issuance allocation; 0 (issuance disabled) when it is not set."""
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        raise ConfigError("TROCTOKEN_ISSUE_BUDGET is not valid")
    if isinstance(value, int):
        budget = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]+", value, re.ASCII):
        budget = int(value)
    else:
        raise ConfigError("TROCTOKEN_ISSUE_BUDGET is not valid")
    if not 1 <= budget <= _MAX_BUDGET:
        raise ConfigError("TROCTOKEN_ISSUE_BUDGET is not valid")
    return budget


def _nonempty_string(value: Any) -> bool:
    """Return whether *value* is a nonempty string."""
    return isinstance(value, str) and bool(value)


def _configured_secret_values() -> set[bytes]:
    """Return configured secrets and their canonical base64url forms as bytes."""
    values: set[bytes] = set()
    for setting in _SECRET_SETTINGS:
        secret = _secret_bytes(getattr(conf, setting))
        if not secret:
            continue
        values.add(secret)
        try:
            encoded = secret.decode("ascii")
            unpadded = encoded.rstrip("=")
            if encoded == unpadded or encoded == unpadded + "=" * (-len(unpadded) % 4):
                values.add(_b64url_decode(unpadded))
        except (UnicodeDecodeError, ValueError):
            pass
    return values


def _parse_subjects(value: Any, *, required: bool) -> frozenset[int] | None:
    """Validate an optional local or required external subject allowlist."""
    if value is None and not required:
        return None
    if not isinstance(value, list) or not value:
        raise ValueError("invalid subjects")
    if any(
        isinstance(subject, bool) or not isinstance(subject, int) or not 1 <= subject <= _MAX_USER_ID
        for subject in value
    ):
        raise ValueError("invalid subjects")
    return frozenset(value)


def _parse_document(document: dict[str, Any]) -> tuple[str, str, dict[str, _KeyRecord]]:
    """Validate the whole keyring and return audience, local issuer and records by kid."""
    if set(document) != {"audience", "local_issuer", "keys"}:
        raise ValueError("invalid document members")
    audience = document["audience"]
    local_issuer = document["local_issuer"]
    records_data = document["keys"]
    if not _nonempty_string(audience) or not _nonempty_string(local_issuer):
        raise ValueError("invalid document identifiers")
    if not isinstance(records_data, list) or not 1 <= len(records_data) <= _MAX_KEYS:
        raise ValueError("invalid key count")

    configured_secrets = _configured_secret_values()
    records: dict[str, _KeyRecord] = {}
    key_bytes: set[bytes] = set()
    record_pairs: set[tuple[str, str]] = set()
    active_pairs: set[tuple[str, str]] = set()
    common_members = {"kid", "issuer", "purpose", "state", "key"}

    for data in records_data:
        if not isinstance(data, dict):
            raise ValueError("invalid key record")
        state = data.get("state")
        if state == "active":
            state_members: set[str] = set()
        elif state == "retiring":
            state_members = {"issue_cutoff", "accept_until"}
        else:
            raise ValueError("invalid key state")
        allowed_members = common_members | state_members | {"subjects"}
        if not common_members | state_members <= set(data) or not set(data) <= allowed_members:
            raise ValueError("invalid key record members")

        kid = data["kid"]
        issuer = data["issuer"]
        purpose = data["purpose"]
        if not isinstance(kid, str) or not _KID.fullmatch(kid) or kid in records:
            raise ValueError("invalid key id")
        if not _nonempty_string(issuer) or purpose not in {LOGIN, ACCESS}:
            raise ValueError("invalid key binding")
        if issuer == local_issuer and purpose != LOGIN:
            raise ValueError("invalid local issuer purpose")
        record_pairs.add((issuer, purpose))

        key = _b64url_decode(data["key"])
        if len(key) != _KEY_BYTES or key in key_bytes or key in configured_secrets:
            raise ValueError("invalid key material")
        key_bytes.add(key)

        if "subjects" in data:
            subjects = _parse_subjects(data["subjects"], required=True)
        else:
            subjects = _parse_subjects(None, required=issuer != local_issuer)

        issue_cutoff: int | None = None
        accept_until: int | None = None
        if state == "retiring":
            issue_cutoff = data["issue_cutoff"]
            accept_until = data["accept_until"]
            if (
                isinstance(issue_cutoff, bool)
                or not isinstance(issue_cutoff, int)
                or isinstance(accept_until, bool)
                or not isinstance(accept_until, int)
                or not issue_cutoff < accept_until <= issue_cutoff + _MAX_OVERLAP
            ):
                raise ValueError("invalid retirement window")
        else:
            pair = (issuer, purpose)
            if pair in active_pairs:
                raise ValueError("duplicate active key")
            active_pairs.add(pair)

        records[kid] = _KeyRecord(
            kid=kid,
            issuer=issuer,
            purpose=purpose,
            key=key,
            subjects=subjects,
            issue_cutoff=issue_cutoff,
            accept_until=accept_until,
        )
    if record_pairs != active_pairs:
        raise ValueError("missing active key")
    return audience, local_issuer, records
