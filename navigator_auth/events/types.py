"""Typed authentication lifecycle events."""

import hashlib
import hmac
import json
import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import ip_address
from re import compile as re_compile
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

from navigator_eventbus.lifecycle import LifecycleEvent, TraceContext

USER_FIELDS: tuple[str, ...] = (
    "user_id",
    "username",
    "email",
    "first_name",
    "last_name",
    "display_name",
    "is_active",
    "created_at",
)


@dataclass(frozen=True, kw_only=True)
class AuthUserEvent(LifecycleEvent):
    """Flat, allow-listed user snapshot shared by every auth event.

    Never carries a password hash, provider token, session id or invitation token.
    """

    user_id: int
    username: Optional[str] = None
    email: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    display_name: Optional[str] = None
    is_active: Optional[bool] = None
    created_at: Optional[datetime] = None


@dataclass(frozen=True, kw_only=True)
class UserCreated(AuthUserEvent):
    """A user row was inserted by the user CRUD; the user has no password yet."""

    created_by: Optional[int] = None


@dataclass(frozen=True, kw_only=True)
class ExternalUserCreated(UserCreated):
    """A user row was inserted by an SSO backend (AUTH_MISSING_ACCOUNT=create)."""

    provider: str


@dataclass(frozen=True, kw_only=True)
class UserLoggedIn(AuthUserEvent):
    """A login session was created. Replaces the former AuthSucceeded/LoginUser pair."""

    backend: str
    auth_method: Optional[str] = None


@dataclass(frozen=True, kw_only=True)
class UserUpdated(AuthUserEvent):
    """A user row was changed by someone other than its owner, or a role was changed."""

    changed_fields: tuple[str, ...] = ()
    actor_user_id: Optional[int] = None


@dataclass(frozen=True, kw_only=True)
class ProfileUpdated(UserUpdated):
    """A user changed their own row."""


@dataclass(frozen=True, kw_only=True)
class UserImpersonated(AuthUserEvent):
    """A superuser opened a session as this user."""

    actor_user_id: int
    duration: int


@dataclass(frozen=True, kw_only=True)
class OAuthAuditEvent(LifecycleEvent):
    """Frozen OAuth audit record, independent of the user event family.

    Build it with :func:`project_oauth_event`. ``fields`` holds only allow-listed
    scalars; lists are JSON encoded strings.
    """

    event: str
    tenant_id: int | None
    fields: tuple[tuple[str, str | int | bool], ...]


# ---------------------------------------------------------------------------
# OAuth audit projection (closed allowlist)
# ---------------------------------------------------------------------------
OAUTH_OUTCOMES = frozenset({"success", "refused", "failed", "partial"})
_TARGET = ("resource_id", "resource_fingerprint")
_BINDING = ("client_uid", "resource_id", "actor", "jti_count", "refresh_count")
_ACCESS = ("user_id", "client_uid", "actor")
_CONSENT = ("user_id", "client_uid", "scopes", *_TARGET)
_POLICY = ("client_uid", *_TARGET, "grant_type", "reason")
#: Event name to the field keys it may carry besides ``outcome``.
OAUTH_EVENT_FIELDS: dict[str, frozenset[str]] = {
    name: frozenset(("outcome", *keys))
    for name, keys in {
        "oauth.client.registered": (
            "client_uid",
            "source",
            "client_type",
            "grant_types",
            "scopes",
            "redirect_fingerprints",
            "actor",
            "source_ip",
        ),
        "oauth.client.changed": ("client_uid", "changed_fields", "actor"),
        "oauth.client.deactivated": ("client_uid", "changed_fields", "actor"),
        "oauth.client.reaped": ("client_uid", "age_seconds"),
        "oauth.resource.created": ("resource_id", "actor"),
        "oauth.resource.changed": ("resource_id", "actor"),
        "oauth.resource.deactivated": ("resource_id", "actor"),
        "oauth.binding.granted": _BINDING,
        "oauth.binding.removed": _BINDING,
        "oauth.access.granted": _ACCESS,
        "oauth.access.revoked": _ACCESS,
        "oauth.consent.granted": _CONSENT,
        "oauth.consent.revoked": _CONSENT,
        "oauth.token.issued": ("grant_type", "client_uid", "user_id", "scopes", *_TARGET, "jti", "mode"),
        "oauth.token.refused": ("grant_type", "client_uid", *_TARGET, "reason"),
        "oauth.policy.would_refuse": _POLICY,
        "oauth.policy.lookup_unavailable": _POLICY,
        "oauth.introspection.foreign": ("caller_uid", "token_client_uid", *_TARGET),
    }.items()
}
_GRANT_TYPES = frozenset(
    {
        "authorization_code",
        "client_credentials",
        "refresh_token",
        "password",
        "implicit",
        "urn:ietf:params:oauth:grant-type:device_code",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "urn:ietf:params:oauth:grant-type:token-exchange",
    }
)
_UNKNOWN = "unknown"
_MAX_ITEMS = 50
_CLIENT_UID = re_compile(r"[A-Za-z0-9_.:-]{1,255}")
_ACTOR = re_compile(r"[A-Za-z0-9_.:-]{1,128}")
_CODE = re_compile(r"[a-z][a-z0-9_]{0,63}")
_SCOPE = re_compile(r"[A-Za-z0-9_.:/-]{1,128}")
_FINGERPRINT = re_compile(r"[0-9a-f]{64}")
_projection_counts = {"field_rejected": 0, "fingerprint_omitted": 0}
_projection_warned: dict[str, float] = {}
_projection_logger = logging.getLogger("navigator.events")


def oauth_projection_stats() -> dict[str, int]:
    """Return the process counters of degraded OAuth audit projections."""
    return dict(_projection_counts)


def _degraded(category: str) -> None:
    """Count a degraded projection and warn at most once a minute, without data."""
    _projection_counts[category] += 1
    now = time.monotonic()
    if now - _projection_warned.get(category, -60.0) >= 60:
        _projection_warned[category] = now
        _projection_logger.warning("OAuth audit projection degraded: %s", category)


def _match(pattern: Any, value: Any) -> Optional[str]:
    """Return ``value`` when it is a string fully matching ``pattern``."""
    return str(value) if isinstance(value, str) and pattern.fullmatch(value) else None


def _count(value: Any, minimum: int = 0) -> Optional[int]:
    """Accept a bounded integer, never a boolean."""
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value < 2**63:
        return None
    return int(value)


def _positive(value: Any) -> Optional[int]:
    """Accept a positive local identifier."""
    return _count(value, 1)


def _scope(value: Any) -> Optional[str]:
    """Accept one scope token, never a URI."""
    token = _match(_SCOPE, value)
    return None if token is None or "://" in token else token


def _grant(value: Any) -> str:
    """Keep a registered grant type; anything else is ``unknown``."""
    return str(value) if isinstance(value, str) and value in _GRANT_TYPES else _UNKNOWN


def _client(value: Any) -> str:
    """Keep an identifier-shaped client UID; anything else is ``unknown``."""
    return _match(_CLIENT_UID, value) or _UNKNOWN


def _actor(value: Any) -> int | str | None:
    """Accept a local user id or a bounded principal name."""
    return _match(_ACTOR, value) if isinstance(value, str) else _count(value)


def _uuid(value: Any) -> Optional[str]:
    """Accept a token identifier only in UUID form."""
    if isinstance(value, UUID):
        return str(value)
    if not isinstance(value, str):
        return None
    try:
        return value if str(UUID(value)) == value else None
    except ValueError:
        return None


def _address(value: Any) -> Optional[str]:
    """Accept a transport address without a free-text zone id."""
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


_SCALARS = {
    "outcome": lambda v: str(v) if isinstance(v, str) and v in OAUTH_OUTCOMES else None,
    "client_uid": _client,
    "caller_uid": _client,
    "token_client_uid": _client,
    "source": lambda v: _match(_CODE, v),
    "client_type": lambda v: _match(_CODE, v),
    "mode": lambda v: _match(_CODE, v),
    "reason": lambda v: _match(_CODE, v),
    "grant_type": _grant,
    "actor": _actor,
    "source_ip": _address,
    "age_seconds": _count,
    "jti_count": _count,
    "refresh_count": _count,
    "user_id": _positive,
    "resource_id": _positive,
    "jti": _uuid,
    "resource_fingerprint": lambda v: _match(_FINGERPRINT, v),
}
_LISTS = {
    "grant_types": _grant,
    "scopes": _scope,
    "changed_fields": lambda v: _match(_CODE, v),
    "redirect_fingerprints": lambda v: _match(_FINGERPRINT, v),
}


def _encode(items: list) -> str:
    """Encode an already validated list compactly."""
    return json.dumps(items, separators=(",", ":"))


def _list_field(key: str, value: Any) -> Optional[str]:
    """Bound and encode a list field, dropping items that are not allowed."""
    if key == "scopes" and isinstance(value, str):
        value = value.split()
    if isinstance(value, (set, frozenset)):
        value = sorted(value, key=str)
    if not isinstance(value, (list, tuple)):
        return None
    items = [_LISTS[key](item) for item in value[:_MAX_ITEMS]]
    kept = [item for item in items if item is not None]
    if len(kept) != len(value):
        _degraded("field_rejected")
    return _encode(kept)


def _fingerprint(value: Any, key: Optional[str | bytes]) -> Optional[str]:
    """HMAC-SHA256 of a URI without userinfo, query or fragment."""
    if not key:
        _degraded("fingerprint_omitted")
        return None
    try:
        parts = urlsplit(value)
        netloc = parts.netloc.rsplit("@", 1)[-1]
        safe = urlunsplit((parts.scheme, netloc, parts.path, "", ""))
        if not safe:
            raise ValueError("empty target")
        secret = key.encode() if isinstance(key, str) else key
        return hmac.new(secret, safe.encode(), hashlib.sha256).hexdigest()
    except (AttributeError, TypeError, ValueError):
        _degraded("fingerprint_omitted")
        return None


def project_oauth_event(
    event: str,
    tenant_id: int | None,
    fields: Mapping[str, Any],
    *,
    fingerprint_key: Optional[str | bytes],
) -> OAuthAuditEvent:
    """Filter untrusted values into a safe :class:`OAuthAuditEvent`.

    ``fields`` uses the canonical key names, except that targets are passed raw
    as ``resource`` (a URI, ignored when a valid ``resource_id`` is present) and
    ``redirect_uris``; only their keyed fingerprints are kept. Unknown keys and
    invalid values are dropped and counted. Pass only server-resolved client
    UIDs: projection can check their shape, not that they exist.

    Args:
        event: One of the names in ``OAUTH_EVENT_FIELDS``.
        tenant_id: Server-resolved tenant, or ``None``.
        fields: Values to project, including ``outcome``.
        fingerprint_key: Dedicated audit secret. Without it fingerprints are omitted.

    Returns:
        The frozen, projected event.

    Raises:
        ValueError: Unknown event, duplicate keys or uncontrolled outcome. The
            message never contains the input.
    """
    allowed = OAUTH_EVENT_FIELDS.get(event) if isinstance(event, str) else None
    if allowed is None:
        raise ValueError("unknown OAuth audit event")
    pairs = list(fields.items() if isinstance(fields, Mapping) else fields)
    raw = dict(pairs)
    if len(raw) != len(pairs):
        raise ValueError("duplicate OAuth audit field")
    if _SCALARS["outcome"](raw.get("outcome")) is None:
        raise ValueError("uncontrolled OAuth audit outcome")

    sources = set()
    if "resource_fingerprint" in allowed:
        sources.add("resource")
    if "redirect_fingerprints" in allowed:
        sources.add("redirect_uris")
    derived = {"resource_fingerprint", "redirect_fingerprints"}

    projected: dict[str, str | int] = {}
    for key, value in raw.items():
        if value is None or key in sources:
            continue
        if key not in allowed or key in derived:
            _degraded("field_rejected")
            continue
        safe = _list_field(key, value) if key in _LISTS else _SCALARS[key](value)
        if safe is None or (safe == _UNKNOWN and value != _UNKNOWN):
            _degraded("field_rejected")
        if safe is not None:
            projected[key] = safe

    # Events that name a client say so even when it could not be resolved.
    if "client_uid" in allowed:
        projected.setdefault("client_uid", _UNKNOWN)

    if "resource" in sources and "resource_id" not in projected and raw.get("resource") is not None:
        digest = _fingerprint(raw["resource"], fingerprint_key)
        if digest is not None:
            projected["resource_fingerprint"] = digest
    redirects = raw.get("redirect_uris") if "redirect_uris" in sources else None
    if isinstance(redirects, (list, tuple)):
        digests = [_fingerprint(uri, fingerprint_key) for uri in redirects[:_MAX_ITEMS]]
        projected["redirect_fingerprints"] = _encode([digest for digest in digests if digest is not None])

    tenant = _positive(tenant_id)
    return OAuthAuditEvent(  # pylint: disable=E1123
        trace_context=TraceContext.new_root(),
        event=str(event),
        tenant_id=tenant,
        fields=tuple(sorted(projected.items())),
    )


def _is_projected(key: str, value: Any) -> bool:
    """Tell whether ``value`` is exactly what projection would have produced."""
    if key in _LISTS:
        if type(value) is not str or len(value) > 16384:
            return False
        try:
            items = json.loads(value)
        except ValueError:
            return False
        if not isinstance(items, list) or len(items) > _MAX_ITEMS or _encode(items) != value:
            return False
        return all(isinstance(item, str) and _LISTS[key](item) == item for item in items)
    if type(value) not in (str, int):
        return False
    safe = _SCALARS[key](value)
    return type(safe) is type(value) and safe == value


def is_safe_oauth_event(event: Any) -> bool:
    """Revalidate an event before it reaches a listener or a sink."""
    try:
        if type(event) is not OAuthAuditEvent:
            return False
        allowed = OAUTH_EVENT_FIELDS.get(event.event)
        if allowed is None or (event.tenant_id is not None and _positive(event.tenant_id) != event.tenant_id):
            return False
        if event.source_type != "" or event.source_name != "" or _uuid(event.event_id) is None:
            return False
        if event.timestamp.utcoffset() != timedelta(0):
            return False
        trace = event.trace_context
        if type(trace) is not TraceContext or trace.trace_state != "":
            return False
        keys = [key for key, _ in event.fields]
        if "outcome" not in keys or len(set(keys)) != len(keys):
            return False
        return all(key in allowed and _is_projected(key, value) for key, value in event.fields)
    except Exception:  # noqa: BLE001 - a malformed event is simply unsafe
        return False


EVENT_TYPES: dict[str, type[AuthUserEvent] | type[OAuthAuditEvent]] = {
    cls.__name__: cls
    for cls in (
        UserCreated,
        ExternalUserCreated,
        UserLoggedIn,
        UserUpdated,
        ProfileUpdated,
        UserImpersonated,
        OAuthAuditEvent,
    )
}


def user_fields(record: Any) -> Optional[dict[str, Any]]:
    """Copy the ``USER_FIELDS`` of a Model, mapping, or attribute object.

    Args:
        record: User record represented as a mapping or attribute object.

    Returns:
        An allow-listed snapshot, or ``None`` when ``user_id`` is missing or
        is not an integer. Boolean identifiers are rejected. ``created_at``
        is omitted unless it is a datetime.
    """

    missing = object()

    def read(field: str) -> Any:
        if isinstance(record, Mapping):
            return record.get(field, missing)
        return getattr(record, field, missing)

    user_id = read("user_id")
    if isinstance(user_id, bool) or not isinstance(user_id, int):
        return None

    snapshot: dict[str, Any] = {"user_id": user_id}
    for field in USER_FIELDS[1:]:
        value = read(field)
        if value is missing:
            continue
        if field == "created_at" and not isinstance(value, datetime):
            continue
        snapshot[field] = value
    return snapshot
