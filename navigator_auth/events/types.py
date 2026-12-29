"""Typed authentication lifecycle events."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional

from navigator_eventbus.lifecycle import LifecycleEvent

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
class ImpersonationEvent(AuthUserEvent):
    """Base impersonation event; user fields describe the target."""

    impersonation_id: str
    kind: str
    actor_user_id: int


@dataclass(frozen=True, kw_only=True)
class ImpersonationStarted(ImpersonationEvent):
    """An impersonation became usable; natural expiry emits no event."""

    expires_at: datetime


@dataclass(frozen=True, kw_only=True)
class ImpersonationEnded(ImpersonationEvent):
    """A started impersonation was ended before its expiry."""

    end_reason: str
    ended_by: Optional[int] = None


EVENT_TYPES: dict[str, type[AuthUserEvent]] = {
    cls.__name__: cls
    for cls in (
        UserCreated,
        ExternalUserCreated,
        UserLoggedIn,
        UserUpdated,
        ProfileUpdated,
        UserImpersonated,
        ImpersonationEvent,
        ImpersonationStarted,
        ImpersonationEnded,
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
