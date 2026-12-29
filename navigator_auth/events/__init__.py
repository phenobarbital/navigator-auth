"""Typed authentication lifecycle events."""

from .dispatcher import AuthEvents, publish
from .types import (
    ExternalUserCreated,
    ImpersonationEnded,
    ImpersonationEvent,
    ImpersonationStarted,
    ProfileUpdated,
    UserCreated,
    UserLoggedIn,
    UserUpdated,
)

__all__ = [
    "AuthEvents",
    "publish",
    "UserCreated",
    "ExternalUserCreated",
    "UserLoggedIn",
    "UserUpdated",
    "ProfileUpdated",
    "ImpersonationEvent",
    "ImpersonationStarted",
    "ImpersonationEnded",
]
