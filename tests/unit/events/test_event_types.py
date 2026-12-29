"""Tests for typed authentication lifecycle events."""

import json
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from navigator_eventbus.lifecycle import TraceContext

from navigator_auth.events.dispatcher import AuthEvents, new_trace
from navigator_auth.events.types import (
    EVENT_TYPES,
    ExternalUserCreated,
    ImpersonationEnded,
    ImpersonationEvent,
    ImpersonationStarted,
    ProfileUpdated,
    UserCreated,
    UserLoggedIn,
    UserUpdated,
    user_fields,
)


def test_event_inheritance_and_serialization() -> None:
    """Event inheritance and serialization."""
    trace = TraceContext.new_root()
    created_at = datetime.now(timezone.utc)
    events = (
        UserCreated(trace_context=trace, user_id=1, created_at=created_at),
        ExternalUserCreated(
            trace_context=trace,
            user_id=2,
            created_at=created_at,
            provider="oidc",
        ),
        UserLoggedIn(trace_context=trace, user_id=3, backend="password"),
        UserUpdated(
            trace_context=trace,
            user_id=4,
            changed_fields=("email",),
        ),
        ProfileUpdated(trace_context=trace, user_id=5),
    )

    assert isinstance(events[1], UserCreated)
    assert isinstance(events[4], UserUpdated)
    assert all(json.dumps(event.to_dict()) for event in events)
    assert events[3].to_dict()["changed_fields"] == ["email"]
    assert new_trace().parent_span_id is None

    with pytest.raises(FrozenInstanceError):
        events[0].user_id = 9
    with pytest.raises(TypeError):
        UserCreated(trace, 6)


@pytest.mark.asyncio
async def test_event_fields() -> None:
    """Impersonation events are immutable, registered, and dispatched by base type."""
    trace = TraceContext.new_root()
    expires_at = datetime.now(timezone.utc)
    started = ImpersonationStarted(
        trace_context=trace,
        user_id=42,
        impersonation_id="2b715c9a-7fea-4631-8b47-c00599fc985a",
        kind="jwt",
        actor_user_id=17,
        expires_at=expires_at,
    )
    ended = ImpersonationEnded(
        trace_context=trace,
        user_id=42,
        impersonation_id=started.impersonation_id,
        kind="jwt",
        actor_user_id=17,
        end_reason="deleted",
        ended_by=17,
    )
    for event in (started, ended):
        assert isinstance(event, ImpersonationEvent)
        payload = event.to_dict()
        assert json.dumps(payload)
        assert not {"token", "session_id", "jti"} & payload.keys()
        with pytest.raises(FrozenInstanceError):
            event.user_id = 9

    for event_type in (ImpersonationEvent, ImpersonationStarted, ImpersonationEnded):
        assert EVENT_TYPES[event_type.__name__] is event_type
    assert "UserImpersonated" in EVENT_TYPES

    dispatcher = AuthEvents()
    received = []

    async def on_event(event: ImpersonationEvent) -> None:
        received.append(event)

    dispatcher.subscribe(ImpersonationEvent, on_event)
    dispatcher.publish(started)
    dispatcher.publish(ended)
    await dispatcher.drain()
    assert received == [started, ended]


def test_snapshot_allowlist_and_anonymous() -> None:
    """Snapshot allowlist and anonymous."""
    created_at = datetime.now(timezone.utc)
    secrets = {
        "password": "hash",
        "token": "token-value",
        "id_token": "id-token-value",
        "access_token": "access-token-value",
        "refresh_token": "refresh-token-value",
        "session_id": "session-value",
        "invitation_token": "invitation-value",
    }
    record = {
        "user_id": 7,
        "username": "alice",
        "email": "alice@example.test",
        "created_at": created_at,
        **secrets,
    }

    assert user_fields(record) == {
        "user_id": 7,
        "username": "alice",
        "email": "alice@example.test",
        "created_at": created_at,
    }
    assert user_fields(
        SimpleNamespace(
            user_id=8,
            display_name="Alice",
            created_at="not-a-datetime",
            password="hash",
        )
    ) == {"user_id": 8, "display_name": "Alice"}
    assert user_fields({"username": "anonymous"}) is None
    assert user_fields({"user_id": "9"}) is None
    assert user_fields({"user_id": True}) is None
