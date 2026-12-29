"""Tests for non-blocking authentication lifecycle dispatch."""

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, Mock

import pytest

from navigator_auth.events import dispatcher as dispatcher_module
from navigator_auth.events.dispatcher import AuthEvents, publish
from navigator_auth.events.types import ImpersonationEnded, ImpersonationStarted, UserCreated


def event() -> UserCreated:
    """Build a user-created event for dispatcher tests."""
    return UserCreated(trace_context=dispatcher_module.new_trace(), user_id=1)


@pytest.mark.asyncio
async def test_publish_background_and_errors(caplog: pytest.LogCaptureFixture) -> None:
    """Publish background and errors."""
    dispatcher = AuthEvents()
    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_subscriber(received: UserCreated) -> None:
        assert received.user_id == 1
        started.set()
        await release.wait()

    async def raising_subscriber(received: UserCreated) -> None:
        raise RuntimeError("secret-token-value")

    dispatcher.subscribe(UserCreated, slow_subscriber)
    dispatcher.subscribe(UserCreated, raising_subscriber)

    dispatcher.publish(event())
    assert not started.is_set()

    await started.wait()
    release.set()
    with caplog.at_level(logging.ERROR):
        await dispatcher.drain()

    assert not dispatcher._tasks
    assert any("Lifecycle subscriber" in record.message for record in caplog.records)


@pytest.mark.asyncio
async def test_no_subscribers_or_no_loop(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """No subscribers or no loop."""
    dispatcher = AuthEvents()
    dispatcher.publish(event())
    assert not dispatcher._tasks

    async def subscriber(received: UserCreated) -> None:
        assert received.user_id == 1

    dispatcher.subscribe(UserCreated, subscriber)
    monkeypatch.setattr(
        dispatcher_module.asyncio,
        "get_running_loop",
        Mock(side_effect=RuntimeError("no loop; token=secret")),
    )

    with caplog.at_level(logging.ERROR, logger="navigator.events"):
        dispatcher.publish(event())

    assert not dispatcher._tasks
    assert "RuntimeError" in caplog.text
    assert "token=secret" not in caplog.text


@pytest.mark.asyncio
async def test_configure_and_drain(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Configure and drain."""
    dispatcher = AuthEvents()
    block = {
        "subscribers": [
            {
                "handler": "example.callbacks:on_user_created",
                "events": ["UserCreated"],
            }
        ]
    }
    register = Mock()
    wire = Mock()
    monkeypatch.setattr(dispatcher_module, "register_event_names", register)
    monkeypatch.setattr(dispatcher_module, "wire_events", wire)

    dispatcher.configure(block)
    register.assert_called_once_with(dispatcher_module.EVENT_TYPES)
    wire.assert_called_once_with(dispatcher, block)

    wire.side_effect = ImportError("secret-module-token")
    with caplog.at_level(logging.ERROR, logger="navigator.events"):
        dispatcher.configure(block)
    assert "ImportError" in caplog.text
    assert "secret-module-token" not in caplog.text

    completed = asyncio.Event()

    async def finish() -> None:
        await asyncio.sleep(0)
        completed.set()

    dispatcher.spawn(finish(), name="auth.events.complete")
    await dispatcher.drain(timeout=1.0)
    assert completed.is_set()

    blocker = asyncio.Event()

    async def wait_forever() -> None:
        await blocker.wait()

    dispatcher.spawn(wait_forever(), name="auth.events.cancel")
    pending_task = next(iter(dispatcher._tasks))
    await dispatcher.drain(timeout=0.0)
    assert pending_task.cancelling()
    await asyncio.sleep(0)
    assert pending_task.cancelled()


def _impersonation(cls, **extra):
    return cls(
        trace_context=dispatcher_module.new_trace(), user_id=42, username="private-name", email="p@example.test",
        impersonation_id="2b715c9a-7fea-4631-8b47-c00599fc985a", kind="jwt", actor_user_id=17, **extra,
    )


@pytest.mark.asyncio
async def test_attach_bus() -> None:
    """Both events reach the bus once with the allow-listed payload; nothing else is forwarded."""
    dispatcher, first, second = AuthEvents(), AsyncMock(), AsyncMock()
    dispatcher.attach_bus(first)
    dispatcher.attach_bus(second)
    expires_at = datetime(2030, 1, 1, 12, 0, tzinfo=timezone(timedelta(hours=2)))

    class UnknownStarted(ImpersonationStarted):
        pass

    dispatcher.publish(_impersonation(ImpersonationStarted, expires_at=expires_at))
    dispatcher.publish(_impersonation(ImpersonationEnded, end_reason="deleted", ended_by=17))
    dispatcher.publish(_impersonation(UnknownStarted, expires_at=expires_at))
    dispatcher.publish(event())
    await dispatcher.drain()
    first.emit.assert_not_awaited()
    assert [call.args[0] for call in second.emit.await_args_list] == [
        "auth.ImpersonationStarted", "auth.ImpersonationEnded"]
    base = {
        "impersonation_id": "2b715c9a-7fea-4631-8b47-c00599fc985a",
        "kind": "jwt", "actor_user_id": 17, "user_id": 42,
    }
    assert second.emit.await_args_list[0].args[1] == {
        **base, "expires_at": "2030-01-01T10:00:00+00:00",
    }
    assert second.emit.await_args_list[1].args[1] == {
        **base, "end_reason": "deleted", "ended_by": 17,
    }


@pytest.mark.asyncio
async def test_attach_bus_failure(caplog: pytest.LogCaptureFixture) -> None:
    """A failing bus is logged by type and does not stop another subscriber or the publisher."""
    dispatcher, bus, seen = AuthEvents(), AsyncMock(), []
    bus.emit.side_effect = RuntimeError("secret-token-value")

    async def subscriber(received: ImpersonationEnded) -> None:
        seen.append(received)

    dispatcher.attach_bus(bus)
    dispatcher.subscribe(ImpersonationEnded, subscriber)
    ended = _impersonation(ImpersonationEnded, end_reason="deleted", ended_by=17)
    with caplog.at_level(logging.ERROR, logger="navigator.events"):
        dispatcher.publish(ended)
        await dispatcher.drain()
    assert seen == [ended]
    assert "RuntimeError" in caplog.text
    assert "secret-token-value" not in caplog.text


@pytest.mark.asyncio
async def test_bare_app(caplog: pytest.LogCaptureFixture) -> None:
    """Bare app."""
    publish({}, event())

    class BrokenApp:
        def get(self, key: str) -> None:
            raise RuntimeError("secret-app-token")

    with caplog.at_level(logging.ERROR, logger="navigator.events"):
        publish(BrokenApp(), event())
    assert "RuntimeError" in caplog.text
    assert "secret-app-token" not in caplog.text
