"""Tests for non-blocking authentication lifecycle dispatch."""

import asyncio
import logging
from unittest.mock import Mock

import pytest

from navigator_auth.events import dispatcher as dispatcher_module
from navigator_auth.events.dispatcher import AuthEvents, publish
from navigator_auth.events.types import UserCreated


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
