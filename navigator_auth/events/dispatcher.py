"""Non-blocking authentication lifecycle dispatch."""

import asyncio
import logging
from collections.abc import Awaitable, Callable, Coroutine
from typing import Any, Optional

from navigator_eventbus.lifecycle import (
    EventRegistry,
    TraceContext,
    register_event_names,
    wire_events,
)

from .types import EVENT_TYPES, AuthUserEvent, OAuthAuditEvent, is_safe_oauth_event

AUTH_EVENTS_KEY = "auth_events"
logger = logging.getLogger("navigator.events")


class AuthEvents:
    """In-process event dispatcher with bounded cleanup."""

    def __init__(self) -> None:
        """Create an isolated registry and its strong-reference task set."""
        self._registry = EventRegistry(forward_to_global=False)
        self._tasks: set[asyncio.Task[Any]] = set()

    @property
    def events(self) -> EventRegistry:
        """Return the registry consumed by ``wire_events``."""
        return self._registry

    def subscribe(
        self,
        event_type: type[AuthUserEvent] | type[OAuthAuditEvent],
        callback: Callable[[Any], Awaitable[None]],
        *,
        where: Optional[Callable[[Any], bool]] = None,
    ) -> str:
        """Subscribe to an event type and its subclasses."""
        return self._registry.subscribe(event_type, callback, where=where)

    def configure(self, block: Optional[dict]) -> None:
        """Configure subscribers without preventing application startup."""
        try:
            register_event_names(EVENT_TYPES)
            if block is not None and not isinstance(block, dict):
                raise TypeError("auth event configuration must be a mapping")
            wire_events(self, block)
        except Exception as exc:
            logger.error(
                "Auth event configuration skipped after %s",
                type(exc).__name__,
            )

    def publish(self, event: AuthUserEvent | OAuthAuditEvent) -> None:
        """Schedule an already projected event and return immediately.

        An OAuth event that fails revalidation never reaches a subscriber.
        """
        try:
            if isinstance(event, OAuthAuditEvent) and not is_safe_oauth_event(event):
                logger.error("Auth event publish refused an unprojected OAuth event")
                return
            if not self._registry.has_subscribers(type(event)):
                return
            self.spawn(
                self._registry.emit(event),
                name=f"auth.events.{type(event).__name__}",
            )
        except Exception as exc:
            logger.error("Auth event publish skipped after %s", type(exc).__name__)

    def spawn(self, coro: Coroutine[Any, Any, Any], *, name: str) -> None:
        """Keep background work alive and log failures."""
        try:
            loop = asyncio.get_running_loop()
            task = loop.create_task(coro, name=name)
        except Exception as exc:
            coro.close()
            logger.error("Auth event scheduling skipped after %s", type(exc).__name__)
            return

        self._tasks.add(task)
        task.add_done_callback(self._on_task_done)

    def _on_task_done(self, task: asyncio.Task[Any]) -> None:
        """Release a completed task and safely retrieve its result."""
        self._tasks.discard(task)
        try:
            task.result()
        except asyncio.CancelledError:
            return
        except Exception as exc:
            logger.error("Auth background task %s failed with %s", task.get_name(), type(exc).__name__)

    async def drain(self, timeout: float = 5.0) -> None:
        """Wait up to timeout and cancel unfinished jobs."""
        tasks = set(self._tasks)
        if not tasks:
            return

        done, pending = await asyncio.wait(tasks, timeout=max(0.0, timeout))
        for task in done:
            try:
                task.result()
            except asyncio.CancelledError:
                continue
            except Exception:
                continue
        for task in pending:
            task.cancel()
        if pending:
            # Give cooperative coroutines one loop turn to observe cancellation
            # without extending the configured wait bound.
            await asyncio.sleep(0)
            for task in pending:
                if task.done():
                    try:
                        task.result()
                    except (asyncio.CancelledError, Exception):
                        continue


def publish(app: Any, event: AuthUserEvent | OAuthAuditEvent) -> None:
    """Dispatch through the app-local registry when present."""
    try:
        dispatcher = app.get(AUTH_EVENTS_KEY)
        if dispatcher is not None:
            dispatcher.publish(event)
    except Exception as exc:
        logger.error("Auth event app dispatch skipped after %s", type(exc).__name__)


def new_trace() -> TraceContext:
    """Create an independent trace for auth events."""
    return TraceContext.new_root()
