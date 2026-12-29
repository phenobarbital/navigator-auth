"""Non-blocking authentication lifecycle dispatch."""

import asyncio
import logging
from collections.abc import Awaitable, Callable, Coroutine
from datetime import timezone
from typing import TYPE_CHECKING, Any, Optional

from navigator_eventbus.lifecycle import (
    EventRegistry,
    TraceContext,
    register_event_names,
    wire_events,
)

from .types import EVENT_TYPES, AuthUserEvent, ImpersonationEnded, ImpersonationEvent, ImpersonationStarted

if TYPE_CHECKING:
    from navigator_eventbus.evb import EventBus

AUTH_EVENTS_KEY = "auth_events"
logger = logging.getLogger("navigator.events")


class AuthEvents:
    """In-process event dispatcher with bounded cleanup."""

    def __init__(self) -> None:
        """Create an isolated registry and its strong-reference task set."""
        self._registry = EventRegistry(forward_to_global=False)
        self._tasks: set[asyncio.Task[Any]] = set()
        self._bus: Any = None
        self._bus_subscription: Optional[str] = None

    @property
    def events(self) -> EventRegistry:
        """Return the registry consumed by ``wire_events``."""
        return self._registry

    def subscribe(
        self,
        event_type: type[AuthUserEvent],
        callback: Callable[[Any], Awaitable[None]],
        *,
        where: Optional[Callable[[Any], bool]] = None,
    ) -> str:
        """Subscribe to an event type and its subclasses."""
        return self._registry.subscribe(event_type, callback, where=where)

    def attach_bus(self, bus: "EventBus") -> None:
        """Forward impersonation events to ``bus`` as ``auth.<EventClass>``.

        Subscribe once to ImpersonationEvent through AuthEvents.subscribe. The listener awaits
        the current bus.emit inside the existing background dispatch. Reattachment replaces the
        destination. Support attachment before or after startup. Catch failures by type only.
        Never attach this bus to the shared registry. Its forwarding is per subscription and
        could enable other configured events or duplicate the same notification.
        """
        self._bus = bus
        if self._bus_subscription is None:
            self._bus_subscription = self.subscribe(ImpersonationEvent, self._forward)

    async def _forward(self, event: ImpersonationEvent) -> None:
        """Emit one allow-listed payload to the attached bus; never raise."""
        bus = self._bus
        try:
            payload = self._bus_payload(event)
            if bus is None or payload is None:
                return
            await bus.emit(f"auth.{type(event).__name__}", payload)
        except Exception as exc:  # pylint: disable=W0703
            logger.error("Auth event bus forward skipped after %s", type(exc).__name__)

    @staticmethod
    def _bus_payload(event: ImpersonationEvent) -> Optional[dict]:
        """Return the bus payload of a known impersonation event, or None for any other type."""
        base = {
            "impersonation_id": event.impersonation_id,
            "kind": event.kind,
            "actor_user_id": event.actor_user_id,
            "user_id": event.user_id,
        }
        if type(event) is ImpersonationStarted:
            return {**base, "expires_at": event.expires_at.astimezone(timezone.utc).isoformat()}
        if type(event) is ImpersonationEnded:
            return {**base, "end_reason": event.end_reason, "ended_by": event.ended_by}
        return None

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

    def publish(self, event: AuthUserEvent) -> None:
        """Schedule an event and return immediately."""
        try:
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


def publish(app: Any, event: AuthUserEvent) -> None:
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
