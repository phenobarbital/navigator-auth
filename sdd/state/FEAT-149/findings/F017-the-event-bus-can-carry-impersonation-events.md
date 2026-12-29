---
id: F017
query_id: Q011
type: read
intent: "Follow-up from the user: design impersonation events to be listened to through the integrated EventBus"
executed_at: 2026-12-28T23:40:26Z
parent_id: F011
depth: 1
---

# F017 — The event bus can carry impersonation events

## Summary

A probe with the real AuthEvents, EventRegistry and EventBus published ImpersonationStarted and ImpersonationEnded. A listener on their common base class received both, a failing listener did not affect it, and a listener declared in AUTH_EVENT_SUBSCRIBERS form was accepted. After attach_bus, a subscription with forward_to_bus also delivered auth.ImpersonationEnded to an in-memory EventBus. navigator-auth never attaches a bus and AuthEvents.subscribe does not expose forward_to_bus, so reaching other processes needs a small addition. FEAT-125 deferred it until another process must consume auth events.

## Citations

- path: `navigator_eventbus/lifecycle/registry.py`
  ref: navigator-eventbus 0.4.1 (installed)
  lines: 188-194
  symbol: `EventRegistry.attach_bus`
  excerpt: |
        def attach_bus(
            self,
            bus: "EventBus",
            *,
            channel_prefix: Optional[str] = None,
            serializer: "Optional[BusSerializer]" = None,
        ) -> None:

- path: `navigator_eventbus/lifecycle/registry.py`
  ref: navigator-eventbus 0.4.1 (installed)
  lines: 363-366
  symbol: `EventRegistry.emit`
  excerpt: |
                if sub.forward_to_bus and self._event_bus is not None:
                    payload = self._bus_payload(sub, event)
                    if payload is None:
                        continue

- path: `navigator_eventbus/subscribers/audit.py`
  ref: navigator-eventbus 0.4.1 (installed)
  lines: 88-89
  symbol: `AuditSubscriber`
  excerpt: |
    class AuditSubscriber:
        """Append-only bus audit trail persisted via asyncdb.

- path: `navigator_auth/events/dispatcher.py`
  ref: 9fbed7a (dev)
  lines: 34-40
  symbol: `AuthEvents.subscribe`
  excerpt: |
        def subscribe(
            self,
            event_type: type[AuthUserEvent],
            callback: Callable[[Any], Awaitable[None]],
            *,
            where: Optional[Callable[[Any], bool]] = None,

- path: `sdd/specs/auth-event-bus.spec.md`
  ref: 9fbed7a (dev)
  lines: 66-67
  symbol: `Non-Goals`
  excerpt: |
    - Deferred: forwarding events to the Redis bus (`forward_to_bus`) and registering `auth.*`
      sub-topics in navigator-eventbus TOPICS.md — when another process must consume auth events.

## Notes

The package AuditSubscriber drops the oldest rows on overload and only logs write failures, so it complements the record and does not replace it. The bus payload includes the email and names of the target. Only the in-memory backend was probed, not Redis.
