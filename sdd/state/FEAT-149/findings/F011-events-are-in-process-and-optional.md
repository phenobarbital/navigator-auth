---
id: F011
query_id: Q011
type: read
intent: "Event classes and registration"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F011 — Events are in process and optional

## Summary

Auth events are frozen dataclasses derived from AuthUserEvent and listed in EVENT_TYPES. publish is fire-and-forget and returns at once when nobody subscribes, so delivery is at most once. Apps subscribe in code or through AUTH_EVENT_SUBSCRIBERS. One internal subscription exists (UserCreated, invitations).

## Citations

- path: `navigator_auth/events/types.py`
  ref: 9fbed7a (dev)
  lines: 23-27
  symbol: `AuthUserEvent`
  excerpt: |
    class AuthUserEvent(LifecycleEvent):
        """Flat, allow-listed user snapshot shared by every auth event.
    
        Never carries a password hash, provider token, session id or invitation token.
        """

- path: `navigator_auth/events/types.py`
  ref: 9fbed7a (dev)
  lines: 74-75
  symbol: `EVENT_TYPES`
  excerpt: |
    EVENT_TYPES: dict[str, type[AuthUserEvent]] = {
        cls.__name__: cls

- path: `navigator_auth/events/dispatcher.py`
  ref: 9fbed7a (dev)
  lines: 60-61
  symbol: `AuthEvents.publish`
  excerpt: |
                if not self._registry.has_subscribers(type(event)):
                    return

- path: `navigator_auth/auth.py`
  ref: 9fbed7a (dev)
  lines: 1757-1757
  symbol: `UserCreated subscription`
  excerpt: |
                    self.events.subscribe(UserCreated, self.invitations.on_user_created)

## Notes

—
