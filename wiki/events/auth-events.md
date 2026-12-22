---
title: Auth lifecycle events
summary: Subscribe to typed authentication lifecycle events.
---

# Auth lifecycle events

## Purpose

navigator-auth publishes five frozen, typed lifecycle events after successful authentication
operations. Every event has an allow-listed, flat user snapshot: `user_id`, `username`,
`email`, `first_name`, `last_name`, `display_name`, `is_active`, and `created_at` when it is
available. Payloads never contain password hashes, provider tokens, session IDs, or invitation
tokens.

`UserCreated` is emitted after CRUD inserts and adds `created_by`. `ExternalUserCreated` is a
`UserCreated` emitted after an SSO backend creates an account; it adds `provider`.
`UserLoggedIn` is emitted after a login creates a session and adds `backend` and optional
`auth_method`. `UserUpdated` is emitted after an administrator edit or a role change and adds
`changed_fields` and `actor_user_id`; `ProfileUpdated` is a `UserUpdated` emitted for an owner's
own profile edit. Subscribing to either parent class also receives its subclass events.

The `UserUpdated` emitted for a **role change** carries only `user_id`, `changed_fields` and
`actor_user_id`; the other snapshot fields are `None`. Load the user by `user_id` if you need them.

## Public API

- [`AuthEvents`](ref:navigator_auth.events) — per-application dispatcher for typed subscribers.
- [`UserCreated`](ref:navigator_auth.events), [`ExternalUserCreated`](ref:navigator_auth.events),
  [`UserLoggedIn`](ref:navigator_auth.events), [`UserUpdated`](ref:navigator_auth.events), and
  [`ProfileUpdated`](ref:navigator_auth.events) — lifecycle event types.
- [`publish`](ref:navigator_auth.events) — publish through an application's dispatcher when it is
  present; it is a no-op for a bare application.

## Configuration & Parameters

Register subscribers in code with `app["auth"].events.subscribe(EventType, callback)`, or set
`AUTH_EVENT_SUBSCRIBERS` to a JSON object in navigator-eventbus's `events:` block shape. The
handler is an import path in `module:function` form, and each event name must be one of the five
public event classes. Invalid configuration is logged and skipped so application startup can
continue.

```json
{
  "subscribers": [
    {
      "handler": "myapp.audit:on_user_created",
      "events": ["UserCreated", "ExternalUserCreated"]
    }
  ]
}
```

## Usage Examples

```python
from navigator_auth.events import UserCreated


async def on_user_created(event: UserCreated) -> None:
    """Record an allow-listed user creation event."""
    await audit_log.record("user_created", user_id=event.user_id, actor=event.created_by)


app["auth"].events.subscribe(UserCreated, on_user_created)
```

The dispatcher schedules matching subscribers in the background. Publishing returns immediately;
it does not wait for subscriber I/O.

## Gotchas

- Delivery is at most once: there is no outbox, retry, or cross-process forwarding.
- A subscriber failure is logged and cannot fail or delay the login or write that emitted it.
- Background work is drained for a bounded time during application cleanup; subscribers should
  make their cleanup bounded and cancellation-safe.
- `UserLoggedIn` is emitted when a login creates a session, not for each API-key or Troc request.

## Related

- [First-access invitations](../users/first-access-invitation.md) — a built-in `UserCreated`
  subscriber can send welcome mail.
