---
title: Auth lifecycle events
summary: Subscribe to typed authentication lifecycle events.
---

# Auth lifecycle events

## Purpose

navigator-auth publishes frozen, typed lifecycle events after successful authentication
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
- [`UserCreated`](ref:navigator_auth.events), [`ExternalUserCreated`](ref:navigator_auth.events), [`UserLoggedIn`](ref:navigator_auth.events), [`UserUpdated`](ref:navigator_auth.events), and [`ProfileUpdated`](ref:navigator_auth.events) — user lifecycle events.
- [`ImpersonationEvent`](ref:navigator_auth.events) — base subscription for both impersonation transitions. Each carries `impersonation_id`, `kind`, `actor_user_id` and the target's `user_id`.
- [`ImpersonationStarted`](ref:navigator_auth.events) adds `expires_at`; [`ImpersonationEnded`](ref:navigator_auth.events) adds `end_reason` and optional `ended_by`. Ended's target snapshot contains only `user_id`. These replace `UserImpersonated`.
- [`publish`](ref:navigator_auth.events) — dispatch through an application's dispatcher when present.

## Configuration & Parameters

Register subscribers with `app["auth"].events.subscribe(EventType, callback)`, or configure `AUTH_EVENT_SUBSCRIBERS` in navigator-eventbus's `events:` block. Invalid configuration is logged and skipped.

The application owns the transport and can call `app["auth"].events.attach_bus(bus)`. This forwards to `auth.ImpersonationStarted` and `auth.ImpersonationEnded`; reattaching replaces the destination. The bus payload allowlist is `impersonation_id`, `kind`, `actor_user_id`, `user_id`, and either `expires_at` or `end_reason` and `ended_by`. It excludes names, email, tokens and session IDs. In-process events can carry the user snapshot described above; do not confuse it with the restricted bus payload.

```json
{"subscribers":[{"handler":"myapp.audit:on_user_created","events":["UserCreated","ExternalUserCreated"]}]}
```

## Usage Examples

```python
from navigator_auth.events import ImpersonationEvent


async def on_impersonation(event: ImpersonationEvent) -> None:
    # The base subscription receives both started and ended transitions.
    await audit_log.record(type(event).__name__, impersonation_id=event.impersonation_id)


app["auth"].events.subscribe(ImpersonationEvent, on_impersonation)
# Supply an application-owned bus with an async emit(channel, payload) method.
app["auth"].events.attach_bus(bus)
```

## Gotchas

- Each changed, committed start or eligible end schedules one event after commit; rollback and unchanged rows emit none. Unredeemed ticket cancellation and natural expiry emit no end event.
- Delivery is in-process and best-effort, with no outbox, retry, ordering or cross-process delivery guarantee. The record is the source of truth; reconcile by impersonation ID.
- Subscriber or bus failures are logged and cannot fail the request. Background work is drained for a bounded time during cleanup.
- `UserLoggedIn` is emitted when a login creates a session, not for each API-key or Troc request.

## Related

- [User impersonation](../users/impersonation.md) — issuance and lifecycle.
- [TrocToken v2](../users/troctoken-v2.md) — ticket redemption.
- [Invalidate user sessions](../users/session-invalidation.md) — revocation and cleanup.

- [First-access invitations](../users/first-access-invitation.md) — a built-in `UserCreated`
  subscriber can send welcome mail.
