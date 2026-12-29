---
id: F004
query_id: Q005
type: read
intent: "Redemption, isolated session and deadline"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F004 — PR 736 redeems into a stored capped session

## Summary

TrocToken._impersonate opens a stored Redis session under a new sid and the synthetic identity impersonation:{sid}, capped with renew_session, marks it with impersonator, adds the act claim to the JWT, indexes the token for target and actor and publishes UserImpersonated. Event failure is only logged; nothing durable is written.

## Citations

- path: `navigator_auth/backends/troc.py`
  ref: f4d6bad (PR #736)
  lines: 290-291
  symbol: `TrocToken._impersonate`
  excerpt: |
        async def _impersonate(self, request: web.Request, claims: dict, userid: int):
            """Open the capped session of a superuser acting as another user.

- path: `navigator_auth/backends/troc.py`
  ref: f4d6bad (PR #736)
  lines: 342-342
  symbol: `TrocToken._impersonate`
  excerpt: |
                    "act": {"sub": str(actor_id)},

- path: `navigator_auth/backends/troc.py`
  ref: f4d6bad (PR #736)
  lines: 386-387
  symbol: `TrocToken._cap_session`
  excerpt: |
        async def _cap_session(self, storage, request, session, identity: str, deadline: float, owners: tuple) -> None:
            """Save the session, end it at the deadline and register it for revocation."""

- path: `navigator_auth/events/types.py`
  ref: f4d6bad (PR #736)
  lines: 75-79
  symbol: `UserImpersonated`
  excerpt: |
    class UserImpersonated(AuthUserEvent):
        """A superuser opened a session as this user."""
    
        actor_user_id: int
        duration: int

## Notes

—
