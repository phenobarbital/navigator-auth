---
id: F001
query_id: Q001
type: wiki_query
intent: "Orient on gen_token, audit and bearer middleware"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F001 — Wiki orientation on gen token

## Summary

The wiki ranks UserSession.gen_token first for the ticket query (score 1.00) and AuthHandler._auth_middleware first for the bearer query (score 1.00). It also surfaces the FEAT-146 spec and tasks as the only impersonation work in the repository.

## Citations

- path: `navigator_auth/handlers/users/session.py`
  ref: 9fbed7a (dev)
  lines: 84-86
  symbol: `UserSession.gen_token`
  excerpt: |
        async def gen_token(self, request: web.Request):
            """Issue a local login ticket for an active subject to a superuser."""
            headers = {"Cache-Control": "no-store"}

- path: `navigator_auth/auth.py`
  ref: 9fbed7a (dev)
  lines: 2451-2455
  symbol: `AuthHandler._auth_middleware`
  excerpt: |
        async def _auth_middleware(
            self,
            request: web.Request,
            handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
        ) -> web.StreamResponse:

## Notes

Page ids: sym:navigator_auth/handlers/users/session.py#UserSession.gen_token, sym:navigator_auth/auth.py#AuthHandler._auth_middleware.
