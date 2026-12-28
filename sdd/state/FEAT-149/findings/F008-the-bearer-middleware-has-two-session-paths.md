---
id: F008
query_id: Q008
type: read
intent: "Where an in-memory session could be built"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F008 — The bearer middleware has two session paths

## Summary

_auth_middleware decodes the bearer in two places: a best-effort branch for exempt routes and the main branch. Both go to get_session with the payload; the main branch recreates and stores a missing session. An impersonation token needs its own branch before those calls. Existing checks for revoked jti and disabled users can be reused.

## Citations

- path: `navigator_auth/auth.py`
  ref: 9fbed7a (dev)
  lines: 2489-2489
  symbol: `AuthHandler._auth_middleware`
  excerpt: |
                        pass  # Best-effort: if token is invalid, proceed unauthenticated

- path: `navigator_auth/auth.py`
  ref: 9fbed7a (dev)
  lines: 2538-2538
  symbol: `AuthHandler._auth_middleware`
  excerpt: |
                            session = await get_session(request, payload, new=True)

- path: `navigator_auth/auth.py`
  ref: 9fbed7a (dev)
  lines: 2123-2123
  symbol: `AuthHandler._token_is_revoked`
  excerpt: |
        async def _token_is_revoked(self, payload: dict) -> bool:

- path: `navigator_auth/auth.py`
  ref: 9fbed7a (dev)
  lines: 2214-2214
  symbol: `AuthHandler._user_enabled`
  excerpt: |
        async def _user_enabled(self, request: web.Request, payload: Optional[dict] = None, user: Any = None) -> bool:

## Notes

—
