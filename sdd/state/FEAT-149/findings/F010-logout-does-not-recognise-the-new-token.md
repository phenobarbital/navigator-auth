---
id: F010
query_id: Q008
type: read
intent: "How a bearer is ended today"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F010 — Logout does not recognise the new token

## Summary

api_logout decodes with the default issuer and swallows the error, so with an impersonation JWT it falls back to the cookie and still answers 202: the token would stay alive. If the issuer were simply accepted, end_session on a token without session id targets the current session of the token's identity, which is the user's own.

## Citations

- path: `navigator_auth/auth.py`
  ref: 9fbed7a (dev)
  lines: 454-454
  symbol: `AuthHandler.api_logout`
  excerpt: |
                claims = None  # not a usable bearer: this route never answers 401 for it

- path: `navigator_auth/auth.py`
  ref: 9fbed7a (dev)
  lines: 550-555
  symbol: `AuthHandler._end_token_session`
  excerpt: |
        async def _end_token_session(self, claims: dict) -> bool:
            """Delete the session an access token belongs to, and its user index.
    
            The session is the one named by the token (``session_id``), or the current
            session of the token's identity when the token names none. It is deleted
            only when its stored row belongs to the token's user; the ``user:`` index

## Notes

—
