---
id: F005
query_id: Q006
type: read
intent: "Verify the requester claim labelled F002"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F005 — open session reuses a live session row

## Summary

Confirmed. BasicAuth.open_session calls remember with the target username and new_session takes the session id from the request, else from user:{identity}. A probe with the real RedisStorage over an in-process fake store: opening a session for the target overwrote the target's row; doing it on a request already loaded as the administrator overwrote the administrator's row.

## Citations

- path: `navigator_auth/backends/basic.py`
  ref: 9fbed7a (dev)
  lines: 521-521
  symbol: `BasicAuth.open_session`
  excerpt: |
            session = await self.remember(request, username, userdata, usr, record=user)

- path: `navigator_auth/backends/abstract.py`
  ref: 9fbed7a (dev)
  lines: 348-348
  symbol: `BaseAuthBackend.remember`
  excerpt: |
                request[self.session_key_property] = identity

- path: `../navigator-session/navigator_session/storages/redis.py`
  ref: e49283e (navigator-session)
  lines: 340-340
  symbol: `RedisStorage.new_session`
  excerpt: |
            session_id = data.get(SESSION_ID, request.get(SESSION_ID, None))

## Notes

Probe scope: storage layer only, no HTTP server and no real Redis.
