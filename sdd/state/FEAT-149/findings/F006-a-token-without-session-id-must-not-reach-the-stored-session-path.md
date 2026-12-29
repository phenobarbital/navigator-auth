---
id: F006
query_id: Q010
type: read
intent: "Verify the requester claim labelled F007 and in-memory sessions"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F006 — A token without session id must not reach the stored session path

## Summary

Confirmed at the storage layer. With payload lookup by identity, a token that has no session id but names the target identity attached to the target's live stored session and the impersonation marker was absent. An in-memory SessionData placed in the request is returned by get_session, and save_session returns False for it because no stored row exists, so nothing is persisted.

## Citations

- path: `../navigator-session/navigator_session/__init__.py`
  ref: e49283e (navigator-session)
  lines: 78-78
  symbol: `get_session`
  excerpt: |
        session = request.get(SESSION_OBJECT)

- path: `../navigator-session/navigator_session/storages/redis.py`
  ref: e49283e (navigator-session)
  lines: 166-166
  symbol: `RedisStorage.load_session`
  excerpt: |
                session_id = await self.get_session_id(conn, session_identity)

- path: `../navigator-session/navigator_session/storages/redis.py`
  ref: e49283e (navigator-session)
  lines: 290-291
  symbol: `RedisStorage.save_session`
  excerpt: |
                    if raw is None or raw != getattr(session, "_storage_snapshot", None):
                        return False

## Notes

Same probe as F005. save_session returns before it writes the cookie, so no session cookie is issued either.
