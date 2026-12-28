---
id: F003
query_id: Q004
type: read
intent: "gen_token issuer, duration and actor handling"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F003 — gen token on dev and on PR 736

## Summary

On dev gen_token issues a plain login ticket and records no actor. On PR #736 it is first_party_only, reads an optional JSON body with duration (default 3600, range 60..28800), refuses superuser targets and issues an impersonation ticket carrying the actor. Both versions require the TrocToken backend and its codec before doing anything, and accept only a caller whose session user info has superuser set to True; group membership of the caller is not considered.

## Citations

- path: `navigator_auth/handlers/users/session.py`
  ref: 9fbed7a (dev)
  lines: 103-103
  symbol: `UserSession.gen_token`
  excerpt: |
                token, expires_at = backend.codec.issue_troc_login(userid)

- path: `navigator_auth/handlers/users/session.py`
  ref: f4d6bad (PR #736)
  lines: 147-148
  symbol: `UserSession.gen_token`
  excerpt: |
                if userinfo.get("superuser") is not True:
                    raise web.HTTPForbidden(reason="Access Denied")

- path: `navigator_auth/handlers/users/session.py`
  ref: f4d6bad (PR #736)
  lines: 153-154
  symbol: `UserSession.gen_token`
  excerpt: |
                if backend is None or getattr(backend, "codec", None) is None:
                    raise web.HTTPServiceUnavailable(reason="TrocToken issuance unavailable")

- path: `navigator_auth/handlers/users/session.py`
  ref: f4d6bad (PR #736)
  lines: 179-180
  symbol: `UserSession._impersonation_duration`
  excerpt: |
        async def _impersonation_duration(request: web.Request) -> int:
            """Return the requested session duration in seconds, or refuse with 400."""

- path: `navigator_auth/libs/troctoken.py`
  ref: f4d6bad (PR #736)
  lines: 25-25
  symbol: `_DEFAULT_DURATION`
  excerpt: |
    _DEFAULT_DURATION, _MIN_DURATION, _MAX_DURATION = 3600, 60, 28800

- path: `navigator_auth/handlers/__init__.py`
  ref: 9fbed7a (dev)
  lines: 101-101
  symbol: `gen_token route`
  excerpt: |
        router.add_post("/api/v2/user/gen_token/{userid:.*}", usr.gen_token)

## Notes

The body parser is the natural seam for a kind field. A JWT kind should not depend on TROCTOKEN_KEYRING.
