---
id: F016
query_id: Q015
type: read
intent: "Revocation of impersonation sessions"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F016 — Revocation works through sids and indexed jtis

## Summary

SessionRevoker.revoke_impersonations deletes the stored impersonation sessions of a target or actor, and _revoke_jtis revokes every jti indexed under a user id. A token without a stored session is covered only by the jti index, or by ending its server record.

## Citations

- path: `navigator_auth/handlers/recovery/revoke.py`
  ref: f4d6bad (PR #736)
  lines: 153-153
  symbol: `SessionRevoker.revoke_impersonations`
  excerpt: |
        async def revoke_impersonations(self, request, user_id: int, failures: Optional[list[str]] = None) -> int:

- path: `navigator_auth/handlers/recovery/revoke.py`
  ref: f4d6bad (PR #736)
  lines: 222-222
  symbol: `SessionRevoker._revoke_jtis`
  excerpt: |
        async def _revoke_jtis(self, request, user, failures: Optional[list[str]] = None) -> int:

## Notes

—
