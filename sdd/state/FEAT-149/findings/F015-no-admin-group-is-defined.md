---
id: F015
query_id: Q017
type: grep
intent: "Admin group definitions usable for the actor check"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F015 — No admin group is defined

## Summary

The only privileged group constant is SUPERUSER_GROUP. AUTH_PROTECTED_GROUPS defaults to superuser,security_admin and serves another purpose (protecting group edits). _check_superuser accepts the flag or the superuser group. PR #736 adds is_stored_superuser to check another account in the database. Nothing names the "admin groups" of the request.

## Citations

- path: `navigator_auth/decorators.py`
  ref: 9fbed7a (dev)
  lines: 339-339
  symbol: `_check_superuser`
  excerpt: |
    def _check_superuser(userinfo: dict, user: object = None) -> bool:

- path: `navigator_auth/decorators.py`
  ref: 9fbed7a (dev)
  lines: 336-336
  symbol: `SUPERUSER_GROUP`
  excerpt: |
    SUPERUSER_GROUP = "superuser"

- path: `navigator_auth/conf.py`
  ref: 9fbed7a (dev)
  lines: 968-970
  symbol: `AUTH_PROTECTED_GROUPS`
  excerpt: |
    AUTH_PROTECTED_GROUPS = [
        e.strip() for e in config.get("AUTH_PROTECTED_GROUPS", fallback="superuser,security_admin").split(",") if e.strip()
    ]

- path: `navigator_auth/security_state/active.py`
  ref: f4d6bad (PR #736)
  lines: 30-30
  symbol: `is_stored_superuser`
  excerpt: |
    async def is_stored_superuser(app: Any, user_id: int) -> bool:

## Notes

—
