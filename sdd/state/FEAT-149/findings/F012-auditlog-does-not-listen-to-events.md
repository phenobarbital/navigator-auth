---
id: F012
query_id: Q012
type: read
intent: "How AuditLog consumes events and what it stores"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F012 — AuditLog does not listen to events

## Summary

Today AuditLog is called directly for policy decisions and login outcomes and has no impersonation method. Nothing prevents subscribing it to auth events (F017). Its record has one user and no separate actor and target. It can be disabled or be logger-only, so it cannot satisfy "written before the token exists".

## Citations

- path: `navigator_auth/abac/audit.py`
  ref: 9fbed7a (dev)
  lines: 197-197
  symbol: `_build_record`
  excerpt: |
    def _build_record(answer, status, user, host: str, *, tenant: str = None) -> dict:

- path: `navigator_auth/abac/audit.py`
  ref: 9fbed7a (dev)
  lines: 626-634
  symbol: `AuditLog.log`
  excerpt: |
        async def log(
            self,
            answer: Any,
            status: str,
            user: Any,
            *,

- path: `navigator_auth/abac/audit.py`
  ref: 9fbed7a (dev)
  lines: 875-880
  symbol: `AuditLog.log_login_success`
  excerpt: |
        async def log_login_success(
            self,
            *,
            method: str,
            route: str,
            peer_ip: str | None = None,

## Notes

—
