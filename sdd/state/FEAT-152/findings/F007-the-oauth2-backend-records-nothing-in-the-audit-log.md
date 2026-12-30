---
id: F007
query_id: Q007
type: grep
intent: "what does the audit log cover and does OAuth2 use it"
executed_at: 2026-12-30T02:10:00Z
duration_ms: 0
parent_id: null
depth: 0
---

# F007 — The OAuth2 backend records nothing in the audit log

## Summary

`AuditLog` records PDP decisions, admin guard decisions and login outcomes, to SQL, document, Influx, logger or OTLP sinks, with tenant scoping. No file under `navigator_auth/backends/oauth2/` references it: registrations, consents, token issuance, refusals, gate changes and revocations are not audited. Typed lifecycle events exist, but every one derives from `AuthUserEvent` and requires a `user_id`.

## Citations

- path: `navigator_auth/abac/audit.py`
  lines: 470-1009
  symbol: `AuditLog`
  excerpt: |
    async def log(...) / async def log_login_failure(...) / async def log_login_success(...) / async def query(...)
- path: `navigator_auth/events/types.py`
  lines: 23-90
  symbol: `AuthUserEvent`
  excerpt: |
    class AuthUserEvent(LifecycleEvent): user_id: int ... EVENT_TYPES = {UserCreated, ExternalUserCreated, UserLoggedIn, UserUpdated, ProfileUpdated, UserImpersonated}
- path: `navigator_auth/events/dispatcher.py`
  lines: 120-128
  symbol: `publish`
  excerpt: |
    def publish(app: Any, event: AuthUserEvent) -> None:
- path: `navigator_auth/conf.py`
  lines: 889-918
  symbol: `ENABLE_AUDIT_LOG`
  excerpt: |
    ENABLE_AUDIT_LOG (True) / AUDIT_BACKEND (fallback "influx")

## Notes

`grep -rl audit navigator_auth/backends/oauth2` returns no file. FEAT-149 planned an audit listener for `UserImpersonated` (TASK-435); `navigator_auth/abac/audit.py` and `navigator_auth/auth.py` do not reference that event, so its state on `dev` was not confirmed.
