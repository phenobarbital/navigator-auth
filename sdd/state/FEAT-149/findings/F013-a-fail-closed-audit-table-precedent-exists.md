---
id: F013
query_id: Q013
type: grep
intent: "Migration and table conventions"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F013 — A fail closed audit table precedent exists

## Summary

FEAT-127 added session_invalidation_audit with actor, target, reason, outcome and timestamps, created by the idempotent security-state migrations. record_invalidation inserts with RETURNING through fetchval and raises when no id comes back. This is the pattern for a record that must exist before the token.

## Citations

- path: `navigator_auth/security_state/sql/002_session_invalidation_audit.sql`
  ref: 9fbed7a (dev)
  lines: 3-11
  symbol: `session_invalidation_audit`
  excerpt: |
    CREATE TABLE IF NOT EXISTS {schema}.session_invalidation_audit (
        id              bigserial   PRIMARY KEY,
        actor_user_id   bigint      NOT NULL,
        target_user_id  bigint      NOT NULL,
        reason          text,
        outcome         text        NOT NULL,

- path: `navigator_auth/security_state/invalidation.py`
  ref: 9fbed7a (dev)
  lines: 51-59
  symbol: `record_invalidation`
  excerpt: |
    async def record_invalidation(
        conn: Any,
        *,
        actor_user_id: int,
        target_user_id: int,
        reason: str | None,

- path: `navigator_auth/security_state/migrations.py`
  ref: 9fbed7a (dev)
  lines: 14-15
  symbol: `_MIGRATION_FILES`
  excerpt: |
    _MIGRATION_FILES = ("001_security_state.sql", "002_session_invalidation_audit.sql")
    SECURITY_STATE_TABLES = ("recovery_confirm_consumptions", "oauth_user_generation")

## Notes

—
