-- FEAT-127: one row per user and request of POST /api/v1/users/sessions/revoke.
-- No foreign keys: rows outlive the users they name. Additive and idempotent.
CREATE TABLE IF NOT EXISTS {schema}.session_invalidation_audit (
    id              bigserial   PRIMARY KEY,
    actor_user_id   bigint      NOT NULL,
    target_user_id  bigint      NOT NULL,
    reason          text,
    outcome         text        NOT NULL,
    detail          jsonb       NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
