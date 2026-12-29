-- FEAT-149: one row per impersonation. It is both the audit entry and the live state.
-- No foreign keys: rows outlive the users they name. Additive and idempotent.
CREATE TABLE IF NOT EXISTS {schema}.impersonations (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind            text        NOT NULL CHECK (kind IN ('troctoken', 'jwt')),
    actor_user_id   bigint      NOT NULL,
    target_user_id  bigint      NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    expires_at      timestamptz NOT NULL,
    ended_at        timestamptz,
    ended_by        bigint,
    end_reason      text CHECK (end_reason IN ('logout', 'deleted', 'revoked', 'issue_failed', 'login_failed')),
    CHECK (actor_user_id > 0 AND target_user_id > 0 AND actor_user_id <> target_user_id),
    CHECK (expires_at > created_at),
    CHECK (started_at IS NULL OR (created_at <= started_at AND started_at < expires_at)),
    CHECK ((ended_at IS NULL AND end_reason IS NULL AND ended_by IS NULL)
        OR (ended_at IS NOT NULL AND end_reason IS NOT NULL
            AND ended_at >= coalesce(started_at, created_at)))
);
CREATE INDEX IF NOT EXISTS impersonations_actor_open_idx
    ON {schema}.impersonations (actor_user_id, expires_at) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS impersonations_target_open_idx
    ON {schema}.impersonations (target_user_id, expires_at) WHERE ended_at IS NULL;
