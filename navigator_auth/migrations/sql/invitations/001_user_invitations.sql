-- navigator_auth/migrations/sql/invitations/001_user_invitations.sql
CREATE SCHEMA IF NOT EXISTS {schema};
CREATE TABLE IF NOT EXISTS {schema}.user_invitations (
    invitation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id integer NOT NULL REFERENCES {schema}.{users_table}(user_id) ON DELETE CASCADE,
    token_hash text NOT NULL UNIQUE,          -- sha256 hex of the raw token; the raw token is never stored
    created_by integer,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    revoked_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS user_invitations_one_active
    ON {schema}.user_invitations (user_id) WHERE used_at IS NULL AND revoked_at IS NULL;
