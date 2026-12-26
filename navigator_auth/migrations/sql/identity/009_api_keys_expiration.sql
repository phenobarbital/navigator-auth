-- FEAT-138: API keys expire. duration_days is the requested life of the key, expires_at its end.
-- Keys that exist when this runs get 180 days from now. No-op when the table is absent (it has no
-- DDL in this package) or already has expires_at.
DO $$
BEGIN
    IF to_regclass('auth.api_keys') IS NULL THEN
        RETURN;
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = to_regclass('auth.api_keys') AND attname = 'expires_at' AND NOT attisdropped
    ) THEN
        RETURN;
    END IF;
    ALTER TABLE auth.api_keys
        ADD COLUMN duration_days integer NOT NULL DEFAULT 180
            CONSTRAINT api_keys_duration_days_range CHECK (duration_days BETWEEN 90 AND 730),
        ADD COLUMN expires_at timestamptz NOT NULL DEFAULT (now() + interval '180 days');
END $$;
