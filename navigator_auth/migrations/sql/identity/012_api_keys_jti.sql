-- FEAT-153: API key as a Bearer JWT. jti is the id of the JWT issued with a key; NULL means the row
-- has no JWT. No-op when the table is absent (it has no DDL in this package).
DO $$
BEGIN
    IF to_regclass('auth.api_keys') IS NULL THEN
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = to_regclass('auth.api_keys') AND attname = 'jti' AND NOT attisdropped
    ) THEN
        ALTER TABLE auth.api_keys ADD COLUMN jti text;
    END IF;
END $$;
