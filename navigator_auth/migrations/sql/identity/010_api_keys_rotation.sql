-- FEAT-144: API-key rotation. rotated_from names the key a successor replaced; a key has at most one
-- successor. No-op when the table is absent (it has no DDL in this package). The column and the index
-- are guarded separately, so a partially applied run is completed by the next one.
DO $$
BEGIN
    IF to_regclass('auth.api_keys') IS NULL THEN
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = to_regclass('auth.api_keys') AND attname = 'rotated_from' AND NOT attisdropped
    ) THEN
        ALTER TABLE auth.api_keys ADD COLUMN rotated_from uuid;
    END IF;
    IF to_regclass('auth.uq_api_keys_rotated_from') IS NULL THEN
        CREATE UNIQUE INDEX uq_api_keys_rotated_from
            ON auth.api_keys (rotated_from) WHERE rotated_from IS NOT NULL;
    END IF;
END $$;
