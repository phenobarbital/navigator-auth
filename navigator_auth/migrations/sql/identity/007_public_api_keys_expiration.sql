-- FEAT-127: give public.api_keys the expiration column that APIKeyStrategy reads.
-- Epoch seconds; 0 means "never expires". No-op when the table is absent or already has the column.
-- APIKeyStrategy does not read "revoked", so keys already revoked get an expiration in the past:
-- with the default 0 the strategy would accept them again.
DO $$
BEGIN
    IF to_regclass('public.api_keys') IS NULL THEN
        RETURN;
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = to_regclass('public.api_keys') AND attname = 'expiration' AND NOT attisdropped
    ) THEN
        RETURN;
    END IF;
    ALTER TABLE public.api_keys ADD COLUMN expiration bigint NOT NULL DEFAULT 0;
    IF EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = to_regclass('public.api_keys') AND attname = 'revoked' AND NOT attisdropped
    ) THEN
        UPDATE public.api_keys SET expiration = 1 WHERE revoked IS TRUE;
    END IF;
END $$;
