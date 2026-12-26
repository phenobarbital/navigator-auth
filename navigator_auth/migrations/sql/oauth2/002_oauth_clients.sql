-- OAuth2 registration cutover, managed by the catalog.
DO $$
DECLARE
    dependent_table TEXT;
    old_constraint TEXT;
BEGIN
    IF to_regclass('{schema}.clients') IS NULL
       OR to_regclass('{schema}.{users_table}') IS NULL THEN
        RETURN;
    END IF;

    -- Destructive steps run only while the legacy column exists, so a re-run purges nothing.
    IF EXISTS (
        SELECT 1
          FROM pg_attribute
         WHERE attrelid = to_regclass('{schema}.clients')
           AND attname = 'registration_source'
           AND NOT attisdropped
    ) THEN
        TRUNCATE TABLE {schema}.oauth_refresh_tokens;
        TRUNCATE TABLE {schema}.oauth_access_tokens;
        TRUNCATE TABLE {schema}.oauth_device_codes;
        TRUNCATE TABLE {schema}.oauth_grants;
        TRUNCATE TABLE {schema}.client_access;
        DELETE FROM {schema}.clients WHERE registration_source = 'dcr';
    END IF;

    CREATE TABLE IF NOT EXISTS {schema}.oauth_clients (
        oauth_client_id            BIGSERIAL PRIMARY KEY,
        client_uid                 VARCHAR(255) NOT NULL UNIQUE,
        client_id                  INTEGER NOT NULL
                                   REFERENCES {schema}.clients(client_id) ON DELETE CASCADE,
        client_name                VARCHAR(255) NOT NULL,
        client_secret              VARCHAR(255),
        client_type                VARCHAR(50)  NOT NULL DEFAULT 'public',
        redirect_uris              JSONB NOT NULL DEFAULT '[]'::jsonb,
        policy_uri                 VARCHAR(255),
        client_logo_uri            VARCHAR(255),
        user_id                    INTEGER REFERENCES {schema}.{users_table}(user_id) ON DELETE CASCADE,
        default_scopes             JSONB NOT NULL DEFAULT '["default"]'::jsonb,
        allowed_grant_types        JSONB NOT NULL DEFAULT '[]'::jsonb,
        token_endpoint_auth_method VARCHAR(64),
        registration_source        VARCHAR(32) NOT NULL DEFAULT 'static',
        enforce_access_gate        BOOLEAN NOT NULL DEFAULT FALSE,
        is_active                  BOOLEAN NOT NULL DEFAULT TRUE,
        expiration_date            TIMESTAMP WITHOUT TIME ZONE,
        created_at                 TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT NOW(),
        updated_at                 TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_oauth_clients_client ON {schema}.oauth_clients (client_id);
    CREATE INDEX IF NOT EXISTS idx_oauth_clients_registration_source
        ON {schema}.oauth_clients (registration_source);

    FOREACH dependent_table IN ARRAY ARRAY[
        'oauth_refresh_tokens',
        'oauth_access_tokens',
        'oauth_device_codes',
        'client_access'
    ]
    LOOP
        SELECT constraint_name
          INTO old_constraint
          FROM (
              SELECT c.conname AS constraint_name
                FROM pg_constraint c
                JOIN pg_attribute a
                  ON a.attrelid = c.conrelid
                 AND a.attnum = ANY (c.conkey)
               WHERE c.conrelid = to_regclass('{schema}.' || dependent_table)
                 AND c.contype = 'f'
                 AND c.confrelid = to_regclass('{schema}.clients')
                 AND a.attname = 'client_id'
          ) AS client_foreign_keys
         LIMIT 1;

        IF old_constraint IS NOT NULL THEN
            EXECUTE format(
                'ALTER TABLE %I.%I DROP CONSTRAINT %I',
                '{schema}',
                dependent_table,
                old_constraint
            );
        END IF;

        IF NOT EXISTS (
            SELECT 1
              FROM pg_constraint c
              JOIN pg_attribute a
                ON a.attrelid = c.conrelid
               AND a.attnum = ANY (c.conkey)
             WHERE c.conrelid = to_regclass('{schema}.' || dependent_table)
               AND c.contype = 'f'
               AND c.confrelid = to_regclass('{schema}.oauth_clients')
               AND a.attname = 'client_id'
        ) THEN
            EXECUTE format(
                'ALTER TABLE %I.%I ADD CONSTRAINT %I FOREIGN KEY (client_id) '
                || 'REFERENCES %I.%I(oauth_client_id) ON DELETE CASCADE',
                '{schema}',
                dependent_table,
                dependent_table || '_oauth_client_fkey',
                '{schema}',
                'oauth_clients'
            );
        END IF;
    END LOOP;

    DROP INDEX IF EXISTS {schema}.idx_clients_registration_source;
    ALTER TABLE {schema}.clients
        DROP COLUMN IF EXISTS client_secret,
        DROP COLUMN IF EXISTS client_type,
        DROP COLUMN IF EXISTS redirect_uris,
        DROP COLUMN IF EXISTS default_scopes,
        DROP COLUMN IF EXISTS allowed_grant_types,
        DROP COLUMN IF EXISTS token_endpoint_auth_method,
        DROP COLUMN IF EXISTS registration_source,
        DROP COLUMN IF EXISTS enforce_access_gate,
        DROP COLUMN IF EXISTS user_id,
        DROP COLUMN IF EXISTS expiration_date,
        DROP COLUMN IF EXISTS policy_uri,
        DROP COLUMN IF EXISTS client_logo_uri;
END
$$;
