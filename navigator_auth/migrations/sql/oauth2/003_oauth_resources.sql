-- Tenant resource registry and client bindings. Mutations use the admin connection.
CREATE UNIQUE INDEX IF NOT EXISTS oauth_clients_tenant_registration
    ON "{schema}".oauth_clients (client_id, oauth_client_id);

CREATE TABLE IF NOT EXISTS "{schema}".oauth_resources (
    resource_id bigserial PRIMARY KEY,
    tenant_id integer NOT NULL REFERENCES "{schema}".clients (client_id),
    uri text COLLATE "C" NOT NULL,
    name text NOT NULL CHECK (btrim(name) <> ''),
    is_active boolean NOT NULL DEFAULT true,
    allow_device boolean NOT NULL DEFAULT false,
    cleanup_pending boolean NOT NULL DEFAULT false,
    -- The admin URI parser also validates the authority and advertised spelling.
    CONSTRAINT oauth_resources_uri_shape CHECK (
        uri ~ '^https://[^/[:space:][:cntrl:]@*?#]+(/[^[:space:][:cntrl:]@*?#]*[^/[:space:][:cntrl:]@*?#])?$'
    ),
    UNIQUE (tenant_id, uri),
    UNIQUE (tenant_id, resource_id)
);

CREATE TABLE IF NOT EXISTS "{schema}".oauth_client_resources (
    tenant_id integer NOT NULL,
    oauth_client_id bigint NOT NULL,
    resource_id bigint NOT NULL,
    status text NOT NULL CHECK (status IN ('granted', 'denied', 'revoking')),
    actor text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (oauth_client_id, resource_id),
    FOREIGN KEY (tenant_id, resource_id)
        REFERENCES "{schema}".oauth_resources (tenant_id, resource_id),
    FOREIGN KEY (tenant_id, oauth_client_id)
        REFERENCES "{schema}".oauth_clients (client_id, oauth_client_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS oauth_bindings_by_target
    ON "{schema}".oauth_client_resources (tenant_id, resource_id);

CREATE OR REPLACE FUNCTION "{schema}".oauth_resource_keep_identity()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.uri IS DISTINCT FROM OLD.uri THEN
        RAISE EXCEPTION 'OAuth resource tenant and URI are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END;
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgrelid = '"{schema}".oauth_resources'::regclass
          AND tgname = 'oauth_resource_keep_identity'
    ) THEN
        CREATE TRIGGER oauth_resource_keep_identity
            AFTER UPDATE ON "{schema}".oauth_resources
            FOR EACH ROW EXECUTE FUNCTION "{schema}".oauth_resource_keep_identity();
    END IF;
END;
$$;
