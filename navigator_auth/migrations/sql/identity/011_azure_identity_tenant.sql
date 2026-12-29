-- FEAT-144: tenant evidence of a verified Azure sign-in. Set only by a trusted login or explicit link,
-- never inferred; legacy rows stay NULL and cannot authenticate resource tokens until re-verified.
ALTER TABLE auth.user_identities ADD COLUMN IF NOT EXISTS azure_tenant_id uuid;
CREATE INDEX IF NOT EXISTS idx_user_identities_azure_resource
    ON auth.user_identities (auth_provider, azure_tenant_id, provider_user_id);
