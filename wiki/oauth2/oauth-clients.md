---
title: OAuth2 clients and tenant ownership
summary: Upgrade the client registry and provision separate credentials per tenant.
---

# OAuth2 clients and tenant ownership

## Purpose

Navigator tenants and OAuth2 client registrations are different identities. A
tenant is a platform-owned row in `auth.clients`, identified internally by its
integer `client_id`. An OAuth2 registration is an application credential in
`auth.oauth_clients`; its `oauth_client_id` is an internal surrogate key and its
`client_uid` is the opaque `client_id` sent on the wire.

Each OAuth2 registration belongs to one tenant through
`oauth_clients.client_id`, but that column is not unique. One tenant can own
multiple registrations, each with its own secret, redirect URI allow-list,
grant types, and `default_scopes` ceiling. This lets a read-only integration
and an administrative integration use separate credentials and lets an
operator deactivate one registration without deactivating the tenant. An
inactive OAuth2 registration is not returned by Postgres storage and therefore
behaves as `invalid_client`: new authorization, token and refresh requests are
refused. Deactivation does not revoke access tokens already issued; they keep
working until they expire or are revoked.

Dynamic Client Registration (DCR) also creates rows in `oauth_clients`. DCR
does not fabricate tenants and never accepts a tenant identifier from the
request; the server assigns the configured default tenant.

## Public API

- [PostgresClientStorage](ref:navigator_auth.backends.oauth2.client_backend) — reads and writes active registrations in `auth.oauth_clients`.
- [build_static_client and insert_oauth_client](ref:navigator_auth.backends.oauth2.provisioning) — validate and persist an operator-provisioned registration.

## Configuration & Parameters

Set `OAUTH_DCR_DEFAULT_CLIENT_ID` to the integer `auth.clients.client_id` that
owns self-registered clients. It defaults to `1`. That tenant must already
exist before DCR or operator provisioning is used. DCR registration does not
allow the request to select another tenant; if the configured tenant is
missing, persistence fails and the endpoint returns OAuth `server_error`.

DCR clients use the existing DCR policy and redirect allow-list settings. DCR
does not permit `client_credentials`, which requires administrative
registration. A public DCR client (`token_endpoint_auth_method: "none"`) gets
no secret and must use the existing PKCE enforcement. A confidential DCR
client receives a generated secret.

For static clients, `navauth oauth2 client create` generates the opaque wire
identifier and, unless `--public` is used, a secret. The default grants are
`authorization_code` and `refresh_token`, so those defaults require at least
one exact redirect URI. A static `client_credentials` client may omit redirect
URIs; it is confidential and cannot be combined with `--public`. Public static
clients have no secret and cannot use `client_credentials`.

A redirect URI must be absolute, without fragment or wildcard, and use `https`
(`http` only for loopback) or a reverse-domain native-app scheme such as
`com.example.app:/callback`. A scope cannot contain whitespace; repeat `--scope`
for each one.

## Usage Examples

This release is a hard cut. Install version `0.31.0` before changing the
database, take a database backup, and inspect `auth.clients` for platform
columns that collide with the OAuth2 column list. The managed migration purges
these five tables because their old client keys cannot be migrated safely:

- `oauth_refresh_tokens`
- `oauth_access_tokens`
- `oauth_device_codes`
- `oauth_grants`
- `client_access`

It also deletes `auth.clients` rows whose `registration_source` is `dcr`, then
drops these twelve OAuth2 columns from `auth.clients`:
`client_secret`, `client_type`, `redirect_uris`, `default_scopes`,
`allowed_grant_types`, `token_endpoint_auth_method`, `registration_source`,
`enforce_access_gate`, `user_id`, `expiration_date`, `policy_uri`, and
`client_logo_uri`. Existing OAuth2 credentials are not migrated; recreate them
after the upgrade. A platform-owned column with one of those names is a
collision hazard and is also removed by the hard cut, so resolve it and back
up before the first command.

Run the managed upgrade, never the historical SQL by hand:

    navauth self upgrade --check
    navauth self upgrade
    navauth self upgrade --check

The first check should show the OAuth2 migration as pending. The upgrade is
transactional and checks its postconditions. The final check should show it as
applied and print no `missing access` line (the command lists only the runtime
privileges that are missing). Deploy the `0.31.0` code before the migration, complete the
upgrade, then restart every application process so no old process runs against
the new schema.

After the migration, create the first test client for tenant `1`. This command
uses `client_credentials` explicitly, so it does not need a redirect URI:

    navauth oauth2 client create --tenant 1 --name navigator-test --scope default --grant-type client_credentials

The output below is synthetic; never put a real secret in documentation or
logs:

    client_id: ntest_synthetic_uid
    client_secret: synthetic-secret-replace-me
    tenant: 1
    scopes: default
    grant_types: client_credentials

The command displays the generated secret once. Store it in the deployment's
secret manager and restrict terminal and shell history access. Use the
returned wire `client_id` and secret for a token check, for example:

    curl -sS -X POST https://auth.example.test/oauth2/token \
      -d grant_type=client_credentials \
      -d client_id=ntest_synthetic_uid \
      -d client_secret=synthetic-secret-replace-me \
      -d scope=default

Replace the synthetic values with the one-time output only in a protected
environment. The integer tenant key and `oauth_client_id` are internal and are
never sent as the OAuth `client_id`.

## Gotchas

- A view that depends on a removed column, or a platform row that references a
  DCR row of `auth.clients` being deleted, makes migration
  `002_oauth_clients.sql` fail and roll back. Remove or repair the dependency
  and retry the managed upgrade. Do not add `CASCADE` and do not bypass the postcondition checks.
- The deployment order is code (`0.31.0`), backup and preflight, managed
  upgrade, post-upgrade check, then application restart. Running old code on
  the new schema can break the tenant model and OAuth2 storage.
- This release does not migrate credentials, tokens, grants, device codes, or
  access-gate rows. Recreate required registrations and re-authorize users
  after the purge.
- `client_secret` remains plaintext at rest in this release. Treat the one-time
  CLI output and the database as sensitive, never log secrets, and never paste
  a live credential into a guide. Secret hashing is deferred until before an
  external integration receives a credential.
- Do not replay the SQL in `documentation/client_changes.md`; use
  `navauth self upgrade` so the advisory lock, transaction, checks, and runtime
  grants are applied together.

## Related

[OAuth2 device authorization](federated-device-authorization.md)
