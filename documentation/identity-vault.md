# Identity Vault — Linked External Credentials

The Identity Vault lets an **already-authenticated** user run a secondary
OAuth2 authorization flow against an external provider (Azure, Google,
GitHub, Okta, Odoo) purely to **capture a credential** — bearer token +
refresh token — which is stored **ciphered** in `auth.user_identities`.
Other systems can then use those identities (through the HTTP API or the
IdP) to authenticate to external services (Microsoft Graph / Office 365,
Google APIs, GitHub, Odoo, ...) on the user's behalf.

This is distinct from *login*: the login flow creates a Navigator session;
the identity-link flow saves the provider tokens for later use.

## How it works

1. A logged-in user calls `GET /api/v1/user/identities/link/{provider}`.
2. navigator-auth stores a single-use flow record in Redis
   (`idlink:{state}`, TTL `IDENTITY_LINK_TTL`) binding the random OAuth2
   `state` to the session user, and redirects to the provider's authorize
   endpoint with the provider's *identity scopes* (including offline /
   refresh-token access). The response also sets a short-lived
   `nav_login_*` cookie that ties the flow to this browser, so the browser
   itself must navigate to this URL, on the same host as the callback.
3. The provider redirects back to the **same** callback URL used for
   login (`/auth/{provider}/callback/`). The callback dispatcher
   recognizes the link state (single-use `GETDEL`), answers `403` unless
   the browser holds the cookie from step 2, exchanges the code,
   fetches the provider userinfo, and upserts the credential — ciphered —
   into `auth.user_identities`.
4. The decrypted credential is cached in the user's **Session Vault**
   (key `identity:{provider}`) so repeated reads avoid the database.

Because the login callback URL is reused, no additional redirect URI has
to be registered at the provider.

## Storage & encryption

Credential columns are added to `auth.user_identities` by an idempotent
migration applied by `navauth self upgrade`
(`navigator_auth/migrations/sql/identity/001_identity_credentials.sql`):
`provider_user_id`, `scopes` (jsonb), `access_token` / `refresh_token`
(BYTEA, ciphered), `token_type`, `expires_at`, `refreshed_at`, `enabled`,
`key_version`, plus a partial unique index on
`(user_id, auth_provider, provider_user_id)`.

### Legacy tables

An `auth.user_identities` that predates the Identity Vault is brought in
line by the later migrations in the same directory, all idempotent and all
no-ops on a table created from `examples/sql/identity_vault_schema.sql`:

| File | Effect on a legacy table |
|---|---|
| `004_identity_base_columns.sql` | Adds the model's base columns (`identity_id`, `display_name`, …) and a unique index on `identity_id` |
| `005_identity_legacy_uid_default.sql` | Gives the legacy `uid` column a `gen_random_uuid()` default so a model insert can omit it |
| `006_identity_drop_legacy_uid.sql` | Promotes `identity_id` to primary key and **drops** `uid` |

`006` is the only migration that removes anything, and it is required:
asyncdb's `Model.filter()` / `Model.all()` issue `SELECT *` and pass every
column to the model constructor, so a column the model does not declare
makes hydration raise `TypeError: ... unexpected keyword argument 'uid'`.
`IdentityStore` projects its own columns and is immune, but
`/api/v1/user_identity` goes through navigator-api's `ModelHandler`, which
does not.

Dropping `uid` is irreversible — the surrogate values are not preserved. If
a view, a rule or a constraint in your database depends on `uid`, `006`
logs a warning and changes nothing (it never uses `CASCADE`); remove that
object and restart to let the migration complete.

Encryption reuses the **Session Vault master keys** from
`navigator-session`:

```bash
# base64-encoded 32-byte keys, versioned; same keys as the Session Vault
VAULT_MASTER_KEY_v1=<base64 32 bytes>
VAULT_ACTIVE_KEY_ID=1
```

The 2-byte key id is embedded in each ciphertext, so key rotation follows
the vault's rotation procedure. Without these keys the Identity Vault
endpoints return `501` and everything else (including login) keeps
working.

## HTTP API

All endpoints in this table (the **vault** surface, `/api/v1/user/identities*`)
operate on the authenticated session user's own identities, except for the
superuser access described below. The generic
CRUD surface `/api/v1/user_identity*` is covered separately in
[Generic CRUD surface](#generic-crud-surface-apiv1user_identity).

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/user/identities` | List linked identities (tokens never included) |
| GET | `/api/v1/user/identities/{identity_id}` | One identity (masked) |
| PUT | `/api/v1/user/identities/{identity_id}` | Renew using the stored refresh token |
| DELETE | `/api/v1/user/identities/{identity_id}` | Delete + invalidate the vault cache |
| GET | `/api/v1/user/identities/link/{provider}?redirect_uri=/back` | Start the link flow (302) |
| GET | `/api/v1/user/identities/{provider}/credential` | Decrypted credential; auto-refreshes when expiring |
| GET | `/api/v1/user/identities/manage` | HTML page to manage the vault; `templates/identity/manage.html` in your project replaces it |

`PUT` returns `409` when the provider issued no refresh token (e.g. GitHub
classic OAuth apps) — re-link instead. The credential endpoint refreshes
automatically when the token expires within `IDENTITY_REFRESH_LEEWAY`
seconds.

Superuser access (policy `user_identities_admin_access`, audited, fails closed
without it):

- `GET /api/v1/user/identities?user_id=<id>` lists another user's identities;
  `GET` and `DELETE` on `/{identity_id}` work on any user's identity. Tokens are
  never included.
- Renewing (`PUT`), linking, the management page and the credential endpoint
  stay owner-only, superusers included.
- Linking and the management page also refuse (`403`) access tokens issued to
  OAuth2 clients (`@first_party_only()`). Listing, renewing and deleting do
  **not**: a client acts there as the user who authorized it.
- Anyone else gets `403` for a foreign `?user_id=` and `404` for a foreign
  identity, identical to one that does not exist.

Access rules of the credential endpoint:

- It serves only the session user's own credential. A bearer token whose
  `user_id` is not the session user's gets `401`.
- An access token issued to an **OAuth2 client** needs the
  `identity:credential` scope, otherwise `403`. Add it to the client's
  allowed scopes, and to `OAUTH_SCOPES` if you override that variable. Login
  tokens, session cookies and API keys need no scope.
- The provider's `refresh_token` is never in the response. Call the endpoint
  again to get a renewed access token.

In-process consumers (services embedding the IdP) can call:

```python
credential = await idp.get_user_identity_credential(user_id, "google")
# {'access_token': ..., 'token_type': 'Bearer', 'refresh_token': ...,
#  'expires_at': ..., 'scopes': [...], 'provider_user_id': ...}
```

## Generic CRUD surface (`/api/v1/user_identity*`)

The same table is also exposed through a generic model handler
(`UserIdentityHandler`). Since FEAT-105 it follows one rule:

> Querying, editing and managing an identity is the **owner's** prerogative
> over their own rows, or a **superuser's** — and a superuser never sees
> credentials.

| Caller | Read | Write | Delete |
|---|---|---|---|
| Owner | own rows | own rows (never the vault columns) | own rows |
| Superuser | any user's rows (redacted, audited) | **revoke only** (`{"enabled": false}`), audited | any row, audited |
| Anyone else | foreign row by id → `404` (identical to a nonexistent id); `?user_id=<other>` → `403` | `403` | `404` |

- **Ownership is enforced in code**, not by the policy: the owner never needs
  a policy, so self-service keeps working with no PDP configured.
- **The superuser path is policy-governed and fails closed.** It additionally
  requires the `user_identities_admin_access` policy (see `pdp.md`). With no
  PDP, an undeclared policy or a policy that errors, the superuser is denied
  and only the owner path remains.
- **Redaction is an allowlist.** Responses contain only public columns, in the
  same shape as the vault's masked view (`profile`, `has_refresh_token`,
  `has_id_token`, `expired`, …). `access_token`, `refresh_token`, `id_token`
  and `key_version` are never serialized — not through `?fields=`, `?_filter=`,
  `:meta`, `:sample`, `:info`, `HEAD` (`X-Columns`) or write responses, for
  any role.
- **Vault-managed columns are read-only here** (`400`): tokens, `key_version`,
  `provider_user_id`, `token_type`, `expires_at`, `refreshed_at`, `scopes`.
  Token renewal lives on the vault surface (`PUT /api/v1/user/identities/{id}`).
- **`?_filter=<column>=<prefix>`** (returns only that column's values, as upstream) is parameterized (`$1`), limited to public
  columns (anything else is `400`, with the same message for unknown columns)
  and, for non-superusers, ANDed with `user_id = <you>`.
- A `DELETE` must carry the id in the URL; body-driven deletes are refused.
- Every cross-user and admin decision (allow *and* deny) is written to the
  `AuditLog`, naming the policy rule.
- If `AUTH_USER_IDENTITY_MODEL` points at a model without a `user_id` column,
  the surface answers `501` rather than serve unbound.

The same guard protects `/api/v1/user_accounts*` (actions `account:*`; there is
no revocation column, so a superuser can read and delete but not edit) and
`/api/v1/partner/tokens*` (see below).

### Partner keys (`/api/v1/partner/tokens*`)

Partner keys have no owner: **every verb is superuser-only** and
policy-governed (`partner_keys_admin_access`). The signed token is returned
**once**, in the `201` creation response (`PUT`, or the insert branch of
`POST`); it is never returned by a read, an update, a delete, `:meta` or
`HEAD`. Store it when you create it. `POST` requires both `partner:create`
and `partner:revoke` because it may insert or update.

## Provider notes

| Provider | Refresh token | Notes |
|---|---|---|
| Azure | via MSAL token cache | `AZURE_IDENTITY_SCOPES` (default `User.Read`); MSAL adds `offline_access` itself |
| Google | requires `prompt=consent` + `access_type=offline` | Google may omit the refresh token on re-consent; re-link if so |
| GitHub | only GitHub Apps (expiring user tokens) | classic OAuth apps: token doesn't expire, no refresh token |
| Okta | `offline_access` scope | client authenticated with Basic header |
| Odoo | depends on the provider addon | OCA `oauth_provider` conventions; endpoints configurable |

## Configuration

```ini
# flow + cache behavior
IDENTITY_LINK_TTL=600            # seconds a pending link flow stays valid
IDENTITY_CACHE_TTL=3600          # session-vault cache TTL
IDENTITY_REFRESH_LEEWAY=120      # refresh when expiring within N seconds

# per-provider identity scopes (comma-separated)
AZURE_IDENTITY_SCOPES=User.Read
GOOGLE_IDENTITY_SCOPES=openid,email,profile
GITHUB_IDENTITY_SCOPES=read:user,user:email
OKTA_IDENTITY_SCOPES=openid,email,profile,offline_access
ODOO_IDENTITY_SCOPES=profile,email

# Odoo backend (OCA oauth_provider)
ODOO_DOMAIN=https://erp.example.com
ODOO_CLIENT_ID=...
ODOO_CLIENT_SECRET=...
ODOO_AUTHORIZE_PATH=/oauth2/auth
ODOO_TOKEN_PATH=/oauth2/token
ODOO_USERINFO_PATH=/oauth2/userinfo
ODOO_SCOPES=profile,email

# login-flow additions
GITHUB_SCOPES=user:email
OKTA_AUDIENCE=api://default
```

Enable the Odoo backend by adding
`navigator_auth.backends.odoo.OdooAuth` to `AUTHENTICATION_BACKENDS`.

## Manual smoke test

1. Enable a provider backend and log in.
2. Visit `/api/v1/user/identities/manage`, press **Link** on a provider,
   complete the provider's consent screen.
3. Inspect `auth.user_identities`: the row holds BYTEA ciphertext, never
   plaintext tokens.
4. `GET /api/v1/user/identities/{provider}/credential` returns the
   decrypted access token, without the refresh token (session-vault cached
   on repeat).
5. `PUT /api/v1/user/identities/{identity_id}` renews via the refresh
   token; `DELETE` removes the identity and its cache entry.

## Login-flow fixes shipped with this feature

- **GitHub**: `client_secret` no longer leaks into the authorize URL;
  CSRF `state` added and verified; token exchange sends
  `Accept: application/json` (previously the form-encoded reply broke
  parsing); private-email accounts resolved via `/user/emails`.
- **Okta**: random per-request `state`/`nonce` (were hardcoded
  constants, never verified); `offline_access` available for identity
  flows; Basic client authentication on the token endpoint.
- **Google**: per-request flow state in Redis (concurrent logins no
  longer clobber each other on the singleton backend); ID-token
  signature verification enabled (`verify=True`); OIDC `sub` mapped into
  the internal user id; `auth_method`/`auth_token` now stamped.
- All external backends share one Redis pool and a pure
  `get_redirect_uri()` (no more per-request mutation of backend
  singletons).
