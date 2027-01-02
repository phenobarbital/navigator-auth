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

Protected-resource authorization (migration `003`) adds a tenant-scoped registry
of resource URIs. A registration reaches a resource only through an explicit
binding or, for a dynamic client, through the deployment ceiling. Under
`enforce`, targeted tokens carry signed evidence of the tenant and URI, and a
resource server can ask the issuer for a live check. The sections below cover
the migration order, the modes, the operator commands and the consumer rules.

## Public API

- [PostgresClientStorage](ref:navigator_auth.backends.oauth2.client_backend) — reads and writes active registrations in `auth.oauth_clients`.
- [build_static_client and insert_oauth_client](ref:navigator_auth.backends.oauth2.provisioning) — validate and persist an operator-provisioned registration.
- [Oauth2Provider.check_resource_token](ref:navigator_auth.backends.oauth2.backend) checks current permission.
- [bearer_context_from_claims](ref:navigator_auth.abac.context) projects validated claims.
- [local_user_id](ref:navigator_auth.identities) returns a verified local integer or None.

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

### Resource enforcement mode

`OAUTH_RESOURCE_ENFORCEMENT` accepts `off`, `audit` or `enforce`. The code
default is `audit`. Any other value stops startup with an error that names only
the setting.

| Mode | Resource policy at issuance | Signed evidence (`resource_authorization`) | Live check (`check_resource_token`) |
|---|---|---|---|
| `off` | Not evaluated; the decision is allowed with reason `enforcement_off`. | Not issued. | Never passes. |
| `audit` | Evaluated and recorded. A denial or a lookup failure does not stop issuance. | Not issued. | Passes only when the policy evaluates to `allowed`; a denial or an outage refuses. |
| `enforce` | Evaluated. A denial refuses. A lookup outage returns `temporarily_unavailable` (HTTP 503) and issues no token. | Issued on a checked, allowed, targeted decision. | Passes only when the policy evaluates to `allowed`. |

In `audit`, a would-be denial is written as `oauth.policy.would_refuse`. A lookup
outage is written as `oauth.policy.lookup_unavailable` in any mode. A refused
token request is written as `oauth.token.refused` with its reason, in every mode.
Neither `audit` nor `off` issues proof.

### Dynamic registration ceiling

`OAUTH_DCR_ALLOWED_RESOURCES` is a JSON array of exact entries. The default is
`[]`:

    OAUTH_DCR_ALLOWED_RESOURCES='[{"tenant_id": 2, "resource": "https://service.example/api"}]'

Each entry must contain exactly `tenant_id` (a positive integer) and `resource`
(an exact HTTPS URI without a trailing slash). Invalid JSON, an invalid entry or
a duplicate stops startup. The error names the entry index and field, never the
value. The ceiling is applied to existing DCR registrations at every check and is
never copied into a registration, so a change affects them at once. The value
is read when the process starts: restart all workers together after a change.

### Audit settings

| Setting | Default | Effect |
|---|---|---|
| `NAVAUTH_ENABLE_AUDIT_LOG` | `true` | Global audit switch. When false, the admin CLI reports that a change has no audit record. |
| `OAUTH_AUDIT_ISSUANCE` | `false` | Successful token issuance is sent to subscribers and sinks only when `true`. Refusal, would-refuse, lookup and lifecycle events are not affected. |
| `OAUTH_AUDIT_FINGERPRINT_KEY` | empty | Dedicated secret for keyed fingerprints of unknown targets and redirect URIs. When empty, fingerprints are omitted and the event is still written. |

### Operator CLI (`navauth oauth2`)

Every command requires `--tenant` (a positive integer) and also accepts
`--dsn`, `--user` and `-v`. Without `--dsn`, the admin DSN is resolved as for
`navauth self upgrade`. Targets are passed with `--resource` (an exact HTTPS
URI); registrations are selected with `--client-uid` (the wire `client_id`).

| Command | Flags | Behavior |
|---|---|---|
| `resource create` | `--resource URI` (exactly one), `--name`, optional `--allow-device` | Registers a URI for the tenant. Device flows for it need `--allow-device`. |
| `resource list` | none | Prints one JSON line per tenant record: URI, name, active, device and cleanup state. |
| `resource deactivate` | `--resource URI` (exactly one) | Deactivates the URI, then revokes its indexed credentials and prints the confirmed counts. |
| `client create` | `--name`, `--scope` (repeatable), optional `--redirect-uri`, `--grant-type`, `--public`, `--user-id`, `--gate`, `--resource` (repeatable) | Creates a static registration with its bindings in one transaction. Prints the secret once after commit. Each `--resource` must already exist. |
| `client list` | none | Prints one JSON line per registration of the tenant. |
| `client show` | `--client-uid` | Prints the registration and its bindings. Secrets and hashes are not selected. |
| `client deactivate` | `--client-uid` | Deactivates the registration. Issued tokens keep working until they expire or are revoked. |
| `client bind-resource` | `--client-uid`, `--resource URI` (exactly one) | Binds one URI to the registration. Refused for an inactive client or URI, a URI with pending cleanup, or a DCR client outside the ceiling. |
| `client unbind-resource` | `--client-uid`, `--resource URI` (exactly one) | Records a durable denial, then revokes the pair's indexed credentials. |

Exit status: `0` for success, including a repeated no-op such as "already
bound" or "already inactive"; `2` for a refusal, a failure or a cleanup that is
still pending; `3` for a configuration or connection error.

The recorded actor is the database session user of the admin connection, or
`system` when that cannot be read.

## Usage Examples

This release is a hard cut. Install version `1.0.0` before changing the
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
privileges that are missing). Deploy the `1.0.0` code before the migration, complete the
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

### Staged rollout of resource authorization

Use this order when enabling the resource registry on an existing deployment.
The example tenant `2` and the URI `https://service.example/api` are synthetic.

1. Back up the database and run `navauth self upgrade --check`. The OAuth2
   migration (`oauth2/003_oauth_resources.sql`) is pending until step 3.
2. Deploy code that reads grant envelope version 3 to every worker before any
   worker writes one. The code writes version 3 by default; there is no switch
   that keeps writing version 2. A worker that reads only version 2 treats a
   version 3 record as unusable. If a reader-only release cannot go first,
   drain approval and issuance traffic and upgrade all workers together.
3. Run `navauth self upgrade`, then `navauth self upgrade --check`, and restart
   every application process.
4. Keep `OAUTH_RESOURCE_ENFORCEMENT=audit` (the default) while you register
   resources and bind clients. Review the `oauth.policy.would_refuse` and
   `oauth.policy.lookup_unavailable` events first.
5. Set `OAUTH_RESOURCE_ENFORCEMENT=enforce` on every worker, and restart them
   together, only after the consumers that need proof are deployed (see
   [Consumer checks](#consumer-checks)).

### Register a resource and bind a client

The resource must exist before a client can be created with `--resource` or bound to it:

    navauth oauth2 resource create --tenant 2 --resource https://service.example/api --name "Example API" --allow-device
    navauth oauth2 resource list --tenant 2
    navauth oauth2 client create --tenant 2 --name example-reader --scope read --grant-type client_credentials --resource https://service.example/api
    navauth oauth2 client show --tenant 2 --client-uid ntest_synthetic_uid
    navauth oauth2 client bind-resource --tenant 2 --client-uid ntest_synthetic_uid --resource https://service.example/api

The URI `https://service.example/api` is a placeholder. Replace it with the exact
HTTPS URI your service advertises; the command refuses a URI with a trailing slash.

`client show` lists each binding with its status (`granted`, `denied` or
`revoking`). A `denied` binding is an explicit denial that the policy enforces
in `enforce` mode and records in `audit` mode.

### Withdraw access (incident cleanup)

    navauth oauth2 client unbind-resource --tenant 2 --client-uid ntest_synthetic_uid --resource https://service.example/api
    navauth oauth2 resource deactivate --tenant 2 --resource https://service.example/api

A successful run prints `cleanup complete: access_tokens=<n> refresh_tokens=<n>`.
The counts are the credentials confirmed revoked. If Redis fails, the command
prints that cleanup is pending and exits with status `2`. The denial stays in
force. Repeat the same command to finish the cleanup.

### Dynamic clients and the ceiling

A dynamic client reaches a URI only when the URI is in
`OAUTH_DCR_ALLOWED_RESOURCES` for its tenant (see
[Dynamic registration ceiling](#dynamic-registration-ceiling)). Membership is
necessary but not sufficient: the gate and any explicit denial still apply.

### Approval and legacy consent

- The consent page (`oauth/consent.html`) renders a hidden `approval_handle`
  field. A deployment that overrides this template must keep that field. The
  handle is one-use, is stored for 600 seconds, and is consumed by the approval
  POST. A missing, expired, replayed or altered approval is refused with
  `invalid_request` ("Missing, expired or changed consent review").
- A stored grant of the exact target covering the requested scopes skips the
  consent page. `prompt=consent` forces the page even then.
- A grant recorded before this release has no consent for any target. It
  continues to work for requests without a target. Under `enforce`, a targeted
  request from it returns `invalid_grant` ("Fresh authorization is required for
  this resource."), and the user must authorize again.
- A device approval is kept only if its consent is saved. When the save fails,
  the approval is withdrawn and the request returns HTTP 503
  `temporarily_unavailable`.
- A device review nonce issued before this upgrade has no tenant or target
  fields, so it never matches and the request returns HTTP 403 "Device decision
  was rejected." The user must start the device review again.

### Consumer checks

A resource server needs two checks. The first is offline and cheap. The second
is the live check for immediate withdrawal. The caller must first verify the
token's signature, issuer, expiry, token kind, client and scope; the checks below
read claims and do not verify them.

Offline, read the signed evidence and compare it with the tenant and URI the
server is configured for:

    from navigator_auth.abac.context import bearer_context_from_claims

    CONFIGURED_TENANT = 2
    CONFIGURED_RESOURCE = "https://service.example/api"

    def has_resource_proof(claims) -> bool:
        # ``claims`` must already be validated by the resource server.
        ctx = bearer_context_from_claims(claims)
        return (
            ctx["resource_authorized"] is True
            and ctx["tenant_id"] == CONFIGURED_TENANT
            and ctx["resource"] == CONFIGURED_RESOURCE
        )

`resource_authorized` is false, and the target fields are `None`, for missing,
malformed or inconsistent proof, for a token kind that does not match its
audience, and for a different audience. A proof says only what was decided at
issuance time. It does not show that the permission still holds.

Live, ask the issuer whether the token is still permitted. `provider` is the
`Oauth2Provider` of the issuing deployment, and `request` is the current aiohttp
request. This page does not show how the resource server obtains either one; the
reader must supply them:

    allowed = await provider.check_resource_token(
        request, claims, tenant_id=CONFIGURED_TENANT, resource=CONFIGURED_RESOURCE
    )

The live check returns `False` on any mismatch, on a revoked or unindexed token,
on a registration or owner that no longer agrees, on a policy that is not
`allowed`, and on an unavailable store. Tokens issued before indexing have no
record and so fail the live check; they expire by their existing lifetime.
With `OAUTH_RESOURCE_ENFORCEMENT=off` the check never passes.

Consumer adoption is a separate change in each consumer. This repository does not
contain the consumer change for ai-parrot. Until a consumer verifies the proof
and, where immediate withdrawal matters, the live check, it does not enforce
resource authorization.

### Local user identity

`local_user_id` returns the local user's positive integer, or `None`. It reads
the value only when the session is marked as locally resolved, and it never falls
back to the session `id`. Use it wherever an application needs a local user key:

    from navigator_auth.identities import local_user_id

    local_id = local_user_id(session_user)  # positive int, or None
    if local_id is None:
        # Not resolved locally: require a new login. Never guess an id.
        ...

`session_user` is the trusted session or session user object of the current
request. Numeric provider IDs, guest UUIDs and booleans never become the local
integer, and a missing local ID is not synthesized.

### Safe audit events

Every OAuth event is projected through an allowlist before any listener, logger
or sink sees it. The projection drops unknown fields and writes only the
outcome and the listed fields. Known targets are recorded by `resource_id`.
Unknown targets and redirect URIs are recorded only as keyed HMAC-SHA256
fingerprints of the URI without userinfo, query or fragment.

| Event | Fields (besides `outcome`) |
|---|---|
| `oauth.client.registered` | `client_uid`, `source`, `client_type`, `grant_types`, `scopes`, `redirect_fingerprints`, `actor`, `source_ip` |
| `oauth.client.deactivated` | `client_uid`, `changed_fields`, `actor` |
| `oauth.resource.created`, `oauth.resource.deactivated` | `resource_id`, `actor` |
| `oauth.binding.granted`, `oauth.binding.removed` | `client_uid`, `resource_id`, `actor`, `jti_count`, `refresh_count` |
| `oauth.access.granted`, `oauth.access.revoked` | `user_id`, `client_uid`, `actor` |
| `oauth.consent.granted`, `oauth.consent.revoked` | `user_id`, `client_uid`, `scopes`, `resource_id`, `resource_fingerprint` |
| `oauth.token.issued` (only when `OAUTH_AUDIT_ISSUANCE=true`) | `grant_type`, `client_uid`, `user_id`, `scopes`, `resource_id`, `resource_fingerprint`, `jti`, `mode` |
| `oauth.token.refused` | `grant_type`, `client_uid`, `resource_id`, `resource_fingerprint`, `reason` |
| `oauth.policy.would_refuse`, `oauth.policy.lookup_unavailable` | `client_uid`, `resource_id`, `resource_fingerprint`, `grant_type`, `reason` |
| `oauth.introspection.foreign` | `caller_uid`, `token_client_uid`, `resource_id`, `resource_fingerprint` |

A `resource_fingerprint` or `redirect_fingerprints` value is omitted when
`OAUTH_AUDIT_FINGERPRINT_KEY` is empty. The event is still written, and the
projection counts the omission. The allowlist has no field for secrets, codes,
tokens, authorization headers or callback parameters, so the projection drops
them. `oauth.client.changed` and `oauth.resource.changed` are allowlisted, but no
command in this release writes them.

## Gotchas

- A view that depends on a removed column, or a platform row that references a
  DCR row of `auth.clients` being deleted, makes migration
  `002_oauth_clients.sql` fail and roll back. Remove or repair the dependency
  and retry the managed upgrade. Do not add `CASCADE` and do not bypass the postcondition checks.
- The deployment order is code (`1.0.0`), backup and preflight, managed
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
- Policy order for one target. The registration must be active. The target must
  exist, be active and not have cleanup pending. A device flow needs
  `allow_device`. An explicit binding denial (`denied` or `revoking`) refuses
  before any ceiling or gate check. A static client needs a `granted` binding.
  A dynamic client needs the URI in the ceiling. Then the gate applies: an
  ownerless authorize or device request defers the owner check, and a machine or
  live check treats the token as ownerless. An owner needs an active client-access
  row. When the gate is off for a dynamic client, the result is `gate_disabled`
  and the request is refused.
- On the browser authorize and consent paths, the existing access gate runs
  before the resource policy.
- `audit` does not refuse issuance on a resource-policy denial. The denial is
  recorded as a would-refuse event and the token is still issued. Only `enforce`
  refuses at issuance on the resource policy. The existing access gate is a
  separate check and still refuses. The live check refuses a denial in `audit` as well.
- Under `enforce`, a targeted grant without recorded consent for the same tenant
  needs fresh authorization. A targetless request is not affected by this rule.
- A device-origin grant is re-checked against `allow_device` at exchange and at
  refresh. Enable `--allow-device` only for a URI that device clients need.
- Withdrawal is ordered. The durable denial is committed first, then Redis is
  cleaned. While a denial is pending, the live check refuses that pair or URI and
  rebinding is blocked. If
  cleanup fails, repeat the same command. The counts printed are only confirmed
  counts.
- Offline verification attests only to the permission at issuance time. An
  offline verifier accepts a token until its own expiry, even after an unbind or a
  deactivation. For immediate withdrawal, use the live check, which refuses while a
  denial is pending and refuses any token without an index record.
- The DCR reaper is `reap_unused_dcr_clients`. This package has no CLI command
  that calls it; a scheduler or maintenance script must. Its age limit is
  `OAUTH_DCR_UNUSED_TTL` (default `2592000` seconds, 30 days). The memory and
  Redis tiers delete nothing.
- Changing `OAUTH_AUDIT_FINGERPRINT_KEY` gives the same URI a different
  fingerprint. Events from before and after a change cannot be correlated by
  fingerprint. Keep the key in the deployment's secret manager and do not log it.
- Rollback. This package has no down script for `003`. To stop the new checks
  without changing the schema, set `OAUTH_RESOURCE_ENFORCEMENT=off` on all workers
  and restart them. Then no resource refusal applies at issuance, no proof is
  issued, and the live check never passes, so a consumer that requires proof fails
  closed. Resource rows and bindings remain. Undoing `003` itself means restoring
  the backup taken before the upgrade.

## Related

- [OAuth2 device authorization](federated-device-authorization.md) — the device flow.
- [Resource server introspection](resource-introspection.md) — resource server introspection.
