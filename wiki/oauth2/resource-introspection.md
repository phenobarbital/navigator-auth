---
title: Resource server introspection
summary: Let an operator-registered confidential resource server introspect user access tokens issued for its exact audience.
---

# Resource server introspection

## Purpose

A public PKCE client obtains a user access token for resource R. R, a separately
registered confidential client, validates that token at `POST /oauth2/introspect` with
its own credentials. Disabled by default.

## Public API

Foreign introspection adds no endpoint. It is an opt-in branch of the existing
`POST /oauth2/introspect` endpoint of the inbound authorization server (route name
`nav_oauth2_introspect`). The endpoint authenticates the caller first, as it always did, and
answers a foreign token only for a resource registered in `OAUTH_INTROSPECTION_RESOURCES`.

## Configuration & Parameters

### `OAUTH_INTROSPECTION_RESOURCES`

An operator-only JSON list of records. It is read from the setting or environment, and the
default `[]` disables foreign introspection. Each record has exactly three keys:

| Key | Rule |
|---|---|
| `client_uid` | Nonempty string. The `client_id` of the resource server. Unique within the list. |
| `tenant_id` | Positive integer. Booleans and numeric strings are refused. |
| `resource` | Exact absolute HTTPS URI with a host. No userinfo (`@`), no `*`, no query and no fragment. Compared as an exact string, so a trailing slash matters. |

Each `(tenant_id, resource)` pair appears at most once. A client binds one resource and one tenant.
The registry is validated when `Oauth2Provider` is built. A malformed, duplicate or conflicting entry
raises `ConfigError` at startup and names the entry index and the rule. The error never echoes the
offending value.

Changing the list requires restarting the workers.

### Who may introspect

- The caller must be a confidential client registered statically. Dynamic client registration (DCR)
  clients can originate tokens, but they never introspect foreign tokens, whatever their tenant.
- The caller's tenant must equal the registry's `tenant_id`. A caller with no tenant fails closed.
- The token's issuing client must have the same tenant. A public issuing client is accepted unless
  `OAUTH_ALLOW_PUBLIC_CLIENTS` is false, in which case the token is inactive.
- No request parameter, DCR input or token claim can register a resource server or select a resource.
  A `resource` form field, if sent, is ignored.

## Usage Examples

### Registry

```bash
OAUTH_INTROSPECTION_RESOURCES='[{"client_uid": "rs_client", "tenant_id": 1, "resource": "https://mcp.example.com/"}]'
```

Keep the list empty in the first rollout, then add one record per resource and tenant and restart.

### Introspection request

The resource server sends its own credentials. The token is the user access token it received:

```http
POST /oauth2/introspect HTTP/1.1
Content-Type: application/x-www-form-urlencoded

client_id=rs_client&client_secret=<client-secret>&token=<access-token>
```

Basic authentication (`client_secret_basic`) is also accepted. Duplicate form parameters are refused
with 400 `invalid_request` before the caller is authenticated.

### Active response for a foreign token

When every condition holds, the response is limited to nine keys, with `Cache-Control: no-store`:

```json
{
  "active": true,
  "iss": "<issuer>",
  "aud": ["user", "https://mcp.example.com/"],
  "sub": "41",
  "client_id": "app_client",
  "tenant_id": 1,
  "scope": "default read",
  "exp": 1893456000,
  "token_type": "Bearer"
}
```

`client_id` is the client that issued the token, not the resource server. The response has no
profile, groups, internal keys, raw credentials or refresh data.

### Response matrix

| Condition | HTTP | Body |
|---|---|---|
| Unknown caller, public caller, or wrong client secret | 401 | `{"error": "invalid_client"}` with `WWW-Authenticate` |
| Duplicate form parameters | 400 | `{"error": "invalid_request"}` |
| Authenticated caller, no `token` | 400 | `{"error": "invalid_request"}` |
| Opaque or unparsable token, not a refresh hint | 200 | `{"active": false}` |
| The caller's own access or refresh token, active | 200 | Existing RFC 7662 claims, unchanged |
| Foreign refresh token | 200 | `{"active": false}` |
| Foreign token from an app-only (`client_credentials`) grant | 200 | `{"active": false}` |
| Foreign token: caller not statically registered, tenant mismatch, or no registry entry | 200 | `{"active": false}` |
| Foreign token: `aud` not exactly `["user", R]`, `iss` missing, or a required claim missing | 200 | `{"active": false}` |
| Foreign token: revoked, expired, or not matching the stored access record (owner, client, scope) | 200 | `{"active": false}` |
| Foreign token: owner not found, disabled, or the identity store unavailable | 200 | `{"active": false}` |
| Foreign token: every condition above holds | 200 | Nine-key active projection, `Cache-Control: no-store` |

Only the own-token row returns the full claim set. Every foreign failure returns the same inactive
body, so a caller cannot tell which check failed.

## Gotchas

- **Revocation latency equals the resource server's cache.** Navigator caches no positive answer. A revoked token is inactive at the next introspection, but a resource server that caches an `active: true` answer keeps accepting the token until its own cache expires. Set that cache window deliberately and evict cached positive decisions when a policy changes.
- **Introspection is not authorization.** The projection returns `aud` and `scope`, but the resource server still enforces audience, scope and policy for each operation.
- **Tenant isolation fails closed.** A caller in another tenant, a token issued by a client in another tenant, a missing tenant, or an unregistered or DCR caller all get `active: false`. Public issuing clients are refused when `OAUTH_ALLOW_PUBLIC_CLIENTS` is false.
- **A registered resource is exact.** `https://mcp.example.com/` and `https://mcp.example.com` are different resources. Register the value the public client sends as `resource`.
- **Logs carry outcomes, not tokens.** Foreign decisions are logged with the caller, the token's issuing client and the outcome. A token already rejected as revoked, expired or unreadable is answered before that point and is not logged. Tokens and secrets are not logged.
- **Rollout.** Start with an empty registry. Provision one confidential resource client per resource and tenant, add its record, and restart the workers.
- **Rollback.** Remove the entries and restart the workers. Resource servers must evict their positive decisions, since Navigator will answer `active: false` from then on.

## Related

- [OAuth clients](oauth-clients.md) — provisioning the confidential resource client.
- [Outbound OAuth2 client and delegated grants](outbound-identity.md) — the other direction.
