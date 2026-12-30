---
id: F004
query_id: Q004
type: read
intent: "how are OAuth2 clients stored and provisioned"
executed_at: 2026-12-30T02:10:00Z
duration_ms: 0
parent_id: null
depth: 0
---

# F004 — Client registry has no resource column and one provisioning command

## Summary

`auth.oauth_clients` stores redirect URIs, a scope ceiling, grant types, the registration source, the access-gate flag and `is_active`. Nothing relates a client to a resource. The only operator command is `navauth oauth2 client create`; there is no list, show, update or deactivate command and no HTTP admin API for OAuth2 clients (`handlers/clients.py` manages tenants).

## Citations

- path: `navigator_auth/migrations/sql/oauth2/002_oauth_clients.sql`
  lines: 28-49
  symbol: `oauth_clients`
  excerpt: |
    client_uid, client_id (tenant), client_name, client_secret, client_type, redirect_uris, default_scopes, allowed_grant_types, token_endpoint_auth_method, registration_source, enforce_access_gate, is_active
- path: `navigator_auth/backends/oauth2/models.py`
  lines: 72-110
  symbol: `OAuthClient`
  excerpt: |
    registration_source: str = Field(default="static") / enforce_access_gate: bool = Field(default=False)
- path: `navigator_auth/backends/oauth2/provisioning.py`
  lines: 38-158
  symbol: `build_static_client`
  excerpt: |
    def build_static_client(*, tenant_id, client_name, scopes, redirect_uris=(), grant_types=(...), public=False, user_id=None, enforce_access_gate=False)
- path: `navigator_auth/migrations/cli.py`
  lines: 46-58
  symbol: `build_parser`
  excerpt: |
    create.add_argument("--tenant") ... --name --scope --redirect-uri --grant-type --public --user-id --gate
- path: `navigator_auth/handlers/clients.py`
  lines: 1-30
  symbol: `ClientManager`
  excerpt: |
    Tenant clients: public collection reads, superuser writes, no deletion (FEAT-133).
- path: `navigator_auth/backends/oauth2/provisioning.py`
  lines: 111-158
  symbol: `insert_oauth_client`
  excerpt: |
    async def insert_oauth_client(conn: Any, client: OAuthClient) -> int:

## Notes

—
