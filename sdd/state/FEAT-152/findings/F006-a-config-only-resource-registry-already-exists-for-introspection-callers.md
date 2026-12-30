---
id: F006
query_id: Q006
type: read
intent: "is there an existing client-to-resource binding"
executed_at: 2026-12-30T02:10:00Z
duration_ms: 0
parent_id: null
depth: 0
---

# F006 — A config-only resource registry already exists for introspection callers

## Summary

`OAUTH_INTROSPECTION_RESOURCES` maps a confidential static client to one tenant and one exact HTTPS resource, validated at startup. `_authorized_resource` uses it to let a resource server introspect a foreign user token whose `aud` is exactly `["user", resource]`. It identifies the resource server, not the clients allowed to request tokens for it.

## Citations

- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 217-284
  symbol: `_introspection_registry`
  excerpt: |
    expected_keys = {"client_uid", "tenant_id", "resource"} ... must be an exact HTTPS URI without userinfo, query or fragment
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 3793-3844
  symbol: `Oauth2Provider._authorized_resource`
  excerpt: |
    claims.get("aud") != ["user", resource] ... token_tenant != tenant_id
- path: `navigator_auth/conf.py`
  lines: 1092-1097
  symbol: `OAUTH_INTROSPECTION_RESOURCES`
  excerpt: |
    operator-only registry of confidential resource servers that may introspect a foreign user access token
- path: `navigator_auth/backends/oauth2/metadata.py`
  lines: 159-179
  symbol: `build_protected_resource_metadata`
  excerpt: |
    "resource": resource.rstrip("/"),
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 3846-3858
  symbol: `Oauth2Provider.introspect`
  excerpt: |
    async def introspect(self, request: web.Request):

## Notes

—
