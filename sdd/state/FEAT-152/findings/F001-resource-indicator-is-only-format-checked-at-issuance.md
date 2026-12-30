---
id: F001
query_id: Q001
type: read
intent: "where is the RFC 8707 resource validated and bound into aud"
executed_at: 2026-12-30T02:10:00Z
duration_ms: 0
parent_id: null
depth: 0
---

# F001 — Resource indicator is only format-checked at issuance

## Summary

`validate_resource_uri` requires a scheme and network location and rejects nonempty fragments. Userinfo and query parameters can pass. Code exchange checks equality only for an existing target. Refresh uses its stored target and client credentials use the requested target. None consult a client-to-resource registry.

## Citations

- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 287-302
  symbol: `validate_resource_uri`
  excerpt: |
    RFC 8707 §2: a resource indicator is an absolute URI with no fragment ... enforcing that a token is used only at its audience is the resource server's responsibility.
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 1391-1401
  symbol: `Oauth2Provider._resource_audience`
  excerpt: |
    if not resource: return marker / return [marker, resource]
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 1966-1968
  symbol: `Oauth2Provider.authorize`
  excerpt: |
    resource = data.get("resource") / if resource and not validate_resource_uri(resource): return redirect_error("invalid_target")
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 2826-2845
  symbol: `Oauth2Provider._handle_authorization_code`
  excerpt: |
    if code_resource and requested_resource != code_resource:
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 3172-3195
  symbol: `Oauth2Provider._handle_client_credentials`
  excerpt: |
    cc_resource = payload.get("resource") ... audience=self._resource_audience("app", cc_resource)
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 3327-3384
  symbol: `Oauth2Provider._handle_refresh_token`
  excerpt: |
    audience=self._resource_audience("user", rt.resource)

## Notes

—
