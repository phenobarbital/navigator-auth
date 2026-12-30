---
id: F003
query_id: Q003
type: read
intent: "does the RFC 8628 device grant accept a resource"
executed_at: 2026-12-30T02:10:00Z
duration_ms: 0
parent_id: null
depth: 0
---

# F003 — Device grant carries no resource

## Summary

`device_authorization` reads `client_id`, `scope` and PKCE only. `OauthDeviceCode` and the carrier code built by `_approve_device_code` have no resource, so device tokens get `aud="user"`. A `resource` sent on the device token request is refused, because it must equal the carrier's (always empty) resource.

## Citations

- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 4098-4215
  symbol: `Oauth2Provider.device_authorization`
  excerpt: |
    dc = OauthDeviceCode(device_code=..., user_code=..., client_id=..., scopes=scopes, code_challenge=...)
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 4480-4502
  symbol: `Oauth2Provider._approve_device_code`
  excerpt: |
    carrier = OauthAuthorizationCode(client=client, user_id=..., redirect_uri="", scope=..., response_type="device_code", ...)
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 3501-3507
  symbol: `Oauth2Provider._handle_device_code`
  excerpt: |
    if not validate_resource_uri(requested_resource) or requested_resource != getattr(carrier, "resource", None): invalid_target
- path: `navigator_auth/backends/oauth2/models.py`
  lines: 441-481
  symbol: `OauthDeviceCode`
  excerpt: |
    device_code, user_code, client_id, client_pk, scopes, status, code_challenge, user_id, granted_scopes, auth_code, interval, ...

## Notes

—
