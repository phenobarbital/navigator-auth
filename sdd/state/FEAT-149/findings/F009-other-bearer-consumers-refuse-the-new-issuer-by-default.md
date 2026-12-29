---
id: F009
query_id: Q009
type: grep
intent: "Every other place that decodes a bearer"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F009 — Other bearer consumers refuse the new issuer by default

## Summary

decode_token is also called by the API key backend, BasicAuth.check_credentials, the Django backend and OAuth2 introspection and logout; JWTStrategy verifies AUTH_TOKEN_ISSUER itself. All use the default issuer, so they refuse the new token. Applications that validate Navigator JWTs on their own refuse it too until they accept the issuer.

## Citations

- path: `navigator_auth/backends/api.py`
  ref: 9fbed7a (dev)
  lines: 232-232
  symbol: `APIKeyAuth.get_token_info`
  excerpt: |
                    _, payload = self._idp.decode_token(token)

- path: `navigator_auth/backends/basic.py`
  ref: 9fbed7a (dev)
  lines: 705-705
  symbol: `BasicAuth.check_credentials`
  excerpt: |
                _, payload = self._idp.decode_token(code=token)

- path: `navigator_auth/middlewares/strategies.py`
  ref: 9fbed7a (dev)
  lines: 204-204
  symbol: `JWTStrategy`
  excerpt: |
                issuer = AUTH_TOKEN_ISSUER

## Notes

—
