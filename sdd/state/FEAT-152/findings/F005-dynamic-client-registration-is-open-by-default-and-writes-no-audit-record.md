---
id: F005
query_id: Q005
type: read
intent: "what does DCR validate and record"
executed_at: 2026-12-30T02:10:00Z
duration_ms: 0
parent_id: null
depth: 0
---

# F005 — Dynamic client registration is open by default and writes no audit record

## Summary

`register` is anonymous, rate limited, and open unless `OAUTH_DCR_POLICY` is `disabled`. It validates scopes and redirect URIs, applies a redirect allowlist only when configured, assigns the default tenant and optionally gates new clients. Redirect URIs can contain sensitive data. The PostgreSQL reaper returns a count only. The only trace of a registration is one `logger.info` line.

## Citations

- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 1800-1876
  symbol: `Oauth2Provider.register`
  excerpt: |
    Open by default (D1): registration is anonymous and confers no privileges. ... self.logger.info(f"OAuth2 DCR: registered {client.client_type} client ...")
- path: `navigator_auth/conf.py`
  lines: 1144-1166
  symbol: `OAUTH_DCR_POLICY`
  excerpt: |
    OAUTH_DCR_POLICY (fallback "open"), OAUTH_DCR_ALLOWED_SCOPES, OAUTH_DCR_GATE_NEW_CLIENTS (True), OAUTH_DCR_DEFAULT_CLIENT_ID (1)
- path: `navigator_auth/backends/oauth2/dcr.py`
  lines: 191-294
  symbol: `validate_registration`
  excerpt: |
    def validate_registration( ... ) / def to_oauth_client(
- path: `navigator_auth/backends/oauth2/dcr.py`
  lines: 139-172
  symbol: `validate_redirect_uri`
  excerpt: |
    if parsed.scheme == "https":
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 1436-1445
  symbol: `Oauth2Provider._gate_applies`
  excerpt: |
    return bool(getattr(client, "enforce_access_gate", False))
- path: `navigator_auth/backends/oauth2/client_backend.py`
  lines: 337-384
  symbol: `PostgresClientStorage.reap_unused_dcr_clients`
  excerpt: |
    return int(str(result).split()[-1])

## Notes

—
