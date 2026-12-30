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

`register` is anonymous, rate limited, and open unless `OAUTH_DCR_POLICY` is `disabled`. It validates redirect URIs and scopes against deployment ceilings, assigns the default tenant and gates new clients. The only trace of a registration is one `logger.info` line.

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

## Notes

—
