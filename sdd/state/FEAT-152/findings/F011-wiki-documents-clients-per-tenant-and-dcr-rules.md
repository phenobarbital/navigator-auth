---
id: F011
query_id: Q011
type: wiki_page
intent: "documented client registration contract"
executed_at: 2026-12-30T02:10:00Z
duration_ms: 0
parent_id: null
depth: 0
---

# F011 — Wiki documents clients per tenant and DCR rules

## Summary

`wiki/oauth2/oauth-clients.md` documents that a tenant owns several registrations, each with its own secret, redirect URIs, grants and scope ceiling; that DCR never accepts a tenant from the request; and that deactivating a registration does not revoke tokens already issued.

## Citations

- path: `wiki/oauth2/oauth-clients.md`
  lines: 1-60
  symbol: `oauth-clients`
  excerpt: |
    An inactive OAuth2 registration ... behaves as invalid_client ... Deactivation does not revoke access tokens already issued

## Notes

—
