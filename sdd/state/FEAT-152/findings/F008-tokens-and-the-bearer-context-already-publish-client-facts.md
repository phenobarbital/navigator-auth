---
id: F008
query_id: Q008
type: read
intent: "what evidence does a resource server receive in-process"
executed_at: 2026-12-30T02:10:00Z
duration_ms: 0
parent_id: null
depth: 0
---

# F008 — Tokens and the bearer context already publish client facts

## Summary

Access tokens carry `client_id`, `client_type`, `scope`, `jti` and the audience. `bearer_context_from_claims` republishes `user_id`, `mfa`, `amr`, `auth_method`, `scopes`, `client_id` and `client_type` as an immutable request-local mapping. Neither says whether the client was authorized for the resource in `aud`.

Code and device grants share one mint site. Refresh and machine tokens use separate sites (F001). The JTI record has no resource and the revocation sweep selects client and user only.

## Citations

- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 2955-3045
  symbol: `Oauth2Provider._issue_code_tokens`
  excerpt: |
    "client_type": self._client_type_claim(client) ... audience=self._resource_audience("user", resource)
- path: `navigator_auth/abac/context.py`
  lines: 86-113
  symbol: `bearer_context_from_claims`
  excerpt: |
    "scopes": scopes_from_claims(payload), "client_id": payload.get("client_id"), "client_type": ...
- path: `navigator_auth/backends/oauth2/models.py`
  lines: 381-398
  symbol: `OauthAccessTokenRecord`
  excerpt: |
    client_pk: Optional[int] = Field(default=None)
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 1566-1596
  symbol: `Oauth2Provider._revoke_client_jtis`
  excerpt: |
    if record.get("client_id") != client_uid:

## Notes

—
