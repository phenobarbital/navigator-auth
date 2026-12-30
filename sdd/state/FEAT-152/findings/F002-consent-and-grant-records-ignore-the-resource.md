---
id: F002
query_id: Q002
type: read
intent: "does consent cover the requested resource"
executed_at: 2026-12-30T02:10:00Z
duration_ms: 0
parent_id: null
depth: 0
---

# F002 — Consent and grant records ignore the resource

## Summary

The consent-skip compares only scopes against the stored grant for (user, client); the resource is passed straight to `_issue_code`. `OauthGrant` has no resource field. The consent page carries the resource in a hidden input and never shows it to the user.

## Citations

- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 2015-2035
  symbol: `Oauth2Provider.authorize`
  excerpt: |
    existing_grant = await self.grant_storage.get_grant(user_obj.user_id, client_id) ... if requested.issubset(granted): return await self._issue_code(..., resource=resource)
- path: `navigator_auth/backends/oauth2/models.py`
  lines: 358-373
  symbol: `OauthGrant`
  excerpt: |
    grant_id, user_id, client_id, scopes, granted_at, revoked, revoked_at
- path: `navigator_auth/assets/templates/oauth/consent.html`
  lines: 6-30
  symbol: `consent.html`
  excerpt: |
    <input type="hidden" name="resource" value="{{ resource }}">
- path: `navigator_auth/backends/oauth2/code_backend.py`
  lines: 432-441
  symbol: `GrantStorage.save_grant`
  excerpt: |
    await self.redis.set(key, data)
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 2228-2234
  symbol: `Oauth2Provider.consent`
  excerpt: |
    await self.grant_storage.save_grant(grant)
- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 3764-3787
  symbol: `Oauth2Provider.revoke_grant`
  excerpt: |
    await self.grant_storage.revoke_grant(user_id, client_id)

## Notes

—
