---
id: F009
query_id: Q009
type: read
intent: "which id does a backend publish on the session user"
executed_at: 2026-12-30T02:10:00Z
duration_ms: 0
parent_id: null
depth: 0
---

# F009 — Session users carry two different ids on external backends

## Summary

External backends build the session user from provider userinfo, so `Identity.id` is the provider account id; `validate_user_info` adds the local `auth.users.user_id` as `user_id` and the provider id as `external_provider_user_id`. Each backend names its provider id differently (`id`, `login`, `upn`, `sub`, `userid`). BasicAuth, token and Troc backends publish the local id under `user_id`.

## Citations

- path: `navigator_auth/backends/external.py`
  lines: 1403-1423
  symbol: `ExternalAuth.validate_user_info`
  excerpt: |
    uid = userinfo[AUTH_SESSION_OBJECT].get("user_id", user_id) / userinfo["user_id"] = uid / user = await self.create_user(userinfo)
- path: `navigator_auth/backends/external.py`
  lines: 1355-1359
  symbol: `ExternalAuth.build_user_info`
  excerpt: |
    userdata["external_provider_user_id"] = str(provider_user_id)
- path: `navigator_auth/backends/azure.py`
  lines: 91
  symbol: `AzureAuth`
  excerpt: |
    userid_attribute: str = "id"
- path: `navigator_auth/backends/abstract.py`
  lines: 182-188
  symbol: `BaseAuthBackend.create_user`
  excerpt: |
    usr = self._ident(data=userdata)
- path: `navigator_auth/backends/basic.py`
  lines: 500-526
  symbol: `BasicAuth`
  excerpt: |
    uid = user[self.userid_attribute] ... "user_id": uid

## Notes

SAML (`backends/saml/sp.py`) and NoAuth were not read; whether they publish a local `user_id` is unverified.
