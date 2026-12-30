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

External backends build the session user from provider userinfo, so `Identity.id` is the provider account id; `validate_user_info` uses the local `auth.users.user_id` when present but can fall back to the provider identifier and the provider id as `external_provider_user_id`. Each backend names its provider id differently (`id`, `login`, `upn`, `sub`, `userid`). BasicAuth, token and Troc backends publish the local id under `user_id`.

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
- path: `navigator_auth/backends/saml/sp.py`
  lines: 311-318
  symbol: `AbstractSAMLBackend.auth_callback`
  excerpt: |
    data = await self.validate_user_info(request, uid, userdata, token=result.name_id)
- path: `navigator_auth/backends/noauth.py`
  lines: 55-65
  symbol: `NoAuth.authenticate`
  excerpt: |
    user.add_group(Guest)

## Notes

SAML delegates to external resolution. NoAuth synthesizes a guest UUID without a local account.
