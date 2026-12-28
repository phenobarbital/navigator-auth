---
id: F014
query_id: Q014
type: read
intent: "first_party_only and FEAT-146 restrictions"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F014 — PR 736 restrictions key on the act claim

## Summary

impersonator_of returns the act claim of a bearer request, or the impersonator key of a cookie session. first_party_only, OAuth2 authorize, consent, device and grants, and SAML assertion issuing refuse a request when it is not None. A JWT that carries only impersonated_by would pass all of them; one that also carries act is refused with no further change.

## Citations

- path: `navigator_auth/decorators.py`
  ref: f4d6bad (PR #736)
  lines: 484-484
  symbol: `impersonator_of`
  excerpt: |
    async def impersonator_of(request: web.Request) -> Optional[Any]:

- path: `navigator_auth/decorators.py`
  ref: f4d6bad (PR #736)
  lines: 497-497
  symbol: `impersonator_of`
  excerpt: |
            return claims.get("act")

- path: `navigator_auth/decorators.py`
  ref: f4d6bad (PR #736)
  lines: 554-558
  symbol: `first_party_only`
  excerpt: |
                    if await impersonator_of(request) is not None:
                        raise web.HTTPForbidden(
                            reason="Not available while impersonating",
                            headers={hdrs.CONTENT_TYPE: content_type, hdrs.CACHE_CONTROL: "no-store"},
                        )

- path: `navigator_auth/backends/saml/idp.py`
  ref: f4d6bad (PR #736)
  lines: 243-244
  symbol: `AbstractSAMLIdentityProvider`
  excerpt: |
            if await impersonator_of(request) is not None:
                raise self.ForbiddenAccess(reason="SAML_IMPERSONATION")

## Notes

The act claim has the RFC 8693 shape {"sub": "<actor id>"}.
