---
id: F007
query_id: Q007
type: read
intent: "JWT issuing, issuer verification, token index and revocation"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F007 — JWT creation accepts an issuer and decoding always verifies one

## Summary

create_token already takes issuer and expiration; it reserves iss, exp, iat, aud and jti. decode_token always verifies iss, by default AUTH_TOKEN_ISSUER, so a token with the new issuer is refused everywhere until code asks for it. index_token decodes with the default issuer, so it would answer 503 for the new token unless it is given the issuer.

## Citations

- path: `navigator_auth/backends/idp/__init__.py`
  ref: 9fbed7a (dev)
  lines: 477-483
  symbol: `IdentityProvider.create_token`
  excerpt: |
        def create_token(
            self,
            data: dict = None,
            issuer: str = None,
            expiration: int = None,
            audience: str = None,

- path: `navigator_auth/backends/idp/__init__.py`
  ref: 9fbed7a (dev)
  lines: 595-595
  symbol: `IdentityProvider.decode_token`
  excerpt: |
                    issuer=issuer or AUTH_TOKEN_ISSUER,

- path: `navigator_auth/backends/idp/__init__.py`
  ref: 9fbed7a (dev)
  lines: 396-396
  symbol: `IdentityProvider.index_token`
  excerpt: |
                _, claims = self.decode_token(token)

- path: `navigator_auth/conf.py`
  ref: 9fbed7a (dev)
  lines: 440-440
  symbol: `AUTH_TOKEN_ISSUER`
  excerpt: |
    AUTH_TOKEN_ISSUER = config.get("AUTH_TOKEN_ISSUER", fallback="urn:Navigator")

## Notes

—
