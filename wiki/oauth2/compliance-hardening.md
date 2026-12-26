---
title: OAuth2 Compliance Hardening
summary: What delegated tokens cannot do, how stored grants change, and what happens when a code is reused.
---

# OAuth2 Compliance Hardening

## Purpose

This release prevents OAuth2 client access tokens from using the identity and administrative routes listed below, stores
only a client reference in grants, and records a consumed authorization code long enough to act on a proven replay. Client
secret rotation and the other Module 3 credential-lifecycle work are not shipped in this release. In particular, no
credential-rotation command, credential lookup, or automatic conversion of stored grants is available here.

**Known gap:** the list below is not every sensitive route. Passkey registration and management, the session vault
(`/api/v1/user/vault`), ABAC policy management and reload (`/api/v1/abac/`) and the MFA routes are not gated by
`first_party_only`. A delegated token may reach them, subject only to their own checks. Do not treat this release as
closing delegated access to those routes.

## Public API

- [`first_party_only`](ref:navigator_auth.decorators) — refuses tokens issued to OAuth2 clients.
- [`grant_client_ref`](ref:navigator_auth.backends.oauth2.models) — the only client data a grant keeps.
- [`OauthCodeReceipt`](ref:navigator_auth.backends.oauth2.models) — evidence of a consumed code.
- [`Oauth2Provider`](ref:navigator_auth.backends.oauth2.backend) — token endpoint and startup check.

## Privileged operations

For every registered non-`OPTIONS` business method below, a delegated OAuth2 access token is refused with `403` before
the existing authorization code runs. A first-party login token, session cookie, or API key still has to satisfy the
route's existing role, owner, ABAC, and scope checks.

| Path | Methods | Delegated token | First-party request |
|---|---|---|---|
| `/api/v1/permissions` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/groups` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/user_groups` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/usergroups` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/group_permissions` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/users` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/user_accounts` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/user_identity` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/user/identities` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/partner/tokens` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/oauth2/clients/` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/security/` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v2/user/set_password` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v2/user/password_reset` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v2/user/invitation` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v2/user/gen_token` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/token/create` | `POST` | `403` | Existing authorization applies. |
| Tenant client manager, where mounted (for example `/api/v1/clients`) | All methods except the public collection `GET` | `403` | Existing authorization applies. |
| `/api/v2/user/logout`, `/api/v2/user/session`, `/api/v2/user/profile`, `/api/v2/user/in_session` | Route-specific methods | Not classified as privileged | Endpoint-specific validation applies. |
| `/api/v1/password-recovery`, `/api/v1/forgot-password`, `/api/v1/reset-password`, `/auth/welcome/` | Route-specific methods | Not classified as privileged | Endpoint-specific validation applies. |

## Configuration & Parameters

### Custom stores

Startup requires the authorization-code store to implement `get_receipt` and `consume_with_receipt`, and the access-token
store to implement `save_grant_token` and `revoke_code_family`. A missing method raises `ConfigError`; it is not an
optional replay safeguard. A provider subclass that replaces either store after startup must call
`_require_code_reuse_support()` again before serving exchanges.

## Rollout and rollback

Before the cutover, pause authorization-code exchanges, drain outstanding codes, and explicitly revoke or drain legacy
refresh grants. Tell affected users to authorize again, keep JTI revocation records, verify custom stores, and reopen
only after each serving tier can read the same live policy and revocation state. Access tokens issued before this release
carry no issuance ID, so a code replay cannot revoke them: revoke them or wait for them to expire. The operational owner remains an open
Security and Operations approval: affected resources and named owners must be identified before cutover.

If rollback is necessary, keep exchanges paused until the rollback build understands grant envelope version 2 and every
live revocation. Do not discard JTI records or re-enable a revoked grant to restore service; recover incomplete work and
then reopen deliberately.

## Code reuse

The replay window is the authorization code's remaining lifetime. A replay is proven only when the receipt still matches
the client, redirect binding, and PKCE proof; a public client needs an S256 proof. A proven reuse revokes only the
descendants of that issuance: indexed access-token JTIs and its refresh-token family. It does not revoke consent, other
issuances, or unrelated user/client grants.

The exchange returns `400 invalid_grant` for a used code. Storage or replay-processing failures return `503` so the
caller can retry. A legitimate duplicate exchange with the required proof is still a replay: it revokes that issuance,
so the user must complete a new authorization.

## Gotchas

The anonymous `GET /api/v1/clients` collection remains public and redacted; it does not grant delegated access to client
management methods. Receipt and revocation processing use Redis transactions over several keys, so all of them must live
on one Redis node; Redis Cluster is not supported. An unavailable store produces a retryable failure, never a partial
successful exchange. The provider
loads current client policy during OAuth flows, but every protected resource must continue to apply its own live policy
and revocation checks.

## Related

- [OAuth2 Federated Device Authorization](federated-device-authorization.md) — device codes keep their own path.
