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

**Release status** — Service owners still need to approve the route matrix and API-key access. Security and
Operations must name a rollout owner, agree the legacy drain window and inventory affected resources. Product and
Security must confirm receipt retention and reauthorization on duplicate exchange. AC 10 remains open until the
owner is recorded. Do not start a production cutover on the strength of the test results alone.

## Public API

- [`first_party_only`](ref:navigator_auth.decorators) — refuses tokens issued to OAuth2 clients.
- [`grant_client_ref`](ref:navigator_auth.backends.oauth2.models) — the only client data a grant keeps.
- [`OauthCodeReceipt`](ref:navigator_auth.backends.oauth2.models) — evidence of a consumed code.
- [`Oauth2Provider`](ref:navigator_auth.backends.oauth2.backend) — token endpoint and startup check.

## Privileged operations

For every registered non-`OPTIONS` business method below, a delegated OAuth2 access token is refused with `403` before
the existing authorization code runs. First-party requests still have to satisfy the route's role, owner, ABAC,
and scope checks. API keys work only on routes that explicitly allow them under [FEAT-138](../users/api-keys.md).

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
| `/api/v1/api_keys` and `/api/v1/api_keys/{id}` | All registered business methods | `403` | Owner or authorized superuser. API keys cannot manage keys. |
| `/api/v1/oauth2/clients/` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/security/` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v2/user/set_password` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v2/user/password_reset` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v2/user/invitation` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v2/user/gen_token` | All registered business methods | `403` | Existing authorization applies. |
| `/api/v1/token/create` | `POST` | `403` | Existing authorization applies. |
| `/api/v1/auth/passkey/register/{options,verify}` | POST | `403` | Existing session and registration checks apply. |
| `/api/v1/auth/passkey/credentials`, `/credentials/{id}` under the same prefix | GET collection, PATCH and DELETE item | `403` | Existing ownership and last-factor checks apply. |
| `/api/v1/user/vault`, `/api/v1/user/vault/{key}` | GET, POST, DELETE | `403` | Session required. Reserved keys remain protected. |
| `/api/v1/abac/policies/{id}` and metadata | GET, HEAD, PUT, POST, PATCH, DELETE | `403` | Read and write policies still apply. |
| `/api/v1/abac/reload` | POST | `403` | Requires the reload action. |
| `/auth/mfa/totp/{enroll,confirm}`, `/auth/mfa/backup-codes`, `/auth/mfa/totp`, `/auth/mfa/status` | POST enrollment, confirmation and backup codes, DELETE TOTP, GET status | `403` | Session and operation-specific proof required. |
| `/auth/mfa/{user_id}` | DELETE | `403` | Existing admin action, tenant membership and self-target restrictions apply. |
| `/api/v1/auth/passkey/login/options`, `/auth/mfa/challenge`, `/auth/mfa/verify` | POST | Login flow | Existing challenge and verification rules apply. |
| `/api/v1/abac/{authorize,is_allowed,check}` | Registered decision queries | Endpoint-specific | Existing policy evaluation applies. |
| Tenant client manager, where mounted (for example `/api/v1/clients`) | All methods except the public collection `GET` | `403` | Existing authorization applies. |
| `/api/v2/user/logout`, `/api/v2/user/session`, `/api/v2/user/profile`, `/api/v2/user/in_session` | Route-specific methods | Not classified as privileged | Endpoint-specific validation applies. `in_session` accepts only the keys of `AUTH_SESSION_WRITABLE_KEYS` (none by default) and refuses other keys and impersonated requests with `403`. |
| `/api/v1/password-recovery`, `/api/v1/forgot-password`, `/api/v1/reset-password`, `/auth/welcome/` | Route-specific methods | Not classified as privileged | Endpoint-specific validation applies. |

## Configuration & Parameters

### Custom stores

The provider checks the stores together at startup. The code store needs `get_receipt` and `consume_with_receipt`.
The refresh store needs `get_token`, `save_token`, `revoke_token` and `revoke_chain`. The access store needs
`save_grant_token`, `revoke_code_family` and synchronous `bind_reuse_stores(codes, refresh)`. The last method must
reject incompatible layouts with `ConfigError` and bind the actual stores used for atomic revocation. The built-in
coordinator requires the built-in code and refresh classes with the same Redis configuration and logical database
as the access store. Set the refresh prefix before issuance and keep it stable through the drain window.
Providers replacing any store must call `_require_code_reuse_support()` again before taking traffic.

## Rollout and rollback

1. Record the named operator, approving owners, resource inventory, maintenance window and maximum outstanding
   token lifetime plus clock tolerance. Confirm Redis persistence, available memory, clock alignment and connectivity
   from every replica. Verify that every resource checks the same generation and JTI denylist.
2. Pause code issuance, exchange and refresh on **all** writers. Drain outstanding codes and revoke or drain legacy
   refresh grants. Require reauthorization. Previously unindexed access tokens need explicit invalidation or a wait
   through their maximum expiry plus skew. Keep all JTI and revocation records.
3. Deploy compatible readers and writers together. Check readiness for each replica, including store binding.
   Allow only controlled test traffic until the checks below pass. On failure keep issuance paused. Roll back only
   to a build that reads v2 and respects every live revocation. Otherwise repair forward.

### Health checks and recovery

- With a disposable account, complete consent, exchange and rotation. Verify access on every resource tier. Repeat
  the original exchange with valid proof before its deadline. Expect `400 invalid_grant`, both access tokens
  denied and the rotated refresh refused. A separate issuance must still work. Exercise explicit revocation
  separately. Check a delegated management request returns 403 and a permitted first-party request succeeds.
- Compare per-endpoint 400, 401, 403 and 503 rates and replay latency with the pre-cutover baseline. Alert on
  failed index writes, missing bindings or any failed family revocation. Stop reopening traffic if any revoked
  token is accepted. Record the time, tier, opaque issuance ID and result. Exclude credentials and request bodies.
- A 503 or uncertain commit leaves revocation unconfirmed. Keep issuance and refresh paused and block affected
  access at resource servers. Preserve Redis state, restore connectivity and check the owner lock database.
  While the receipt is live, the originating client can retry the identical proven exchange. Verify all descendants
  are denied on every tier even if the retry returns 400.
- If proof or the receipt is unavailable, an index is missing, or denial cannot be confirmed, escalate to Security
  and Operations for approved user/client grant invalidation and containment of unindexed tokens. Document broader
  impact and any coverage gap. Require reauthorization and repeat the health checks before reopening.

### Live evidence

On 2026-12-26 all 51 cases in `tests/test_oauth2_code_reuse.py` passed, including 13 live cases on disposable
Redis 7.4.7. Five also used PostgreSQL 16.15. Two providers used real owner locks and Redis transactions. The live fixture
substituted the identity lookup, session claims, access gate and signer. It covered a concurrent exchange, replay
after rotation with both refresh prefixes, isolation of unrelated grants, damaged index handling and a scan for leaked secrets and raw codes.
Run `python -m pytest -q -rs tests/test_oauth2_code_reuse.py` with `OAUTH_TEST_REDIS_URL` pointing to an isolated
database and `NAVAUTH_MIGRATIONS_TEST_DSN` pointing to a disposable server with database creation rights.
A skipped case leaves the check outstanding. These results do not establish deployment acceptance.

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
