---
title: User impersonation
summary: Audited, short-lived impersonation of a user by ticket session or by a dedicated JWT.
---

# User impersonation

## Purpose

Authorized staff can act as a distinct active user for a limited time. Use a single-use `troctoken` ticket for a browser login with an isolated stored session, or a dedicated `jwt` bearer for API calls without a stored session, cookie, or refresh token. Each impersonation has an `auth.impersonations` row, the durable audit and live-state record.

## Public API

- [`navigator_auth.security_state.impersonation`](ref:navigator_auth.security_state.impersonation) — the record and its transitions.
- [`navigator_auth.events`](ref:navigator_auth.events) — `ImpersonationStarted`, `ImpersonationEnded`, `AuthEvents.attach_bus`.

`POST /api/v2/user/gen_token/{userid}` accepts optional JSON `kind` and `duration`. `kind` is `troctoken` (default) or `jwt`; see the ranges below. The caller needs an active first-party user session and current stored membership in an issuer group. The actor and target must be distinct and active. OAuth client credentials and impersonation credentials cannot issue or end impersonations. `DELETE /api/v2/user/gen_token/{impersonation_id}` ends one record; any eligible issuer can call it. Every response from these routes has `Cache-Control: no-store`.

Both POST kinds return the same shape, with `token_type` set to `TrocToken` or `Bearer`:

```json
{"impersonation_id":"<impersonation-id>","token":"<credential>","token_type":"Bearer","expires_at":1800000900,"duration":900,"actor":{"user_id":17,"username":"<actor>"},"subject":{"user_id":42,"username":"<target>"}}
```

DELETE returns `{"impersonation_id":"<impersonation-id>","status":"ended"}`, including for an already ended or expired record after cleanup.

| Status | Meaning |
|---|---|
| 200 | Issued or ended successfully. |
| 400 | Invalid POST body, kind or duration. |
| 401 | Authentication or session proof is missing or invalid. |
| 403 | Caller or target is not eligible, or the user ID is malformed. |
| 404 | DELETE id is malformed or unknown, after authorization. |
| 503 | State or issuance is unavailable, or cleanup is incomplete; retry. |

## Configuration & Parameters

`AUTH_IMPERSONATION_GROUPS` is a comma-separated list, defaulting to `superuser,security_admin`; an explicitly empty list permits no issuers. Membership is checked from stored state. Ticket duration defaults to 3600 seconds and permits 60–28800; JWT duration defaults to 900 and permits 60–3600. The ticket itself expires separately, at most 300 seconds after issuance; the session deadline is fixed at redemption and capped by the session store. JWTs use the dedicated issuer `urn:Navigator:impersonation` and do not require a TrocToken keyring. Tickets require the configured TrocToken backend and keys.

Apply and verify the `auth.impersonations` migration through `ensure_security_state_tables` before enabling issuance. `ENABLE_AUDIT_LOG` enables the built-in audit listener; the database record exists regardless of that setting.

## Usage Examples

Set placeholders to values appropriate to your environment. Use a first-party issuer bearer for POST and DELETE; cookie authentication also requires the applicable CSRF protection.

```bash
BASE='https://<host>'
ISSUER_TOKEN='<issuer-bearer>'
TARGET_ID='<target-user-id>'
curl -X POST "$BASE/api/v2/user/gen_token/$TARGET_ID" -H "Authorization: Bearer $ISSUER_TOKEN" -H 'Content-Type: application/json' -d '{"kind":"jwt","duration":900}'
# Copy token and impersonation_id from the response.
JWT='<issued-jwt>'
IMPERSONATION_ID='<impersonation-id>'
curl "$BASE/<protected-api-path>" -H "Authorization: Bearer $JWT"
curl -X POST "$BASE/api/v1/logout" -H "Authorization: Bearer $JWT"
```

For a browser ticket, issue and redeem it once, then use the returned session cookie:

```bash
curl -X POST "$BASE/api/v2/user/gen_token/$TARGET_ID" -H "Authorization: Bearer $ISSUER_TOKEN" -H 'Content-Type: application/json' -d '{"kind":"troctoken","duration":3600}'
TICKET='<issued-ticket>'
curl -X POST "$BASE/api/v1/login" -H "Authorization: TrocToken $TICKET" -c '<cookie-file>'
curl -X POST "$BASE/api/v1/logout" -b '<cookie-file>'
curl -X DELETE "$BASE/api/v2/user/gen_token/$IMPERSONATION_ID" -H "Authorization: Bearer $ISSUER_TOKEN"
```

Issuing for a protected target, such as a superuser or issuer-group member, returns `403` and no credential:

```bash
PROTECTED_ID='<protected-user-id>'
curl -i -X POST "$BASE/api/v2/user/gen_token/$PROTECTED_ID" -H "Authorization: Bearer $ISSUER_TOKEN" -H 'Content-Type: application/json' -d '{"kind":"jwt"}'
```

## Gotchas

- Superusers and members of any issuer group cannot be targets. Eligibility is rechecked at redemption and every authenticated request. A committed end denies the next request even if Redis cleanup remains pending.
- Only the main authentication middleware validates the dedicated JWT against its record. Ordinary-issuer IdP decoding, API-key authentication, OAuth2 token consumers and `JWTStrategy` do not independently authenticate it; external signature-only validators must refuse impersonation credentials, including ticket-derived bearers. Sensitive first-party and OAuth consent routes also refuse impersonation.
- `503` means the end or cleanup was not confirmed: retry. An undecodable ticket session can prevent DELETE cleanup, including for another impersonation sharing the actor or target, until that session is removed. Cookie-only logout also returns `503` if the session store cannot be read. An invalid impersonation credential presented with a session cookie on a public route returns `401`; v1 logout retains its `202` no-op for invalid bearers.
- Pause issuance, drain old consumers, apply and verify the migration, and expire or invalidate untracked tickets and sessions before resuming on upgraded replicas. Old tickets last at most 300 seconds and their sessions up to eight hours. Do not roll back to validators unaware of records while credentials remain live.
- Log identifiers, reason codes and exception types only; never log tokens, session IDs, decoded claims, usernames or email addresses, even at debug level.

## Related

- [TrocToken v2](troctoken-v2.md) — the ticket format and its redemption.
- [Invalidate user sessions](session-invalidation.md) — every way an impersonation ends.
- [Auth lifecycle events](../events/auth-events.md) — the two impersonation events.
