---
title: Invalidate user sessions
summary: Revoke every session, token and API key of a list of users.
---

# Invalidate user sessions

## Purpose

The superuser endpoint `POST /api/v1/users/sessions/revoke` revokes every credential of the listed users in one call:

- Sessions (bearer and cookie), access JWTs from BasicAuth, SSO, `troc` and `/api/v1/token/create`
- Refresh bindings, OAuth2 tokens, codes and consents
- Device JWTs and API keys

The user can sign in again immediately; MFA and trusted devices are unchanged.

Password reset (by the user or by an administrator), recovery completion,
first-access invitation, disabling a user, and this administrator invalidation
also record a refresh epoch at `auth:refresh_epoch:{user_id}`. A non-Basic
refresh binding issued at or before that epoch stops working with `401`,
including one being rotated at the same time. The epoch remains for 90 days; a
binding from a later sign-in is not affected.

A second call is safe if any step failed: the endpoint attempts everything, and returns `503` when any user is only partially revoked. The caller repeats the request until it answers `200`.

## Public API

- [`SessionInvalidationHandler`](ref:navigator_auth.handlers.session_invalidation) — `POST /api/v1/users/sessions/revoke`.
- [`revoke_api_keys`](ref:navigator_auth.security_state.invalidation) — disables a user's keys.
- [`record_invalidation`](ref:navigator_auth.security_state.invalidation) — writes the audit row.

## Configuration & Parameters

| Setting | Effect |
|---|---|
| `AUTH_SESSION_REVOKE_MAX_USERS` | Maximum users per call; default `100`. The endpoint returns `400` if the list exceeds this. |
| `AUTH_DB_SCHEMA` | Schema where the `session_invalidation_audit` table lives; created at startup. |
| `AUTH_MAIL_FROM`, `EMAIL_SMTP_*` | Mail settings shared with invitations; used to notify fully revoked users. |

### Request body

| Field | Type | Required | Description |
|---|---|---|---|
| `user_ids` | `list[int]` | yes | Non-empty list of user IDs. Duplicates are removed, order is preserved. |
| `reason` | `str` | no | Up to 500 characters; stored in the audit table. |

### Response body

The response is identical for `200` and `503`:

```json
{
  "results": [
    {
      "user_id": 1,
      "status": "revoked",
      "counts": {"jti": 2, "session": 1, "api_key": 1, "oauth2_grant": 0},
      "failed": [],
      "notified": true
    }
  ]
}
```

| Field | Type | Description |
|---|---|---|
| `status` | `"revoked"`, `"partial"`, `"not_found"` | `revoked` when all steps succeeded; `partial` when at least one failed; `not_found` when the user does not exist. |
| `counts` | `dict[str, int]` | Items revoked per category. `jti` is not a pure token count: it also counts the deleted `user:{username}` index entry and its session. |
| `failed` | `list[str]` | Step names that failed (e.g. `"tokens"`, `"audit"`, `"session_scan"`). |
| `notified` | `bool` | `true` when the user received an email. |

### Status codes

| Code | Meaning |
|---|---|
| `200` | All users were fully revoked. |
| `400` | Invalid JSON, missing or empty `user_ids`, non-integer IDs, `reason` over 500 characters, or more than `AUTH_SESSION_REVOKE_MAX_USERS` distinct IDs. |
| `401` | No authentication, or the session carries no `user_id`. Cookie-only calls also need the CSRF token. |
| `403` | The authenticated user is not a superuser. |
| `503` | At least one user is `partial`; retry the call. |

## Usage Examples

The values below are synthetic.

### Revoke sessions for two users

```http
POST /api/v1/users/sessions/revoke
Authorization: Bearer <superuser bearer token>
Content-Type: application/json

{
  "user_ids": [42, 107],
  "reason": "Token leak suspected"
}
```

```json
{
  "results": [
    {
      "user_id": 42,
      "status": "revoked",
      "counts": {"jti": 2, "session": 1, "api_key": 1, "oauth2_grant": 0},
      "failed": [],
      "notified": true
    },
    {
      "user_id": 107,
      "status": "revoked",
      "counts": {"jti": 1, "session": 1, "api_key": 3, "oauth2_grant": 2},
      "failed": [],
      "notified": true
    }
  ]
}
```

### Partial failure

If the audit table is unavailable, the response is `503`:

```json
{
  "results": [
    {
      "user_id": 42,
      "status": "partial",
      "counts": {"jti": 2, "session": 1, "api_key": 1},
      "failed": ["audit"],
      "notified": false
    }
  ]
}
```

Retry the same request; the endpoint is idempotent and will complete the audit row on the second attempt.

### Error responses

**400 — too many users**

```http
POST /api/v1/users/sessions/revoke
Authorization: Bearer <superuser bearer token>
Content-Type: application/json

{"user_ids": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]}
```

```json
{"error": "Invalid request: at most 100 users per call"}
```

**401 — unauthenticated**

```http
POST /api/v1/users/sessions/revoke
Content-Type: application/json

{"user_ids": [42]}
```

```json
{"error": "Authentication required."}
```

**403 — not superuser**

```http
POST /api/v1/users/sessions/revoke
Authorization: Bearer <regular user bearer token>
Content-Type: application/json

{"user_ids": [42]}
```

```json
{"error": "Session invalidation requires superuser privileges."}
```

**503 — session scan unavailable**

```json
{
  "results": [
    {
      "user_id": 42,
      "status": "partial",
      "counts": {"jti": 2, "api_key": 1},
      "failed": ["session_scan"],
      "notified": false
    }
  ]
}
```

## Gotchas

### Tokens issued before deployment

Tokens issued before this feature was deployed and never indexed (no `jti` recorded) stay valid until they expire and can rebuild a session after it was purged. This applies to all backends: old records cannot be tied to a session or trusted for a user, so they are not revoked.

### Strategies that do not check revocation

JWT, Django-session and TROC strategies in `middlewares/strategies.py` do not consult the revocation index. Only the API-key strategy (`APIKeyStrategy`) is covered.

### Partner tokens

Partner tokens (`TokenAuth`) have no local `user_id` and are not covered.

### Concurrent login

A login that happens while the call runs may survive: the guarantee is that credentials issued *before* the request started are revoked.

### TROC sessions

A session rebuilt from a TROC token stores the email as `user_id`, so the scan does not find it; its bearer token is revoked, but a browser holding that session's cookie can keep it until it expires.

### API key expiration

`public.api_keys`: migration `identity/007_public_api_keys_expiration.sql` adds `expiration` where it is missing. Until it runs, `APIKeyStrategy` fails on every key there; afterwards it accepts every key that is not revoked. The strategy reads only `expiration`: setting `revoked` by hand does not stop a key.

### API key restoration

API keys are not restored: the user must create new ones, and a `public.api_keys` row with an expiration loses the original value.

### Session scan cost

The call scans the session Redis, so its cost grows with the number of keys there.

### Login failure when index cannot be written

Logging in now answers `503` when the token index cannot be written.

### Credential check after a session ends

`GET /auth/basic/check_credentials` answers only while the session of the token is alive. After it ends the answer is `401`, even if the token has
not expired; the route never creates a session. For a Basic login token (one carrying `login_generation`) it also refuses a stored session row
that carries no `login_generation`, such as a fallback row, while Basic logins from several devices keep working on the shared session id. It
answers `503` when the session storage is not configured or cannot be read.

A session logout (`/api/v1/logout` without a bearer) also drops the user's session index, so the next login gets a new session id and
the tokens of the old session stay refused.

On protected routes, Basic login tokens behave the same way when their session has ended: they answer `401` (`session_ended`) without
recreating the session, and `503` when session storage is unavailable. Other tokens that are not revoked and not an impersonation (such as
OAuth2 tokens) still open a fallback session when theirs is gone, with a fresh session id instead of the ended one. To end access for those
tokens, revoke the token (logout with the bearer) or use the invalidation call above.

When the application runs with `secure_cookies=False`, a request to a protected route that has no bearer token,
and that no authentication backend has identified (an API key, for example), answers `401`. A session cookie
does not help: the cookie is not read in that mode, and cookie sessions are honoured only with
`secure_cookies=True`. A handler marked `@allow_anonymous` is served without credentials in both modes.

An `@allow_anonymous` route is open, not authorized: the request is not stamped as authorized, so a downstream enforcer
that needs a session or a stamp may still refuse it. On such a route:

- a valid bearer, or a session cookie with `secure_cookies=True`, still identifies the caller;
- the OAuth2 baseline scopes are not enforced, so check scopes in the handler if they matter;
- Django, Token, Troc and API-key credentials are neither judged nor recorded, and give no identity.

## Logout

The user's own logout (`/api/v1/logout`, `GET` or `POST`) is narrower than the invalidation call:

- With a valid bearer token that carries a `jti`, it revokes only that token, until it expires, and the refresh token issued with it. The session and the user's other tokens stay alive, so other devices keep working; the caller's own session cookie, if it sent one, is expired.
- With a bearer token and `end_session`, it also deletes the token's session from the session store, together with the user index that points to it. Send `?end_session=true` (also `1`, `yes`, `on`) on `GET` or `POST`, or `"end_session": true` in a `POST` JSON body. The user's other access tokens are not revoked and keep working until they expire, but the session can no longer be renewed with them. A session that belongs to another user, or one created by a later login, is never deleted. Use the invalidation call above to end everything.
- With only a session cookie, it deletes the session and, when a `POST` body
  supplies `refresh_token`, deletes that refresh binding if it belongs to the
  session's user. A token belonging to another user is ignored.
- A valid bearer without `jti` names its caller by `user_id`, else by a decimal `user` claim. One that names neither is treated as unidentified.
- A missing, expired or invalid bearer is treated as "no bearer": the answer is `202`, never `401`.
- It answers `503` when the revocation cannot be stored; repeat the call.

A token issued before the upgrade has no link to its refresh token, so the client must send `refresh_token` in a `POST` body to end it.

The body `refresh_token` of an identified caller (valid bearer token or session cookie) is deleted only when
it belongs to that caller. A caller that cannot be identified — a headless client whose bearer has expired
or is invalid, and that sends no cookie — proves its right by presenting the refresh token itself: the token
is deleted and can no longer be exchanged. This possession rule needs the session Redis pool. Without it, such
a caller's logout deletes no refresh binding and answers `202`, and an identified caller's logout answers `503`,
because its binding cannot be deleted.

```bash
curl -X POST https://example.com/api/v1/logout \
  -H "Authorization: Bearer eyJhbGciOi...access" \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "3f9c1e...refresh"}'
# 202 {"message": "Logout successful", "state": 202}
```

```bash
# Headless client, access token already expired
curl -X POST https://example.com/api/v1/logout \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "3f9c1e...refresh"}'
# 202 {"message": "Logout successful", "state": 202}
```

OAuth2 refresh tokens are not touched here; `/oauth2/revoke` owns them. External logins (SSO with a provider-capped session) get no exchangeable refresh token, so there is nothing more to delete for them.

## Related

- [BasicAuth token and session renewal](basic-session-renewal.md) — how BasicAuth sessions and tokens are renewed.
- [First-access invitation](first-access-invitation.md) — welcome mail and password-reset links.
- [Auth lifecycle events](../events/auth-events.md) — events raised around users and logins.
