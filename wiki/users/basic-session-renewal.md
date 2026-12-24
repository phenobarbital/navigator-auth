---
title: BasicAuth token and session renewal
summary: Exchange refresh tokens and extend authenticated BasicAuth sessions.
---

# BasicAuth token and session renewal

## Purpose

A BasicAuth client can keep a live server-side session alive in two ways:

1. **Refresh token exchange** (`POST /api/v1/auth/token`) returns a new access
   token and a new refresh token, and moves the session deadline forward. It
   works after the access token has expired, as long as the session is live.
2. **Token creation** (`POST /api/v1/token/create`) returns a new short-lived
   access token for an authenticated request. For a BasicAuth session it also
   moves the session deadline forward. The refresh token is not rotated.

Both keep the same session ID (SID) and user. Neither recreates a session that
has expired or been deleted: sign in again.

## Public API

- [`AuthHandler.api_refresh_token`](ref:navigator_auth.auth) — exchange a refresh token and extend its session.
- [`AuthHandler.api_create_token`](ref:navigator_auth.auth) — create a short-lived token and extend a BasicAuth session.

## Configuration & Parameters

| Setting | Effect |
|---|---|
| `SESSION_TIMEOUT` | From `navigator-session` (default 360000 seconds). Sets how far each renewal moves the session deadline and caps access token lifetime. |
| `ENABLE_CSRF_PROTECTION` | Default `true`. Cookie-authenticated `POST` requests must carry a valid CSRF token. |
| `CSRF_COOKIE_NAME` / `CSRF_HEADER_NAME` | Defaults `csrf_token` and `X-CSRF-Token`. |

Requirements: `navigator-session>=1.2.0` (it provides
`RedisStorage.renew_session`) and Redis session storage.

Three lifetimes apply:

| Lifetime | Value after a successful renewal |
|---|---|
| Session deadline and Redis TTL of the session and user index | `SESSION_TIMEOUT` seconds from now |
| Access token from a refresh exchange | up to `SESSION_TIMEOUT` |
| Access token from token creation on a BasicAuth session | at most 1800 seconds |

A refresh token is stored for 90 days, but it can only be exchanged while its
session is live.

## Usage Examples

The values below are synthetic.

### Refresh token exchange

No `Authorization` header or cookie is needed.

```http
POST /api/v1/auth/token
Content-Type: application/json

{"refresh_token": "<refresh token from login or the last exchange>"}
```

```json
{
  "token": "<new access token>",
  "refresh_token": "<new refresh token>",
  "expires_in": 3600,
  "expires_at": 1798110000,
  "token_type": "Bearer"
}
```

Store the new `refresh_token`: the one you sent can't be used again.

### Token creation with a bearer token

```http
POST /api/v1/token/create
Authorization: Bearer <access token>
```

```json
{
  "token": "<new access token>",
  "expires_in": 1800,
  "expires_at": 1798110000,
  "token_type": "Bearer"
}
```

### Token creation with the session cookie

Send the session cookie together with the CSRF token:

```http
POST /api/v1/token/create
Cookie: <session cookie>; csrf_token=<csrf token>
X-CSRF-Token: <csrf token>
```

The response body is the same, and the session cookie is sent back with the new
remaining lifetime.

## Gotchas

### When you must sign in again

- The session expired or was logged out, or the password was reset.
- A later login replaced the session.
- The refresh token was already exchanged.
- The refresh token was issued before this feature was deployed. This applies
  to every backend: old records can't be tied to a session or trusted for a
  user, so they return `401` even when a live BasicAuth cookie is sent.

A BasicAuth session or bearer token created before the upgrade can still get a
token from `/api/v1/token/create`, but the session is not extended until the
next login.

### Other callers

Non-BasicAuth callers of `/api/v1/token/create` still receive a short-lived
token, with no session extension. Refresh tokens issued to non-BasicAuth
logins after deployment can be exchanged without a session. Logins bounded by
an external provider (token exchange) get no exchangeable refresh token.

### Errors

| Status | Meaning |
|---|---|
| `400` | The body is not a JSON object, or `refresh_token` is missing or empty. |
| `401` | Invalid or spent credential, or no live session. |
| `403` | Disabled account, or missing or invalid CSRF token. |
| `503` | Session, binding or user storage is unavailable, or the session is busy with other requests. `/api/v1/token/create` also returns it when the session store does not answer. Retry. |

### Concurrency and lost responses

If two requests exchange the same refresh token, at most one succeeds. If the
response to a successful exchange is lost, the old token is already spent:
sign in again.

### Deployment and rollback

1. Deploy `navigator-session>=1.2.0` to every worker first. An older loader can
   discard a renewed session once its original window has passed.
2. Then deploy the new `navigator-auth`. BasicAuth refresh tokens issued by
   upgraded workers are not usable on workers still running the old code.
3. To roll back, revert `navigator-auth` before `navigator-session`, and expect
   users whose sessions were renewed past the original window to sign in again.

## Related

- [Auth lifecycle events](../events/auth-events.md) — events raised around users and logins.
- [navigator-session](https://github.com/phenobarbital/navigator-session) — the session storage library.
