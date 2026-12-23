---
title: BasicAuth token and session renewal
summary: Exchange refresh tokens and extend authenticated BasicAuth sessions.
---

# BasicAuth token and session renewal

## Purpose

navigator-auth supports two distinct operations for BasicAuth clients:

1. **Refresh token exchange** (`POST /api/v1/auth/token`): Exchange a refresh token for a new access token and a new refresh token, while extending the original BasicAuth session.
2. **Ephemeral token renewal** (`POST /api/v1/token/create`): Create a new ephemeral access token while extending an existing authenticated BasicAuth session.

Both operations require a live BasicAuth session and advance the server-side session deadline in Redis. They preserve the same session ID (SID) and user identity while extending the session lifetime.

## Public API

- [`AuthHandler.api_refresh_token`](ref:navigator_auth.auth) — exchange a refresh token for new credentials and extend the session.
- [`AuthHandler.api_create_token`](ref:navigator_auth.auth) — create an ephemeral token and extend an authenticated session.

## Configuration & Parameters

The session renewal behavior depends on the configured `navigator-session` storage and the following parameters:

- `storage.max_age`: Maximum session lifetime in seconds (default: 86400, 24 hours).
- `session_timeout`: Maximum access token lifetime in seconds (default: 1800, 30 minutes).
- Redis connection pool: Both operations use the session Redis pool for atomic transactions.

Ensure `navigator-session>=1.2.0` is installed to use the `RedisStorage.renew_session` API.

```ini
# Example configuration
SESSION_MAX_AGE=86400
SESSION_TIMEOUT=1800
```

## Usage Examples

### Refresh token exchange

Exchange a refresh token for new credentials while extending the session:

```http
POST /api/v1/auth/token
Content-Type: application/json

{
  "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
}
```

Successful response (200 OK):

```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "expires_in": 1800,
  "expires_at": 1735689600,
  "token_type": "Bearer"
}
```

The response includes:
- `token`: New access token (JWT)
- `refresh_token`: New refresh token (consumes the old one)
- `expires_in`: Access token lifetime in seconds
- `expires_at`: Access token expiry timestamp (UTC epoch seconds)
- `token_type`: Token type (always "Bearer")

### Ephemeral token renewal

Create a new ephemeral access token while extending an authenticated session:

```http
POST /api/v1/token/create
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

Successful response (200 OK):

```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "expires_in": 1800,
  "expires_at": 1735689600,
  "token_type": "Bearer"
}
```

The response includes:
- `token`: New ephemeral access token (JWT)
- `expires_in`: Access token lifetime in seconds
- `expires_at`: Access token expiry timestamp (UTC epoch seconds)
- `token_type`: Token type (always "Bearer")

Note: The refresh token is **not** rotated during ephemeral renewal.

## Gotchas

### Session requirements

- **Live session required**: Both operations require an active BasicAuth session in Redis. An expired, deleted, or mismatched session returns `401 Unauthorized`.
- **Generation binding**: Refresh tokens are bound to a specific login generation. Password resets, logouts, or competing logins invalidate the generation and prevent renewal.
- **Single-use refresh tokens**: A refresh token can be exchanged only once. Concurrent exchanges result in exactly one success; others see the spent credential.

### Credential types

- **Scalar-only credentials**: Legacy refresh tokens stored as raw user IDs (without SID or generation) require fresh login, even with a live Basic cookie. They never extend session state.
- **Tagged non-Basic records**: Non-BasicAuth refresh tokens (e.g., OAuth) keep their existing unbound exchange behavior.

### Clock and TTL behavior

- **Session deadline**: Successful renewal advances the session deadline to `now + max_age`, bounded by any absolute policy deadline.
- **Access token expiry**: Capped at the session deadline and the configured `session_timeout`.
- **Redis TTL**: Both the session record and identity index TTLs are refreshed to match the new deadline.
- **Browser cookies**: Cookie-authenticated requests receive the session cookie back with the remaining session lifetime.

### Error conditions

- `400 Bad Request`: Malformed input or missing parameters.
- `401 Unauthorized`: Invalid credentials, expired session, or missing BasicAuth session.
- `403 Forbidden`: Disabled account or failed CSRF check (cookie clients).
- `503 Service Unavailable`: Storage failure or missing Redis pool.

### Concurrency and race conditions

- **Lost responses**: A committed refresh leaves the old credential spent. A lost HTTP response after commit cannot be retried with the same token.
- **Competing writes**: Concurrent refreshes of the same credential result in exactly one success. Losers see the spent credential and cannot extend TTLs.

## Related

- [Session storage and Redis integration](../storage/session-storage.md) — how sessions are persisted and loaded.
- [Auth lifecycle events](../events/auth-events.md) — password resets, logouts, and session revocation.
- [navigator-session documentation](https://github.com/navigator-rs/navigator-session) — upstream session management library.
