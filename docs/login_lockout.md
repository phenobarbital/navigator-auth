# Failed-login lockout

Password logins are counted in Redis (`REDIS_AUTH_URL`), shared by all worker processes:

| Counter | Reaches `AUTH_LOGIN_MAX_ATTEMPTS` | Effect |
|---|---|---|
| per user | failures from any client | one warning on the `navigator_auth.security` logger per window |
| per user + client IP | failures from one client | that client is refused for that user: `429` with `Retry-After` |

A lock is never placed per user alone, so knowing a username is not enough to lock its owner out.
A correct password resets the client's counter. Unknown usernames are counted like wrong passwords.

## Where it applies

- `/api/v1/login` with `BasicAuth` (with or without the `X-Auth-Method` header; one request is one failure).
- The OAuth2 login form (`Oauth2Provider.auth_login`).

Both use the same counters. External providers (Azure, Google, ADFS, ...) log in by redirect only: they never
receive a password from `/api/v1/login` and are not counted.

## Response when locked

```
HTTP/1.1 429 Too Many Requests
Retry-After: 287
X-AUTH-CODE: too_many_attempts

{"status": 429, "code": "too_many_attempts", "reason": "Too many failed login attempts, try again later.", "retry_after": 287}
```

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `AUTH_LOGIN_MAX_ATTEMPTS` | `20` | Failures that trigger the warning and the lock. `0` disables the feature. |
| `AUTH_LOGIN_ATTEMPTS_WINDOW` | `900` | Counting window, in seconds. |
| `AUTH_LOGIN_LOCKOUT` | `true` | `false` keeps the warning and never answers `429`. |
| `AUTH_LOGIN_LOCKOUT_TTL` | `300` | Seconds a locked client waits. |

## Notes

- Behind a reverse proxy set `ALLOWED_IP_TRUSTED_PROXIES` (see `trusted_proxies.md`); otherwise every user
  shares the proxy's address and one user's failures lock everyone trying that username.
- A Redis error is logged and the login goes on (fail open).
- A database outage answers `503` and is not counted as a failed login.
