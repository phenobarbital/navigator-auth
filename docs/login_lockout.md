# Failed-login lockout

When `AUTH_LOGIN_DEVICE_COOKIE=false`, password logins use the legacy rules below. Counters are stored in Redis
(`REDIS_AUTH_URL`), shared by all worker processes:

| Legacy counter | Reaches `AUTH_LOGIN_MAX_ATTEMPTS` | Effect |
|---|---|---|
| per user | failures from any client | one warning on the `navigator_auth.security` logger per window |
| per user + client IP | failures from one client | that client is refused for that user: `429` with `Retry-After` |

In legacy mode, a lock is never placed per user alone, so knowing a username is not enough to lock its owner out.
A correct password resets the client's counter. Unknown usernames are counted like wrong passwords.

Attempts still being checked count towards the client's limit, so parallel requests cannot pass it. Once the failures
plus the attempts in flight reach `AUTH_LOGIN_MAX_ATTEMPTS`, further ones from that client for that user are refused
with `429` and `Retry-After: 1`, even with a right password. A service account that opens more than that many logins at
once from one address must retry, or reuse its token. With `AUTH_LOGIN_LOCKOUT=false` nothing is refused.

## Device mode

Set `AUTH_LOGIN_DEVICE_COOKIE=true` to protect password logins with a user-bound device cookie, proof of work and
e-mail recovery. Clients without the matching device cookie share a per-user counter across IP addresses. A trusted device
has its own counter and remains usable while untrusted clients are locked. The full protocol, wire formats and
rollout guidance are in [Password login attack protection](../wiki/users/login-attack-protection.md).

The global default for `AUTH_LOGIN_MAX_ATTEMPTS` is **10** in both legacy and device modes. Set it explicitly to `20`
if a deployment needs the former threshold. In device mode, the first four untrusted failures are evaluated normally;
from the fifth, the client must solve a server-issued challenge, and the tenth failure locks untrusted clients for
that username. The owner can still log in from a trusted device. Logins still being checked count towards both limits,
so parallel requests get no extra guesses.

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
| `AUTH_LOGIN_MAX_ATTEMPTS` | `10` | Failures that trigger the warning and the lock in either mode. `0` disables the feature. |
| `AUTH_LOGIN_ATTEMPTS_WINDOW` | `900` | Counting window, in seconds. |
| `AUTH_LOGIN_LOCKOUT` | `true` | `false` keeps the warning and never answers `429`. |
| `AUTH_LOGIN_LOCKOUT_TTL` | `300` | Seconds a locked client waits. |

When device mode is enabled, also review `AUTH_LOGIN_CHALLENGE_ATTEMPTS` (`5`), `AUTH_LOGIN_POW_BITS` (`16`),
`AUTH_LOGIN_DEVICE_TTL` (`2592000` seconds), `AUTH_LOGIN_UNKNOWN_USERS` (`5`) and `AUTH_LOGIN_UNLOCK_TTL`
(`900` seconds). These settings and the client protocol are described in the linked guide.

## Notes

- Behind a reverse proxy set `ALLOWED_IP_TRUSTED_PROXIES` (see `trusted_proxies.md`); otherwise every user
  shares the proxy's address and one user's failures lock everyone trying that username.
- A Redis error is logged and the login goes on (fail open).
- A database outage answers `503` and is not counted as a failed login.
