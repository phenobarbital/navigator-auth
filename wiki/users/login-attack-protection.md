---
title: Password login attack protection
summary: Configure device cookies, proof of work and email recovery for password logins.
---

# Password login attack protection

## Purpose

Password logins through `POST /api/v1/login` and the OAuth2 login form share one failure guard. With device mode
disabled, the guard preserves the legacy per-user and per-user-plus-IP behavior. With device mode enabled, a client
that has completed a password login receives a user-bound device cookie. Its failures are isolated from untrusted
clients, while clients without that cookie are counted together for the username.

Device mode is an opt-in control against distributed password guessing. It does not replace MFA, identify a human or
provide a session in the cookie. The cookie, proof-of-work challenge and unlock code are only admission controls for
the password check.

## Public API

- [`LoginAttemptGuard`](ref:navigator_auth.libs.login_attempts) — share counters, classify the client and apply locks.
- [`DeviceCookie`](ref:navigator_auth.libs.login_device) — represent a verified, user-bound device cookie.
- [`issue_challenge`](ref:navigator_auth.libs.login_pow) — issue a signed proof-of-work challenge.
- [`verify_solution`](ref:navigator_auth.libs.login_pow) — verify a solution for the username in the challenge.

## Configuration & Parameters

The settings are read at startup. The existing global limit is now 10 in both modes; set it explicitly to 20 if the
former threshold is required. `AUTH_LOGIN_MAX_ATTEMPTS=0` disables counting, locking and challenges.

| Setting | Default | Device-mode meaning |
|---|---:|---|
| `AUTH_LOGIN_DEVICE_COOKIE` | `false` | Enable device-cookie admission, proof of work and e-mail unlock. |
| `AUTH_LOGIN_CHALLENGE_ATTEMPTS` | `5` | Untrusted failures at which the next login needs proof. |
| `AUTH_LOGIN_POW_BITS` | `16` | Leading zero bits required by the first challenge; later failures add up to five bits. |
| `AUTH_LOGIN_DEVICE_TTL` | `2592000` | Device-cookie lifetime in seconds (30 days). |
| `AUTH_LOGIN_UNKNOWN_USERS` | `5` | Different non-existent usernames that revoke one genuine cookie. |
| `AUTH_LOGIN_UNLOCK_TTL` | `900` | Unlock-code lifetime and minimum interval between unlock messages, in seconds. |

The shared controls also apply: `AUTH_LOGIN_ATTEMPTS_WINDOW` defaults to `900` seconds, `AUTH_LOGIN_LOCKOUT` defaults
to `true`, and `AUTH_LOGIN_LOCKOUT_TTL` defaults to `300` seconds. Use one stable `AUTH_SECRET_KEY` on every worker;
it signs cookies and challenges. Serve login pages and submissions over HTTPS so `Secure` cookies and browser
WebCrypto work as intended.

### Mail settings for the unlock code

Device mode needs working outgoing mail. The settings are shared with [invitations](first-access-invitation.md):

| Setting | Default | Meaning |
|---|---:|---|
| `AUTH_MAIL_FROM` | none | Sender address. **Required:** without it no unlock code can be sent. |
| `EMAIL_SMTP_HOST` | `localhost` | SMTP server. |
| `EMAIL_SMTP_PORT` | `25` | SMTP port. Port 465 uses implicit TLS; other ports use STARTTLS when offered. |
| `EMAIL_SMTP_USERNAME`, `EMAIL_SMTP_PASSWORD` | none | SMTP credentials, when the server needs them. |

At startup the server logs a warning when device mode is on and `AUTH_MAIL_FROM` is missing; it still starts, and it
does not check the SMTP settings. If `AUTH_MAIL_FROM` is missing or delivery fails, the locked
client still gets `429` with `"unlock": "email"`, but no message arrives; only the server log shows the failure
(`SMTP delivery failed` and `Login unlock delivery failed`). The user then has to wait for the lock to expire or use
a browser that already holds their device cookie. Because one code is reserved per `AUTH_LOGIN_UNLOCK_TTL` before the
message is sent, a failed delivery is not retried until that period ends, even after the settings are fixed.

## Decision table

Here `c` is the current untrusted `fail:user` count. The challenge threshold is
`AUTH_LOGIN_CHALLENGE_ATTEMPTS` (5 by default), and the lock threshold is `AUTH_LOGIN_MAX_ATTEMPTS` (10 by default).

| Client | State | Result | Counter effect |
|---|---|---|---|
| Trusted device | `lock:device` exists | `429 too_many_attempts`; password is not evaluated | None |
| Trusted device | No device lock | Password is evaluated | Failure increments `fail:device`; the tenth failure locks it. Success deletes that device counter. |
| Untrusted | `c < 5`, no user lock | Password is evaluated | Failure increments `fail:user`. |
| Untrusted | `c >= 5` or user locked, no valid proof | `401 challenge_required` with a new challenge; password is not evaluated | None |
| Untrusted | `5 <= c < 10`, valid proof | Password is evaluated | Failure increments `fail:user`; the tenth failure sets `lock:user`, removes the counter and logs a warning. |
| Untrusted | User locked, valid proof | Password is evaluated blindly; the answer is always `429 too_many_attempts` with `Retry-After` | None. A correct password may schedule one unlock e-mail. |

### Parallel attempts

`c`, and the counter of a trusted device, also include the attempts whose password is still being checked. Admission
reads the counter and reserves the attempt in one atomic Redis step, so a burst of parallel requests gets no more
guesses than the same requests one after another:

- An untrusted client without proof is challenged as soon as failures plus attempts in flight reach the challenge
  threshold. The difficulty depends on counted failures only.
- When they reach the lock threshold, a further attempt (proven or from the trusted device) answers
  `429 too_many_attempts` with `Retry-After: 1` and no `unlock`. Its password is not evaluated and its proof can be
  used again. Nothing is locked yet. With `AUTH_LOGIN_LOCKOUT=false` this limit does not apply.

A failure turns its reservation into a counted one. A success, a database outage (`503`) and a cancelled request give
it back. The reservations of a worker that crashed expire after 60 seconds. Several clients that log in with the same
account at the same moment, without its device cookie, can therefore meet a challenge: let them reuse a session or keep
the cookie. Legacy mode reserves attempts per user and client IP against its lock
(see [the lockout notes](../../docs/login_lockout.md)).

An untrusted success does not reset `fail:user`: that counter describes an attack. A valid cookie is trusted only for
the username whose owner tag it carries. An unlock code is temporarily trusted for its own user and receives its own
device counter after admission.

## Wire formats

### Device cookie

The response to every completed password login sets `nav_login_device`. It is replaced on each completed login and is
set only after MFA has completed when MFA is required. The value is stateless and carries no username or session:

```text
v1.<owner>.<nonce>.<exp>.<sig>
```

All fields except the decimal expiry are unpadded base64url. `owner` is the first 16 bytes of an HMAC tag over the
normalized username, `nonce` is 16 random bytes and `sig` authenticates the unsigned value. The cookie is
`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/` and has `Max-Age=AUTH_LOGIN_DEVICE_TTL`.

### Proof-of-work challenge and solution

Every login form ignores a `pow` or `unlock_code` that is empty, longer than 256 characters or not ASCII text.

After the challenge threshold, the server returns status `401`, `X-AUTH-CODE: challenge_required` and
`Cache-Control: no-store`:

```json
{
  "status": 401,
  "code": "challenge_required",
  "challenge": "v1.<id>.<bits>.<exp>.<sig>",
  "algorithm": "SHA-256",
  "bits": 16,
  "expires_in": 120
}
```

The client sends `pow` in the same JSON or form body as the credentials:

```text
v1.<id>.<bits>.<exp>.<sig>.<counter>
```

The counter is 1–16 decimal digits. The SHA-256 digest of the ASCII solution must start with the requested number
of zero bits. The signature binds the challenge to the normalized username; a solution expires after 120 seconds and
can be redeemed only once. The server accepts a valid already-issued difficulty even if the failure count rises.

### E-mail unlock code

When a locked, untrusted request supplies a valid proof and the password is correct, the server still answers `429`
and does not create a session. If the user is active and has a usable e-mail address, a background task sends one
12-character `secrets.token_urlsafe(9)` code. The code is stored only as a keyed hash, expires after
`AUTH_LOGIN_UNLOCK_TTL`, and at most one message is reserved per user during that period. The client posts it as
`unlock_code`. The completed login consumes the code and sets a fresh device cookie: when a second factor is owed, the
code stays valid until that factor succeeds, so a failed or abandoned one does not lock the user out again.
The mail is prepared after the response, which takes the same time for a right and a wrong password.

## Usage Examples

### Plain body login and challenge retry

With device mode enabled, send proof and unlock values in the body, never in the query string:

```http
POST /api/v1/login HTTP/1.1
Content-Type: application/json
X-Auth-Method: BasicAuth

{"username":"alice","password":"<password>","pow":"v1.<id>.<bits>.<exp>.<sig>.<counter>"}
```

The same `pow` and `unlock_code` fields can accompany a form body. With `AUTH_BASIC_SECURITY=true`, keep them next to
the `credentials` envelope, not inside it. A challenge retry needs a new `/auth/basic/handshake` and a new encrypted
envelope because each handshake key is single-use.

The dependency-free `navigator_auth/assets/js/basic_login.js` module exports `solveChallenge` and `basicLogin`.
`solveChallenge(challenge)` uses WebCrypto SHA-256 and returns the solution string. `basicLogin` solves one
`challenge_required` response, performs one new handshake, retries once with `pow`, and then propagates any second
challenge or other error. Set `options.unlockCode` to send `unlock_code` in the body of the first request and of the
retry. It does not fall back to a plaintext password.

### OAuth2 login form

The OAuth2 password form uses the same counters and renders a server-supplied challenge with status `401`. Its
browser script computes `pow` before enabling submission. A locked form answers `429`, includes `Retry-After` and
shows the e-mail-code field only when the server says an unlock is available. Authorize parameters are retained, but
proof, unlock and other server-only fields are not accepted from a crafted GET URL.

### MFA and completed sessions

The challenge answer and a failed or locked response set no device cookie. For a password login that requires MFA,
`/auth/mfa/verify` sets `nav_login_device` only after the second factor succeeds. Plain BasicAuth completion and all
completed OAuth2 password-login tails set the cookie for the verified username. Passkey, token-exchange, TrocToken and
external-provider logins do not set it.

### E-mail codes sent by a login

When the second factor of a password login is an e-mail code, sending it is limited per user (`AUTH_OTP_RATE_USER`, default `10/hour`) and
per client IP (`AUTH_OTP_RATE_IP`, default `30/hour`). Over a limit, `POST /api/v1/login` answers `429` with
`{"error": "rate_limited", "message": "..."}`, sends no message and opens no challenge; the OAuth2 login form answers `429` too. There is no
`Retry-After` header. If Redis fails, the code is refused.

These counters use the same settings as `/auth/mfa/verify` and `/auth/mfa/challenge` but are separate from theirs. Logins that send no
e-mail are not counted. Users behind one address share the IP limit: raise `AUTH_OTP_RATE_IP` for a large office. Someone who knows a password
can still use up that user's login codes until the window ends, so change a leaked password.

## Gotchas

- **Redis fail-open:** Redis errors are logged by the security logger and the password login proceeds without a new
  challenge or lock. Redis must be shared by workers for counters, revocations and unlock reservations to be coherent.
- **Proxy addresses:** Legacy mode uses the resolved client IP. Configure `ALLOWED_IP_TRUSTED_PROXIES` correctly behind
  a reverse proxy. Device mode counts untrusted failures per username, so an incorrect proxy address does not merge
  device-mode counters, but it still affects legacy behavior and other rate limits.
- **Initial rollout:** Start with device mode off, set the same `AUTH_SECRET_KEY` on every worker, verify HTTPS and
  cookie delivery, set `AUTH_MAIL_FROM` and the SMTP settings and check that a message is delivered, then enable it
  consistently. During rollout, clients without a cookie are intentionally treated as
  untrusted and may reach the challenge or lock threshold; a successful password login establishes a cookie.
- **Shared browsers:** The last user who completes a password login owns the browser's one device cookie. A shared
  workstation therefore does not get one cookie per user; use separate browser profiles where that matters.
- **Cross-site and TLS:** `SameSite=Lax` is fixed for this version. Cross-site front ends that need the cookie are not
  supported without a future setting. `Secure` requires HTTPS, and browser `crypto.subtle` requires HTTPS or a secure
  local context; do not weaken either setting in production.
- **Revocation:** A genuine cookie that tries `AUTH_LOGIN_UNKNOWN_USERS` different non-existent usernames is revoked
  until its expiry. Responses remain identical and the cookie is not cleared, so revocation does not reveal whether a
  username exists. Logging in successfully issues a replacement cookie.
- **Mail suppression:** Unlock mail is sent only for an active user with a usable address, only after the correct
  password is presented under a lock, and no more than once per `AUTH_LOGIN_UNLOCK_TTL`. Delivery is background work;
  it never changes the login response. If the code expires or is consumed, request another unlock after the TTL.
- **No unlock link:** The current client enters the 12-character code. A one-click unlock URL is intentionally deferred.

## Related

- [Encrypted BasicAuth login](basic-encrypted-login.md)
