---
title: First-access invitations
summary: Configure welcome mail and single-use password links.
---

# First-access invitations

## Purpose

navigator-auth can welcome a newly created local user with a single-use link to set their own
password. The raw link token is sent only in mail; PostgreSQL stores its SHA-256 hash in the
`user_invitations` table. Issuing another invitation revokes the active one. SSO-created users
receive a welcome message without a password link.

The anonymous `GET /auth/welcome/{token}` page checks a link without consuming it, so mail
scanners do not burn it. Its `POST` sets the password after policy validation and consumes the
link. A link expires after its configured TTL. `POST /api/v2/user/password_reset/{userid}` keeps
the existing password-reset behavior when a `password` is supplied; without it, a superuser
invalidates the password and sends a set-password link. A superuser can re-send a first-access
link with `POST /api/v2/user/invitation/{userid}` only while that user has no password.

## Public API

- [`InvitationMailer`](ref:navigator_auth.invitations.mail) — issues and delivers welcome, reset,
  and resend messages.
- [`InvitationHandler`](ref:navigator_auth.invitations.handler) — serves and completes the
  anonymous set-password page.
- [`issue_invitation`](ref:navigator_auth.invitations.store),
  [`invitation_user`](ref:navigator_auth.invitations.store), and
  [`consume_invitation`](ref:navigator_auth.invitations.store) — transaction-scoped invitation
  store operations.

## Configuration & Parameters

Set `AUTH_MAIL_FROM` and `AUTH_WELCOME_URL_TEMPLATE` to build the mailer; the URL template must
contain `{token}` and point to the public welcome route. Set `AUTH_WELCOME_MAIL_ENABLED=true` to
subscribe welcome mail to `UserCreated`. `AUTH_INVITATION_TTL` is the invitation lifetime in
seconds and defaults to `259200` (72 hours).

SMTP uses `EMAIL_SMTP_HOST`, `EMAIL_SMTP_PORT`, `EMAIL_SMTP_USERNAME`, and
`EMAIL_SMTP_PASSWORD`. Port 465 uses implicit TLS; other ports use STARTTLS when offered. Deploy
custom `email/invitation.subject.txt`, `email/invitation.txt`, or `email/invitation.html` beneath
the application's `BASE_DIR/templates` to override the packaged templates. HTML templates are
autoescaped.

```ini
AUTH_MAIL_FROM=accounts@example.com
AUTH_WELCOME_URL_TEMPLATE=https://accounts.example.com/auth/welcome/{token}
AUTH_WELCOME_MAIL_ENABLED=true
AUTH_INVITATION_TTL=259200
EMAIL_SMTP_HOST=smtp.example.com
EMAIL_SMTP_PORT=587
```

## Usage Examples

Run the operator migration before enabling invitations:

```bash
navauth self upgrade --check
navauth self upgrade
```

The authenticated administrative API supports link mode and re-sending:

```http
POST /api/v2/user/password_reset/42
Content-Type: application/json

{}
```

Link mode returns `202 {"status":"link_sent", ...}` after it has invalidated the old password,
revoked sessions, and scheduled mail. Supplying `password` retains the established admin-chosen
password behavior. A superuser may also send a replacement first-access link:

```http
POST /api/v2/user/invitation/42
```

This returns `202 {"status":"invitation_sent", ...}`. It returns `409` when the user has a
password or no e-mail address, `404` for an unknown user, `503` when mail is unavailable, and
`401` for a caller without the required `superuser` group.

## Gotchas

- The database stores only a hash, so a lost link cannot be recovered; issue or re-send a new one.
- Expired, used, revoked, and unknown links receive the same `410` page. Successful completion
  redirects to the login page and does not sign the user in.
- Never send, log, or retain a clear-text password. Configure proxies to redact the welcome-path
  token and avoid recording request URLs in access logs.
- The welcome page sends `Referrer-Policy: no-referrer` and `Cache-Control: no-store`; preserve
  those headers through reverse proxies.

## Related

- [Auth lifecycle events](../events/auth-events.md) — local user creation can trigger welcome
  mail.
