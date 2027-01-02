# Unreleased

## Features

- **An API key can be sent as `Authorization: Bearer` (FEAT-153).** Creating or
  rotating a key now also returns a `jwt`. It is accepted on the same opted-in
  API-key resource routes as the header and query forms, uses a signing key
  derived from `AUTH_DEVICE_API_KEY`, and follows the key's expiry, revocation,
  and rotation grace. Run `navauth self upgrade` before deploying; identity
  migration `012` adds `auth.api_keys.jti`.

## Fixes

- **An API-key JWT is refused in `?apikey=` (FEAT-157).** It answers `401 apikey_invalid`; send it as a bearer, in
  `X-API-KEY` or as the Basic password. Opaque keys are still accepted in the URL.
- **`@allow_anonymous` no longer marks the request as authorized (FEAT-157).** The route stays open, but a downstream
  enforcer that accepted the `authz_backend` stamp, such as QuerySource, now sees a request without authorization.
- **Logout resolves bearer ownership from a decimal `user` claim (FEAT-157).** A valid bearer without `jti` uses
  `user_id` first and then `user` to protect the caller's refresh binding.
- **Session answers omit private keys (FEAT-157).** `AuthHandler.get_session` leaves underscore-prefixed markers out
  of the response while retaining them in stored session data.

# 1.2.1

## Fixes

- **`@allow_anonymous` now opens its route (FEAT-154).** The authentication middlewares refused the request
  before the decorator could run, so such a handler answered `401` without credentials. It is now served, **also
  with `secure_cookies=True`**: review the handlers that carry the decorator before upgrading. On a class, only
  the methods that class defines are opened. A logged-in cookie user is still identified there.
- **A request without credentials is now refused on protected routes when `secure_cookies` is False
  (FEAT-154).** Until now `AuthHandler(secure_cookies=False)` let such a request reach the handler. It now
  answers `401`, as it already did with `secure_cookies=True`. Excluded routes are unchanged.
- **Logout with only a refresh token now revokes it (FEAT-154).** `POST /api/v1/logout` with an expired,
  invalid or missing bearer, no session cookie and `refresh_token` in the body used to answer `202` and
  leave the token exchangeable. The token is now deleted: presenting it is the proof of ownership. A caller
  that is identified (bearer or cookie) can still delete only its own refresh token.
- **Password recovery is reachable without credentials (FEAT-154).** `/api/v1/password-recovery` and its
  sub-routes answered `401` to an anonymous caller when `secure_cookies` is True. They are now excluded from
  authentication, as `/api/v1/forgot-password` and `/api/v1/reset-password` already were.
- A JWKS response containing an empty key object (`{"keys": [{}]}`) is now
  rejected, so it can no longer replace the last usable cached signing keys.
- **Conditions of a registered `ResourcePolicy` are now enforced by the primary decision (FEAT-150).**
  Until now the primary decision ignored every condition except `is_manager`, so a policy such as
  `conditions={"mfa": True}` granted access without MFA. An ALLOW whose condition names an attribute the
  request does not carry no longer matches, a DENY still applies, and `PolicyAdapter.from_policy` rejects
  unsupported condition values. Rebuild the native extension when you upgrade: an older build refuses to
  load policies with context conditions.
- `PDP.add_policy` now rejects a `ResourcePolicy` with `context`, `scopes` or non-`dict` restrictions,
  which the evaluator silently ignored, and one with `groups=`, `subject=`, `objects=`, `resource=`
  or an unknown argument (an ALLOW written that way applied to everyone). A malformed `is_manager` no longer narrows a DENY, and
  condition numbers compare exactly (rebuild the native extension).

# 1.2.0

## Breaking changes

- Run `navauth self upgrade` **before deploying** this release, even if no
  route opts in. Migrations `010` and `011` add API-key rotation lineage and
  verified Azure tenant evidence, and the new code reads those columns: without
  `011`, Azure token-exchange logins fail with `400`.
- Legacy Azure identity links without verified tenant evidence must be linked
  again through a trusted Azure sign-in before they can authenticate an Entra
  resource token.
- Custom replacements for `api_keys_admin_access` must permit `apikey:rotate`
  for administrators who rotate another user's key.

## Password login fixes

- A BasicAuth login with an unknown user, a wrong password or an account with
  no local password now answers the same `403 Invalid Credentials`. Before, an
  unknown user got `401`, a wrong password named the user, and a `NULL`
  password got `412`. Clients that relied on those answers must be updated.
- Attempts against an account with no local password now count toward the
  login lock.
- The OAuth2 login form shows one message, `Auth: Invalid Credentials`, for the
  same three cases.
- `password_change` and `password_reset` answer `400` for a new password that
  is blank or is not a string.

## Features

- Opted-in routes can accept an API key carried as the password of an HTTPS
  Basic credential, with the Basic username ignored.
- Opted-in routes can validate delegated Microsoft Entra resource bearer
  tokens for one configured tenant and map them to an existing linked user.
- API keys can rotate to a successor with a bounded grace period; every
  successor receives a new device ID and its secret is returned once.
- JWKS and discovery documents use a TTL cache with a bounded refresh for an
  unknown key ID.
- Navigator OAuth2 server tokens can authenticate resource routes and remain
  subject to their declared scopes.

## Configuration

- `RESOURCE_ROUTE_AUDIENCES` (empty by default) lists this application's own
  resource URIs. A resource-bound OAuth2 user token is accepted on an opted-in
  route only for one of them.

## Changed behaviour

- A bearer request whose session user cannot be resolved now gets `401` (`503`
  when the user store is unavailable) instead of reaching the handler.
- A numeric `user_id` claim is no longer looked up as a username.

## Migrations

- `identity/010_api_keys_rotation.sql` records an API key's single predecessor
  for rotation.
- `identity/011_azure_identity_tenant.sql` records the verified Azure tenant
  needed to trust an identity for resource bearer authentication.

# 1.1.0

## Breaking changes

- Password hashes now default to Argon2id. First deploy 1.1.0 readers to every node with
  `AUTH_PWD_ALGORITHM=pbkdf2_sha256`, keep that compatibility stage short, then switch every
  node to `argon2id`. Rolling back below 1.1.0 after users upgrade locks those users out until
  they reset their password.
- Every audit and OpenTelemetry variable now has the `NAVAUTH_` prefix, so it cannot clash with other projects:
  `ENABLE_AUDIT_LOG`, `AUDIT_*` and `OTEL_*` become `NAVAUTH_ENABLE_AUDIT_LOG`, `NAVAUTH_AUDIT_*` and
  `NAVAUTH_OTEL_*`. The old names are ignored, with no fallback. The names in `navigator_auth.conf` do not change.
- The audit exporter ignores the host's `OTEL_*` settings, including the headers, certificates and compression that
  the OpenTelemetry SDK reads by itself.
- The default for `AUTH_LOGIN_MAX_ATTEMPTS` falls from 20 to 10 in both modes. Explicitly set it to 20 to retain the
  former threshold.

## Security

- **Security fix — SQL injection before authentication.** The username of a login and the `client_id` of the OAuth2
  endpoints were written into the SQL text by the `asyncdb` model filters, so a crafted value could change the
  query. Every model of this package now binds its filters as parameters, and refuses to update or delete by a key
  that is not safe to quote. The words `null` and `!null` are plain text in a lookup by value; the query string of
  list endpoints still accepts them as `IS NULL` and `IS NOT NULL`. A filter value that does not fit a numeric,
  boolean, date or UUID column is refused before it reaches the database. **Custom models** set through
  `AUTH_USER_VIEW` are covered at login; derive any other custom model from
  `navigator_auth.libs.safe_model.SafeModel`.

- With `AUTH_LOGIN_DEVICE_COOKIE` off, parallel logins can no longer pass the per user and IP lock: attempts still
  being checked count towards `AUTH_LOGIN_MAX_ATTEMPTS`. More than that many simultaneous logins of one user from one
  address get `429` with `Retry-After: 1`.

- Enable `AUTH_LOGIN_DEVICE_COOKIE` for per-device limits, proof-of-work challenges and e-mail unlock on BasicAuth and
  OAuth2 password logins. Attempts still being checked count towards the challenge and the lock, so a parallel burst
  cannot pass them, and an unlock code stays valid until the login, second factor included, is complete.

## Features

- `AUTH_MFA_MINIMUM_MODE` (`off` by default, `optional` or `enforced`) sets the least strict second-factor mode for
  every password login, including users without an organization and organizations without a policy. A tenant policy
  can only be stricter. An application that checks passwords refuses to start when the value is unknown or
  `AUTH_BASIC_2FA_ENABLED` is off.
- `python -m scripts.preflight_mfa --all` checks every active user with a password before the minimum is enforced.

## Fixes

- The server logs a warning at startup when `AUTH_LOGIN_DEVICE_COOKIE` is on, failed logins are counted and
  `AUTH_MAIL_FROM` is not set: in that case a locked user never receives the unlock code.
- The login attack protection page documents the mail settings the unlock code needs.
- Live end-to-end test of the BasicAuth login protection (`tests/e2e/test_login_protection_live.py`, run with
  `LOGIN_E2E=1`).
- The cache of active users no longer adds a key to a running aiohttp application (`DeprecationWarning`).

# 1.0.0

## Breaking changes

- **Breaking — TrocToken v2; every v1 credential is refused.** TrocToken is now a compact JWE with AES-256-GCM
  and a key ring (`TROCTOKEN_KEYRING`). There is no dual reader, grace period or downgrade. See
  `wiki/users/troctoken-v2.md` before upgrading.

- **TrocToken transports.** The token still travels in `?auth=`: `GET /api/v1/login?auth=<token>`, with an
  optional `redirect_uri`, and `?auth=<token>` on protected routes. `Authorization: TrocToken <token>` is
  accepted as well, one of the two per request. **Breaking:** `X-Token` answers `403`.
  `/api/v2/user/gen_token/{userid}` is `POST` only, for a superuser, and returns `token` and `expires_at`.

- **Breaking — settings.** `AUTH_TOKEN_SECRET` no longer falls back to `PARTNER_KEY`, which is retired. Device
  API keys need their own `AUTH_DEVICE_API_KEY` (32 ASCII bytes). Ticket issuance needs
  `TROCTOKEN_ISSUE_BUDGET`. `TROCTOKEN_MAX_AGE` is now `1`-`300` (default `300`); a larger value fails
  startup. `CYPHER_TYPE` and `TROCTOKEN_REQUIRE_JTI` are removed.

- **Breaking** — OAuth2 registrations move to `auth.oauth_clients`.
  Install 1.0.0, run `navauth self upgrade`, then restart. Migration 002 removes
  twelve OAuth2 fields from tenants and deletes DCR-created tenant rows. It purges
  refresh tokens, access tokens, device codes, grants and access-gate records.
  Recreate credentials with `navauth oauth2 client create`. No credentials migrate.

- **Breaking — BasicAuth no longer accepts a password in the query string.** `GET /api/v1/login?username=&password=`
  answers `400`, with no flag and no deprecation window. Use `POST`.
  **New — encrypted credentials.** With `AUTH_BASIC_SECURITY=true` (default `false`) the client asks
  `POST /auth/basic/handshake` for a single-use key and sends username and password encrypted in the `credentials`
  field, by GET or POST; a plaintext password is then refused for every client. The handshake is limited per client IP
  by `AUTH_BASIC_HANDSHAKE_RATE` (`30/minute`). See `wiki/users/basic-encrypted-login.md`.

- **Breaking — OAuth2 client tokens lose identity and administrative routes (FEAT-137).** Those routes answer `403`
  to tokens issued to OAuth2 clients, including the linked-identity credential endpoint: `identity:credential` no
  longer grants it. Grants store only a client reference (envelope v2), so older refresh grants are refused and users
  must authorize again. A proven authorization-code replay revokes that issuance's tokens. See
  `wiki/oauth2/compliance-hardening.md`, including the passkey, vault, MFA management and ABAC policy routes.

- **Breaking — redirect backends no longer take a password at `/api/v1/login`.** Azure, Google, ADFS, Okta, GitHub,
  SAML and every other OAuth2 or OIDC backend log in by redirect only. A request that carries a password (or the
  encrypted `credentials` field) skips them when it has no `X-Auth-Method`, so it reaches BasicAuth whatever the
  backend order, and answers `400` when `X-Auth-Method` names one of them. The Azure username and password grant
  (ROPC) is removed. A refused password no longer falls through to `NoAuth`: the answer is `403`, not an
  anonymous session.

- **Breaking — API keys no longer log in (FEAT-138).** A key authorizes one request on a route that opted in with
  `@allow_apikeys()` or `AllowAPIKeysMixin`; every other route answers `403`. Login with a key is refused, no session
  or bearer token is issued, the device JWT stored with a key is rejected, and keys expire (90–730 days, default 180;
  existing keys get 180 days from the upgrade). A key must also equal the `api_key` stored in its row,
  when the row has one. No grace period. Run `navauth self upgrade` before serving: without it
  every API-key request answers `503`. New endpoint `/api/v1/api_keys`. See `wiki/users/api-keys.md`.

## Security

- **Security — failed password logins are counted and locked.** After `AUTH_LOGIN_MAX_ATTEMPTS` (20) failed
  logins for one user within `AUTH_LOGIN_ATTEMPTS_WINDOW` (900 s), one warning is logged on
  `navigator_auth.security`; when they come from the same client IP, that client gets `429` with `Retry-After`
  for `AUTH_LOGIN_LOCKOUT_TTL` (300 s). Covers `/api/v1/login` (BasicAuth) and the OAuth2 login form, which
  share the counters (Redis, `REDIS_AUTH_URL`). `AUTH_LOGIN_LOCKOUT=false` keeps only the warning;
  `AUTH_LOGIN_MAX_ATTEMPTS=0` turns it off. Behind a proxy, set `ALLOWED_IP_TRUSTED_PROXIES`. See
  `docs/login_lockout.md`.

- **Security fix — an identity link can only be finished by the browser that started it.** A user could start
  `/api/v1/user/identities/link/{provider}`, have someone else complete the provider's page, and receive that
  person's provider tokens in their own vault. The link now sets the same `nav_login_*` cookie as a login and the
  callback answers `403` without it. The callback also answers `503`, not `500`, when Redis cannot be read.
  **Breaking:** the browser itself must navigate to `/link/{provider}`, on the host of the callback; a client that
  requests it server-side and forwards the `Location` no longer works. Links in progress during the upgrade must
  be started again. **Custom backends** that override `authorize_identity` must end it with
  `_start_identity_link`.

- **Security fix — an OAuth2 client can no longer link identities on the user's behalf.**
  `/api/v1/user/identities/link/{provider}` and `/api/v1/user/identities/manage` answer `403` to access
  tokens issued to OAuth2 clients. Session cookies, login tokens and API keys work as before.

- **Security fix — the identities page escapes the data received from the provider.** Name, e-mail and login of a
  linked account were written as raw HTML.

- **Security fix — Azure, Google, GitHub, Okta and Odoo logins can only be finished by the browser that started
  them.** They now use the same `nav_login_*` cookie as ADFS, so an attacker can no longer have a victim finish a
  login the attacker started (login CSRF). The Azure `state` is now single-use; it could be replayed until it
  expired. The callback answers `503` when Redis cannot be read. The start of the login and the callback must
  share a host. **Custom backends** built on `OauthAuth` must store their flow with `_start_login` and read it
  with `_claim_login`.

## New features

- **New — ``ClientManager`` serves ``/api/v1/clients``.** Opt-in registration via
  ``ClientManager.configure(app)``, public collection read (anonymous ``GET``
  with public-columns projection), superuser writes protected by the
  ``clients_admin_access`` policy, and method-limited exclusions via
  ``auth.add_exclude_list(path, methods=("GET",))``. See
  ``docs/auth_crud_authorization.rst``.

- **Feature — superusers can manage linked identities on `/api/v1/user/identities`.** With the
  `user_identities_admin_access` policy a superuser can list (`?user_id=<id>`), read and delete another
  user's identities; tokens are never included, and renewing or reading a credential stays owner-only.
  The policy pack now also covers `uri:/api/v1/user/identities*`: deployments that loaded a copy of it must
  add that resource. A `?user_id=` naming another user, ignored until now, answers `403` to everyone else.

- **Feature — `navauth self upgrade --repair-vault`.** Every `navauth self upgrade` (and `--check`) now lists
  vault secrets stored in a format the session vault cannot open (`UnsupportedFormatError` at login), without
  changing them. `--repair-vault` quarantines them: the blob is kept, the row is soft-deleted and audited. Run
  `navigator-vault migrate` first if the v1 master key is still available. See `docs/migrations/README.md`.

- **Feature — `@first_party_only()` decorator.** Refuses access tokens issued to OAuth2 clients, optionally
  letting through those that carry a given scope.

## Fixes

- **Fix — a bearer logout from a browser really drops its session cookie.** `GET|POST /api/v1/logout` with a
  bearer token expires the caller's session cookie, but the session middleware wrote the cookie again whenever
  the session had pending changes, so the browser stayed logged in until a second logout. Pending changes are
  now saved to the store before the cookie is expired. The shared session is still kept for other devices.

- **Fix — login no longer answers 500 (or nothing) on infrastructure errors.** A session store failure answers
  `503`; `/api/v1/login?auth=` without the `TrocToken` backend answers `403`; an error text with line breaks no
  longer drops the connection (`X-AUTH` / `X-ERROR` are sanitized). `IdentityProvider.get_user` raises
  `IdentityStoreUnavailable` on a storage failure instead of `UserNotFound`, so a database outage answers
  `503` instead of `401 Invalid Credentials` with the driver error in the body. `auth_error` now maps `429`
  and `503` (they were sent as `400`).

- **Fix — the HTML pages ship with the package.** `/api/v1/user/identities/manage` and the OAuth2 login, consent,
  second-factor and device pages failed on an installed navigator-auth unless the project copied the templates, and
  `AuthHandler` did not start without a `templates` directory. They now live in
  `navigator_auth/assets/templates`; a file of the same name in the project's `templates` directory still wins.

- **Fix — a missing template answers `404`, not `500`.** Template errors are logged and no longer sent to the client;
  the `X-TEMPLATE-ERROR` header is gone.

## Migrations

- **Migration — `auth.vw_users` is now versioned.** Identity migration `008` creates `auth.user_attributes` and
  the view when they are absent, and grants the runtime role `SELECT` on the view. An existing view is never
  replaced; one without `organizations` (which breaks every login that reads it) keeps the migration pending
  with a clear error. Run `navauth self upgrade`.

# 0.30.7 and earlier

- **Security fix — an ADFS login can only be finished by the browser that started it.** The callback completed
  the login even when the `state` was unknown, already used or unreadable, and nothing tied it to a browser, so
  an attacker could sign a victim into the attacker's own account (login CSRF). Starting a login now sets a
  short-lived `nav_login_*` cookie (`HttpOnly`, `SameSite=Lax`, `Secure` when `PREFERRED_AUTH_SCHEME` is
  `https`) and the callback answers `403` without it, or `503` when Redis cannot be read. The start of the
  login and the callback must share a host. The authorization code and the access token are no longer written
  to the debug log. Version 0.30.7.

- **Security fix — the session token is no longer logged after an external login.** `home_redirect`, shared by
  every external backend, wrote it at `NOTICE` level. Version 0.30.7.

- **Security fix — a TrocToken no longer sets the user's privileges.** The whole payload was merged over
  the user's session data, so whoever held `PARTNER_KEY` could send `"superuser": true` or `groups` for any
  user. Only the claims in `TROCTOKEN_ALLOWED_CLAIMS` (default `firstName,lastName,timestamp`) now reach the
  session, and they never replace a value of the user record. **Breaking:** an application that reads another
  claim (e.g. `programs`) from the session must add it to the setting. Version 0.30.4.

- **Security fix — a TrocToken can be single-use at login.** A partner token whose payload carries a
  `jti` claim (a random string of at most 256 characters) opens one session; a second login with it is
  rejected. The use is recorded in Redis (`REDIS_AUTH_URL`) and the login answers `503` when it cannot be.
  `TROCTOKEN_REQUIRE_JTI` (default `false`) also rejects tokens without `jti`; turn it on once every issuer
  sends the claim. The middlewares accept the same token on every request, so they do not spend it.
  Version 0.30.3.

- **Fix — `GET /api/v2/user/gen_token/{userid}` issues tokens that work again.** Its payload had no `iat`,
  so the `TrocToken` backend rejected it as expired. It now carries `iat` and `jti`: the login link it
  returns works once. Version 0.30.3.

- **Security fix — `GET /api/v1/user/identities/{provider}/credential` checks the bearer token.** Any OAuth2
  client holding a user's access token, whatever its scope, could read that user's linked provider credential.
  Before FEAT-137, an OAuth2 client's token needed the `identity:credential` scope (`403` otherwise), and a token whose
  user is not the session user gets `401`. **Breaking:** the response no longer includes `refresh_token`; the
  endpoint renews the credential itself. FEAT-137 removes this scope from the default registry.
  Login tokens, session cookies and API keys need no scope. Version 0.30.2.
  
- **Security fix — a TrocToken now expires.** The partner token (`?auth=`) was accepted for as long
  as `PARTNER_KEY` stayed the same. Its payload must now carry an `iat` claim (UNIX epoch, seconds)
  no older than `TROCTOKEN_MAX_AGE` (default 2592000, 30 days). **Breaking:** a token issued without
  `iat` is rejected as expired, so issuers must add the claim. An `iat` more than 60 seconds in the
  future is rejected as invalid. Applies to the `TrocToken` backend and to `troctoken_middleware` /
  `TrocTokenStrategy` (new `max_age` argument). Version 0.30.2.

- **Python compatibility:** navigator-auth 0.30.0 requires Python 3.11 or newer. The auth lifecycle bus and welcome/invitation mail introduce navigator-eventbus and aiosmtplib.

- **Feature — auth lifecycle events (FEAT-125).** User creation, login and profile or role changes
  are published on an in-process bus, configured with `AUTH_EVENT_SUBSCRIBERS`. Version 0.30.0.

- **Feature — first-access invitations.** New `GET`/`POST /auth/welcome/{token}` pages,
  `POST /api/v2/user/invitation/{userid}` to re-send, and welcome mail
  (`AUTH_MAIL_FROM`, `AUTH_WELCOME_URL_TEMPLATE`, `AUTH_INVITATION_TTL`, `AUTH_WELCOME_MAIL_ENABLED`).
  Operators must apply the `invitations` migration with `navauth self upgrade`.

- **Change — password reset without a `password` key sends a link.** The current password is
  invalidated, sessions are revoked and a reset link is mailed. Both password endpoints now
  require the session's `superuser` value to be exactly `true`.
- **Fix — an upstream (Azure/ADFS/...) login now sends the session cookie when it returns to an OAuth2 page.**
  `remember()` stores the session and clears its changed flag, so the session middleware never wrote the
  cookie. The device review (`/oauth2/device`) and `/oauth2/authorize` then found no session and sent an
  already authenticated user to `/oauth2/login`. Both redirects now carry the cookie.

- **Security fix — `GET /oauth2/login` no longer reflects `action_url` from the query (XSS / credential
  phishing).** The login page copied every query parameter into the template, so a crafted link could set
  the `<form action>` and the provider links to another origin or inject markup. `action_url` is now always
  the server-side `nav_oauth2_login` route, `templates/oauth/login.html` renders under
  `{% autoescape true %}` (the redundant `|e` filters are gone) and the provider link's query values are
  `|urlencode`d. Version 0.29.7.

- **Fix — `GET /api/v1/user/session` no longer removes the user from the session.**
  To hide the encoded user from its answer, the handler deleted `"user"` from
  `session.session_data()`, which is the live session dict, not a copy. The session
  middleware then saved the session without its user. The next request that reads
  `session["user"]` treated the caller as signed out: the OAuth2 device verification
  page (`/oauth2/device`) redirected a bearer caller to `/oauth2/login`. Password
  logins usually hid it, because a later bearer request rebuilt the user; a Microsoft
  (Azure) sign-in followed by one call to this endpoint and then `/oauth2/device` did
  not. The handler now answers from a copy.

- **Fix — a policy source that fails at startup now shows in `PDP.reload_status`.**
  With the DB down when the application started, the failure was only logged and
  `reload_status` stayed empty until the first reload. `last_attempt_at` and
  `last_error` are now set, and cleared by the next successful reload. The
  `AbstractStorage.load_policies()` contract now says that implementations must
  raise when the source cannot be read: a storage that returns cached rows
  instead makes `POST /api/v1/abac/reload` answer 200 with the DB down.

- **Security fix — policy CRUD now requires named admin grants (FEAT-122).**
  `auth_crud_admin_access.yaml` adds `abac_policies_admin_access` for reads and
  reloads by `superuser` and `security_admin`,
  `abac_policies_write_access` for writes by `security_admin` only, and the
  separate coarse `abac_policies_uri_access` grant. All three are limited to
  the registered `/api/v1/abac/policies/**` subtree. Deployments that do not
  load the pack lose policy CRUD and get a startup warning. The package does
  not provision `security_admin`; seed its first member out of band or nobody
  can write policies through the API. Group membership, not the superuser
  flag, controls these grants.

- **Fix — `POST /api/v1/abac/reload` is bound and authorized (FEAT-122).** It
  now returns 200 with `{"status":"ok","reloaded":<count>}` instead of
  failing with an unbound-handler 500 (the old dead code said 202).
  Unauthenticated callers receive 401, signed-in callers without
  `policy:reload` receive 403, and other methods receive 405. A reload failure
  returns 503 with `status: "stale"`, the error and `last_success_at`.

- **Fix — hot reload is serialized and preserves the last published policies
  on every read or index failure (FEAT-122).** `PDP.reload_policies()` now
  raises `PolicyReloadError`; direct callers, including applications exposing
  the otherwise unregistered `PEP.reload`, must handle it. Cancellation
  propagates without publishing or changing `PDP.reload_status`. Empty or
  malformed YAML documents now block reload; use `policies: []` for an
  intentional empty pack, and repair a broken pack before DB changes can be
  published. With `ABAC_TENANT_SQL_FILTERING`, cold tenant evaluators use the
  published snapshot instead of querying storage, so DB and YAML edits become
  visible only after a successful reload in each worker. Use
  `ABAC_RELOAD_INTERVAL` for cross-worker refresh.

- **Security fix — pre-loaded ALLOW policies with unenforceable restrictions were widened (FEAT-123).**
  `PolicyLoader.load_from_dict` (used by `PolicyLoader.load_from_file/load_from_directory` and
  `PolicyEvaluator.load_from_file/load_from_directory`) built its policies without the `PolicyAdapter`, so the
  FEAT-121 check never ran on them: an ALLOW restricted by `conditions.context`, other `conditions` keys, `scopes` or
  an unsupported environment key loaded without that restriction and granted more than it said. The loader now
  runs the same check: such an ALLOW is skipped with an ERROR log naming the policy and the restriction, while a DENY
  is still loaded without the restriction (also with an ERROR log). An ALLOW takes the normalised environment
  (`day_of_week` becomes `dow`); a DENY keeps its environment as written. A boolean `is_manager` keeps working.
  Behaviour change: such an ALLOW no longer grants anything.

- **Security fix — stored ALLOW policies with an invalid resource pattern were
  widened (FEAT-120).** `PolicyAdapter` dropped a resource that did not compile
  and loaded the rest of the policy: an ALLOW on `urn:uri:/admin[` ended with no
  resources, which the engine reads as unrestricted, and an invalid `!`
  resource lost its exclusion. Such an ALLOW from DB or YAML storage is now
  skipped whole, on startup, reload and in tenant evaluators, with a warning
  naming the policy and the pattern. DENY policies keep their valid resources as
  before. **Behaviour change:** a malformed stored ALLOW no longer grants
  anything; check the log for `Skipped policy` and fix the pattern.

- **Security — stored policies no longer widen when a restriction cannot be
  enforced (FEAT-121).** ALLOW policies from the DB or YAML with `context`, `conditions`, `scopes` or
  unsupported environment keys were loaded without them; they are now skipped with an ERROR log. DENY policies stay
  active without the restriction. **Some users may lose access after upgrading**: see `documentation/pdp.md` for the
  query that lists affected policies.
- **Fix — `password_reset` answered 500 for an unknown user, and 406
  "Session Missing" for a non-superuser.** The 404 that
  `POST /api/v2/user/password_reset/{userid}` raises for a user that does not
  exist was caught by the generic `except Exception` and re-reported as 500
  "Error getting User: User not found"; the handler now re-raises
  `web.HTTPException` like `password_change` does. A signed-in caller who is
  not a superuser got 406 "Access Denied, Session Missing" although the session
  is present; the refusal is now 403 "Forbidden: only a superuser can reset a
  password.". **Behaviour change:** clients that matched on 406 for this
  refusal now get 403.

- **Fix — ABAC admin routes answered 500 when their policy was not loaded
  (0.26.0 – 0.29.2).** The policy lookup used by `check_access` and
  `policy_allows` iterated `PDP.policies` without calling it
  (`TypeError: 'method' object is not iterable`) whenever the named policy was
  not in the evaluator index, and did so before the fail-closed `except`. It
  now calls the method and treats any lookup error as a denial, so
  `/api/v1/groups` and the other admin routes answer 403 instead of 500. The
  test stubs modelled `policies` as a property, which hid the bug; they now
  match the real PDP.

- **Fix — by-name ABAC checks skipped DENY policies.** `check_access(name)` /
  `policy_allows(name)` evaluated a single policy: the last one loaded with
  that name (`PolicyIndex` kept one per name). A YAML `allow` therefore
  replaced a same-name DB `deny`, and the `<name>_negated` DENY that
  `PolicyAdapter` builds from `!` resources was never consulted, so those
  exclusions were not enforced by these checks. Now every policy with the
  name is evaluated and an applicable DENY wins; `<name>_negated` vetoes
  excluded resources (the `resource=` of the check, else the request path)
  and never grants (`PolicyIndex.get_all_by_name`, `ResourcePolicy.decide` /
  `applies_to`). Single-policy decisions are unchanged, `ResourcePolicy`
  subclass overrides included. The PDP also warns when a name is loaded more
  than once, and a failure building the evaluation context or reading a
  policy response now denies instead of answering 500.
  **Behaviour change:** `@check_access(name)` / `policy_allows(name)` without
  `resource=` now deny on paths that the policy excludes with `!`.

- **Startup warning for missing admin policies.** Handlers declare the ABAC
  policies they evaluate (`navigator_auth.abac.required_policies`), and
  `PDP.on_startup` logs a WARNING for each one that is not loaded, naming the
  routes that need it and the pack in `abac/default_policies/` that defines it.

- **Docs: loading the admin policy packs.** `documentation/pdp.md` said to
  copy the packs into `POLICY_STORAGE_DIR`, but nothing reads that setting
  unless the application passes `yaml_storage=YAMLStorage(POLICY_STORAGE_DIR)`
  to the PDP. The new section "Loading the admin policy packs" lists the three
  packs, the routes that need them, and the pitfalls (pre-loaded evaluator,
  same-name policies across sources).

- **Behaviour change — database migrations are now an explicit command
  (FEAT-110).** New `navauth self upgrade` console script applies the
  idempotent SQL catalog (vault, identity, passkey, oauth2) under a ledger
  (`<AUTH_DB_SCHEMA>.schema_migrations`), grants the runtime role (`DBUSER` or
  `--runtime-role`) its table/sequence privileges, and supports `--check` for
  CI. Application startup **no longer applies DDL**: it logs a warning while
  migrations are pending, and `PasskeyAuth` refuses to start without its
  tables. The admin connection is configured with `AUTH_ADMIN_DSN` or
  `AUTH_ADMIN_USER` / `AUTH_ADMIN_PWD`. The hand-applied OAuth2 `ddl.sql` was
  replaced by a managed migration without seed data (rows with NULL
  `client` / `client_name` must be repaired). Run `navauth self upgrade`
  after upgrading; see `docs/migrations/README.md`.

- **Vault targets on the asyncdb `authdb` pool (FEAT-115).** `MfaSecretTarget`
  and `IdentityTarget` now run on native asyncpg connections even when they are
  given the application's asyncdb pool, so in-process master-key rotation no
  longer crashes (`'coroutine' object has no attribute 'start'`) and no longer
  counts a failed or row-less write as rotated. The new
  `navigator_auth.vault.asyncpg_pool()` does the same for navigator-session's
  `UserVaultTarget`. See `docs/vault.rst`.

- **FEAT-106 review fixes (0.30.0).** Fixes every high-severity finding from the
  PR #633 review. The OAuth2 login form now enforces the second factor
  (`POST /oauth2/login/mfa`; `503` when 2FA is on and the MFA services are
  unavailable). MFA seeds move to their own `user_mfa_secrets` table
  (migration `002_mfa_secrets.sql`) with an `mfa` vault target registered under
  `navigator_session.vault_targets`; reinstall the package (`uv pip install -e .`)
  so `navigator-vault` discovers it. Security transitions use one connection and a
  bounded per-user lock (`AUTH_MFA_LOCK_TIMEOUT`), MFA services heal without a
  restart (`AUTH_MFA_RETRY_INTERVAL`), and credential changes are atomic and
  fail-closed (`503 mfa_unavailable`, `409 credentials_changed`). Regenerating
  backup codes needs proof of a strong factor (`403 strong_factor_proof_required`).
  OAuth2 access tokens carry `mfa`/`amr` through refresh, introspection and
  userinfo, and ABAC reads assurance from the presented bearer token.
  `oauth_user_generation` invalidates older OAuth credentials after a password
  reset or recovery, admin `password_reset` now ends the target's sessions and
  tokens, revocation failures are strict (503, password unchanged), and recovery
  confirmations are consumed transactionally in `recovery_confirm_consumptions`.
  See `docs/two_factor_auth.rst`.

- **Two-factor authentication for BasicAuth (FEAT-106, opt-in).** TOTP
  (Google-Authenticator-compatible) and e-mail one-time codes are a second
  factor for username/password logins, enforced per tenant through the new
  `auth.tenant_mfa_policy` table. It is off by default
  (`AUTH_BASIC_2FA_ENABLED`), so the login path is unchanged until enabled.
  An MFA-required login returns the new `401` `mfa_required` challenge envelope;
  `/auth/mfa/*` adds challenge, verification, TOTP enrollment, backup-code, and
  administrative disenrollment routes. This adds six MFA tables, the
  `AUTH_OTP_*`, `AUTH_TOTP_ISSUER`, and `AUTH_MFA_*` settings, the
  `mfa_admin_access.yaml` pack and `mfa:disenroll` action, and
  `scripts/preflight_mfa.py`. The `mfa:` vault namespace is reserved and the
  generic vault API rejects it. See `docs/two_factor_auth.rst`.
- **Behavior change — `PDP.add_policy()` and `PDP(policies=[...])` are enforced
  (FEAT-109).** They used to append to a list `PDP.authorize` never read, so
  programmatic policies were silently ignored (the PBAC example answered 428 for
  `/dashboard/`). Registered policies are now adapted with the new
  `PolicyAdapter.from_policy`, loaded into the `PolicyEvaluator`, and kept across
  `reload_policies()` and per-tenant evaluators; `add_policy` returns the loaded
  `ResourcePolicy` list. It now **raises `ValueError`** instead of accepting a
  policy it cannot enforce: duplicate registered names, invalid resource
  patterns (including `!`-negated ones), and classic `context` / `conditions` /
  `scopes` restrictions (use `subject=[...]` for a username restriction). Classic
  `environment` accepts `day_of_week` as an alias of `dow`; unsupported keys are
  rejected. `Policy(resource="...")` with a single string no longer raises
  `TypeError`.
- **PDP policy registry hardening (FEAT-112).** `PolicyEvaluator.load_policies`
  is now all-or-nothing: a failure (e.g. a policy that cannot be serialized)
  leaves the evaluator unchanged, and `PDP.add_policy` raises `ValueError`
  instead of leaving a half-loaded policy that made `on_startup` skip the
  storage load. `add_policy` also rejects a name already loaded from
  storage/YAML, and a storage/YAML policy named like a registered one logs a
  WARNING on startup and reload (both stay enforced). `PDP(policies=...)`
  accepts any iterable and raises `TypeError` for strings, mappings and
  non-iterables instead of silently ignoring a tuple.
- **`PDP.on_shutdown` no longer crashes with periodic reload on (FEAT-113).**
  It called the nonexistent `asyncio.suppress`, so with
  `ABAC_RELOAD_INTERVAL > 0` shutdown raised `AttributeError` and the policy
  storages were never closed. It now uses `contextlib.suppress`.
- **`PolicyAdapter.from_policy` validates `ObjectPolicy(objects=...)` (FEAT-111).**
  Objects are converted with the policy's `type=` (default `object`) and
  validated like `resource=`. A policy is rejected (`add_policy` raises
  `ValueError`) instead of losing objects silently: `resource=` combined with
  `objects=`, `!`-negated objects, dict-shaped or non-string objects, and
  `objects=` on `Policy` / `FilePolicy`. A `ResourcePolicy` passed to
  `add_policy` now has its `environment` checked too: keys other than `hour`,
  `dow`, `is_business_hours`, `is_weekend`, `day_segment` and `is_manager`, or
  unsupported value shapes, raise `ValueError` instead of being silently
  ignored by the engine (use `dow`, not `day_of_week`, on native policies).
- **`abac_middleware` no longer mishandles unrouted requests (FEAT-109).** The
  404 skip swallowed `HTTPNotFound`, ran the 404 handler twice and logged
  `Access to <path> is not Authenticated.` at WARNING for browser probes
  (`/favicon.ico`, `/.well-known/...`). Unrouted requests now pass through once
  and silently; the unauthenticated pass-through logs at DEBUG.
  `EXCLUDE_DEFAULTS` is unchanged.
- **Startup warning for short HMAC keys (FEAT-109).** `AuthHandler.setup` logs
  one WARNING on `navigator_auth.security` per configured HMAC key shorter than
  32 bytes (`AUTH_SECRET_KEY`, `AUTH_TOKEN_SECRET` / `PARTNER_KEY`, an explicit
  `AUTH_RECOVERY_SECRET`), naming the setting and its length, never the value.
  See "Signing keys" in `docs/settings.rst`.
- **`AUTH_PROBE_IGNORE_IPS`: exclude hosts from the repeated-probe warning.**
  Comma-separated IPs or CIDR ranges whose rejected requests are never
  counted by `protected_paths_middleware`, so a load balancer's health checks
  (e.g. AWS ELB/ALB pinging the server) no longer show up as a scan. Matched
  against the resolved client IP. See `documentation/protected-paths.md`.

- **BREAKING — write envelope on the auth CRUD handlers (FEAT-107, no
  deprecation window).** `/api/v1/users*`, `/api/v1/groups*`,
  `/api/v1/user_groups*`, `/api/v1/usergroups*`, `/api/v1/group_permissions*` and
  `/api/v1/permissions*` were authorized by authentication alone; any session
  could set `is_superuser` / `user_role` / `is_staff`, join any group (including
  `superuser`) or grant any permission. Privileged columns are no longer
  writable through PATCH/PUT/POST; use `POST /api/v1/users/{id}/role` with
  `users:grant_role`, held by `security_admin`. Passwords are no longer settable
  through the user CRUD, including on create; use `password_change` or
  `password_reset`. `username` is no longer updatable; users are created with
  PUT; owners edit with PATCH; reads are gated; and `?_filter=` answers 400 on
  the ModelView routes. Membership or definition of protected groups requires
  `users:grant_role` (`AUTH_PROTECTED_GROUPS`). A user can no longer delete
  their own account through `DELETE /api/v1/users/{id}`. Deploy the new
  `abac/default_policies/auth_crud_admin_access.yaml` pack. Find affected
  callers through the guard's audited 403s. See `docs/auth_crud_authorization.rst`.

- **Owner-or-superuser access control on the auth model CRUD surfaces
  (FEAT-105, client-visible behaviour change).** `/api/v1/user_identity*`,
  `/api/v1/user_accounts*` and `/api/v1/partner/tokens*` were reachable by any
  authenticated session and serialized credential columns. They are now
  ownership-bound (owner, else a policy-governed superuser), answer through an
  explicit column allowlist, and fail closed. `user_identity`/`user_accounts`:
  foreign rows are `404`, `?user_id=<other>` is `403`, vault-managed columns
  are read-only (`400`), superusers get a redacted, audited view limited to
  revoke/delete. `partner/tokens` is superuser-only and returns the token once.
  `?_filter=` is parameterized and allowlisted; `UserAccountHandler`'s
  `social_networks` lookup no longer interpolates the provider (SQL injection).
  New public `navigator_auth.decorators.policy_allows()` and policy pack
  `abac/default_policies/auth_model_admin_access.yaml`. See
  `documentation/identity-vault.md` and `documentation/pdp.md`.

- **A login no longer publishes an already-aged provider token (FEAT-103,
  `issue:3fd80396c685`).** Navigator's `logout` ends only the Navigator
  session, so the next external login is silent at the IdP and Entra answers
  it with the access token it already issued — same `iat`/`exp`, with
  `expires_in` reporting only the remainder. Backends now pass the captured
  grant through the new `ExternalAuth.ensure_fresh_login_grant`, which applies
  the same `IDENTITY_REFRESH_LEEWAY` rule as `get_live_provider_token` and
  refreshes before the grant reaches the Graph call, the session and the
  vault. It never fails a login: when the refresh is impossible the provider's
  credential is published as received, with a warning. The session gains
  `external_issued_at` (the access token's `iat`, when it is a JWT) beside
  `external_expires_at`, and `TokenResponse` gains `issued_at` /
  `age_seconds()`. New opt-in setting `AZURE_LOGIN_PROMPT` (empty by default)
  sends the OIDC `prompt` on the login authorization request; `login` makes
  Entra re-authenticate and issue a new token instead of serving its cache.

- **`expires_in` is now seconds-remaining; new `expires_at` (FEAT-103,
  client-visible behaviour change).** Login, refresh, ephemeral-token and
  external-callback responses published the absolute expiry epoch (a float)
  under the key `expires_in`, which RFC 6749 §4.2.2 defines as a duration.
  `expires_in` is now an integer number of seconds remaining (never below 0)
  and the absolute instant is published alongside as the new integer
  `expires_at`. This extends the existing B1 decision
  (`backends/oauth2/backend.py`: "expires_in is seconds") to the legacy login
  publishers (`external`, `auth` refresh/ephemeral, `basic`, `troc`, `noauth`).
  `IdentityProvider.create_token` is unchanged.
- **`request.user.expires_in` changes the same way (FEAT-103,
  client-visible).** The dynamic user attribute (set by `basic`, `troc`,
  `noauth`, `token`) is now integer seconds remaining and gains
  `request.user.expires_at` (absolute epoch). The attribute is undeclared on
  `Identity`/`AuthUser`, so there is no schema version to bump: any consumer
  that read it as a timestamp must switch to `expires_at`.

- **CSRF: `str` `SECRET_KEY` crash and API-key / partner-token scoping
  (0.28.5).**
  - With `AUTH_SECRET_KEY` set (a `str`; `SECRET_KEY` is `bytes` only for
    the generated fallback) every authenticated request without an
    `Authorization` header — `?apikey=` / `X-API-KEY`, partner tokens,
    cookie sessions — answered 500 once `csrf_middleware` issued the CSRF
    cookie (`hmac.new` requires bytes). `generate_csrf_token` /
    `verify_csrf_token` now accept `bytes | str`; tokens are identical for
    the equivalent bytes key and `conf.SECRET_KEY` is unchanged.
  - The CSRF check is now scoped by the credential that actually
    authenticated the request instead of by the absence of an
    `Authorization` header. Every auth middleware records it under
    `request[AUTH_MECHANISM_KEY]` (`"auth_mechanism"`: `cookie`, `bearer`,
    `apikey`, `partner`, `token`, `django`) and only `cookie` is checked.
    Unsafe requests (`POST`/`PUT`/`PATCH`/`DELETE`) authenticated by API
    key or partner token were answered 403 since 0.28.2 and no longer are,
    and such responses no longer carry a `csrf_token` cookie. A cookie
    session cannot opt out by appending a junk `?apikey=`: the mechanism is
    recorded only when the credential validates. Third-party backends that
    record no mechanism keep the previous header heuristic.
- **Passkey (WebAuthn) authentication backend (FEAT-101).** New
  `navigator_auth.backends.PasskeyAuth` (optional extra
  `navigator-auth[passkey]`, Redis >= 6.2): per-tenant relying parties
  (`PASSKEY_RELYING_PARTIES`), passwordless sign-in through
  `POST /api/v1/login` with `X-Auth-Method: PasskeyAuth`, enrollment and
  credential-management endpoints under `/api/v1/auth/passkey/`, passkey
  sign-in on the OAuth2 login page, and `auth_method` / `mfa` keys in the ABAC
  evaluation context. See `docs/passkey.rst`.
- **Disabled accounts are now rejected at login (FEAT-101, behaviour change).**
  `BasicAuth.open_session` (so Basic, TokenExchange and Passkey) and the
  OAuth2 login page password POST now return 403 when the user record has
  `is_active` false, and create no session. Records without an `is_active`
  field are unaffected. `mfa` and `amr` extras are now mirrored into the JWT.
- **Session cookie `Secure` flag fix and CSRF protection (0.28.2).**
  Requires `navigator-session>=1.1.0`.
  - The Redis session cookie was silently missing the `Secure` attribute
    (it showed up as `Secure=False` in the browser regardless of HTTPS) and
    was named `csrf_secure` — a leftover naming bug in `navigator-session`,
    unrelated to CSRF. `AuthHandler.__init__`'s `secure_cookies` flag now
    also drives the cookie's `Secure` attribute; the cookie name comes from
    `navigator-session`'s `SESSION_NAME` setting instead. Deployments
    running without HTTPS should set `secure_cookies=False` explicitly (the
    cookie is silently dropped by browsers otherwise); anything depending
    on the `csrf_secure` cookie name must update to the new name.
  - New CSRF protection: `navigator_auth.middlewares.csrf_middleware`
    (signed double-submit cookie, see `navigator_auth/libs/csrf.py`). Only
    unsafe-method requests (`POST`/`PUT`/`PATCH`/`DELETE`) authenticated
    purely by the session cookie (no `Authorization` header) require a
    matching `X-CSRF-Token` header; bearer/API-key requests are exempt, as
    they can't be forged cross-site. Controlled by `ENABLE_CSRF_PROTECTION`
    (default `True`), `CSRF_COOKIE_NAME` (default `csrf_token`) and
    `CSRF_HEADER_NAME` (default `X-CSRF-Token`).
- **Azure access-token verifier — `AZURE_TRUSTED_APPIDS` (0.28.1).**
  `AzureAuth._verify_access_token` (the access-token-only path of the
  external token exchange / `check_credentials`) now accepts a token whose
  `appid`/`azp` is either our own `AZURE_ADFS_CLIENT_ID` **or** one of the
  application ids listed in the new comma-separated `AZURE_TRUSTED_APPIDS`
  environment variable (e.g. a Teams bridge app calling the backend on
  behalf of users). Empty by default, so existing deployments keep the
  strict "our client id only" behaviour. Audience, expiry and issuer
  checks are unchanged.
- **BREAKING — Vault crypto hardening (FEAT-099, 0.28.0).** Requires
  `navigator-session>=1.0.0` and an offline data migration
  (`navigator-vault migrate`, see navigator-session `docs/vault/migration-runbook.md`).
  All sessions are invalidated by the deploy.
  - Identity credentials are sealed bound to
    `(user_id, auth_provider, provider_user_id, column)`: a token copied to
    another user, provider account or column no longer decrypts. `IdentityCipher`
    takes keyword-only context arguments and `IdentityStore.decrypt_credential`
    raises `IdentityCredentialError`, which the identity endpoints map to
    `409` ("re-link the identity").
  - `GET /api/v1/user/vault[/{key}]` returns **metadata only** (`key`,
    `updated_at`, `key_version`) — secret values never reach the browser.
    `POST` answers with that metadata plus its message; an unreadable secret
    returns `409 vault_integrity_error` and an unavailable vault `503
    vault_unavailable`.
  - Migration `002_vault_crypto_hardening.sql` widens `user_vault_audit.session_id`
    to 64 chars (it now stores an HMAC), allows the `quarantine` and
    `integrity_fail` audit operations, and turns key-version columns into
    `INTEGER`; identity migration `003` does the same for `user_identities`.
    Every statement is conditional, so repeated startups take no locks.
  - `auth.user_identities` is registered as a vault target, so rotation and
    migration cover linked identities.
- **Open-redirect protection — `AUTH_TRUSTED_DOMAINS`.** Every
  frontend-supplied redirect target (`?redirect_uri=` on login routes, SAML
  `RelayState`, Azure/ADFS `internal_redirect`, the identity-link
  `finish_redirect`) now goes through a single gate,
  `navigator_auth.libs.redirect.safe_redirect_url`, before a `302` is
  issued. Relative paths are resolved on the current domain; absolute
  `http(s)` targets are honoured only when their *hostname* is one of
  `AUTH_TRUSTED_DOMAINS` (or a sub-domain of one, or the host serving the
  request); mobile deep-link schemes are accepted (optionally restricted by
  `AUTH_TRUSTED_REDIRECT_SCHEMES`), browser-executable schemes never are.
  Protocol-relative (`//evil.com`), backslash and `user@host` netloc tricks
  that bypassed the previous per-backend checks are rejected; a rejected
  target logs a warning and falls back to `AUTH_REDIRECT_URI` instead of
  breaking the login. Defaults to `localhost` plus `DOMAIN`/`DOMAIN_HOST`,
  so single-domain deployments need no change; multi-app deployments should
  set `AUTH_TRUSTED_DOMAINS` explicitly. `BaseAuthBackend.validate_redirect_host` (ADFS relay, SAML
  RelayState / `redirect_uri`) now delegates to the same gate instead of
  glob-matching the raw netloc against `ALLOWED_HOSTS`. See `documentation/trusted-redirects.md`.
- **Abstract SAML 2.0 Backend — SP and IdP roles on `pysaml2` (0.26.0).**
  **Breaking:** `python3-saml`/`xmlsec` are replaced by `pysaml2>=7.5,<8`;
  the `xmlsec1` system binary is now required (was: the `xmlsec`
  Python/libxml2 binding). `navigator_auth/backends/saml.py` is replaced by
  the `navigator_auth/backends/saml/` package: `SAMLCore` (shared engine:
  config building, executor-wrapped `pysaml2` calls, attribute mapping,
  host-validated redirects, replay cache), `AbstractSAMLBackend` (the SP
  role — SP-initiated and unsolicited login, ACS, Single Logout in both
  directions) and `AbstractSAMLIdentityProvider` (the IdP role — env-
  declared SP registry, IdP-initiated SSO, SP-initiated SSO with a parked-
  request/no-session login detour, SLO; never authenticates, hidden from
  `/api/v1/auth/methods`). Security parity with the OIDC backends: random
  single-use `RelayState`, `InResponseTo` validation, an assertion-ID
  replay cache TTL'd to `NotOnOrAfter`, `ALLOWED_HOSTS`-checked redirects
  (the ADFS redirect validator is promoted to
  `BaseAuthBackend.validate_redirect_host`, behavior-preserving),
  persisted `SessionIndex`/`NameID` for SLO, and an audit event per issued
  or rejected assertion. `SAMLAuth`'s import path, routes and
  `SAML_MAPPING` semantics are unchanged; a `SAML_SETTINGS` JSON blob is
  now translated by `translate_legacy_settings` (hard failure, naming
  every key, on anything outside the documented translation table — see
  the migration section in `documentation/saml.md`). See
  `documentation/saml.md` and `docs/settings.rst`.

- **Backend-Based Password Recovery (0.27.0).** A three-step, HMAC-signed
  self-service password recovery flow —
  `POST /api/v1/password-recovery` (request), `GET
  /api/v1/password-recovery/{token}` (validate, mint a confirmation token),
  `POST /api/v1/password-recovery/confirm` (set the new password) — replaces
  the non-functional draft in the old `handlers/recovery.py`. Splits proof
  of mailbox control from authorization to write a password across two
  linked, HMAC-signed, sha256-keyed Redis tokens; navigator-auth never sends
  e-mail itself (`AUTH_RECOVERY_CALLBACK` receives a `NotificationPayload`
  instead). No account enumeration by status, body or latency (padded to a
  ~250ms floor on every path, including rate-limited requests); a step-3
  policy violation (`422`) never consumes either token; a successful reset
  revokes the user's live session and every outstanding JWT `jti`
  (`create_token` now emits one). Legacy `/api/v1/forgot-password` and
  `/api/v1/reset-password` routes are aliased to the new handler;
  `FORGOT_PASSWORD_CALLBACK` is deprecated for one release. Also fixes a
  latent, project-wide `User.password` column-width bug (`max=16` vs a
  77-char PBKDF2 hash). See `docs/password_recovery.rst`.

- **External Token Exchange — `TokenExchangeAuth` (0.25.0).** A client that
  already holds a valid Azure, Google or GitHub bearer token can exchange it
  for a Navigator session via `X-Auth-Method: TokenExchangeAuth` on
  `POST /api/v1/login`, without replaying the browser redirect flow.
  Audience-bound verification per provider (Azure id_token/access-token
  appid check, Google JWKS/tokeninfo azp, GitHub's "check a token"
  endpoint against this app's own client credentials); resolves an
  **existing** `auth.users` row only (linked identity first, then verified
  e-mail — never auto-provisions, regardless of `AUTH_MISSING_ACCOUNT`);
  opens the session through the same code path as Basic
  (`BasicAuth.open_session`, session/JWT carry `auth_method: "basic"` and
  `auth_origin: "<provider>"`); caps the session/JWT lifetime at the
  external token's own expiry (`TOKEN_EXCHANGE_MAX_TTL` fallback when the
  provider reports none); vaults the credential (including `id_token`,
  new ciphered column) in the Identity Vault rather than the session,
  retrievable through the existing credential endpoint. Also closes a
  pre-existing gap in `AzureAuth.check_credentials` (any Graph token from
  any application used to be accepted) and replaces the `GoogleAuth`/
  `GithubAuth` `check_credentials` stubs. See `docs/token_exchange.rst`.

- **Identity Vault — linked external credentials.** An authenticated user can
  run a secondary OAuth2 flow against Azure, Google, GitHub, Okta or the new
  Odoo backend purely to capture a credential (bearer + refresh token), stored
  ciphered in `auth.user_identities` with the Session Vault master keys. New
  endpoints under `/api/v1/user/identities` (list/retrieve/renew/delete, link
  flow, decrypted-credential serving with auto-refresh, HTML management page);
  `IdentityProvider.get_user_identity_credential()` for in-process consumers;
  Session Vault caching avoids repeated database reads. Ships login-flow fixes
  for GitHub (broken token exchange, secret leaked in authorize URL, missing
  CSRF state, private-email accounts), Okta (hardcoded state/nonce, never
  verified) and Google (singleton state race, disabled ID-token verification),
  plus a new Odoo OAuth2 backend targeting OCA `oauth_provider` conventions.
  See `documentation/identity-vault.md`.

- **Audit log — tenant scoping & query API.** `AuditLog.log()` now accepts an
  optional keyword-only `tenant`, threaded to every backend (SQL column,
  document field, influx tag, logger message). New `AuditLog.query(*, tenant, ...)`
  reads entries back, always constrained to one tenant (SQL backends; other
  families degrade to `[]` with a warning). Added the pure `build_select()`
  helper and a `tenant` column/index on the audit table. Backwards-compatible —
  existing PDP callers are unaffected. See `documentation/audit-log.md`.

- **Behaviour change — `@is_authenticated()` never admits anonymous backends
  (FEAT-108, behaviour change).** `@is_authenticated()` no longer lets a request
  through `NoAuth` or any backend with `_anonymous_auth = True`, and it rejects a
  restored guest session (`AnonymousUser`) with `401`. A backend's unexpected
  exception is logged and that backend is skipped, so the request answers `401`,
  never `500`. Migration: keep anonymous access for a path by listing it in the
  auth exclude list, or by marking the handler with `@allow_anonymous` (or setting
  `request.allow_anonymous`). Deployments that relied on `NoAuth` to serve public
  pages must make that change.

- **Behaviour change — the OAuth2 token endpoint refuses unknown or disabled resource
  owners (FEAT-108, behaviour change).** When the resource owner of a grant is
  unknown or disabled, the token endpoint answers `400 invalid_grant`
  ("The resource owner of this grant cannot be resolved.") instead of issuing a
  session-less token. The authorization code is consumed, and the refresh grant
  revokes that refresh chain. `/oauth2/authorize` and device verification send such
  a session to the login form; consent answers `401 access_denied`.

- **Behaviour change and contract — identity-store outages answer `503`
  (FEAT-108, behaviour change + contract).** Identity-store failures answer a generic
  `503` (`server_error`) and never revoke refresh chains; an authorization code
  stays redeemable after an outage. `IdentityProvider.user_from_id` raises the new
  public `navigator_auth.exceptions.IdentityStoreUnavailable` (status `503`) for
  infrastructure failures instead of `UserNotFound`. Custom identity providers must
  raise `UserNotFound` only for a confirmed missing user, and
  `IdentityStoreUnavailable` for infrastructure failures.

- **`/oauth2/userinfo` omits the claims it cannot supply (FEAT-108).** Profile and
  email claims that the server cannot resolve are left out of the response instead
  of being returned as `""`.

- **Device login returns to the device verification form (FEAT-108).** After login,
  a device flow resumes the pre-filled device verification form. Approval still
  requires an explicit submit, so logging in alone approves nothing. A
  `device_user_code` that is not a plain code is refused with `400`; no return URL
  is accepted.

- **`APIKeyAuth` declines non-API-key bearers; `allow_hosts` publishes userdata
  (FEAT-108).** `APIKeyAuth` declines a bearer token that is not an API key instead of
  treating it as one. The `allow_hosts` exempt branch now publishes
  `request["userdata"]`.

- **Examples pin their backends and use PKCE (FEAT-108).** Both OAuth2 examples pin
  `backends=[Oauth2Provider]` and `authz_backends=[]`, so an inherited `NoAuth`,
  `APIKeyAuth` or `allow_hosts` setting cannot admit a request without a session. The
  `oauth2_server.py` browser pages perform PKCE with `S256` and a random `state`. See
  `examples/README.md`.

# v0.0.6

- NoAuth, Basic Authentication
- DjangoAuth (getting user info using Django SessionID)
# v0.0.1

- First Version
- Work with Basic Authentication
