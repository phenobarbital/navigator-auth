---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [sessions, token-revocation, jti, logout, admin-api, security]
docs:
  policy: required
  pages: [wiki/users/session-invalidation.md]
---

# Feature Specification: Invalidate user sessions

**Feature ID**: FEAT-127
**Date**: 2026-12-24
**Author**: Jesus Lara
**Status**: approved
**Target version**: 0.31.0
**Depends on**: FEAT-126 (merged into `dev`, PR #674)

---

## 1. Motivation & Business Requirements

### Problem Statement

An administrator has no way to cut a user off on demand. When a token leaks, a person leaves or an
account is suspected compromised, one call must kill the live session, void the bearer and refresh
tokens and force a new login. Deleting the Redis session is not enough: with a valid JWT the
middleware recreates the session from the token, and only BasicAuth indexes its `jti`s.

A second problem was found while writing this spec, by reading code and configuration (not yet
reproduced at runtime). `SessionRevoker` deletes sessions through a pool built on `REDIS_AUTH_URL`,
while navigator-session stores them at `SESSION_URL`. With the local configuration these are Redis
databases 1 and 0, so password reset and recovery would not delete sessions there.

### Goals
- G1. A superuser revokes everything of a list of users in one call.
- G2. Covered: sessions (bearer and cookie), access JWTs from BasicAuth, SSO, `troc` and
  `/api/v1/token/create`, refresh bindings, OAuth2 tokens, codes and consents, device JWTs and API keys.
- G3. The user can log in again at once; MFA and trusted devices are unchanged.
- G4. Strict failure: attempt everything, answer 503 if anything could not be revoked; retry is safe.
- G5. A persistent audit record and an email per affected user.
- G6. `SessionRevoker` deletes sessions from the database that actually holds them.
- G7. A user's own logout revokes only the token it was called with, and the refresh token issued with
  it, until that token expires. The shared session and the user's other tokens stay alive.

### Non-Goals (explicitly out of scope)
- Tokens issued before deployment and never indexed stay valid until they expire (accepted). Such a
  token can also recreate a session after it was purged.
- Partner tokens of `TokenAuth` (identities with no local `user_id`).
- Revocation checks in `middlewares/strategies.py`: a JWT, Django-session or TROC strategy there keeps
  accepting revoked credentials. Only `public.api_keys`, used by `APIKeyStrategy`, is covered.
- Scanning legacy `auth:refresh_token:*` records: after FEAT-126 they are rejected with 401.
- Deferred: `session-index-at-login` — the scan at invalidation time finds sessions; an index is
  justified only if the scan becomes too slow.
- Deferred: `per-login-sessions` — sessions stay shared per user (`user:{identity}`), and a new password
  login replaces the session's `login_generation`, so an earlier login's refresh token already stops
  working. G7 revokes one token; giving each login its own session is a separate change.
- Deferred: `self-service-logout-everywhere` — a request to let users do it themselves.
- Deferred: `revoke-all-users` — an incident-response requirement such as a signing-key leak.
- Deferred: `account-disable` — a need to block the next login.
- Deferred: `idp-logout` — a need to end the session at Azure, Google, ADFS or the SAML IdP too.

---

## Governing Decisions

---

## 2. Architectural Design

### Overview

`POST /api/v1/users/sessions/revoke`, superuser only, body
`{"user_ids": [1, 2], "reason": "..."}`. At most `AUTH_SESSION_REVOKE_MAX_USERS` (default 100) ids.
A superuser may include themselves or other superusers.

Every user JWT that is not an OAuth2 token is indexed at issuance, so the existing `jti` check
rejects it once revoked. Indexing is no longer best-effort: if it fails, the login or token request
answers 503 and returns no token. OAuth2 user tokens are voided by the credential generation.
Sessions and refresh bindings are found by scanning the session Redis at invalidation time.

Order of work:

1. Per user, one `security_transition(..., "global_logout", revoke_devices=False)`: bump the OAuth2
   generation, mark API keys and devices revoked and expire `public.api_keys` rows.
2. Per user: revoke indexed `jti`s and the username session index (`SessionRevoker`, strict), then
   OAuth2 consents.
3. Once for all users: scan and delete their sessions and refresh bindings. This runs after step 2 so
   a revoked token cannot recreate a deleted session.
4. Per user: write the audit row, then send the email.

Response body, identical for 200 and 503:

```json
{"results": [{"user_id": 1, "status": "revoked", "counts": {"jti": 2, "session": 1},
              "failed": [], "notified": true}]}
```

`status` is `revoked`, `partial` or `not_found`. 503 when any entry is `partial`. An unknown user or an
email failure does not cause 503. No response, log or audit row contains a token, `jti` or session id.

**Logout (G7).** `/api/v1/logout` today only deletes the session, which is shared by every token of
the user, and the bearer keeps working and recreates it. With a bearer it now revokes that token's
`jti` and its refresh binding instead, and leaves the session alone. See Module 6.

**Guarantee:** credentials issued before the request started are revoked. A login that happens
while the request runs may survive.

### Component Diagram
```
SessionInvalidationHandler
  ├─ security_transition ── increment_generation / revoke_api_keys
  ├─ SessionRevoker ─────── revoke_user (jti) / purge_user_sessions (scan)
  ├─ Oauth2Provider.grant_storage (consents)
  └─ record_invalidation / send_sessions_revoked

Issuing sites ──> IdentityProvider.index_token ──> AccessTokenStorage <── auth_middleware
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `SessionRevoker` | extends, fixes | session pool corrected; scan added |
| `security_transition` | uses | event `global_logout` already allowed |
| `AccessTokenStorage` | uses | also owned by the identity provider |
| `auth_middleware` | modifies | device-token `revoked` check |
| `api_logout` | modifies | revokes the caller's token instead of the shared session |
| CSRF middleware | uses | applies to cookie-only POSTs, no change |
| `invitations.mail.send_mail` | uses | new templates |

### Data Models

New table `{schema}.session_invalidation_audit`: `id bigserial`, `actor_user_id bigint not null`,
`target_user_id bigint not null`, `reason text`, `outcome text not null`, `detail jsonb not null`,
`created_at timestamptz not null default now()`. No foreign keys, so rows outlive users.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: token indexing | R7 | `AccessTokenStorage` — verified: `navigator_auth/backends/oauth2/code_backend.py:352`. Does NOT Exist N1 (query: `grep -rn "def index_token" navigator_auth`) | G2 | one method, five call sites | ~60 |
| M2: revoker coverage | R7 | `SessionRevoker` — verified: `navigator_auth/handlers/recovery/revoke.py:49`. Does NOT Exist N2 (query: `grep -rn "scan_iter" navigator_auth/handlers/recovery`) | G2, G6 | pool fix and one scan method | ~80 |
| M3: device token check | R7 | `UserDevices` — verified: `navigator_auth/models.py:143`. Does NOT Exist N3 (query: `grep -rn "_device_token_revoked" navigator_auth`) | G2 | one method, two call sites | ~40 |
| M4: audit and notice | R7 | `send_mail` — verified: `navigator_auth/invitations/mail.py:51`. Does NOT Exist N4 (query: `grep -rn "session_invalidation_audit" navigator_auth`) | G5 | audit table, key expiration migration, two functions, templates | ~110 |
| M5: endpoint | R7 | `security_transition` — verified: `navigator_auth/mfa/events.py:36`. Does NOT Exist N5 (query: `grep -rn "sessions/revoke" navigator_auth`) | G1, G3, G4 | handler, models, route, config | ~150 |
| M6: logout revokes the current token | R7 | `AccessTokenStorage.revoke` — verified: `navigator_auth/backends/oauth2/code_backend.py:383`; `api_logout` — verified: `navigator_auth/auth.py:364`. Does NOT Exist N6 (query: `grep -rn "refresh_by_jti" navigator_auth`) | G7 | one parameter, one handler rewrite, three index writes | ~90 |

Totals: 6 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 0 · new 6 · deferred 6 · est. new LOC 530

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | yes | signature, skip rule and 503 rule below | — |
| M2 | yes | keys, matching rule and failure names below | — |
| M3 | yes | condition, SQL predicate and 503 below | — |
| M4 | yes | DDL in §2, signatures below | — |
| M5 | yes, after M2 and M4 | order, statuses and body in §2 | — |
| M6 | yes, after M1 | signatures, key names, lifetime and rules below | — |

### Module 1: token indexing
- **Path**: `navigator_auth/backends/idp/__init__.py` plus issuing sites
- **Depends on**: FEAT-126
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/backends/idp/__init__.py:328
  class IdentityProvider:  # verified: navigator_auth/backends/idp/__init__.py:47
      access_token_storage: AccessTokenStorage

      async def index_token(self, token: str, user_id: Any, client_id: str = "user") -> None:
          """Record the token's jti and add it to auth:user:jti:{user_id}.

          The index TTL is never shortened. A user_id that is not an integer
          (partner or anonymous identity) is ignored.

          Raises:
              web.HTTPServiceUnavailable: the record or the index could not be written.
          """
  ```
  Call it after `create_token` in: `api_create_token` and the unbound refresh exchange
  (`auth.py`), `external.py`, `troc.py`, and `BasicAuth.open_session`, which stops swallowing index
  errors. Callers that wrap in `except Exception` must re-raise the 503. FEAT-126's
  `_record_refresh_jti` already fails closed and is left as is. `_token_is_revoked` and
  `SessionRevoker._revoke_jtis` also consult the provider's storage, so deployments without
  BasicAuth or OAuth2 are covered.

### Module 2: revoker coverage
- **Path**: `navigator_auth/handlers/recovery/revoke.py`
- **Depends on**: Module 1 (provider storage)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/handlers/recovery/revoke.py:49
  class SessionRevoker:  # verified: navigator_auth/handlers/recovery/revoke.py:49
      async def purge_user_sessions(
          self, request: web.Request, user_ids: Collection[int], failures: list[str]
      ) -> dict[int, dict[str, int]]:
          """Delete every session and refresh binding of the given users.

          One SCAN pass over the session Redis for all users. A session matches when
          its stored user_id (top level or inside the auth session object) is in
          user_ids; delete session:{sid} and user:{identity} when the index points to
          that sid. A binding auth:refresh_binding:* matches on its user_id. An
          undecodable row is skipped and logged without its key. Scan or delete
          errors append "session_scan" or "session_delete" to failures.
          """
  ```
  `_revoke_session` uses the session storage pool taken from `request.app["auth"]`, falling back to
  the constructor pool only when no session storage exists. It never issues `KEYS`.

### Module 3: device token check
- **Path**: `navigator_auth/auth.py`
- **Depends on**: nothing
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/auth.py:1503
  async def _device_token_revoked(self, request: web.Request, payload: dict) -> bool:
      """True when a device token belongs to a revoked device.

      Applies only to a payload with device_id and no jti (UserDevices tokens), so
      other requests cost no query. Looks in {schema}.user_devices and auth.api_keys,
      whichever exist, for a row of (user_id, device_id) with revoked true. A token
      with no row is not rejected.

      Raises:
          web.HTTPServiceUnavailable: the database could not be read.
      """
  ```
  Called next to both uses of `_token_is_revoked` (`auth.py:1597` and `auth.py:1629`); a revoked
  device gets 401.

### Module 4: audit and notice
- **Path**: `navigator_auth/security_state/invalidation.py`, `navigator_auth/security_state/sql/002_session_invalidation_audit.sql`,
  `navigator_auth/security_state/migrations.py`, `navigator_auth/invitations/mail.py`,
  `navigator_auth/migrations/sql/identity/007_public_api_keys_expiration.sql`, `navigator_auth/migrations/checks.py`,
  `navigator_auth/assets/templates/email/sessions_revoked.subject.txt`,
  `navigator_auth/assets/templates/email/sessions_revoked.html`,
  `navigator_auth/assets/templates/email/sessions_revoked.txt`
- **Depends on**: nothing
- **Interface Skeleton**:
  ```python
  # navigator_auth/security_state/invalidation.py  (new)
  async def revoke_api_keys(conn: Any, user_id: int) -> int:
      """Disable the user's keys in every key table that exists.

      Sets revoked where the table has that column. Where it has an expiration column
      (public.api_keys as APIKeyStrategy reads it), sets expiration = 1 on rows whose
      expiration is 0 or in the future, so the strategy rejects them.

      Runs on the caller's transaction. Raises SecurityStateError on any failure.
      """

  async def record_invalidation(
      conn: Any, *, actor_user_id: int, target_user_id: int,
      reason: str | None, outcome: str, detail: dict,
  ) -> None:
      """Insert one audit row. Raises SecurityStateError when no id is returned."""

  # navigator_auth/invitations/mail.py  (modifies)
  async def send_sessions_revoked(user: Mapping[str, Any]) -> None:
      """Render email/sessions_revoked.* and send it; raises RuntimeError on failure."""
  ```
  Writes are verified with `fetchval ... RETURNING`: asyncdb `execute` does not raise on database
  errors. The new SQL file joins the migration list but not `SECURITY_STATE_TABLES`, so its absence
  does not disable password reset. Without the table, invalidation answers 503.

  The migration `identity/007_public_api_keys_expiration.sql` adds `expiration bigint NOT NULL DEFAULT 0`
  to `public.api_keys` when the table exists without it, and sets it to 1 on rows already `revoked`.

### Module 5: endpoint
- **Path**: `navigator_auth/handlers/session_invalidation.py`, `navigator_auth/handlers/__init__.py`, `navigator_auth/conf.py`,
  `tests/test_session_invalidation.py`, `wiki/users/session-invalidation.md`
- **Depends on**: Modules 2 and 4
- **Interface Skeleton**:
  ```python
  # navigator_auth/handlers/session_invalidation.py  (new)
  class InvalidationRequest(BaseModel):
      user_ids: list[int]          # non-empty, de-duplicated, at most AUTH_SESSION_REVOKE_MAX_USERS
      reason: str | None = None    # at most 500 characters

  class UserInvalidationResult(BaseModel):
      user_id: int
      status: Literal["revoked", "partial", "not_found"]
      counts: dict[str, int]
      failed: list[str]
      notified: bool

  @user_session()  # pattern verified: navigator_auth/handlers/client_access.py:51
  class SessionInvalidationHandler(web.View, CorsViewMixin):
      async def post(self) -> web.Response:
          """Revoke all credentials of the listed users.

          401 unauthenticated, 403 not superuser, 400 bad body or too many ids,
          200 complete, 503 when any user is partial.
          """
  ```
  The route is registered **before** `UserManager.configure(app, "/api/v1/users")`, whose pattern
  would otherwise capture it.

### Module 6: logout revokes the current token
- **Path**: `navigator_auth/auth.py`, `navigator_auth/backends/oauth2/code_backend.py`
- **Depends on**: Module 1 (provider storage)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/backends/oauth2/code_backend.py:383
  async def revoke(self, jti: str, ttl: Optional[int] = None) -> bool:
      """Mark a jti revoked.

      Args:
          ttl: Marker lifetime in seconds. When given it is used as is (minimum 1) and
              no stored record is needed. When None, the current behaviour is kept.
      """

  # modifies navigator_auth/auth.py:364
  async def api_logout(self, request: web.Request) -> web.Response:
      """Log out the caller.

      With a valid bearer JWT that carries a jti: revoke that jti until the token
      expires, delete the refresh binding issued with it, and leave the session and
      every other token of the user untouched. Otherwise (cookie only, or a token
      without jti): forget the session, as before.

      Raises:
          web.HTTPServiceUnavailable: the revocation marker or a binding delete failed.
      """
  ```
  Rules:
  - `/api/v1/logout` is in `EXCLUDE_DEFAULTS`, so the handler decodes the bearer itself with
    `self._idp.decode_token`. A missing, expired or invalid bearer takes the cookie path and never
    causes 401.
  - Marker lifetime: `exp - now + 60` seconds, taken from the decoded payload (decoding allows 30 s of
    leeway). The stored record is not consulted, so SSO tokens and tokens issued before deployment are
    revoked for their whole remaining life.
  - Reverse index: every site that writes `auth:refresh_binding:{digest}` also writes
    `auth:refresh_by_jti:{jti}` → `digest` in the same Redis and, where a pipeline exists, the same
    transaction, with the access token's remaining lifetime. Sites: login (`auth.py:986`), bound
    exchange (`auth.py:547`), unbound exchange (`auth.py:690`). A failed write follows the rule of the
    binding it accompanies (503 for a Basic binding, logged otherwise).
  - Logout reads `auth:refresh_by_jti:{jti}`, deletes the binding it names and the index key.
  - The route also accepts `POST` with an optional JSON body `{"refresh_token": "..."}`. Its binding is
    deleted only when the binding's `user_id` equals the bearer's `user_id`; otherwise it is ignored.
    This covers tokens issued before deployment, which have no reverse index. `GET` keeps working.
  - Response stays `202` with the current body. No token, jti or digest is logged.
  - OAuth2 refresh chains are not touched: `/oauth2/revoke` owns them.
  - `purge_user_sessions` (Module 2) needs no change: the reverse index expires with its token.

---

## 4. Test Specification

### Unit Tests
| Test | Module | Description |
|---|---|---|
| `test_index_token_records_and_indexes` | M1 | record and set written; TTL not shortened |
| `test_index_token_failure_is_503` | M1 | each issuing site returns no token |
| `test_index_token_skips_non_integer_user` | M1 | partner identity ignored |
| `test_purge_uses_session_database` | M2 | session and auth pools on different databases |
| `test_purge_matches_only_targets` | M2 | other users' sessions and bindings survive |
| `test_purge_reports_scan_failure` | M2 | failure name appended |
| `test_device_token_revoked` | M3 | revoked 401; active passes; database error 503 |
| `test_revoke_api_keys_missing_table` | M4 | absent table skipped; query error raises |
| `test_public_api_key_expired` | M4 | the key is refused by `APIKeyStrategy` afterwards, also one with expiration 0 |
| `test_public_api_keys_expiration_migration` | M4 | column added once; revoked keys end up expired; absent table is a no-op |
| `test_record_invalidation_fails_closed` | M4 | no returned id raises |
| `test_request_validation_and_authz` | M5 | 400, 401, 403 |
| `test_partial_failure_is_503_and_retry_succeeds` | M5 | other users still processed |
| `test_revoke_with_ttl_needs_no_record` | M6 | marker lives for the given ttl with no stored record |
| `test_logout_revokes_only_current_token` | M6 | that bearer gets 401 `token_revoked`; a second token of the same user and the session survive |
| `test_logout_kills_refresh_token` | M6 | by reverse index, and by body; a body token of another user is ignored |
| `test_logout_cookie_only_forgets_session` | M6 | unchanged behaviour; invalid bearer never 401 |
| `test_logout_storage_failure_is_503` | M6 | nothing reported as logged out |

### Integration Tests
| Test | Description |
|---|---|
| `test_revoked_user_gets_401_bearer_and_cookie` | both mechanisms, and refresh exchange 401 |
| `test_session_not_recreated` | a revoked token does not rebuild the session |
| `test_relogin_after_revoke` | immediate login works; trusted device kept |
| `test_superuser_revokes_self` | response is delivered and the session is not saved back |
| `test_password_reset_deletes_session` | with different session and auth databases |

### Validation Contract

tests:
- tests/test_session_invalidation.py
- tests/test_password_recovery.py
- tests/test_jti_revocation_failures.py
- tests/test_basic_open_session.py
- tests/test_csrf_middleware.py
- tests/unit/migrations/test_catalog.py
- tests/unit/migrations/test_checks.py
- tests/unit/migrations/test_runner.py
- tests/unit/migrations/test_docs_index.py
- tests/unit/identity/test_identity_migrations.py
- tests/unit/identity/test_external_token_capture.py
- tests/unit/invitations/test_mail.py
- tests/test_basic_auth.py
- tests/test_disabled_user.py
- tests/test_mfa_review_fixes_revocation.py
markers: none

## 5. Acceptance Criteria

- [ ] A superuser call revokes every credential class of G2 for each listed user.
- [ ] After it, bearer, cookie, refresh, OAuth2, device-token and API-key requests of that user are refused.
- [ ] Other users are unaffected.
- [ ] Logout with a bearer: that token and its refresh token are refused until the token expires, also
      for an SSO token; the session and the user's other tokens keep working.
- [ ] Logout with only a cookie deletes the session, as before.
- [ ] The user logs in again immediately; trusted devices remain.
- [ ] Any failed step yields 503 naming user and step; repeating the call succeeds.
- [ ] Non-superusers get 403; more than the configured number of ids gets 400; cookie calls need CSRF.
- [ ] One audit row per existing target; an email per notified user; no secret in response, log or row.
- [ ] A failed index write issues no token.
- [ ] `navauth self upgrade` adds `public.api_keys.expiration`; a key already `revoked` is not accepted afterwards.
- [ ] Password reset and recovery delete the session when `SESSION_URL` differs from `REDIS_AUTH_URL`.
- [ ] The Validation Contract passes.
- [ ] `wiki/users/session-invalidation.md` exists and states the accepted gap.
- [ ] No public symbol, file or dependency beyond §3 and §6.

---

## 6. Codebase Contract

Anchors verified against `origin/dev` at `d688a24`, which includes FEAT-126 and the disabled-user
fix (PR #673). Module 6 anchors were verified against local `dev` at `43cdc3a`.

### Verified Imports
```python
from navigator_auth.handlers.recovery.revoke import SessionRevoker, RevocationError  # handlers/recovery/handler.py:47
from navigator_auth.security_state.store import SecurityStateError, increment_generation
from navigator_auth.mfa.events import security_transition
from navigator_auth.invitations.mail import send_mail
```

### Existing Class Signatures
```python
async def revoke_user(self, request, user, *, strict: bool = False) -> int   # handlers/recovery/revoke.py:55
def session_revoker(cls) -> SessionRevoker                                   # handlers/recovery/handler.py:175
async def security_transition(app, user_id, event, *, actor_user_id=None,
    revoke_devices=True, detail=None, request_id=None)                       # mfa/events.py:36
async def increment_generation(conn, user_id: int) -> int                    # security_state/store.py:64
class AccessTokenStorage  # save, revoke(jti), is_revoked(jti)               # backends/oauth2/code_backend.py:352
async def revoke_grant(self, user_id: int, client_id: str) -> bool           # code_backend.py:318
async def list_grants(self, user_id: int) -> list                            # code_backend.py:332
async def user_from_id(self, uid: int, *, conn=None) -> Identity             # backends/idp/__init__.py:125
def create_token(self, data=None, issuer=None, expiration=None, audience=None) -> tuple  # idp/__init__.py:391, synchronous
```
Since FEAT-126: refresh bindings are `auth:refresh_binding:{sha256}` in the session pool,
JSON with `user_id`, `kind`, and for Basic `sid` and `generation`; non-Basic ones need no session.

### Integration Points
| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| `purge_user_sessions` | session storage | `auth._session.storage` pool and decoder | `auth.py:192` |
| `SessionInvalidationHandler` | `Oauth2Provider.grant_storage` | `auth.backends` | `backends/oauth2/backend.py:456` |
| `SessionInvalidationHandler` | `security_transition` | context manager | `mfa/events.py:36` |

OAuth2 device carriers are stamped with the generation and rejected at exchange when it changed
(`backends/oauth2/backend.py:2338`), so no extra step is needed for device codes.

### Does NOT Exist (Anti-Hallucination)
- N1. ~~`IdentityProvider.index_token`~~ and any shared jti indexing helper.
- N2. ~~A session scan by user~~; `SessionRevoker` only follows `user:{username}`.
- N3. ~~A `revoked` check for JWT device tokens~~ outside the API-key backend's own table.
- N4. ~~A session invalidation audit table~~.
- N5. ~~An admin revoke-sessions route~~.
- N6. ~~A link from an access token to its refresh binding~~ (`auth:refresh_by_jti:*`), and a `ttl`
  argument on `AccessTokenStorage.revoke`.
- ~~`CREATE TABLE ... auth.api_keys`~~ — no DDL for it in the repository.

### Edit Sites (Blueprint Anchors)

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/backends/idp/__init__.py` | MODIFY | `def create_ephemeral_token(self, data: dict = None, expiration: int = 1800) -> tuple:` | `:328` | 1 |
| `navigator_auth/auth.py` | MODIFY | `async def _token_is_revoked(self, payload: dict) -> bool:` | `:1503` | 1 |
| `navigator_auth/auth.py` | MODIFY | `token, _, exp, scheme = self._idp.create_ephemeral_token(data=payload)` | `:763` | 1 |
| `navigator_auth/auth.py` | MODIFY | `and not await self._token_is_revoked(payload)` | `:1597` | 1 |
| `navigator_auth/auth.py` | MODIFY | `if payload and await self._token_is_revoked(payload):` | `:1629` | 1 |
| `navigator_auth/auth.py` | MODIFY | `async def _unbound_refresh_exchange(self, conn: Any, binding_key: str, binding: dict) -> web.Response:` | `:669` | 1 |
| `navigator_auth/backends/external.py` | MODIFY | `token, refresh_token, exp, scheme = self._idp.create_token(data=payload)` | `:1248` | 1 |
| `navigator_auth/backends/troc.py` | MODIFY | `token, refresh_token, exp, scheme = self._idp.create_token(data=payload)` | `:146` | 1 |
| `navigator_auth/backends/basic.py` | MODIFY | `self.logger.warning(f"BasicAuth: unable to record jti for user {uid}: {ex}")` | `:313` | 1 |
| `navigator_auth/auth.py` | MODIFY | `async def api_logout(self, request: web.Request) -> web.Response:` | `:364` | 1 |
| `navigator_auth/auth.py` | MODIFY | `pipe.setex(f"auth:refresh_binding:{new_digest}", 7776000, new_binding)` | `:547` | 1 |
| `navigator_auth/auth.py` | MODIFY | `pipe.setex(f"auth:refresh_binding:{new_digest}", 7776000, json.dumps(binding))` | `:690` | 1 |
| `navigator_auth/auth.py` | MODIFY | `await conn.setex(binding_key, 7776000, json.dumps(binding))` | `:986` | 1 |
| `navigator_auth/auth.py` | MODIFY | `router.add_route("GET", "/api/v1/logout", self.api_logout, name="api_logout")` | `:1172` | 1 |
| `navigator_auth/backends/oauth2/code_backend.py` | MODIFY | `async def revoke(self, jti: str) -> bool:` | `:383` | 1 |
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | `async def _revoke_session(self, user, failures: Optional[list[str]] = None) -> int:` | `:85` | 1 |
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | `async def _revoke_jtis(self, request, user, failures: Optional[list[str]] = None) -> int:` | `:128` | 1 |
| `navigator_auth/security_state/invalidation.py` | CREATE | — | — | — |
| `navigator_auth/security_state/sql/002_session_invalidation_audit.sql` | CREATE | — | — | — |
| `navigator_auth/security_state/migrations.py` | MODIFY | `_MIGRATION_FILES = ("001_security_state.sql",)` | `:14` | 1 |
| `navigator_auth/migrations/sql/identity/007_public_api_keys_expiration.sql` | CREATE | — | — | — |
| `navigator_auth/migrations/checks.py` | MODIFY | `elif key == OAUTH2_FILE:` | `:226` | 1 |
| `docs/migrations/README.md` | MODIFY | the `006_identity_drop_legacy_uid.sql` index row | `:73` | 1 |
| `navigator_auth/invitations/mail.py` | MODIFY | `async def send_mail(to: str, subject: str, html: str, text: str) -> None:` | `:51` | 1 |
| `navigator_auth/assets/templates/email/sessions_revoked.subject.txt` | CREATE | — | — | — |
| `navigator_auth/assets/templates/email/sessions_revoked.html` | CREATE | — | — | — |
| `navigator_auth/assets/templates/email/sessions_revoked.txt` | CREATE | — | — | — |
| `navigator_auth/handlers/session_invalidation.py` | CREATE | — | — | — |
| `navigator_auth/handlers/__init__.py` | MODIFY | `UserManager.configure(app, "/api/v1/users")` | `:40` | 1 |
| `navigator_auth/conf.py` | MODIFY | `AUTH_DEFAULT_ISSUER = AUTH_TOKEN_ISSUER` | `:395` | 1 |
| `tests/test_session_invalidation.py` | CREATE | — | — | — |
| `wiki/users/session-invalidation.md` | CREATE | — | — | — |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- Async only; `self.logger`; Pydantic models; Google-style docstrings.
- Handler shape and superuser check as in `ClientAccessHandler`.
- Strict failure accumulation as in `SessionRevoker.revoke_user`.

### Known Risks / Gotchas
- **Scan cost** grows with the number of keys in the session database. One pass per request, with
  `SCAN` batches.
- **Login availability:** a failing jti index write now rejects the request.
- **Self-revocation:** the session middleware must not recreate the deleted session on response.
- **Username index:** `revoke_user` deletes `user:{username}`; SSO identities are covered by the scan.
- **No `access_token_storage` before this change** in deployments without BasicAuth or OAuth2.
- **Private access** to the session storage pool follows FEAT-126; a navigator-session change could break it.
- **`public.api_keys`** has no DDL here and exists in two shapes: with `expiration`, or with `revoked`
  and no `expiration` (development database). Both are handled; the migration adds the missing column.
  Where it was missing, `APIKeyStrategy` failed on every key: after the migration it accepts every key
  that is not revoked. Expiring a key overwrites its original expiration.
- **Logout without the refresh token:** a token issued before deployment has no reverse index; unless
  the client sends `refresh_token` in the body, that refresh token stays exchangeable while the session lives.
- **Logout is unauthenticated by route:** it must not turn an invalid bearer into an error, and must
  not delete a binding of another user.
- **Local tests:** a short `AUTH_SECRET_KEY` in `env/.env` causes known failures; run test files one by one.

### External Dependencies
| Package | Version | Reason |
|---|---|---|
| `redis` | already declared | SCAN, indexes |

---

## Consequences

---

## 8. Open Questions

- [x] Who can call it? — *Resolved in brainstorm*: superuser only.
- [x] Granularity? — *Resolved in brainstorm*: everything of the user; a list of users per call.
- [x] Coverage? — *Resolved in brainstorm*: BasicAuth, SSO, OAuth2 (including consents) and API keys, which are always revoked.
- [x] Cut-off mark or indexing? — *Resolved in brainstorm*: index every jti.
- [x] Unindexed tokens issued before deployment? — *Resolved in brainstorm*: accept and document.
- [x] Partial failure? — *Resolved in brainstorm*: strict, 503.
- [x] Device tokens without jti? — *Resolved at spec time*: check `revoked` when the token carries `device_id`.
- [x] Records with no per-user index? — *Resolved at spec time*: SCAN during invalidation.
- [x] Which API-key table? — *Resolved at spec time*: revoke in both.
- [x] May a superuser target themselves or other superusers? — *Resolved at spec time*: yes, without restriction.
- [x] Audit storage? — *Resolved at spec time*: a new table.
- [x] Do approved device codes respect the generation? — *Verified*: yes (`backends/oauth2/backend.py:2338`).
- [x] Is `public.api_keys` (used by `APIKeyStrategy`) in use? — *Resolved at spec time*: yes; its keys are revoked too.
- [x] Does the user's own logout end every session? — *Resolved in revision 0.4*: no; it revokes the calling token and its refresh token only (G7).
- [x] How long does a logout revocation last? — *Resolved in revision 0.4*: until the token's `exp`, read from the token itself.
- [x] Route and limit? — *Resolved at spec time*: `POST /api/v1/users/sessions/revoke`, 100 users per call.

---

## 9. Design Research Cross-Check

Status: skipped (`reviewer` in `sdd/config.json` is `none`; the brainstorm status is `exploration`)

Expert consultation produced no contributions: the expert loader failed (`parrot_tools` not installed).

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

---

## Worktree Strategy

- One feature worktree, created from `origin/dev`.
- Graph: M2 → M1 (provider storage); M5 → M2, M4; M6 → M1; M3 has no edge; M4 has no edge.
- Shared files: `auth.py` (M1, M3, M6), so those three tasks are serialized.
- Exclusive resources: none (the migration only adds a file).
- Cross-feature: FEAT-126.

---

## 10. Documentation

- **Policy**: `required`
- **Pages**:
  - `wiki/users/session-invalidation.md` — create: endpoint, coverage, accepted gaps, guarantee, and what the user's own logout revokes.
- **API modules**: `navigator_auth.handlers.session_invalidation`, `navigator_auth.security_state.invalidation`

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-24 | Jesus Lara | Initial draft |
| 0.2 | 2026-12-24 | Jesus Lara | Cover `public.api_keys`; route and limit confirmed; anchors refreshed; approved |
| 0.3 | 2026-12-24 | Jesus Lara | Migration that adds `public.api_keys.expiration`; both table shapes handled; Validation Contract parses |
| 0.4 | 2026-12-24 | Jesus Lara | G7 and Module 6: logout revokes the calling token and its refresh token, not the shared session; `revoke(ttl)`; reverse index |
