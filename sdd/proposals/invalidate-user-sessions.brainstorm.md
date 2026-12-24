---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [sessions, token-revocation, jti, logout, admin-api, security]
---

# Brainstorm: Invalidate user sessions

**Date**: 2026-12-23
**Author**: Jesus Lara
**Status**: exploration
**Recommended Option**: A

---

## Problem Statement

An administrator has no way to cut a user off on demand. When a token leaks, a person leaves or an
account is suspected compromised, the admin needs one call that kills the live session, voids the
bearer tokens and forces a new login.

Parts of this exist. `SessionRevoker` deletes the Redis session and revokes indexed `jti`s, but it is
only reached from password reset and recovery. Three facts found in the code make "just expose it"
insufficient:

1. **Deleting the session is not enough.** With a valid JWT and no session, `auth_middleware`
   recreates the session from the token (`navigator_auth/auth.py:1233`).
2. **Only BasicAuth indexes `jti`s per user.** Tokens from SSO, `troc`, `token`, `/api/v1/token/create`
   and the legacy refresh route are never listed, so they cannot be revoked.
3. **The session index is not always keyed by username.** `SessionRevoker` looks up
   `user:{username}`; SSO uses the provider `user_id`, API keys use `device_id`.

## Constraints & Requirements

- Superuser only.
- One call invalidates everything of each target user: session, bearer JWTs, refresh tokens (BasicAuth,
  SSO-issued, OAuth2), OAuth2 consents and API keys. API keys are always revoked.
- Accepts a list of user ids, with a maximum per call. No "all users" mode.
- The user can log in again immediately with normal credentials. MFA stays as it is; trusted devices
  are **not** forgotten.
- Coverage of tokens is by indexing every `jti` at issuance, not by a per-request per-user cut-off.
- Tokens issued before deployment and not indexed stay valid until they expire. This is accepted and
  must be documented.
- Strict failure: attempt everything, answer 503 if anything could not be revoked, so the call can be
  retried. The operation must be idempotent.
- Audit record (actor, target, time, reason) and an email to each affected user.
- Cookie-authenticated calls must pass the existing CSRF check.
- Responses, logs and audit rows never contain a token, `jti` or session id.

---

## Options Explored

### Option A: Index every credential, then revoke through the existing revoker

Every place that issues a user token records its `jti` in the per-user index, and every place that
creates a session records its session id in a per-user index. A superuser endpoint then runs an
extended `SessionRevoker` over each target: sessions, `jti`s, refresh tokens, OAuth2 generation and
consents, API keys.

✅ **Pros:**
- No new lookup on ordinary requests; the existing `jti` check does the rejecting.
- Reuses strict revocation, `security_transition` and the OAuth2 generation counter.
- Password reset and recovery get the wider coverage for free.

❌ **Cons:**
- Touches every issuing backend; a future backend that forgets to index is silently not revocable.
- Pre-deployment unindexed tokens survive until expiry.
- Index writes must stop being best-effort, or a Redis hiccup at login creates an unrevocable token.

📊 **Effort:** Medium

📦 **Libraries / Tools:**
| Package | Purpose | Notes |
|---|---|---|
| `redis` (asyncio) | indexes and revocation markers | already used |
| `PyJWT>=2.10.1` | read `jti`/`exp` | already used |
| `asyncdb>=2.8.0` | generation, API keys, audit | already used |

🔗 **Existing Code to Reuse:**
- `navigator_auth/handlers/recovery/revoke.py` — `SessionRevoker` with strict mode
- `navigator_auth/security_state/store.py` — `increment_generation` voids OAuth2 user tokens
- `navigator_auth/mfa/events.py` — `security_transition`; `global_logout` is already an allowed event

---

### Option B: Per-user cut-off checked on every request

Store a "not before" mark (or extend the credential generation to every token class). Middleware
rejects any user token issued before the mark.

✅ **Pros:**
- Covers every backend at once, including tokens already in circulation.
- One write invalidates a user; new backends are covered without doing anything.

❌ **Cons:**
- One more lookup on every authenticated request, and a new fail-closed dependency.
- Still needs separate handling for refresh tokens and API keys.
- Discarded during discovery in favour of indexing.

📊 **Effort:** Medium

📦 **Libraries / Tools:**
| Package | Purpose | Notes |
|---|---|---|
| `redis` (asyncio) | store the mark | already used |

🔗 **Existing Code to Reuse:**
- `navigator_auth/security_state/store.py` — generation claim and comparison
- `navigator_auth/auth.py` — `_oauth_generation_ok` as the hook shape

---

### Option C: Revocation participants (unconventional)

Each backend or store registers a "revoke everything of user X" participant. The endpoint only
orchestrates them and aggregates failures.

✅ **Pros:**
- Each credential type owns its own cleanup; third-party backends can take part.
- A missing participant can be detected at startup.

❌ **Cons:**
- New abstraction with few real implementers.
- Does not remove the need to index at issuance.

📊 **Effort:** High

📦 **Libraries / Tools:**
| Package | Purpose | Notes |
|---|---|---|
| none new | — | — |

🔗 **Existing Code to Reuse:**
- `navigator_auth/handlers/recovery/revoke.py` — failure aggregation

---

## Recommendation

**Option A** is recommended. It follows the decision to index rather than check on every request, and
most of the machinery already exists and is tested by the recovery flow. The price is that coverage
depends on every issuance path indexing its token. The spec should put indexing in one async helper
and add a test that fails when an issuance path skips it.

Option B is the fallback if the gaps under Open Questions (long-lived device tokens in particular)
cannot be closed by indexing.

---

## Feature Description

### User-Facing Behavior

A superuser sends a list of user ids and an optional reason. On success the response lists, per user,
how many records of each kind were revoked. The affected user's next request, by bearer token or
cookie, gets 401; refresh attempts fail; API keys stop working. The user receives an email and can
log in again at once.

### Internal Behavior

1. Check superuser and CSRF; validate the list and its size.
2. Per user, attempt each step even if an earlier one failed:
   - delete every session of the user and its identity index;
   - revoke every indexed `jti`;
   - delete or revoke refresh tokens (legacy `auth:refresh_token:*`, OAuth2 index);
   - inside `security_transition(..., "global_logout", revoke_devices=False)`, bump the OAuth2
     generation;
   - revoke OAuth2 grants;
   - mark the user's API keys `revoked`.
3. Write the audit record, then notify by email.
4. Answer 200, or 503 naming the users and step types that failed.

### Edge Cases & Error Handling

- Unknown user id: reported per user; it does not abort the rest.
- Retry after a 503: already revoked items are not errors.
- Email failure does not change the revocation result; it is logged and reported as not notified.
- Login racing with the invalidation: a session opened after the user's revocation starts may survive.
  The spec must state the ordering guarantee.
- Deployment with neither BasicAuth nor OAuth2: no `access_token_storage` exists, so nothing checks
  `jti`s. The storage has to be provided independently of those backends.
- `middlewares/strategies.py` decodes JWTs without any revocation check; apps using those strategies
  are not covered.

---

## Capabilities

### New Capabilities
- `admin-session-invalidation`: superuser endpoint for a list of users. *If not built*: no way to cut a
  user off on demand.
- `user-credential-indexing`: every issued `jti`, session and refresh token is listed per user. *If not
  built*: SSO and other non-Basic tokens survive invalidation.
- `invalidation-audit-and-notice`: audit record and email. *If not built*: the audit and notification
  requirements are unmet.

### Modified Capabilities
- Password reset and recovery revocation (`SessionRevoker`): wider coverage, same contract.

### Deferred Capabilities
- Deferred: `revoke-single-session` — would need a need to keep a user's other sessions alive.
- Deferred: `self-service-logout-everywhere` — a request to let users do it themselves.
- Deferred: `revoke-all-users` — an incident-response requirement such as a signing-key leak.
- Deferred: `account-disable` — a need to block the next login.
- Deferred: `idp-logout` — a need to end the session at Azure, Google, ADFS or the SAML IdP too.

---

## Impact & Integration

| Affected Component | Impact Type | Notes |
|---|---|---|
| `handlers/` (new admin route) | extends | superuser only |
| `handlers/recovery/revoke.py` | modifies | more credential types, more identities |
| `auth.py` | modifies | index in refresh and ephemeral issuance |
| `backends/{abstract,basic,external,troc,token,noauth}.py` | modifies | index `jti` and session |
| `backends/oauth2/` | depends on | grants, refresh index, generation |
| `invitations/mail.py` + templates | extends | new notice email |
| FEAT-126 (in flight) | conflicts | `auth.py`, `basic.py`; new refresh-binding format |

No new dependencies. New config: maximum users per call.

---

## Code Context

### User-Provided Code

None.

### Verified Codebase References

Checked at `8fd8694` on `dev`.

#### Classes & Signatures
```python
# navigator_auth/handlers/recovery/revoke.py:49
class SessionRevoker:
    async def revoke_user(self, request, user, *, strict: bool = False) -> int:  # line 55

# navigator_auth/handlers/recovery/handler.py:175
    def session_revoker(cls) -> SessionRevoker:

# navigator_auth/security_state/store.py:64
async def increment_generation(conn: Any, user_id: int) -> int:

# navigator_auth/mfa/events.py:36  ("global_logout" allowed at line 22)
async def security_transition(app, user_id, event, *, actor_user_id=None,
                              revoke_devices=True, detail=None, request_id=None)

# navigator_auth/auth.py
async def api_refresh_token(self, request)      # line 427
async def api_create_token(self, request)       # line 481
async def _token_is_revoked(self, payload)      # line 1106

# navigator_auth/backends/basic.py:177
async def _index_user_jti(self, user_id, jti: str, ttl: int) -> None

# navigator_auth/backends/oauth2/code_backend.py
class RefreshTokenStorage        # line 148
    # list_tokens(user_id), revoke_token(refresh_token, reason)
class AccessTokenStorage         # line 352
    # save(record), revoke(jti), is_revoked(jti)
async def revoke_grant(self, user_id: int, client_id: str) -> bool   # line 318
async def list_grants(self, user_id: int) -> list                    # line 332

# navigator_auth/backends/abstract.py:312
async def remember(self, request, identity, userdata, user, record=None)

# navigator_auth/backends/idp/__init__.py:391  (synchronous)
def create_token(self, data=None, issuer=None, expiration=None, audience=None) -> tuple

# navigator_auth/decorators.py:344
def is_superuser(content_type: str = "application/json") -> Callable

# navigator_auth/models.py:143
class UserDevices(Model):   # table user_devices; has `revoked`; token signed with SECRET_KEY, 1460 days, no jti

# navigator_auth/invitations/mail.py:51
async def send_mail(to: str, subject: str, html: str, text: str) -> None

# navigator_auth/abac/audit.py:189
class AuditLog
```

#### Verified Imports
```python
from navigator_auth.handlers.recovery.revoke import SessionRevoker, RevocationError  # handler.py:47
from navigator_auth.security_state.store import increment_generation
```

#### Key Attributes & Constants
- `JTI_INDEX_PREFIX = "auth:user:jti:"` (backends/basic.py:38, duplicated in revoke.py)
- Session keys `session:{id}` and `user:{identity}`; one session id per identity (navigator-session
  Redis storage, sibling repo)
- Legacy refresh key `auth:refresh_token:{token}` → user id, 90 days, no per-user index (auth.py)
- API-key lookup queries `auth.api_keys` (backends/api.py:198)

### Does NOT Exist (Anti-Hallucination)
- ~~`revoke_all_sessions`~~ — no such function
- ~~`CREATE TABLE IF NOT EXISTS auth.api_keys`~~ — no such DDL found in `navigator_auth/*.py`
- ~~An admin "log out user" endpoint~~ — none found by wiki query and text search

---

## Parallelism Assessment

- **Internal parallelism**: limited. Indexing per backend is separable; the revoker, the endpoint and
  the audit and email work depend on it.
- **Cross-feature independence**: conflicts with FEAT-126 (`refresh-token-session-extension-basicauth`,
  in progress) in `auth.py` and `basic.py`.
- **Recommended isolation**: per-spec
- **Rationale**: shared files and a sequential dependency chain. Start after FEAT-126 merges into `dev`.

---

## Open Questions

- [x] Who can call it? — *Owner: Jesus Lara*: superuser only.
- [x] Granularity? — *Owner: Jesus Lara*: everything of the user; a list of users per call.
- [x] Coverage? — *Owner: Jesus Lara*: BasicAuth, SSO, OAuth2 (including consents) and API keys, which are always revoked.
- [x] Cut-off mark or indexing? — *Owner: Jesus Lara*: index every jti.
- [x] Unindexed tokens issued before deployment? — *Owner: Jesus Lara*: accept and document.
- [x] Partial failure? — *Owner: Jesus Lara*: strict, 503.
- [ ] Device tokens (`UserDevices.token`) are JWTs without `jti`, valid 1460 days. From reading the code (not tested), `auth_middleware` accepts them as bearer and never looks at `revoked`, so marking them revoked does not stop them, and they do not expire soon. Check `revoked` for tokens carrying `device_id`, reissue with `jti`, or accept? — *Owner: Jesus Lara*
- [ ] The API-key backend queries `auth.api_keys` but the model is `auth.user_devices`. Which table is live? — *Owner: Jesus Lara*
- [ ] Legacy refresh records have no per-user index. SCAN `auth:refresh_token:*` during invalidation (also covers pre-deployment ones)? — *Owner: Jesus Lara*
- [ ] Pre-deployment SSO, troc and token cookie sessions are keyed by a non-username identity and have no per-user index. SCAN sessions, or include them in the accepted gap? — *Owner: Jesus Lara*
- [ ] May a superuser target themselves or another superuser? — *Owner: Jesus Lara*
- [ ] Where is the audit stored when MFA is not configured (`security_transition` writes none then)? — *Owner: Jesus Lara*
- [ ] Route and batch limit (proposal: `POST /api/v1/users/sessions/revoke`, 100 users) — *Owner: Jesus Lara*
- [ ] Do approved but unexchanged OAuth2 device codes respect the generation? Verify at spec time. — *Owner: spec author*
