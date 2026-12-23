---
type: feature
base_branch: dev
projects: [navigator-auth, navigator-session]
tags: [basic-auth, refresh-token, redis, sessions]
docs:
  policy: required
  pages: [wiki/users/basic-session-renewal.md]
---

# Feature Specification: BasicAuth token renewal and sliding sessions

**Feature ID**: FEAT-126
**Date**: 2026-12-23
**Author**: Codex
**Status**: approved
**Target version**: next feature release

## 1. Motivation & Business Requirements

BasicAuth already returns a refresh token at login. The current refresh exchange identifies a user but does not bind the new token to the original session or extend that session in Redis. The reported failure is observable even when Redis still contains the record and the token is valid. The navigator-session loader computes age from the serialized created field and discards the payload once that age exceeds max_age. Renewing only the JWT or only the Redis TTL leaves the loader able to discard the authenticated user.

### Goals

1. A BasicAuth client can exchange a refresh token while its original session is live, including after the access token expires.
2. A client with an authenticated, open BasicAuth session can request a new token and extend the same session.
3. Successful renewal advances the server-side session deadline, Redis expiry and, for cookie clients, browser cookie expiry consistently. Revoked or expired sessions cannot be restored by either operation.

### Non-Goals

OAuth provider credentials, changes to OAuth2 grants, and automatic session extension on ordinary application requests are outside scope.

## Governing Decisions

Decision audit is not configured in this repository.

## 2. Architectural Design

### Overview

At successful password login (including completion of its MFA challenge), bind the opaque refresh credential to both the authenticated user and the exact server-side session. Use the existing identity provider for token generation. A refresh request presents the opaque credential by JSON body to `POST /api/v1/auth/token`. It must work without a valid access JWT. A renew request authenticates the existing session. Both operations require the original, live BasicAuth session and an active user at the time of renewal.

### HTTP contracts

- `POST /api/v1/auth/token` accepts a JSON object with a nonempty string `refresh_token`. New Basic credentials authorize exchange without a cookie. A cookie identifying another session must never be rebound or renewed.
- `POST /api/v1/token/create` keeps its ephemeral issuer, 30-minute default upper bound and four response fields (`token`, `expires_in`, `expires_at`, `token_type`). For a verified live Basic session it also slides the session deadline. It does not rotate the outstanding refresh credential. Existing supported non-Basic callers retain their ephemeral-token behavior without the Basic session extension.
- A legacy scalar refresh record needs independently authenticated proof of a live **Basic** session for the same user. The scalar alone, or lookup by username, is insufficient. Verify provenance from trusted session/login metadata, apply cookie CSRF when applicable and consume the legacy record exactly once by value-checked deletion. Missing proof returns 401 and requires login. If stores differ, consume the validated legacy record before committing a new binding. A failure in between requires login and must not yield credentials or extend the session. Tag newly issued non-Basic bindings with a separate format to keep their existing exchange distinguishable. Deploy updated readers across the fleet before enabling new writers or migrating scalar records.

### Integration Points

| Operation | Required outcome |
|---|---|
| Login | Persist the binding before returning a usable refresh credential. A challenge awaiting MFA cannot receive one. |
| Refresh | Atomically consume the old credential, bind its successor and advance the original session. Return the existing token, refresh_token, expires_in, expires_at and token_type fields. |
| Renew | Require a credential identifying the live session. Authorizing an IP, accepting a supplied session ID, or recreating a session from an access token does not establish eligibility. Apply existing CSRF checks to cookie-authenticated requests. |
| Lifetime | At successful commit time, set the deadline to now plus the configured session storage max_age, bounded by any earlier absolute policy deadline. Cap each credential at its own configured lifetime and the applicable session deadline. |
| Redis | Refresh the TTL on the exact session record and matching identity index. Check the stored age before renewal and advance the timestamp used by the loader. Retain the identity, vault, MFA state and original sign-in time separately from the sliding activity timestamp. |
| Browser | Return the session cookie with the same SID, configured cookie attributes and the effective remaining session lifetime when the request uses that cookie. A token-only exchange must not set a login cookie in an unrelated browser. |

Treat concurrent refreshes of one credential as competing writes. Exactly one may succeed. Check the SID, user, live session and current credential again at commit. A reset, logout, competing login or changed identity index must not be undone by a later write or middleware save. Return 400 on malformed input, 401 on invalid credentials or expired session, 403 on a disabled account or failed CSRF, and 503 on required storage failure. Never include a token in an error or log. Preserve the existing claims, revocation index and authentication provenance of renewed tokens. A password-only session cannot acquire stronger MFA claims.

### Data Models and persistence

For newly issued Basic credentials, use a distinct wire-format version and a digest-indexed binding in the **session Redis pool**. The binding contains the user ID, SID and a random login generation recorded at successful Basic login. Rotate it in the same Redis transaction as the session deadline and identity-index expiry. The generation distinguishes separate logins even if storage reuses a SID. Preserve the existing opaque secret generator. Only server-issued provenance selects this flow. Other newly issued backends keep their own contracts. Keep raw refresh secrets out of the stored session payload and binding keys.

Watch the session, binding and identity-index keys before validating and updating their values. If an unrelated session write wins, reload and revalidate within a bounded retry. If another refresh won, reject the spent credential. A lost HTTP response after a committed refresh leaves the old credential spent. Persist refreshed access-token revocation metadata before exposing the new token. Never rewrite a deleted record on retry. Ensure the outer middleware cannot overwrite the renewed fields with a pre-renewal session snapshot.

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses / gap | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1. Session persistence | R7 | Existing age check and Redis codec (§6). No conditional renewal transaction or persisted sliding deadline. | Goals 2–3 | Loader rule, transaction and guarded save | 100 |
| M2. BasicAuth issuance and renewal | R7 | Existing login, ephemeral issuer and JTI index (§6). No session-bound rotation. | Goals 1–3 | Binding, migration and HTTP integration | 135 |

#### Delegation-eligible modules

| Module | Eligible? | Contract |
|---|---|---|
| M1 | Yes | Fixed storage format, transaction preconditions, legacy loading and clock tests below. |
| M2 | Yes, after M1 | Existing routes, response fields, migration order and error mapping fixed in §2. |

### Module 1: Session persistence (navigator-session)

Keep serialized `created` immutable. Persist an absolute UTC epoch-seconds `renewal_expires_at` on explicit renewal. On load validate a present deadline before exposing data. At or after that instant the session is expired. A malformed deadline fails closed. For existing rows without that field, preserve the current created/max_age rule. Reserve the field for trusted writes and ignore it in generic userdata merges. Do not infer renewal from last_visit, JWT expiry or ordinary reads.

Add the following RedisStorage interface. Its callback participates in the same watched Redis pipeline, checks auth-owned predicates and queues auth writes in the transaction. Storage owns WATCH/retry, serialization, checking that the identity index still maps to the SID, and advancing the deadline and both TTLs. The callback has a read phase before MULTI and returns a synchronous command-queueing function. Re-run it on each attempt. A negative result aborts before MULTI. Restrict retries to conflicts with a still-live session. Distinguish invalid state from infrastructure failure.

```python
# SessionData.__init__, verified: ../navigator-session/navigator_session/data.py:77
def __init__(self, *args, data=None, new=False, id=None, identity=None, max_age=None) -> None:
    """Load a trusted sliding deadline or apply the legacy age check."""

# New method on RedisStorage, verified class: ../navigator-session/navigator_session/storages/redis.py:18
async def renew_session(self, session_id, identity, *, deadline, prepare) -> bool:
    """Return true only on commit. Reject expired, replaced or mismatched sessions.
    Await prepare(pipeline, snapshot) for an extra predicate and queued writes.
    Propagate storage errors. Never create a missing session or identity index.
    """
```

A normal save of an existing explicitly renewed session must preserve the latest committed deadline and use its remaining TTL. Fence updates against deleted records, changed generation and stale snapshots (including requests that loaded before the first renewal). Keep cookie Max-Age within the same remaining lifetime. New-session creation retains its explicit creation path.

### Module 2: BasicAuth issuance and renewal (navigator-auth)

Use the RedisStorage renewal transaction for both endpoints. On refresh the prepare callback watches the exact binding and checks user, generation and provenance before queuing credential rotation. On ephemeral renew it verifies the authenticated generation without consuming the refresh credential. Keep an unspent refresh binding available through renewed session windows up to its own credential expiry; ephemeral renewal does not reissue it. At login initialize a generation only after successful Basic authentication and restrict it to password/MFA sessions. Preserve independent caps on externally authenticated sessions. Ensure middleware cannot synthesize a replacement session while authenticating either renewal path.

```python
# verified: navigator_auth/backends/basic.py:192
async def open_session(self, request: web.Request, user: dict, extra=None, expiration=None) -> dict:
    """Preserve login provenance and initialize the Basic login generation."""

# AuthHandler, verified: navigator_auth/auth.py:545, :427, :481
async def finalize_login(self, request: web.Request, userdata: Any) -> web.Response:
    """Persist eligible refresh binding before publishing credentials."""
async def api_refresh_token(self, request: web.Request) -> web.Response:
    """Require live bound session or verified legacy proof, rotate once, fail closed."""
async def api_create_token(self, request: web.Request) -> web.Response:
    """For verified Basic sessions issue an ephemeral JWT only after durable renewal."""
```

## Worktree Strategy

Isolation: per-spec in navigator-auth, with a companion feature branch/worktree in navigator-session. M2 depends on M1's storage API and released dependency floor. No shared source files between modules. Exclusive resource: publication of the navigator-session dependency release. Link both changes to FEAT-126. Run joint tests against paired checkouts before release and again against the published dependency before merging M2.

## 4. Test Specification

### Unit Tests

At time t0 persist a Basic session with its serialized creation timestamp. Renew at t0 + window − 5. Advance to t0 + window + 1 and load the persisted bytes through the installed SessionData constructor. Assert the user and unrelated data survive. Repeat without renewal while independently keeping the Redis key alive and prove the loader discards the old payload. Preserve the original sign-in timestamp for audit and freshness checks while advancing the loader’s effective age reference only on authorized renewal. Check a second renewal across a second window.

Upstream gate (run from navigator-session): `pytest tests/test_session_data.py tests/test_redis_load_session_merge.py`. Exercise old rows, immutable created, malformed and exact-boundary deadlines, stale writes, atomic aborts and repeated renewals. For navigator-auth, cover legacy migration with and without proof, wrong user, spent credential, distinct Redis pools and interrupted migration. Verify identical ephemeral response fields and retention of an outstanding refresh token after ephemeral renew.

### Integration Tests

Use the real aiohttp middleware chain and Redis. Log in, capture the SID and session data, age the stored session close to expiry and shorten its TTL consistently. Exercise each renewal path. From a fresh client request after the original deadline, read a protected resource using the renewed credential and verify the same SID and user. Measure TTL on both Redis records, allowing for elapsed test time. Verify cookie attributes, effective deadline and preservation of unrelated session data. Include replay, concurrent exchanges, logout, password reset, disabled user, session mismatch and a Redis failure before commit. Test cookie-only renew with valid and missing CSRF proof.

### Validation Contract

tests:
- tests/test_basic_auth.py
- tests/test_basic_open_session.py
markers: none

## 5. Acceptance Criteria

- [ ] A live Basic session outlasts its original deadline after either operation. The same SID loads the same user and vault. An unrenewed control session expires.
- [ ] Redis session and user-index TTLs agree with the effective deadline within two seconds in a local integration test. Access-token expiry and browser cookie expiry respect the deadline.
- [ ] Exactly one concurrent exchange succeeds. Replaying a spent refresh token cannot advance either TTL.
- [ ] Failed authentication, expiry, logout and failed persistence cannot return usable credentials or extend a different session.
- [ ] Password-reset revocation also covers the new access token. A fresh password login cannot reactivate a refresh token from an earlier login using the same SID.
- [ ] Both cookie and headless clients are covered at the public HTTP boundary.

- [ ] The fix ships in navigator-session. A renewed session with an old created timestamp loads through RedisStorage. Expired and malformed records yield no authenticated data even if Redis still retains the key.
- [ ] Existing scalar credentials migrate once with valid live Basic proof or require fresh login. The deployment documentation covers non-Basic legacy scalar records.
- [ ] The published navigator-auth dependency floor includes the upstream fix. Both repositories pass their specified suites together.

## 6. Codebase Contract

Verified against `13099817aea2ab963c350f2b50a056930a4e67e2` and navigator-session `323cfaaf1896dbdbad6b47feafc4fb06996a0693` (1.1.2).

| Existing contract | Verified at |
|---|---|
| Password login constructs JWT payload with user and SID, registers JTI, returns refresh token and default method | navigator_auth/backends/basic.py:241, :254, :275, :285 |
| Refresh currently loads a scalar user ID and rotates by separate delete and set operations | navigator_auth/auth.py:443, :464 |
| Existing authenticated token creation calls the ephemeral issuer | navigator_auth/auth.py:481, :494 |
| Login finalization stores the scalar for 90 days in the application Redis connection | navigator_auth/auth.py:545, :587 |
| Access token issuer supplies exp, iat and fresh jti | navigator_auth/backends/idp/__init__.py:412 |
| Cookie CSRF policy and enforcement | navigator_auth/middlewares/csrf.py:66 |
| Password reset deletes the session via the username index and revokes registered JTIs | navigator_auth/handlers/recovery/revoke.py:73, :94 |
| Session records and user index are created in the session pool, which may differ from app Redis | ../navigator-session/navigator_session/storages/redis.py:296, :325, :329 |
| Loading honors serialized created timestamp and max_age | ../navigator-session/navigator_session/data.py:99 |
| Middleware can save a changed request session after handler return | ../navigator-session/navigator_session/middleware.py:46 |
| Live app fixture exercises BasicAuth and the HTTP server | tests/test_basic_auth.py:71 |

### Verified Imports

`from navigator_session import SESSION_ID` (navigator_auth/backends/basic.py:11), `from ..libs.expiry import expiry_fields` (navigator_auth/backends/basic.py:29). Existing ephemeral issuer signature is `create_ephemeral_token(self, data: dict = None, expiration: int = 1800) -> tuple` (navigator_auth/backends/idp/__init__.py:328).

### Does NOT Exist

`rg 'def (renew_basic_session|rotate_basic_refresh)' navigator_auth` found no session-bound renewal primitive. The search for `renew_session|renewed_at|renewal_expires_at` in navigator-session source also returned no renewal primitive. The existing user-ID exchange and ordinary session save cannot perform a conditional rotation with a sliding session deadline.

### Edit Sites (Blueprint Anchors)

| File | Action | Verbatim anchor | Verified at | Occurrences |
|---|---|---|---|---|
| navigator_auth/auth.py | MODIFY | `async def api_refresh_token(self, request: web.Request) -> web.Response:` | navigator_auth/auth.py:427 | 1 |
| navigator_auth/backends/basic.py | MODIFY | `async def open_session(` | navigator_auth/backends/basic.py:192 | 1 |
| tests/test_basic_auth.py | MODIFY | `async def live_app():` | tests/test_basic_auth.py:71 | 1 |
| ../navigator-session/navigator_session/data.py | MODIFY | `created = data.get('created', None) if data else None` | ../navigator-session/navigator_session/data.py:99 | 1 |
| ../navigator-session/navigator_session/storages/redis.py | MODIFY | `async def save_session(` | ../navigator-session/navigator_session/storages/redis.py:247 | 1 |
| ../navigator-session/tests/test_session_data.py | MODIFY | `class TestSessionInitialization:` | ../navigator-session/tests/test_session_data.py:56 | 1 |
| ../navigator-session/tests/test_redis_load_session_merge.py | MODIFY | `class TestLoadSessionMerge:` | ../navigator-session/tests/test_redis_load_session_merge.py:55 | 1 |
| pyproject.toml | MODIFY | `"navigator-session>=1.1.1",` | pyproject.toml:53 | 1 |

## 7. Implementation Notes & Constraints

Deploy the first navigator-session release containing M1 before enabling M2. Raise the dependency floor in pyproject.toml:53 to that actual published version. The local editable override at pyproject.toml:155 is for joint testing. Reuse the installed Redis client (navigator-session/pyproject.toml:36). Deployment order matters: a worker running the old loader can discard data after the original window. During rollback, disable renewal before removing reader support, and require login for sessions beyond the old window.

## Consequences

## 8. Open Questions

- [x] Which failure must the regression cover? A renewed token remains valid but navigator-session discards the Redis-backed session data based on its age.
- [x] Renew extends the open Basic session through the existing ephemeral-token endpoint and preserves the response shape.
- [x] Migrate legacy credentials with independent proof of a live Basic session for the same user. Otherwise require login.
- [x] The loader and Redis persistence fix belongs in navigator-session and is a required deliverable.

## 9. Design Research Cross-Check

Skipped. Direct request with notes and no accepted brainstorm, proposal or completed intake.

## 10. Documentation

Create `wiki/users/basic-session-renewal.md` with request and response examples for refresh and authenticated renew, the interaction between access expiry, session age and Redis TTL, rotation, migration and the conditions requiring a fresh login.

## Revision History

| Version | Date | Change |
|---|---|---|
| 0.1 | 2026-12-23 | Initial design and loader regression contract. |
