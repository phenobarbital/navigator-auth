---
type: feature
base_branch: dev
projects: [backends, handlers, middlewares]
tags: [troctoken, aes-gcm, key-rotation, security, breaking-change]
docs:
  policy: required
  pages: [wiki/users/troctoken-v2.md]
  api_modules: [navigator_auth.backends.troc, navigator_auth.libs.troctoken, navigator_auth.middlewares.troc]
---

# Feature Specification: TrocToken v2 — AES-256-GCM and mandatory key replacement

**Feature ID**: FEAT-134
**Date**: 2026-12-26
**Author**: Codex for Jesus Lara
**Status**: approved
**Target version**: navigator-auth 1.0.0 (breaking change from 0.30.9)

> **Amendment (2026-12-26, PR #705).** The first version of this spec retired the `?auth=` query transport and
> the `redirect_uri` link login together with the v1 format. That was never requested: only the wire format and
> the keys change. A v2 token travels in `?auth=`, as in v1, and `redirect_uri` on a query login redirects as
> before; the `Authorization: TrocToken` header is an additional transport. `TROCTOKEN_REDIRECT_URI` is kept.
> `gen_token` stays POST only and returns no URI. The sections below are corrected accordingly.

## 1. Motivation & Business Requirements

### Problem Statement

Treat all pre-v2 TrocToken keys and credentials as compromised. Stop issuance and acceptance immediately, independently of the release date. No old token, key, session or derivative credential in scope can establish trust in the replacement. Expiry and single-use checks alone cannot restore the authority of a shared secret. Operational evidence and affected identities stay in the restricted incident record.

Navigator currently issues RNCryptor hex and validates synchronously on the event loop. Local measurements on 256-byte synthetic JSON put median authenticated decoding at 156.6 ms for the current implementation and about 3 µs for a minimal AES-GCM prototype. This motivates measuring the full v2 profile independently. These figures exclude HTTP, key selection, identity and session work.

### Goals

- G1. Ship a major release with one v2 wire contract and a hard cut across all issuers, login paths and both middleware paths.
- G2. Use AES-256-GCM with fresh independent keys, authenticated key identifiers, bounded planned rotation and immediate emergency withdrawal.
- G3. Bind each credential to an issuer, authorized subject, recipient and purpose. Enforce one login per ticket and keep the `?auth=` query transport of v1 (see Amendment).
- G4. Separate the legacy shared-secret consumers and require containment, revocation evidence and safe recovery before reopening.
- G5. Give operators and partners a testable protocol, performance evidence and an offline cutover procedure.

### Non-Goals (explicitly out of scope)

- No dual reader, grace period for v1, rewrapping, exchange of old credentials, configuration escape hatch or rollback to legacy acceptance. No claim about the root cause of compromise.
- No redesign of other protocols or of the generic Cython cipher. Keep existing API-key encoding separate from the new TrocToken protocol.
- Deferred: opaque browser-link exchange. TrocToken links (`?auth=` with `redirect_uri`) keep working as in v1; replacing them with an opaque exchange requires its own approved design.
- Deferred: asymmetric issuer signatures. Only trusted issuers and trusted validators may hold symmetric keys. A verifier that must never mint credentials cannot receive one.

---

## 2. Architectural Design

### Overview

The cut is a change of trust and wire format. The transport is unchanged: `?auth=` in the query, with the `Authorization: TrocToken` header as an addition. Deny v1 even when it is well formed, recent and previously unused. A v2 reader never invokes `Cipher`, PBKDF2, JWT decoding, a second key or another backend after a failed TrocToken attempt. Retain the Python backend name and existing non-TrocToken authentication flows.

### Component Diagram

```text
Independent secret provisioning → immutable process key ring → v2 codec
Admin POST → local login issuer → compact JWE → login (`?auth=` or header) → identity check
  → Redis single-use claim → existing session + indexed JWT + refresh binding
Partner issuer → access JWE → backend middleware or standalone strategy → authorized user
Incident controller → fence traffic → withdraw keys + revoke derivatives → verify → reopen
```

### Integration Points

| Surface | Required v2 behavior |
|---|---|
| `POST /api/v2/user/gen_token/{userid}` | Replace GET and HEAD issuance. Require the existing authenticated superuser session and applicable CSRF protections. Resolve an active user from storage. Issue only a local login ticket. Return JSON with `token` and integer `expires_at`, no URI. Never accept issuer, purpose or key choices from the caller. |
| `GET` or `POST /api/v1/login` | The ticket in `?auth=<compact-JWE>` (GET or POST), or in one `Authorization: TrocToken <compact-JWE>` header (POST only), over TLS; never both. Optional matching `X-Auth-Method: TrocToken`. Select this path before backend iteration. Reject a conflicting selector, duplicate headers, a repeated or empty `auth` parameter, a header credential on GET, `X-Token` substitution, or `redirect_uri` with a header credential. `?auth=` with no backend enabled answers 403, never 500. With `redirect_uri` on a query login, answer the v1 token redirect through the trusted-redirect gate; an empty target uses `TROCTOKEN_REDIRECT_URI`. Otherwise return the existing successful login JSON. |
| Backend middleware and standalone middleware | Require the same credential (`?auth=` or the header) with purpose `access` on Troc-protected requests. Reusable only until expiry or key withdrawal. Reject login tickets. Keep established route exclusions and explicitly leave the login endpoint to the login handler. Read `?auth=` only when the request has no `Authorization` header, and strip it before the handler. No X-Token extraction. Unrelated requests retain their routing and independent authentication requirements. |
| Failures | Malformed, expired, wrong-purpose, unauthorized subject, unknown/retired key and replay produce the same 401 for a presented Troc credential. Forbidden transport or conflicting selectors produce 403. Missing credentials on a protected standalone route remain 403. Unavailable identity, replay or required key service produces 503 with no credentials. Keep MFA signals and throttling terminal. Apply `Cache-Control: no-store` to issuance and login responses, including failures. |
| Observability | Record bounded result codes, operation and locally recognized key IDs only. Never log raw headers, secrets, URLs containing credentials, plaintext, untrusted identifiers or library exception text. Redact at ingress and in telemetry. No secrets in configuration diagnostics or object representations. |

### Data Models

**Provisioning.** Load `TROCTOKEN_KEYRING` as a secret JSON document injected by the deployment secret manager. Parse once per process during startup or explicit standalone construction. No secret file discovery, network fetch by token input or per-request KMS call. Use an immutable validated snapshot. Only enable the local issuer when the Troc backend is enabled and its issuance key exists. The backend owns one codec instance exposed as `TrocToken.codec` to the admin handler via `request.app["auth"].get_token_backend()`. A disabled feature must not require Troc secrets merely to import the package.

| Field | Constraints |
|---|---|
| `audience`, `local_issuer`, `keys` | Deployment-specific nonempty audience and issuer strings, 1–64 key records. Reject duplicate JSON members, unknown fields and empty identifiers. |
| `kid`, `issuer`, `purpose` | Globally unique, never recycled key ID within the deployment, ASCII `[A-Za-z0-9_-]{1,64}`. Bind each record to one exact issuer, the configured audience and either `login` or `access`. |
| `state`, `accept_until` | Exactly one active key per configured issuer and purpose. A retiring key requires integer UTC seconds for both `issue_cutoff` and the fixed deadline `accept_until`, with `issue_cutoff < accept_until <= issue_cutoff + 330`. Accept only while `now < accept_until`. Active keys omit both timestamps. No key material for withdrawn keys. Unknown, absent and expired keys are denied. Fence a disabled issuer by removing its whole group. |
| `key`, `subjects` | Canonical unpadded base64url of exactly 32 independent CSPRNG bytes. Each external issuer requires an explicit nonempty allowlist of positive local user IDs. Only the local superuser-controlled login issuer may omit that list. Check the trusted record before identity lookup. No wildcard from the payload. |

Generate keys independently per environment, issuer, purpose and generation. Never derive from, truncate, pad or import a legacy secret. Reject reused key bytes under different IDs and equality with configured signing, device, recovery or legacy secrets, comparing raw bytes and equivalent canonical representations. Enforce historical uniqueness and environment separation in the provisioning inventory. Remove the `AUTH_TOKEN_SECRET` fallback. Require that setting explicitly for partner JWT consumers. Introduce `AUTH_DEVICE_API_KEY` as a separate 32-byte ASCII secret compatible with the existing device cipher. Fail the affected consumer closed on missing or shared material, without disabling unrelated backends. Remove the obsolete HMAC fallback label. Retired `PARTNER_KEY`, `CYPHER_TYPE`, `TROCTOKEN_REQUIRE_JTI` and `TROCTOKEN_REDIRECT_URI` have no authority over v2.

**Wire profile.** Use only [JWE Compact Serialization](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.1) with [direct encryption](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.5) and [A256GCM](https://www.rfc-editor.org/rfc/rfc7518.html#section-5.3). The profile is closed. Use the existing `cryptography` AESGCM primitive, never implement AES or authentication manually.

1. Bound the ASCII input to 4096 characters before parsing. Exactly five dot-separated segments, `protected..iv.ciphertext.tag`. The encrypted-key segment is empty. Require canonical unpadded base64url everywhere else, nonempty ciphertext, 12-byte IV and 16-byte tag. Reject noncanonical forms, invalid UTF-8, duplicate JSON members and non-finite numbers. Preserve case.
2. Protected JSON contains exactly `alg=dir`, `enc=A256GCM`, `typ=troctoken-v2` and `kid`. No negotiation, compression or remote lookup. The AAD is the original protected segment's ASCII bytes. Select one locally configured candidate by ID. Authenticate before trusting claims or reaching a store.
3. Issue a fresh CSPRNG 96-bit nonce for every encryption. Enforce the [NIST SP 800-38D §8](https://csrc.nist.gov/pubs/sp/800/38/d/final) random-IV usage ceiling across all writers sharing the key. Allocate per-deployment issuance quotas from a recorded per-key budget below 2³² invocations, including replacements and restarts. Stop issuance on exhaustion or inability to establish a safe remaining allocation. Never count only successes or reset a budget on restart.
4. Plaintext is a UTF-8 JSON object. Require `iss`, `aud`, `purpose` exactly matching trusted context, `sub` as a canonical positive decimal user ID string in signed 64-bit range, `iat` and `exp` as integer epoch seconds (reject booleans), and `jti` as 16 random bytes serialized as canonical unpadded base64url. Default and maximum `TROCTOKEN_MAX_AGE` are 300 seconds, configurable downward only. Require `iat <= now + 30`, `iat < exp <= iat + max_age` and `now < exp`. Never tolerate skew after expiry. Reject inherited 30-day settings at enabled startup.
5. The local issuer sends only these fields. Reserve `local_issuer` for Navigator and restrict it to login. External issuers cannot register as local. Permit configured supplemental profile claims only from the existing safe display fields `firstName`, `lastName` and `timestamp`. Ignore every other supplemental field, never allow a setting to authorize privilege claims. Never merge protocol fields. The user record owns identity, email, roles, state and permissions.
6. Resolve `sub` with `validate_user(userid=...)` and verify active state and record identity. Claim the validated login `jti` atomically using the existing Redis helper before session or token creation. Namespace its input by v2, issuer and purpose using an unambiguous encoding, excluding `kid` so rotation cannot reset replay protection. Preserve the existing expiry margin. Never reopen a spent ticket on downstream failure.

### Rotation, containment and release sequence

- **Now, independently of implementation.** Operations fences legacy issuance, login and both middleware paths at ingress and on internal routes. Drain in-flight work and disable stale replicas. Preserve restricted evidence. Inventory every holder and fallback consumer, contain the source of exposure and revoke legacy keys. Do not wait for v2 or for TTL expiry.
- **Before trust resumes.** Reissue partner JWTs and device credentials affected by shared secrets. Apply the existing administrative session invalidation workflow to the full affected population, expanding to all potentially affected accounts when attribution is incomplete. It also removes OAuth grants and device credentials and may send notifications. Obtain incident-owner authorization for the population and side effects. Inspect every result, reconcile missing accounts, retry partial failures and verify cookies, indexed JWTs and refresh credentials fail across replicas. Handle unindexed credentials, independent verifiers and trusted-device grants separately. Keep affected surfaces closed until evidence is complete. A key change alone cannot invalidate sessions.
- **First deployment.** Provision only new keys from a clean environment. Distribute to authenticated partners out of band. Fence mixed fleets. Require all workers and integrations to report the approved release and secret generation, pass positive v2 and negative v1 checks, and account for revocations. Reopen only verified cohorts. Roll back to a known safe v2 build with current keys or keep the feature disabled. No downgrade or restoration of revoked material from backup.
- **Planned v2 rotation.** Quiesce the affected cohort, drain issuance, switch the immutable secret snapshot on all instances and restart. The previous healthy key may verify only until the last permitted issue time plus 300 seconds and 30 seconds skew. Record that issue cutoff alongside the retirement deadline and reject retiring-key tickets with `iat` beyond the cutoff plus 30 seconds. Enforce the deadline on each read and remove the entry afterwards. Block traffic on inconsistent snapshots. Reissue with the new active key only. Keep consumed JTIs across the switch.
- **Emergency v2 rotation.** Fence the affected cohort first. Remove the compromised ID and bytes immediately with zero overlap. Rotate affected credentials and revoke derivatives as above. Exclude stale workers, old snapshots and in-flight responses before reopening. This is an operational barrier with coordinated restart, not a promise of instantaneous cache propagation. Test both procedures in staging.

### New Public Interfaces

The HTTP contract above and the §3 signatures are exhaustive. Keep implementation helpers package-local. No key-management HTTP API or automatic incident actions.

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1 | R7 | Settings verified: `navigator_auth/conf.py:405`. Does NOT Exist `TrocKeyRing`, query: `rg 'class TrocKeyRing' navigator_auth` | G2, G4, AC2–3 | Validated snapshot and separation checks | ~120 |
| M2 | R7 | AESGCM from `pyproject.toml:60` and verified: `navigator_auth/libs/token_age.py:19`. Does NOT Exist `TrocTokenCodec`, query: `rg 'class TrocTokenCodec' navigator_auth` | G1–3, AC1–5 | Closed JWE profile and claim validation | ~155 |
| M3 | R7 | Login verified: `navigator_auth/backends/troc.py:183`. Does NOT Exist `extract_troc_v2`, query: `rg 'def extract_troc_v2' navigator_auth` | G1, G3, AC1, AC4–6 | Terminal dispatch, identity and replay enforcement | ~80 |
| M4 | R7 | Strategy verified: `navigator_auth/middlewares/strategies.py:145`. Does NOT Exist `require_troc_access`, query: `rg 'def require_troc_access' navigator_auth` | G1, G3, AC1, AC5–6 | Access-only validation and identity binding | ~45 |
| M5 | R7 | Issuer verified: `navigator_auth/handlers/users/session.py:78`. Does NOT Exist `issue_troc_login`, query: `rg 'def issue_troc_login' navigator_auth` | G1–5, AC6–9 | POST issuance, release and operator guide | ~35 |

Totals: 5 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 0 · new 5 · deferred 2 · est. new LOC 435

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | no | Strict snapshot, consumer-local checks, ConfigError | Secret provisioning and lifecycle review |
| M2 | no | Fixed `dir` / `A256GCM`, InvalidAuth | Protocol and interoperability review |
| M3 | no | Login dispatch (`?auth=` or header), deny on failure, Redis before session | Auth and MFA ordering |
| M4 | no | Access only across two middleware paths | Identity authorization review |
| M5 | yes | POST route, existing superuser guard, §2 JSON/403/503, §10 checklist | — |

### Module 1: Key policy and independent consumers

- **Path**: `navigator_auth/libs/troc_keys.py` (new), `navigator_auth/conf.py`, `navigator_auth/libs/hmac_keys.py`, `navigator_auth/backends/api.py`, `navigator_auth/models.py`, `navigator_auth/backends/token.py`, `navigator_auth/handlers/partners.py`, `tests/test_hmac_key_strength.py`
- **Depends on**: existing configuration only
- **Responsibility**: Keep the key record private. Validate without mutating configuration. For issuer quotas use a finite deployment allocation per issuing process supplied by the provisioning system in `TROCTOKEN_ISSUE_BUDGET`. Each fresh process needs a fresh allocation debited before startup, including on restart. This positive integer is bounded by the remaining issuance budget and managed outside the static key snapshot. A missing allocation disables issuance. Never reuse a static allocation across worker restarts or fork an initialized issuer. Validators require none. Consume one unit atomically before encryption.

**Interface Skeleton**

```python
class TrocKeyRing:
    """Hold only validated keys and issuer policy. Redact secrets in every diagnostic."""
    @classmethod
    def from_config(cls) -> "TrocKeyRing":
        """Reject invalid enabled configuration with a secret-free ConfigError."""
    def issuing(self) -> tuple[str, bytes]:
        """Reserve one local login encryption and return active kid and key, or fail closed."""
    def resolve(self, kid: str, purpose: str, now: int) -> tuple[str, bytes, frozenset[int] | None]:
        """Return trusted issuer, key and subject policy for one accepted entry or raise InvalidAuth."""

def configured_hmac_keys() -> dict[str, str | bytes | None]:  # verified: navigator_auth/libs/hmac_keys.py:20
    """Report actual HMAC settings only, without the retired partner fallback label."""
async def on_startup(self, app: web.Application):  # APIKeyAuth verified: navigator_auth/backends/api.py:47
    """Require the independent device secret before enabling API keys."""
def __post_init__(self) -> None:  # UserDevices verified: navigator_auth/models.py:157
    """Create missing device credentials with the same validated device secret or fail closed."""
async def on_startup(self, app: web.Application):  # TokenAuth verified: navigator_auth/backends/token.py:62
    """Require an explicit independent partner JWT secret or raise ConfigError."""
async def _get_token(self, value, column, data):  # verified: navigator_auth/handlers/partners.py:59
    """Check issuer configuration before signing. Never expose a secret in errors."""
```

### Module 2: V2 codec

- **Path**: `navigator_auth/libs/troctoken.py` (new), `tests/test_troctoken_iat.py`
- **Depends on**: M1 for trusted selection
- **Responsibility**: Use `AESGCM.encrypt/decrypt`, splitting and rejoining the tag only for JWE framing. Pure verification takes one clock sample. No general JOSE API.

**Interface Skeleton**

```python
class TrocTokenCodec:
    """Validate the closed §2 profile, independent of HTTP and storage."""
    def __init__(self, ring: TrocKeyRing, max_age: int):
        """Reject lifetimes outside 1..300 seconds before service starts."""
    def issue_troc_login(self, user_id: int) -> tuple[str, int]:
        """Issue for one validated local user. Return compact ticket and exp or fail closed."""
    def open(self, token: str, *, purpose: str) -> dict:
        """Authenticate once, enforce issuer, audience, subject, purpose and time, project safe fields or raise InvalidAuth."""
```

### Module 3: Login dispatch and backend

- **Path**: `navigator_auth/auth.py`, `navigator_auth/backends/troc.py`, `tests/test_troctoken_iat.py`, `tests/test_troctoken_claims.py`, `tests/test_troctoken_jti.py`, `tests/test_mfa_auth_login_integration.py`
- **Depends on**: M2
- **Responsibility**: Own the backend's shared transport helper. Keep an initialized codec on the enabled backend only. Define the shared extractor in `navigator_auth/backends/troc.py` and check for import cycles before binding the middleware. Preserve session indexing, MFA signals, callback and error semantics except as specified. Remove legacy credential decoding. Keep the `?auth=` transport and the `redirect_uri` redirect. Update existing security tests to exercise both transports.

**Interface Skeleton**

```python
codec: TrocTokenCodec  # TrocToken instance attribute initialized at startup, verified: navigator_auth/backends/troc.py:77

def extract_troc_v2(request: web.Request) -> str | None:
    """Parse one TrocToken header. Decline unrelated traffic and reject ambiguous Troc inputs with 403."""
async def api_login(self, request: web.Request) -> web.Response:  # verified: navigator_auth/auth.py:1075
    """Route explicit Troc attempts (``?auth=`` or header) terminally. No implicit Troc iteration."""
async def _login_token(self, request: web.Request):  # verified: navigator_auth/auth.py:553
    """Map rejection to 401 and preserve MFA, throttling and 503 without leaking causes."""
async def on_startup(self, app: web.Application):  # verified: navigator_auth/backends/troc.py:77
    """Load v2 codec and replay pool or fail startup. Never initialize a legacy reader."""
async def get_payload(self, request: web.Request):  # verified: navigator_auth/backends/troc.py:94
    """Extract the v2 token (``?auth=`` or header) and enforce login transport on login requests."""
async def get_token(self, token: str, *, purpose: str) -> tuple[dict, int]:  # verified: navigator_auth/backends/troc.py:106
    """Return validated claims and subject ID or raise InvalidAuth without plaintext."""
def _merge_claims(self, userinfo: dict, claims: dict) -> dict:  # verified: navigator_auth/backends/troc.py:135
    """Project allowed display fields only and preserve store precedence."""
async def _consume_token(self, data: dict) -> None:  # verified: navigator_auth/backends/troc.py:155
    """Require and atomically spend a scoped login jti. Reject reuse or return 503 on store failure."""
async def authenticate(self, request):  # verified: navigator_auth/backends/troc.py:183
    """Resolve and authorize a login subject before consumption and session issue. Deny invalid credentials."""
```

### Module 4: Middleware enforcement

- **Path**: `navigator_auth/backends/troc.py`, `navigator_auth/middlewares/strategies.py`, `navigator_auth/middlewares/troc.py`, `tests/unit/middlewares/test_strategies.py`, `tests/unit/middlewares/test_backward_compat.py`
- **Depends on**: M2 and M3
- **Responsibility**: Remove import-time `CIPHER` and arbitrary cipher injection. Retain the standalone import name. Require a trusted standalone `user_fn` to return the matching active identity for the authorized subject or deny. Its argument changes from decrypted text to projected claims. Never treat a Troc failure as an ordinary session JWT.

**Interface Skeleton**

```python
async def check_credentials(self, request: web.Request, userid: int, data: dict):  # verified: navigator_auth/backends/troc.py:263
    """Require the active matching user from storage, deny mismatch, propagate unavailable storage as 503."""
async def auth_middleware(self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]) -> web.StreamResponse:  # verified: navigator_auth/backends/troc.py:283
    """Authenticate access only on applicable routes. No login, replay consumption or JWT retry."""
class TrocTokenStrategy(TokenStrategy):  # verified: navigator_auth/middlewares/strategies.py:145
    """Enforce access-only v2 on configured routes."""
    def __init__(self, codec: TrocTokenCodec) -> None:  # verified: navigator_auth/middlewares/strategies.py:156
        """Require a validated codec without an alternate decryptor hook."""
    def extract(self, request: web.Request) -> tuple[str | None, str | None]:  # verified: navigator_auth/middlewares/strategies.py:169
        """Apply the shared extractor and reject conflicting credentials."""
    async def validate(self, token: str, scheme: str | None, app: web.Application) -> dict:  # verified: navigator_auth/middlewares/strategies.py:173
        """Require TrocToken scheme and access context. Return projected claims or uniform 401."""
class troctoken_middleware(UnifiedAuthMiddleware):  # verified: navigator_auth/middlewares/troc.py:12
    """Construct an access validator with a mandatory identity resolver."""
    def __init__(self, user_fn: Callable, protected_routes: tuple):  # verified: navigator_auth/middlewares/troc.py:13
        """Reject missing resolver or empty protection set. Wrap resolver with active subject matching."""
```

### Module 5: Issuance and release

- **Path**: `navigator_auth/handlers/__init__.py`, `navigator_auth/handlers/users/session.py`, `navigator_auth/version.py`, `tests/test_troctoken_jti.py`, `wiki/users/troctoken-v2.md` (new)
- **Depends on**: M3 for the initialized login backend
- **Responsibility**: Publish the release contract in §10. Use the existing dynamic version source.

**Interface Skeleton**

```python
def setup_handlers(app: web.Application, router: web.RouteDef) -> None:  # verified: navigator_auth/handlers/__init__.py:27
    """Register POST only for Troc issuance and preserve unrelated routes."""
async def gen_token(self, request: web.Request):  # verified: navigator_auth/handlers/users/session.py:78
    """Superuser-only active subject issuance. Return no-store JSON, 403 on denial or 503 if unavailable."""
```

## Worktree Strategy

One feature worktree with per-task sub-worktrees. Five dependency edges connect the modules, M2 → M1 (ring), M3 → M2 (codec), M4 → M2 (access validation), M4 → M3 (extractor), plus M5 → M3 (configured issuer). M2 and M3 share the age tests, M3 and M5 the JTI tests, and M3 and M4 the backend. Serialize their edits. M4 and M5 can proceed independently. No exclusive build step, migration, lockfile change or prerequisite feature. Production fencing and secret rotation are operator actions outside task execution.

## 4. Test Specification

### Unit Tests

| Test | Module | Required assertions |
|---|---|---|
| Configuration matrix | M1 | Missing, duplicate, malformed, wrong-length, cross-purpose or shared secrets fail the enabled consumer. Disabled imports work. Capture exceptions and logs for secret absence. |
| Key lifecycle | M1 | New issuance uses active ID only. Reject revoked, unknown or expired IDs. Test retiring deadline minus one and equality. Exhaustion and restart without fresh quota prevent issuance. |
| Interoperability and bounds | M2 | Independently produced synthetic JWE fixture opens, local output interoperates with a second implementation. Exact AAD, empty encrypted key, fresh IV, tag, length cap, duplicate fields, case and canonical encodings. Reject changed header, IV, ciphertext and tag before store access. |
| Claim contract | M2 | Wrong issuer, unauthorized ID, purpose/audience mismatch, missing or malformed required fields, clock boundaries and excessive TTL fail. No elevated claims survive projection. |
| Terminal routing | M3 | Explicit and automatic selection, disabled backend, competing headers, invalid transport, legacy hex and incorrect credentials never fall through. Preserve unrelated authentication and MFA responses. |
| Access isolation | M4 | Both readers reject login, legacy and mismatched identities. A matching active authorized user succeeds. No fallback to JWT or consuming login state. |
| Issuer boundary | M5 | POST alone, authenticated superuser, active target, unavailable codec, no URI or redirect, response cache controls, no secret-bearing logs. |

### Integration Tests

| Test | Description |
|---|---|
| Hard cut | Exercise synthetic RNC, CFB and ordinary JWT inputs through every Troc path with legacy secrets still present in test settings. Assert zero legacy decoder, secondary backend, session and issuance calls. |
| Login race | With isolated Redis, simultaneous exchanges across two backend instances yield one success. Reject replay across key rotation. Outage produces 503, no returned credentials. Check disabled accounts, user-store precedence, index failure and consumed-ticket behavior after downstream failure. |
| Rotation drill | Run old and new v2 snapshots behind a test traffic fence. Verify withdrawal, active-only issue, stale-worker exclusion, bounded overlap, cold restart and emergency removal without overlap. Test JWT/device secret separation and rejection of previously issued credentials after the operational reset. |
| Revocation drill | In staging verify user invalidation, old JWT, refresh and cookie rejection, partial-failure handling and absence of legacy readers. No production actions in automated tests. |

### Validation Contract

tests:
- tests/test_troctoken_iat.py
- tests/test_troctoken_jti.py
- tests/test_troctoken_claims.py
- tests/unit/middlewares/test_strategies.py
- tests/unit/middlewares/test_backward_compat.py
- tests/test_hmac_key_strength.py
- tests/test_apikey_authenticate_bearer.py
- tests/test_login_attempts.py
- tests/test_mfa_auth_login_integration.py
- tests/test_jti_revocation_failures.py
- tests/test_session_invalidation.py
markers: none

### Test Data / Fixtures

Use synthetic issuers, disjoint IDs, a frozen clock, isolated Redis and throwaway keys. Keep the independent vector in the existing age/codec test file. Test-only deterministic IVs never enter production APIs. Record fixture provenance and the independent producer version. Update legacy success tests to expect hard rejection and retain equivalent positive v2 coverage.

## 5. Acceptance Criteria

- [ ] AC1. All three readers reject v1 unconditionally. No legacy issuance, downgrade flag, JWT retry, trial decryption or secondary authentication after rejection.
- [ ] AC2. Every issued ticket authenticates its protected header and uses AES-256-GCM, distinct IVs and the one active key. Independent interoperability and invalid-input tests pass.
- [ ] AC3. No default, alias or implicit sharing across JWT, device and Troc keys. Invalid enabled configuration fails closed. Planned and emergency rotation drills pass with stale replicas fenced.
- [ ] AC4. One login succeeds under concurrent replay. Missing JTI, invalid time and unauthorized subjects fail. Redis failure returns 503 without credentials.
- [ ] AC5. Login and access are mutually exclusive. Both middlewares enforce trusted issuer scope and active subject identity. Store permissions prevail.
- [ ] AC6. No Troc credential or resulting bearer in logs, metrics or exceptions. A credential appears in a URL only as `?auth=`, and a bearer only in the `redirect_uri` redirect. Admin issuance and login enforce §2. Unrelated backends and MFA tests pass.
- [ ] AC7. §4 tests pass. Report p50/p95 for 10,000 valid 256-byte and 1 KiB payloads on documented hardware. Target p95 under 1 ms for local v2 opening including key routing and claim checks, excluding I/O. Report full login separately. Keep measurements out of timing-sensitive CI assertions.
- [ ] AC8. Package reports 1.0.0. §10 guide exists and the §3/§6 file and dependency boundary holds. Partner migration uses synthetic examples only.
- [ ] AC9. Release owner records successful containment, credential replacement, revocation verification, partner readiness and safe rollback drill before reopening. A failed gate keeps affected traffic closed. Store evidence references only in the restricted incident system.

## 6. Codebase Contract

Verified against `8b10ca0e058e38e46a4226cd62adfe9e3500ad78` on dev. The reservation changed only the ID ledger relative to `0104913`.

### Verified Imports and Integration Points

| Existing contract | Verified location |
|---|---|
| `TrocToken` exported from `.troc`. Startup loads `Cipher`, `get_token(self, token: str)` returns data and email, `authenticate(self, request)` spends a login JTI, and middleware currently retries JWT. Replace all four paths. | `navigator_auth/backends/__init__.py:9`, `navigator_auth/backends/troc.py:77`, `navigator_auth/backends/troc.py:106`, `navigator_auth/backends/troc.py:183`, `navigator_auth/backends/troc.py:283` |
| `BaseAuthBackend.validate_user(self, login: str = None, userid: int = None)` supports ID lookup. `_reject_disabled(self, request: web.Request, userdata: dict, record: object) -> None` checks disabled status. | `navigator_auth/backends/abstract.py:280`, `navigator_auth/backends/abstract.py:311` |
| `AuthHandler.get_token_backend(self)`, `_login_token(self, request: web.Request)`, `api_login(self, request: web.Request) -> web.Response` and `finalize_login(self, request: web.Request, userdata: Any) -> web.Response`. GET/POST routing is shared with other backends. | `navigator_auth/auth.py:537`, `navigator_auth/auth.py:553`, `navigator_auth/auth.py:1075`, `navigator_auth/auth.py:1130`, `navigator_auth/auth.py:1425` |
| `UserSession.gen_token(self, request: web.Request)` forces RNC and returns an uppercase credential and URI. `setup_handlers` registers GET with HEAD support. | `navigator_auth/handlers/users/session.py:78`, `navigator_auth/handlers/users/session.py:106`, `navigator_auth/handlers/__init__.py:96` |
| `TrocTokenStrategy(cipher, max_age=None)` currently delegates to plain extraction. `UnifiedAuthMiddleware.__call__` validates only on enforced routes and calls the supplied user function. | `navigator_auth/middlewares/strategies.py:145`, `navigator_auth/middlewares/strategies.py:156`, `navigator_auth/middlewares/unified.py:44`, `navigator_auth/middlewares/troc.py:9` |
| `check_issued_at(payload, max_age, leeway=ISSUED_AT_LEEWAY, now=None) -> float`, `get_jti(payload, required=False) -> Optional[str]` and async `claim_jti(pool, jti, issued_at, max_age, now=None) -> bool`. Add strict type checks in the codec and pass explicit leeway. | `navigator_auth/libs/token_age.py:19`, `navigator_auth/libs/token_replay.py:26`, `navigator_auth/libs/token_replay.py:50` |
| `ConfigError` and `InvalidAuth` are existing exceptions. `Cipher` has separate RNC and CFB branches. The device key is consumed as UTF-8 bytes. | `navigator_auth/exceptions.py:45`, `navigator_auth/exceptions.py:78`, `navigator_auth/libs/cipher.pyx:12`, `navigator_auth/libs/cipher.pyx:28` |
| Administrative invalidation already handles partial failures, token revocation and session removal. It is an operator workflow, not a startup side effect. | `navigator_auth/handlers/session_invalidation.py:81`, `navigator_auth/handlers/session_invalidation.py:101`, `wiki/users/session-invalidation.md:10` |
| Dynamic distribution version uses `navigator_auth.version.__version__`. | `pyproject.toml:99`, `navigator_auth/version.py:7` |

### Configuration References

Legacy settings begin at `navigator_auth/conf.py:405`. The JWT fallback at `navigator_auth/conf.py:423` feeds both `navigator_auth/handlers/partners.py:70` and `navigator_auth/backends/token.py:105`, as well as today's device pair `navigator_auth/models.py:176` and `navigator_auth/backends/api.py:49`. The fallback name appears at `navigator_auth/libs/hmac_keys.py:33`. Preserve independent `SECRET_KEY` and recovery configuration at `navigator_auth/conf.py:366` and `navigator_auth/conf.py:705`. New settings are defined in §2 and M1 only.

### Does NOT Exist

The five §3 queries returned no matching definitions. There is no `TrocKeyRing`, `TrocTokenCodec`, `extract_troc_v2`, `require_troc_access` or `issue_troc_login`. These denote gaps, not existing imports. M4 implements the access check inside its existing strategy and backend. The identity vault uses storage-specific context (`navigator_auth/identity/crypto.py:129`). Its master keys must stay isolated. Searching `JWE|jwcrypto|authlib|joserfc|python-jose` in Python sources and the manifest found no existing compact JWE implementation. Standard JSON/base64, aiohttp and AESGCM cover parsing, transport and authenticated encryption individually. None implements the complete TrocToken trust policy or cutover.

### Edit Sites (Blueprint Anchors)

All counts use literal `grep -Fc`. Leading indentation is omitted. M1 owns the first seven modifications, M3 the next six, M4 the next four plus the backend middleware in the shared backend file, M5 the final three. M1 and M2 each add one package file. M5 adds the guide. M1/M2 unit cases use the listed existing configuration and TrocToken tests, with shared test edits serialized.

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/conf.py` | MODIFY | `PARTNER_KEY = config.get("PARTNER_KEY")` | `navigator_auth/conf.py:405` | 1 |
| `navigator_auth/libs/hmac_keys.py` | MODIFY | `token_secret = conf.AUTH_TOKEN_SECRET` | `navigator_auth/libs/hmac_keys.py:31` | 1 |
| `navigator_auth/backends/api.py` | MODIFY | `self.cipher = Cipher(AUTH_TOKEN_SECRET, type="AES")` | `navigator_auth/backends/api.py:49` | 1 |
| `navigator_auth/models.py` | MODIFY | `cipher = Cipher(AUTH_TOKEN_SECRET, type="AES")` | `navigator_auth/models.py:176` | 1 |
| `navigator_auth/backends/token.py` | MODIFY | `async def on_startup(self, app: web.Application):` | `navigator_auth/backends/token.py:62` | 1 |
| `navigator_auth/handlers/partners.py` | MODIFY | `async def _get_token(self, value, column, data):` | `navigator_auth/handlers/partners.py:59` | 1 |
| `tests/test_hmac_key_strength.py` | MODIFY | `def test_partner_key_fallback_label(long_keys, monkeypatch):` | `tests/test_hmac_key_strength.py:62` | 1 |
| `navigator_auth/auth.py` | MODIFY | `async def api_login(self, request: web.Request) -> web.Response:` | `navigator_auth/auth.py:1075` | 1 |
| `navigator_auth/backends/troc.py` | MODIFY | `class TrocToken(BaseAuthBackend):` | `navigator_auth/backends/troc.py:46` | 1 |
| `tests/test_troctoken_iat.py` | MODIFY | `class TestBackendGetToken:` | `tests/test_troctoken_iat.py:79` | 1 |
| `tests/test_troctoken_claims.py` | MODIFY | `class TestSessionClaims:` | `tests/test_troctoken_claims.py:79` | 1 |
| `tests/test_troctoken_jti.py` | MODIFY | `monkeypatch.setattr(user_session, "PARTNER_KEY", KEY)` | `tests/test_troctoken_jti.py:201` | 1 |
| `tests/test_mfa_auth_login_integration.py` | MODIFY | `async def test_explicit_backend_mfa_response(auth_app):` | `tests/test_mfa_auth_login_integration.py:123` | 1 |
| `navigator_auth/middlewares/strategies.py` | MODIFY | `class TrocTokenStrategy(TokenStrategy):` | `navigator_auth/middlewares/strategies.py:145` | 1 |
| `navigator_auth/middlewares/troc.py` | MODIFY | `CIPHER = Cipher(PARTNER_KEY, type=CYPHER_TYPE)` | `navigator_auth/middlewares/troc.py:9` | 1 |
| `tests/unit/middlewares/test_strategies.py` | MODIFY | `class TestTrocTokenStrategy:` | `tests/unit/middlewares/test_strategies.py:132` | 1 |
| `tests/unit/middlewares/test_backward_compat.py` | MODIFY | `class TestTrocMiddlewareCompat:` | `tests/unit/middlewares/test_backward_compat.py:75` | 1 |
| `navigator_auth/handlers/__init__.py` | MODIFY | `router.add_get("/api/v2/user/gen_token/{userid:.*}", usr.gen_token, allow_head=True)` | `navigator_auth/handlers/__init__.py:96` | 1 |
| `navigator_auth/handlers/users/session.py` | MODIFY | `async def gen_token(self, request: web.Request):` | `navigator_auth/handlers/users/session.py:78` | 1 |
| `navigator_auth/version.py` | MODIFY | `__version__ = "0.30.9"  # pragma: no cover` | `navigator_auth/version.py:7` | 1 |
| `navigator_auth/libs/troc_keys.py` | CREATE | — | — | — |
| `navigator_auth/libs/troctoken.py` | CREATE | — | — | — |
| `wiki/users/troctoken-v2.md` | CREATE | — | — | — |

## 7. Implementation Notes & Constraints

### Patterns to Follow

Keep validation synchronous and bounded. Await identity, replay and session I/O. Keep secret values out of errors and model representations. Use the existing configuration and middleware lifecycle. Avoid storing decrypted credentials in session data. Use a single shared codec implementation for every reader.

### Known Risks / Gotchas

- Shared symmetric authority allows a key holder to issue. Restrict key distribution, enforce issuer scope, audit issuance and isolate generations. Key rotation cannot restore confidentiality of already copied messages.
- Planned overlap requires an absolute retirement deadline. Withdrawing a key does not recall sessions. Operators must complete both actions.
- Subject IDs and device key replacement break integrations. The `?auth=` transport and link redirects are kept. Coordinate the major release with partners. Never reopen old acceptance to accommodate a missed upgrade.
- The compact profile requires independent interoperability review. See [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html), [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html), [AEAD API](https://cryptography.io/en/latest/hazmat/primitives/aead/) and [OWASP key management](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html).

### External Dependencies

| Package | Version | Reason |
|---|---|---|
| cryptography | >=41.0 | Existing `AESGCM`, `pyproject.toml:60` |
| aiohttp | >=3.9.5 | Existing middleware and handlers, `pyproject.toml:42` |

No new dependency, lockfile modification or extension rebuild. Continue using the existing Redis replay helper.

## 8. Open Questions

- [x] Algorithm and key lifecycle — accepted by the requester. AES-256-GCM, independent keys and rotation by `kid`.
- [x] Compatibility — accepted by the requester. Major release with a mandatory hard cut. This replaces the earlier staged migration recommendation.
- [ ] Release operations — which partner cohorts, accounts, downstream verifiers and other consumers need replacement or revocation? The incident owner must sign off privately before reopening.
- [ ] Provisioning — which deployment inventory will allocate unique generations, per-process issuance budgets and attest every active replica? Operations must verify this before enabling issuance.

## 9. Design Research Cross-Check

Status: skipped (direct request with explicit design notes, no accepted SDD exploration or intake file, repository reviewer set to none).

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

## 10. Documentation

- **Policy**: required
- **Pages**
  - `wiki/users/troctoken-v2.md` — create the partner wire contract, synthetic interop fixture, `?auth=` and header examples, removed settings, secret provisioning, rotation, emergency shutdown, derivative revocation, release gates and safe rollback checklist. Include no operational incident details.
- **API modules**: `navigator_auth.backends.troc`, `navigator_auth.libs.troctoken`, `navigator_auth.middlewares.troc`.

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-26 | Codex for Jesus Lara | Initial major-release specification with mandatory v1 retirement |
