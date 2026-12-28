---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [basic-auth, login, authorization-header, encryption]
docs:
  policy: required
  pages: [wiki/users/basic-encrypted-login.md]
---

# Feature Specification: Basic and BasicEncrypted headers for BasicAuth login

**Feature ID**: FEAT-145
**Date**: 2026-12-28
**Author**: Jesus Lara
**Status**: approved
**Target version**: Unscheduled

## 1. Motivation & Business Requirements

### Problem Statement

Clients that set an Authorization header cannot currently use it to supply a password to
`POST /api/v1/login`. BasicAuth extracts credentials from the body. With the explicit backend
selector, a header-only request fails with missing credentials. Without a selector, a redirect
or anonymous backend can answer instead. Clients also need a way to send the existing single-use
encrypted login envelope in a header.

### Goals

- G1. Specify the Base64 payload of `Authorization: Basic` for each value of `AUTH_BASIC_SECURITY`.
- G2. Accept the v1 envelope directly in `Authorization: BasicEncrypted` when encryption is enabled.
- G3. Route a recognized attempt to BasicAuth once, including malformed attempts, with or without
  `X-Auth-Method: BasicAuth`. Reject mixed credentials before consuming a handshake.
- G4. Retain password checks, attempt limits, second factor, audit, session and token behavior.

### Non-Goals (explicitly out of scope)

- Per-request password authentication on protected resources, Basic API keys on marked routes
  (FEAT-144), OAuth2 client authentication, new GET login formats and automatic browser prompts.
- Changes to the handshake, cryptography, Redis schema, tokens, SDKs or user database.

## 2. Architectural Design

### Overview

Both header formats use the **same password login**. The server selects the mode at startup.
The table specifies admission to password verification. A valid transport alone grants no session.

| Input on POST | `AUTH_BASIC_SECURITY=False` | `AUTH_BASIC_SECURITY=True` |
|---|---|---|
| `Basic` with Base64 of UTF-8 `username:password` | Accept | 400 |
| `Basic` with Base64 of ASCII `encrypted:` followed by the v1 envelope inside the encoding | 400 | Open envelope |
| `BasicEncrypted` followed by the v1 envelope | 400 | Open envelope |
| No Basic-family header | Existing JSON and form rules | Existing encrypted body rules |

#### Wire examples

These are three separate requests over HTTPS. The first is the supplied example for a server
with encryption off. It decodes to `test:1234`.

```http
POST /api/v1/login HTTP/1.1
Authorization: Basic dGVzdDoxMjM0
```

With encryption on, first call `POST /auth/basic/handshake` and use the existing client to
encrypt **both** real fields. Let `E` denote the exact ASCII result
`v1.<kid>.<epk>.<iv>.<ciphertext>`. Choose **one** of these header constructions per handshake.
The expressions describe bytes to send, with no literal brackets, quotes or line breaks.

| Client | Value of the Authorization field |
|---|---|
| Client with a Basic username/password input | `"Basic " + Base64(ASCII("encrypted:" + E))` |
| Client with a custom header input | `"BasicEncrypted " + E` |

For the first client, supply literal lowercase `encrypted` as the username and the entire
fresh envelope as the password. The marker is case-sensitive and carries no identity.
A Basic client still needs a component that performs the handshake and builds the envelope.
A static username and password cannot log in with the flag on. The second scheme is specific
to Navigator and uses the existing unpadded Base64url segments directly. Never wrap it in
a second Base64 encoding. Follow [RFC 7617 §2](https://www.rfc-editor.org/rfc/rfc7617.html#section-2)
for the outer Basic pair and [RFC 9110 §11.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-11.2)
for the token syntax. The marker convention is application-specific.

#### Dispatch and validation order

1. At login, inspect all Authorization fields before the backend loop. Recognize an exact
   `Basic` or `BasicEncrypted` scheme case-insensitively, including a bare scheme with missing
   data. A recognized attempt in a duplicate or comma-combined field is terminal even when
   another scheme appears first. Do not match prefixes such as `BasicOther`. With neither
   scheme present, preserve current TrocToken, selector, password-body and redirect routing.
2. Require POST, one Authorization field, one scheme, one or more ASCII spaces and one
   nonempty token. Allow only outer HTTP whitespace. Reject tabs as separators, internal
   whitespace, comma lists, a repeated selector or any selector other than `BasicAuth`.
   Reject `X-Token`, `X-API-KEY`, and query keys `auth` or `apikey` even if empty.
   Return 400 on these conflicts. A GET with either scheme returns 400. Existing GET
   requests without these schemes keep the plaintext refusal and encrypted query rules.
3. Select only the registered `BasicAuth` password backend. If absent or its class overrides
   `BasicAuth.authenticate`, return 401. Never instantiate a backend or try a redirect,
   anonymous, token exchange, API key or passkey backend. Use the existing explicit backend
   error mapping. A rejected header never falls back to the body, query or cookie.
4. Reject query credentials (username, password, configured aliases and `credentials`).
   Allow an empty body regardless of content type. For a nonempty body allow only a JSON
   object or URL-encoded form containing solely `pow` and/or `unlock_code`. Reject unreadable
   bodies, unsupported media and any other fields with 400 before opening an envelope.
   Preserve cached body access for the existing proof reader. Keep existing request-size
   limits. Multipart and ordinary form/JSON logins without these schemes are unchanged.
5. For Basic, require canonical standard Base64 with required padding, strict decoding and
   an exact re-encoding match. Bound the token to 5,476 ASCII characters before decoding
   (4,096 envelope characters plus the 10-byte marker including colon, rounded to Base64
   groups). Decode UTF-8 strictly, reject control characters, and split at the **first**
   colon. Require both parts nonempty. Preserve spaces and additional colons in passwords.
   With encryption off, reserve the pair prefix `encrypted:v1.` for this transport to prevent
   a wrapped v1 credential from being tried as a password. Other passwords for the user
   named `encrypted` work as usual. With encryption on, require exactly `encrypted` as the
   first part and pass only the second part to the existing envelope opener.
6. For BasicEncrypted require encryption on and pass the token unchanged to the same opener.
   Both encrypted inputs share the 4,096-character envelope bound, 120-second handshake
   lifetime and atomic consumption with JSON, form and encrypted GET. Keep the existing
   checks before key consumption. Once read, a key is spent even on decryption failure.
   Never attempt both parsers or retry a failed handshake with clear credentials.
7. Only the resulting real username and password enter the normal attempt guard, password
   check, second factor and session pipeline. A challenge that requires another encrypted
   password submission needs a fresh handshake. MFA verification keeps its own existing flow.

#### HTTP outcomes

| Condition | Response |
|---|---|
| Invalid transport, mixed sources, malformed Basic or disabled scheme | 400 with a fixed message and no supplied values |
| Clear pair when encryption is required | 400 `Encrypted credentials required` |
| Invalid, expired, altered or spent envelope | 400 `Invalid encrypted credentials` |
| Missing password backend / unknown user / wrong password | Existing explicit login handling, respectively 401 / 401 / 403 |
| Proof or MFA required, throttling, storage unavailable | Preserve existing 401 challenge payload, 429 with Retry-After, or 503 respectively |
| Completed login | 200 with the existing BasicAuth session, access and refresh response |

Preserve `Cache-Control: no-store` on all login responses. No new browser challenge.
Limit new failure messages and audit data to stable categories. Never copy Authorization,
the decoded pair, an envelope, a proof or a raw decoder exception into responses or logs.

### Component Diagram

```text
POST /api/v1/login
  AuthHandler._authenticate_login
    other schemes / no header -> existing dispatch
    Basic / BasicEncrypted -> explicit BasicAuth only
      BasicAuth.get_payload -> plain pair OR _open_envelope(E) once
      BasicAuth.authenticate -> guard -> password -> MFA -> open_session
  AuthHandler._dispatch_login -> challenge, terminal failure or finalize_login
```

### Integration Points

| Component | Responsibility |
|---|---|
| AuthHandler | Recognize the scheme and select exactly one backend before any fallback. |
| BasicAuth | Enforce the startup flag, extract a single credential and reuse password authentication. |
| CredentialHandshake | Continue to own envelope validation, expiry and consumption across transports. |

### Data Models and New Public Interfaces

Only the two Authorization formats above change the HTTP interface. No new persisted data,
configuration keys or public Python API. Keep the two-element credential list internal.

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: Header extraction | R7 | `_open_envelope` verified: `navigator_auth/backends/basic.py:177`, stdlib `base64.b64decode`. Does NOT Exist `_header_payload` (query: `rg -n 'def _header_payload' navigator_auth`) | G1, G2, AC1–4 | Shared scheme recognition and mode checks in BasicAuth | ~85 |
| M2: Login selection | R7 | `_backend_auth` verified: `navigator_auth/auth.py:731`. Does NOT Exist `BasicEncrypted` routing (query: `rg -n BasicEncrypted navigator_auth`) | G3, G4, AC3–7 | Terminal login branch and selector checks | ~20 |
| M3: Client guide | R6 | Existing matrix at `wiki/users/basic-encrypted-login.md:75` | G1, G2, AC8 | Update existing guide | ~0 |

Totals: 3 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 1 · new 2 · deferred 0 · est. new LOC 105

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | No | §2 wire contract and existing envelope opener | Requires review of the proposed Basic marker in §8 |
| M2 | Yes | Exact scheme, explicit backend, 400 conflicts, 401 missing backend | — |
| M3 | Yes | §2 request matrix and examples after wire contract approval | — |

### Module 1: Credential extraction

- **Path**: `navigator_auth/backends/basic.py`, `tests/test_basic_auth.py`
- **Depends on** — existing envelope and proof readers.
- **Responsibility** — recognize attempts using a side-effect-free helper shared with dispatch.
  Check framing, mode and credential conflicts before calling the opener. Reuse the startup
  snapshot and the configured field names. Decode the Base64 token once. Do not retain it
  or cache clear credentials on the request. Normalize parser errors before they reach the
  broad exception handler in `authenticate`.
- **Interface Skeleton**

```python
class BasicAuth(BaseAuthBackend):  # verified: navigator_auth/backends/basic.py:64
    """Extract credentials for the existing password pipeline."""

    @staticmethod
    def _basic_login_scheme(request: web.Request) -> Optional[str]:
        """Return basic, basicencrypted or None, recognizing malformed attempts too.
        Inspect every field and combined member without decoding or consuming data.
        """

    async def _header_payload(self, request: web.Request, scheme: str) -> list[str]:
        """Validate one POST source under the startup flag and return the real pair.
        Raise sanitized InvalidAuth(400) on bad input and propagate store outage as 503.
        """

    async def get_payload(self, request):  # verified: navigator_auth/backends/basic.py:245
        """Handle recognized headers terminally and preserve header-free body and GET rules."""
```

### Module 2: Terminal login selection

- **Path**: `navigator_auth/auth.py`, `tests/test_login_password_backends.py`
- **Depends on** — M1 for `BasicAuth._basic_login_scheme`.
- **Responsibility** — branch before `extract_troc_v2` and `_presents_password`. Reject
  conflicting selectors and token transports per §2. Use the existing HTTP error path for
  routing failures. Pass the original request once through `_backend_auth`. Keep credential
  decoding inside M1. Leave audit and finalization in their current owner.
- **Interface Skeleton**

```python
class AuthHandler:  # verified: navigator_auth/auth.py:142
    """Own login dispatch and terminal responses."""

    async def _authenticate_login(self, request: web.Request) -> Any:  # verified: navigator_auth/auth.py:1255
        """Select BasicAuth exclusively for both schemes, or retain existing routing.
        Reject transport conflicts with 400 and a missing password backend with 401.
        Propagate challenges, store failures and refusals without another backend attempt.
        """
```

### Module 3: Client guide

- **Path**: `wiki/users/basic-encrypted-login.md`
- **Depends on** — §2 HTTP contract only.
- **Interface Skeleton** — extend `### Rules by method and flag` (verified: `wiki/users/basic-encrypted-login.md:75`).
  Document the request fields, error outcomes and safe retry procedure in §10. No callable API.

## Worktree Strategy

One feature worktree for this spec, with task sub-worktrees. M2 depends on M1 for the
scheme helper. M3 is independent. No files are shared between modules. Coordinate edits
to `navigator_auth/auth.py` with FEAT-144 at merge time. Neither feature requires the other
to land first. No exclusive build or migration steps. Avoid concurrent live test runs
against the same fixture accounts.

## 4. Test Specification

### Unit Tests

| Proposed test family | Module | Assertions |
|---|---|---|
| `test_basic_login_scheme` | M1 | Mixed case, missing token, tabs, duplicates in both orders, comma list, unrelated scheme and near-prefix. Recognition calls no credential reader. |
| `test_basic_pair` | M1 | Supplied vector, UTF-8, colon and spaces in password, empty parts, controls, absent delimiter, invalid UTF-8, alphabet, padding and noncanonical encodings. |
| `test_basic_header_modes` | M1 | Every §2 cell, exact marker and case, marker without envelope, 5,476/5,477 encoded and 4,096/4,097 envelope boundaries. Assert the opener receives E exactly once only when applicable. |
| `test_basic_header_sources` | M1 | Empty body including JSON content type, proof-only form/JSON, configured aliases, mixed credentials, malformed data and unsupported bodies. Refusal precedes opening and guard admission. |
| `test_basic_header_selection` | M2 | With and without selector, no backend, overriding subclasses, repeated or conflicting selectors, GET, TrocToken, API key and X-Token conflicts. No fallback on success or error. |

### Integration Tests

| Fixture / suite | Assertions |
|---|---|
| `tests/test_login_password_backends.py` | Exercise both headers through the real login handler with redirect and anonymous doubles. Assert zero calls to either, including on malformed input and a wrong password. Preserve ordinary redirects without either scheme. |
| `tests/test_basic_auth.py` | Compare successful header logins to body logins in both modes. Check identity, session, token, refresh binding and expiry. Verify one wrong password counts once, proof forwarding, 429, MFA 401 without tokens, and store outage 503. |
| `tests/test_basic_auth.py` | Submit one envelope across distinct transports in both orders, including body and GET. First succeeds and replay returns 400. Concurrent submissions have exactly one winner. A source conflict leaves the envelope usable. A tampered tag spends the key. |
| Both suites | Check no-store, one terminal failure audit where applicable, no raw header, password, envelope or proof in captured logs, errors or audit data. Preserve existing non-Basic routing and GET refusals. |

### Validation Contract

tests:
- tests/test_login_password_backends.py
- tests/test_basic_auth.py
- tests/test_credential_envelope.py
- tests/test_login_attempts.py
- tests/test_mfa_basic_auth_hook.py
- tests/test_login_failure_audit.py
- tests/test_troctoken_jti.py
markers: none

### Test Data / Fixtures

Use synthetic users. Use the local redirect and anonymous doubles for routing. Live tests
require isolated PostgreSQL and Redis test services. Generate fresh envelopes with
`_envelope` except when asserting replay. Never hard-code a live credential.

## 5. Acceptance Criteria

- [ ] AC1. The supplied Basic example yields the expected pair with security off and fails before user lookup with security on.
- [ ] AC2. With security on, either header accepts a fresh envelope and authenticates the enclosed account. Neither uses the marker as an account. Disabled formats fail closed.
- [ ] AC3. Malformed, duplicate, ambiguous and GET header attempts terminate without fallback, lookup, failed-password increment or session creation.
- [ ] AC4. One key permits at most one successful opening across all transports. Expiry, tampering, replay and unavailability follow §2.
- [ ] AC5. With or without the selector, each valid request reaches the password backend once. Refusals cannot yield a redirect or anonymous login.
- [ ] AC6. Guard, proof, MFA, audit, no-store, session and refresh behavior match the existing explicit password login. No secret is exposed by header handling.
- [ ] AC7. The validation contract passes. Requests without these schemes, resource authentication and OAuth2 client credentials retain their existing behavior.
- [ ] AC8. The §10 guide shows both header constructions, security modes and retry rules. Changes stay within §3 and §6 with no new dependencies.

## 6. Codebase Contract

Verified against `dev` at `d0059f2d59f1c72978fba2f67e37e13bee1b2273` on 2026-12-28.
The supplied input `Authorization: Basic dGVzdDoxMjM0` is a parser vector, never a seeded account.

### Verified Imports and Existing Signatures

| Source | Contract |
|---|---|
| `navigator_auth/backends/basic.py:9`, `navigator_auth/backends/basic.py:10`, `navigator_auth/backends/basic.py:26`, `navigator_auth/backends/basic.py:34` | `Optional`, aiohttp `web`, `InvalidAuth`, `CredentialHandshake` and `ENVELOPE_FIELD` are already imported. Add stdlib `base64` and reuse `ENVELOPE_MAX_LENGTH` from the envelope module. |
| `navigator_auth/backends/basic.py:64`, `navigator_auth/backends/basic.py:68`, `navigator_auth/backends/abstract.py:73` | `BasicAuth(BaseAuthBackend)`, existing spelling `pwd_atrribute` and inherited `username_attribute`. |
| `navigator_auth/conf.py:397`, `navigator_auth/conf.py:398`, `navigator_auth/conf.py:765` | `AUTH_USERNAME_ATTRIBUTE`, `AUTH_PASSWORD_ATTRIBUTE` and `AUTH_BASIC_SECURITY` (default false). Check aliases as well as backend fields for conflicts. |
| `navigator_auth/backends/basic.py:88`, `navigator_auth/backends/basic.py:153`, `navigator_auth/backends/basic.py:157` | `configure(self, app)` stores `_credentials_required` from `_owns_handshake(self) -> bool`. `async handshake(self, request: web.Request) -> web.Response` issues one key. |
| `navigator_auth/backends/basic.py:177`, `navigator_auth/backends/basic.py:245`, `navigator_auth/backends/basic.py:293` | `async _open_envelope(self, envelope) -> list` maps Redis failure to 503. `async get_payload(self, request)` reads existing credential sources. Leave `async _encrypted_payload(self, data) -> list` for body input. |
| `navigator_auth/libs/credential_envelope.py:31`–`34`, `navigator_auth/libs/credential_envelope.py:109`, `navigator_auth/libs/credential_envelope.py:165` | Field, TTL and maximum length. `CredentialHandshake.open(self, envelope: str, fields: tuple[str, str]) -> tuple[str, str]` is async and owns atomic consumption via `_consume`. |
| `navigator_auth/backends/basic.py:221`, `navigator_auth/libs/login_attempts.py:255`, `navigator_auth/backends/basic.py:464` | `async _login_proof(self, request: web.Request) -> LoginProof` reads cached proof fields via `LoginProof.from_body`. `async authenticate(self, request)` owns guard, password and MFA. |
| `navigator_auth/auth.py:25`, `navigator_auth/auth.py:48`, `navigator_auth/auth.py:51` | Existing `hdrs`, `web`, `BasicAuth` and `extract_troc_v2` imports. |
| `navigator_auth/auth.py:327`, `navigator_auth/auth.py:686`, `navigator_auth/auth.py:731` | Registry keyed by class name. `get_auth_backend(self, request: web.Request)` uses the selector. `async _backend_auth(self, request: web.Request, backend)` maps explicit backend outcomes. |
| `navigator_auth/auth.py:1241`, `navigator_auth/auth.py:1255`, `navigator_auth/backends/troc.py:44` | `async _presents_password(self, request: web.Request) -> bool` currently checks query/body. `async _authenticate_login(self, request: web.Request) -> Any` starts with `extract_troc_v2(request: web.Request) -> str \| None` (optional token). |
| `navigator_auth/auth.py:1313`, `navigator_auth/auth.py:1323`, `navigator_auth/auth.py:1412`, `navigator_auth/auth.py:1737` | POST route to `api_login`, `_dispatch_login` for audit/challenges and `finalize_login` for successful login. |
| `navigator_auth/backends/oauth2/backend.py:1195`, `navigator_auth/auth.py:2219` | OAuth2 client credential merging and resource middleware have separate owners. Leave both unchanged. |

### Integration Points

- `tests/test_login_password_backends.py:74` provides `client` with redirect, password and anonymous backends.
- `tests/test_basic_auth.py:76`, `tests/test_basic_auth.py:146`, `tests/test_basic_auth.py:204` provide
  `live_app`, `secure_app` and `async _envelope(client: TestClient, password: str = TEST_PASSWORD) -> str`.
- `tests/test_basic_auth.py:1482`, `tests/test_basic_auth.py:1665` show guard and MFA assertions.
- `navigator_auth/assets/js/basic_login.js:63`, `navigator_auth/assets/js/basic_login.js:77` export
  `requestHandshake(baseUrl, options = {})` and `encryptCredentials(handshake, username, password, options = {})`.

### Does NOT Exist

- No `_header_payload` in the package. Query `rg -n 'def _header_payload' navigator_auth` returned no matches.
- No `BasicEncrypted` routing or shared `_basic_login_scheme` detector. Queries
  `rg -n BasicEncrypted navigator_auth` and `rg -n 'def _basic_login_scheme' navigator_auth` returned no matches.
- Standard Base64 handles bytes only. The OAuth2 helper interprets client secrets and the
  TrocToken helper owns a different scheme. Neither implements these transport and flag rules.

### Edit Sites (Blueprint Anchors)

Verified at `d0059f2d59f1c72978fba2f67e37e13bee1b2273` with exact-line counts.
For new tests insert before the existing decorator block or append after the complete function.

| File | Action | Verbatim anchor line | Verified at | Occurrences | Module |
|---|---|---|---|---|---|
| `navigator_auth/backends/basic.py` | MODIFY | `    async def get_payload(self, request):` | `navigator_auth/backends/basic.py:245` | 1 | M1 |
| `tests/test_basic_auth.py` | MODIFY | `async def test_post_with_envelope_logs_in(secure_app: TestClient, kind):` | `tests/test_basic_auth.py:1542` | 1 | M1 |
| `navigator_auth/auth.py` | MODIFY | `    async def _authenticate_login(self, request: web.Request) -> Any:` | `navigator_auth/auth.py:1255` | 1 | M2 |
| `tests/test_login_password_backends.py` | MODIFY | `async def test_password_without_selector_reaches_basic_only(client, body):` | `tests/test_login_password_backends.py:111` | 1 | M2 |
| `wiki/users/basic-encrypted-login.md` | MODIFY | `### Rules by method and flag` | `wiki/users/basic-encrypted-login.md:75` | 1 | M3 |

## 7. Implementation Notes & Constraints

### Patterns to Follow

Use the existing explicit backend path. Preserve the cached configuration even when two
applications in a process have different settings. Keep the existing handshake rate limiter
and one-time key namespace. A valid envelope provides confidentiality for the pair and
does not authenticate the user by itself. Require HTTPS for clients in every mode.

### Known Risks / Gotchas

- Base64 is reversible. Never send the actual password in ordinary Basic mode to a server
  requiring encryption. A refusal cannot undo exposure to a TLS terminator.
- Intermediaries must forward exactly one Authorization value and redact it in logs. Ensure
  field limits accommodate the wrapped format. Do not retry with a weaker format on rejection.
- A proxy already using Authorization, or a client sending stale Basic alongside a valid
  body, will now see an explicit refusal. Remove the competing credential before rollout.
- A rejected encrypted login may have spent its handshake. Obtain a fresh key for every
  resubmission. Never forward a credential across redirects.
- Changing the server flag requires restarting the application and coordinating clients.

### External Dependencies

None added. Existing aiohttp dependency verified at `pyproject.toml:42`. Use Python's
standard Base64 codec and the installed credential envelope implementation.

## 8. Open Questions

- [x] Support both header names with encryption enabled, as requested.
- [ ] Q1. Confirm the proposed literal `encrypted:` wrapper in §2 before approval. The draft
  preserves FEAT-135's mandatory encryption. Allowing a conventional Base64 username/password
  with the flag enabled would explicitly change that guarantee.: confirmed.

## 9. Design Research Cross-Check

Status: skipped (direct feature request with notes, no accepted proposal, brainstorm or intake).

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

## 10. Documentation

- **Policy** — required.
- Update `wiki/users/basic-encrypted-login.md` with the §2 matrix, the sample Base64 vector,
  Basic input fields, the direct BasicEncrypted header, proof-only bodies, status codes and
  retry rules. Show two independent examples using the existing JavaScript helpers.
  Explain that ordinary static Basic credentials work only with encryption off.

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-28 | Codex | Initial draft for both login header formats. |
