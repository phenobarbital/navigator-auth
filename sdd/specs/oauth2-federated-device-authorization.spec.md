---
type: feature
base_branch: dev
projects: [oauth2, backends]
tags: [rfc8628, azure, adfs, pkce, device-authorization, svelte]
docs:
  policy: required
  pages: [wiki/oauth2/federated-device-authorization.md]
  api_modules: [navigator_auth.backends.oauth2.backend]
e2e:
  policy: required
  scenario_ids: [federated-device-approval]
---

# Feature Specification: OAuth2 Federated Device Authorization

**Feature ID**: FEAT-117
**Date**: 2026-12-16
**Author**: Jesus Lara
**Status**: approved
**Target version**: next minor release after 0.29.3 (proposed)

## 1. Motivation & Business Requirements

### Problem Statement

A downloaded HTML panel has no trusted redirect origin. Its user needs to sign in with Azure or ADFS on Navigator, compare a short code and explicitly authorize limited access. FEAT-108 resumes local login, but hides upstream providers during device verification. An existing grant or a failed consent render can currently approve a device without a deliberate decision. A registered public client identifies an application configuration. It cannot authenticate the file, its author or its contents.

### Goals

1. Preserve an RFC 8628 transaction through either configured provider, local login or MFA without exposing a credential to an opener.
2. Require an authenticated, explicit, single-use decision on every device pairing, including repeat pairings.
3. Ship accessible server-rendered screens and a concrete Svelte/standalone HTML integration guide covering browser restrictions and recovery.
4. Retain the existing token endpoints and enforce least privilege for the panel.

### Non-Goals (explicitly out of scope)

- Deferred: popup relay, file redirects, wildcard messaging, passkey device login, new grant types, automatic trust in local files and changes to ordinary authorization-code consent.
- Core deployment and Svelte application changes belong to their owners. This spec defines their contract and release checks. No change to global CORS or trusted redirect defaults.

### Design constraints

Decision audit is unconfigured. Preserve FEAT-108 owner verification and MFA resume, FEAT-095 access checks and FEAT-094 PKCE. Replace the device-only remembered-grant shortcut and render-error approval with explicit decisions.

## 2. Architectural Design

### Overview

Navigator is the authorization server. Azure and ADFS authenticate the browser. The panel polls Navigator only. Anyone can copy a public client ID. The verification screen therefore names the registered client, identifies the current account and requires comparison with the initiating panel. It must never claim to have verified a local file.

### Component Diagram

```mermaid
sequenceDiagram
    participant P as HTML panel
    participant N as Navigator
    participant B as HTTPS verification tab
    participant I as Azure or ADFS
    P->>N: POST /oauth2/device_authorization (S256)
    N-->>P: device_code, user_code, links, interval, expiry
    P->>B: Open verification_uri_complete without opener
    B->>N: Review code
    opt No valid session
        N-->>B: Login options
        B->>I: Navigator initiates provider login
        I-->>N: Provider callback with state
        N-->>B: Resume verification with session
        B->>N: Review code
    end
    N-->>B: Client, account, scopes, code and decision form
    B->>N: POST approve or deny
    P->>N: POST /oauth2/token (device_code and verifier)
    N-->>P: Bearer token or OAuth error
```

Polling starts after issuance and runs independently of the verification tab.

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| Oauth2Provider | Extend login and verification | Keep the three RFC 8628 routes. Use the named verification route on return. |
| ExternalAuth, AzureAuth, ADFSAuth | Bind provider state at start and finish | Use each actual callback, including custom ADFS URLs. Preserve unrelated SAML, identity-link and authorize requests. |
| IdentityFlowStore | Short-lived server records | Separate device namespaces. No pending state on shared backend instances. |
| Core and Svelte | Deployment contract | Default to Navigator templates. An optional HTTPS Svelte entry page forwards only the public code by top-level navigation. |

### Data Models

- Retain OauthDeviceCode and DeviceCodeStatus. Use the immutable device identifier internally to distinguish reused short codes. Bind records to client, scopes and original expiration. Never extend the device deadline.
- Store a random 256-bit resume handle with purpose, provider, device identifier, normalized user code, client ID and a digest of a random browser binding. Set a per-flow HttpOnly, Secure, SameSite=Lax host-only cookie on HTTPS, path /. TTL is the smaller of remaining device lifetime and OAUTH_UPSTREAM_FLOW_TTL. Support top-level GET returns. Reject unsupported cross-site POST returns with restart instructions if binding is absent.
- Store a separate random one-use decision nonce with device identifier, owner ID, session binding, client ID and displayed scopes until device expiry. Keep only the opaque nonce in the form. Use the shared flow store for multi-worker deployments. A store outage returns 503, never implicit consent.
- State transitions are PENDING → APPROVED → CONSUMED or PENDING → DENIED. Expiry wins at every step. Poll timing updates cannot overwrite a decision. A closed tab leaves an undecided request pending until expiry.

### New Public Interfaces

Keep existing routes and OAuth payloads. Define the browser form protocol on /oauth2/device. GET accepts only optional user_code and has no authorization effect. POST accepts user_code and action=review (also the default when absent). Decisions require action=approve or deny and decision_nonce. Reject duplicate parameters, unknown actions and query-supplied decisions. Browser pages use no-store, no-referrer and frame-ancestors 'none'. Return a safe HTML error on browser failures. Preserve OAuth error JSON on machine endpoints.

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1 Federation | R7 | IdentityFlowStore.getdel verified: navigator_auth/identity/flow_store.py:33. Does NOT Exist D1, query `rg 'def .*device_resume' navigator_auth` | Goal 1, AC1–2 | Bind and consume device continuation | 115 |
| M2 Decision | R7 | Device verification verified: navigator_auth/backends/oauth2/backend.py:3228. Does NOT Exist D2, query `rg 'def compare_and_set_device' navigator_auth` | Goals 2,4, AC3–5 | Explicit consent and conditional device writes | 155 |
| M3 Screens | R7 | Login verified: templates/oauth/login.html:47. Does NOT Exist D3, query `rg --files templates/oauth -g 'device*.html'` | Goal 3, AC6 | Four views and provider choices | 145 |
| M4 Guide | R7 | Poll semantics verified: navigator_auth/backends/oauth2/devicecode.py:70. Does NOT Exist D4, query `rg --files docs -g '*federated*device*'` | Goal 3, AC7 | Frontend guide | 110 |

Totals: 4 modules, R7 × 4, approximately 525 changed lines excluding tests. Existing storage primitives, HTML forms, standard cryptography helpers and the installed template engine cover mechanics. No library supplies the Navigator-specific callback, consent policy, screens or guide.

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | No | Internal resume contract below | Requires review of provider session creation and failure paths |
| M2 | No | Conditional writes and single-use decision | Requires concurrent storage review |
| M3 | Yes | Exact filenames, parameters and states below | — |
| M4 | Yes | Markdown guide from §10 | — |

### Module 1: Federated device continuation

#### Interface Skeletons

```python
# Oauth2Provider, verified: navigator_auth/backends/oauth2/backend.py:2079
async def auth_login(self, request: web.Request):
    """Validate device requests before dispatch. Reject disabled providers and mixed flows."""

# ExternalAuth, proposed shared methods
async def _bind_device_resume(self, request: web.Request, flow: dict) -> None:
    """Bind the matching browser and provider to provider state or reject the request."""

async def _finish_device_resume(self, request: web.Request, flow: dict):
    """Resume a claimed, browser-bound transaction after session creation. Fail closed."""
```

1. On review apply existing normalization, attempt limits and expiry checks. Offer only enabled, installed azure/adfs providers from OAUTH_UPSTREAM_IDP_BACKENDS. Login provider selection uses the existing GET login route with provider and device_user_code. Validate again before parking. Reject mixed authorize/redirect data and disabled choices with 400. Preserve local POST and MFA.
2. Redirect to the provider's registered alternate login with an opaque device resume handle. Require its matching cookie. Attach the handle to the server-side Azure or ADFS state record before persistence. Remove private fields before calling MSAL. Do not select a device flow from an ambient authorize cookie. Redact handles, codes and provider credentials in logs.
3. On callback validate state, provider and browser binding before any session mutation. Atomically claim the device continuation once, retaining validated data on this request only. The callback performs this validation before authentication and calls _finish_device_resume only on success. Reject lost, expired, wrong-browser or replayed state with 400 and clear the corresponding cookie. Never treat a redirect status as proof of success. Provider errors end this attempt without approval.
4. Only after confirmed local session creation, return 303 to the named device GET with the stored public code. Preserve session cookies. Bypass token-bearing home redirects, ADFS SAML relay and ordinary authorize resumption for this bound request. Keep identity linking and non-device flows unchanged. Recheck the device identifier on resume and review using a short-lived browser-bound reference, so a recycled code cannot silently replace a transaction. No GET approves.

### Module 2: Explicit decision and token exchange

#### Interface Skeletons

```python
# Oauth2Provider, verified: navigator_auth/backends/oauth2/backend.py:3228
async def device_verification(self, request: web.Request):
    """Review or decide a live device. Validate session, owner, nonce and permissions."""

# MemoryDeviceCodeStorage and RedisDeviceCodeStorage, proposed
async def compare_and_set_device(self, expected, replacement) -> bool:
    """Atomically replace a matching unexpired snapshot. Reject stale or illegal writes."""
```

- Review requires a valid session and known, active resource owner. Reauthenticate missing owners, preserve MFA context, fail closed on identity outages. Resolve client and recheck access and current scope allow-list. Issue the decision nonce only for a valid review. Never pass device_code to the renderer. Ignore previous grants for device consent. Missing template or failed review render returns 503 with no carrier.
- Require same-origin POST and a matching one-use CSRF nonce for both decisions. Reject missing, stale or mismatched bindings with 403. Revalidate session, owner, device, client and scope snapshot. Recheck the access gate before approval. A changed account requires fresh review. Invalid or expired codes share one 400 response, throttling uses 429. Denial never creates a carrier.
- Use detached snapshots under the memory lock and Redis WATCH/MULTI/EXEC on the record with remaining TTL. Compare the full snapshot, preserve the code index and original expiry, never recreate missing records. Apply conditional writes to decision, polling cadence and consumption. Reload on contention and retry only if still eligible, bounded to three attempts then 503. Discard any losing candidate carrier. Preserve mark_used and PKCE checks. Never mint twice. Terminal render failure returns a minimal truthful text receipt without retrying the decision.
- For the public HTML registration enforce S256, a nonempty explicit scope allow-list excluding offline_access and no secret. Deny unapproved scopes and resource changes. Cap public device access tokens at min(OAUTH_ACCESS_TOKEN_TTL, 600 seconds) using the stored carrier type and client type. Preserve other flows and authorized offline clients. Derive expires_in from actual issuance. Treat this cap as a proposed compatibility change for review.

### Module 3: Verification templates

#### Interface Skeletons

All paths below are relative to templates/oauth/. Render through the existing parser. Escape every dynamic string, allow only server-generated local actions, and omit third-party resources. No JavaScript dependency.

| View | Inputs | Layout and behavior |
|---|---|---|
| device.html | action_url, user_code, error | H1 “Connect a device”, labeled one-time-code input, “Continue”. Prefill a normalized code or allow manual entry. Announce invalid/expired and rate-limit states. |
| login.html | existing fields, device_user_code, upstream_providers | Retain local form and MFA. Add separate GET provider buttons “Continue with Microsoft” and “Continue with ADFS” for available choices. Never submit the password or authorize fields to these buttons. Keep device passkey hidden. |
| device_consent.html | action_url, client_name, account_label, scopes, user_code, decision_nonce | H1 “Allow access?”, account and registered client, prominent grouped code, permissions list, warning, independent Deny and Allow submit buttons. Hidden user_code and nonce only. No default approval on Enter. |
| device_approved.html | none | H1 “Access approved”, “Return to the requesting application. You can close this tab.” No tokens or automatic window control. |
| device_denied.html | none | H1 “Access denied”, “No access was granted. Start again in the application if needed.” |

Consent wireframe, with example data only:

```text
Navigator                            Allow access?
Signed in as    ana@example.org
Application     Reports panel
Compare this code with the one in your panel
                    BCDF-BCDF
Requested access
  • Read reports (reports.read)
Only approve a request you started. Navigator cannot
verify the local file. If the codes differ, deny access.
[ Deny access ]                  [ Allow access ]
```

Use one centered card up to 30rem, fluid margins, stacked actions on narrow screens, visible keyboard focus, semantic headings, explicit labels, text status plus icon, accessible contrast and live error alerts. Keep code copyable and readable as a single string. Support 320px width and 200% zoom. Use the current configured code length. Preserve user input safely on validation failure. Render all four views through the deployed template search path in a clean Core installation.

### Module 4: Frontend implementation guide

#### Interface Skeletons

Publish §10 as docs/oauth2_federated_device_authorization.md with the request examples, browser matrix and recovery table. The contract is HTTP and HTML. No SDK or additional endpoint is required.

## 4. Test Specification

### Unit Tests

| Test | Module | Description |
|---|---|---|
| Provider selection and binding | M1 | Both providers, disabled, malformed or mixed input, valid state with wrong browser, missing cookie, provider error redirect, TTL, replay and two tabs in reverse order. |
| Explicit decision | M2 | Replace grant-skip expectation. Review, prior grant, missing template, parser exception and login alone mint nothing. Cover invalid nonce, changed session, gate denial and owner outage. |
| Conditional writes | M2 | Race approval against denial, two approvals, poll against denial and two redemptions in memory and Redis. Assert one winner, no stale write, orphan grant or extended expiry. |
| Exchange policy | M2 | Public device cap, actual expires_in, disabled offline access, requested resource substitution, incorrect verifier and unchanged ordinary token TTL. |
| Rendered HTML | M3 | Render actual templates with malicious labels and missing fields. Check escaped content, only allowed providers, forms, headers, no secrets and truthful terminal errors. |

### Integration Tests

Exercise both real provider route registrations with mocked upstream transports, including a custom ADFS callback and SAML relay enabled. Follow redirects with a cookie jar through review, login, callback, renewed review, explicit decision and token polling. Assert exact owner, scopes, MFA claims where applicable and one bearer exchange. Repeat denial, expiry, existing sessions, local credentials with MFA and ordinary upstream authorization. Update existing integration fixtures that relied on implicit consent. Validate §10 examples against captured form requests using synthetic data.

### Validation Contract

tests:
- tests/test_device_authorization.py
- tests/test_device_verification.py
- tests/test_device_code_storage.py
- tests/test_device_token_polling.py
- tests/test_oauth2_upstream_idp.py
- tests/test_oauth2_introspection_device_integration.py
markers: none

### Test Data / Fixtures

Use a fake clock, two public clients with disjoint scopes, a confidential control, two browser sessions, isolated Redis keys, memory snapshots, a renderer that raises, a prior grant and stub IdP success/error responses. No live credentials in CI.

### E2E Scenarios

**Policy**: required

| Scenario ID | Tier | Required | Target(s) | Notes |
|---|---|---|---|---|
| federated-device-approval | deterministic | yes | tests/test_oauth2_introspection_device_integration.py::test_full_device_flow | Extend this existing test with both mocked providers and explicit consent. Freeze parametrized node IDs during decomposition. |

Exploratory deployment checks, outside CI: Azure and sso.trocglobal.com on staging, keyboard and screen reader checks, browser matrix in §10. Record sanitized outcomes before enabling each supported deployment.

## 5. Acceptance Criteria

- [ ] AC1. Both enabled providers return the originating browser to review. Local login, MFA, ordinary authorize, identity linking and non-device SAML relay still work.
- [ ] AC2. Crossed tabs, mismatched state, lost cookies, upstream failures, expired transactions and replay cannot authorize or resume another pairing. No bearer travels in a redirect, log or form.
- [ ] AC3. Only a deliberate, session-bound Allow can approve. Previous grants, GET, invalid CSRF, render failure and owner outages issue nothing. A denial ends polling with access_denied.
- [ ] AC4. Storage contention never resurrects a decision or yields two tokens. No grant is written before the winning decision. A failed persistence step cannot expose a redeemable carrier.
- [ ] AC5. The public panel obtains a scoped S256-bound token valid at most 600 seconds with no refresh token. Other grant types retain their configured lifetime.
- [ ] AC6. All four screens and provider choices meet §3, work without scripts, and render from a clean deployed template directory. Invalid code, throttling and expired-session recovery are accessible.
- [ ] AC7. A frontend developer can implement §10 without a browser secret or opener. Record issuance, polling and protected API results separately for each supported origin. Block unsupported local mode with the documented HTTPS option.

## 6. Codebase Contract

### Verified Imports

- navigator_auth/backends/oauth2/backend.py:156 imports IdentityFlowStore from ...identity.flow_store. Its set and atomic getdel are at navigator_auth/identity/flow_store.py:24 and navigator_auth/identity/flow_store.py:33.
- navigator_auth/backends/oauth2/backend.py:3388 imports OauthAuthorizationCode, DeviceCodeStatus and OauthGrant. DeviceCodeStatus and OauthDeviceCode are defined at navigator_auth/backends/oauth2/models.py:372 and :381.

### Existing Class Signatures

- Oauth2Provider(BaseAuthBackend), navigator_auth/backends/oauth2/backend.py:287. Existing async auth_login(self, request: web.Request) at :2079 and device_verification(self, request: web.Request) at :3228.
- ExternalAuth(BaseAuthBackend), navigator_auth/backends/external.py:98. AzureAuth(ExternalAuth), navigator_auth/backends/azure.py:83. ADFSAuth(ExternalAuth), navigator_auth/backends/adfs.py:42.
- MemoryDeviceCodeStorage and RedisDeviceCodeStorage expose unconditional updates. See navigator_auth/backends/oauth2/code_backend.py:408 and :462.

### Integration Points

| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| Device login | Existing provider selection | Separate device branch before ordinary authorization parking | navigator_auth/backends/oauth2/backend.py:1351 and :2092, templates/oauth/login.html:47 |
| Callback | Alternate login and shared dispatch | Preserve the direct ADFS callback too | navigator_auth/backends/external.py:153 and :392, navigator_auth/backends/adfs.py:106 |
| Review | Owner and access checks | Keep validation, replace grant skip and error fallback | navigator_auth/backends/oauth2/backend.py:3228, :3315, :3346, :3357, :3372 |
| Token | Stored carrier and polling rules | Use persisted response_type for policy | navigator_auth/backends/oauth2/backend.py:3413, :2361, :2378, navigator_auth/backends/oauth2/devicecode.py:70 |
| Deployment | PKCE, TTL, verification URL, provider list | Configuration | navigator_auth/conf.py:813, :833, :880–901, :946 |

### Does NOT Exist (Anti-Hallucination)

The four searches in §3 returned no matches. D1 is a device-specific provider resume helper. D2 is conditional device persistence. D3 is the four device views. D4 is a federated device frontend guide. No Svelte source or Core deployment setting is assumed to live here.

### Edit Sites (Blueprint Anchors)

Verified against `3422397885ca369c01250bcc09cde7cd8cc19534` on dev.

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `async def auth_login(self, request: web.Request):` | `navigator_auth/backends/oauth2/backend.py:2079` | 1 |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `async def device_verification(self, request: web.Request):` | `navigator_auth/backends/oauth2/backend.py:3228` | 1 |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `async def _handle_device_code(self, payload, request):` | `navigator_auth/backends/oauth2/backend.py:2670` | 1 |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `async def _handle_authorization_code(self, payload, request):` | `navigator_auth/backends/oauth2/backend.py:2189` | 1 |
| `navigator_auth/backends/external.py` | MODIFY | `async def _auth_callback_dispatch(self, request: web.Request):` | `navigator_auth/backends/external.py:392` | 1 |
| `navigator_auth/backends/azure.py` | MODIFY | `async def auth_callback(self, request: web.Request):` | `navigator_auth/backends/azure.py:261` | 1 |
| `navigator_auth/backends/adfs.py` | MODIFY | `async def auth_callback(self, request: web.Request):` | `navigator_auth/backends/adfs.py:172` | 1 |
| `navigator_auth/backends/oauth2/code_backend.py` | MODIFY | `class MemoryDeviceCodeStorage:` | `navigator_auth/backends/oauth2/code_backend.py:408` | 1 |
| `navigator_auth/backends/oauth2/code_backend.py` | MODIFY | `class RedisDeviceCodeStorage:` | `navigator_auth/backends/oauth2/code_backend.py:462` | 1 |
| `templates/oauth/login.html` | MODIFY | `{% if upstream_providers and not device_user_code %}` | `templates/oauth/login.html:47` | 1 |
| `tests/test_device_verification.py` | MODIFY | `async def test_device_approval_binds_user():` | `tests/test_device_verification.py:173` | 1 |
| `tests/test_device_code_storage.py` | MODIFY | `async def test_device_storage_roundtrip():` | `tests/test_device_code_storage.py:199` | 1 |
| `tests/test_device_token_polling.py` | MODIFY | `async def test_device_poll_success_single_use():` | `tests/test_device_token_polling.py:333` | 1 |
| `tests/test_oauth2_upstream_idp.py` | MODIFY | `class TestParkPendingRequest:` | `tests/test_oauth2_upstream_idp.py:73` | 1 |
| `tests/test_oauth2_introspection_device_integration.py` | MODIFY | `async def test_full_device_flow():` | `tests/test_oauth2_introspection_device_integration.py:254` | 1 |
| templates/oauth/device.html | CREATE | — | — | — |
| templates/oauth/device_consent.html | CREATE | — | — | — |
| templates/oauth/device_approved.html | CREATE | — | — | — |
| templates/oauth/device_denied.html | CREATE | — | — | — |
| docs/oauth2_federated_device_authorization.md | CREATE | — | — | — |

## 7. Implementation Notes & Constraints

### Patterns to Follow

Use named routes, detached model snapshots and request-local state. Preserve provider-specific validation, session cookies, credential generation and token vault handling. Save an owner-bound candidate carrier with expiry bounded by the device deadline. Publish its reference only through the winning conditional write. Persist a remembered grant only after victory and never consult it for device approval. A grant history write failure cannot reverse a published decision. Reject direct authorization-code redemption of device carriers using a trusted internal exchange argument, never a caller-supplied _device_origin flag.

### Worktree Strategy

Isolation: per-spec. One feature worktree from origin/dev. Serialize M1 and M2 edits to backend.py and their integration tests. M3 and M4 can proceed against the form contract. Run the combined validation contract before merge.

### Known Risks / Gotchas

- ADFS registers a direct callback and Azure reads its own state. The shared dispatcher alone cannot guarantee either success or one-time resume. Preserve unrelated cookies and never overwrite a failed login redirect with a success location.
- Existing device tests assume automatic approval. Replace those expectations explicitly. Roll out the new templates together with the handler. On rollback disable panel issuance and drain outstanding codes before reverting. Never restore automatic approval for an enabled panel.
- Do not infer the browser origin from a public client ID or a nonce. A malicious file can initiate its own pairing. Users must recognize the request and compare codes.

### External Dependencies

None added. Use existing async Redis, provider integrations, template parser and browser Web Crypto. Standards and browser guidance are linked in §10.

## 8. Open Questions

- [x] Use Navigator RFC 8628 with PKCE and optional HTTPS Svelte entry. Both Azure and ADFS remain upstream identity providers.
- [ ] Core owner to confirm the public client ID, exact read scopes, API routes, provider service names, callback methods and supported browsers before staging.
- [ ] Product owner to confirm the proposed 600-second cap across public device clients and mandatory re-consent across all device clients before release.

## 9. Design Research Cross-Check

Skipped independent research. Direct request with detailed design notes and no matching brainstorm, proposal or completed intake. Checked wiki TASK-205 and current source. No independent review claimed.

## 10. Documentation

### Frontend implementation guide — FEAT-117 target contract

This guide describes the proposed release. Publish it in docs/oauth2_federated_device_authorization.md and mirror it to wiki/oauth2/federated-device-authorization.md during implementation. Replace illustrative hosts and registration values with the deployment's approved values.

#### Configure the deployment

Enable Oauth2Provider plus the upstream backends in Core. Set OAUTH_UPSTREAM_IDP_BACKENDS to the configured Azure and ADFS service names, enable OAUTH_REQUIRE_PKCE_PUBLIC, register a public client with a narrow nonempty allow-list and exclude offline_access. Register HTTPS provider callbacks on Navigator. Provide shared Redis and install the four device templates in the configured template root. Verify the default device verification URL is externally reachable over HTTPS.

#### Implement the panel

1. On Connect, generate 32 random bytes with crypto.getRandomValues. Encode as unpadded base64url for a 43-character verifier. Compute the challenge as unpadded base64url of SHA-256 over the ASCII verifier via crypto.subtle.digest. Require Web Crypto and TLS. Keep verifier, device_code and bearer only in memory. Start a fresh attempt after reload.
2. Send the following form using fetch with credentials set to omit and redirects rejected. Encode fields with URLSearchParams. Angle brackets denote runtime values. Do not send a client secret.

```http
POST /oauth2/device_authorization HTTP/1.1
Host: auth.example.org
Content-Type: application/x-www-form-urlencoded

client_id=reports-panel&scope=reports.read&code_challenge=<challenge>&code_challenge_method=S256
```

Example response, with an illustrative lifetime and interval:

```json
{
  "device_code": "<private-device-code>",
  "user_code": "BCDFBCDF",
  "verification_uri": "https://auth.example.org/oauth2/device",
  "verification_uri_complete": "https://auth.example.org/oauth2/device?user_code=BCDFBCDF",
  "expires_in": 600,
  "interval": 5
}
```

3. Show “Compare this code” with BCDF-BCDF, a copy button, a countdown and an accessible status message. Offer a real link labeled “Sign in with Navigator” using the complete URL with target=_blank and rel="noopener noreferrer". Validate the exact configured HTTPS origin and path before linking. Fall back to the base verification URL plus manual entry. Never put device_code or verifier in a URL.
4. Calculate the deadline from the initial request start plus expires_in seconds. Wait interval seconds (default 5), then poll with one outstanding request. Schedule the next poll after completion. The user may close the verification tab at any time.

```http
POST /oauth2/token HTTP/1.1
Host: auth.example.org
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=reports-panel&device_code=<private-device-code>&code_verifier=<verifier>
```

Read the OAuth JSON body even on HTTP 400. Follow [RFC 8628 §3.5](https://www.rfc-editor.org/rfc/rfc8628.html#section-3.5).

| Result | Panel behavior |
|---|---|
| authorization_pending | Keep waiting at the current interval. |
| slow_down | Add five seconds to this and all subsequent waits. |
| Timeout | Double the current wait, bounded by the deadline. Never overlap polls. |
| access_denied | Stop and show “Access denied”. Require a new user action. |
| expired_token or local deadline | Stop, clear secrets and offer “Start again”. |
| invalid_client, invalid_scope, invalid_grant, unexpected response | Stop. Show a sanitized configuration or pairing error. Never log the body. |
| Success | Check token_type, access_token and expires_in. Stop polling and erase pairing secrets. |
| Cancel or component unmount | Abort fetch, clear timers and discard state. Cancellation is local. The server transaction expires independently. |

5. For a Bearer response, call only the configured API over HTTPS with `Authorization: Bearer <access_token>` and credentials omitted. Honor the token response's own expires_in. On expiry or 401 clear the token and offer reconnection. On 403 show insufficient permissions. Never cache bearer responses, persist tokens in Web Storage or include them in analytics.

#### Optional Svelte entry

Set OAUTH_DEVICE_VERIFICATION_URI to a fixed HTTPS route such as https://app.example.org/auth/device without query or fragment. In the SvelteKit page accept only a single user_code, normalize it against the configured alphabet and length, and offer a Continue link to the fixed Navigator /oauth2/device path using URL.searchParams.set. Missing code opens manual entry. Reject arbitrary destinations. Send Cache-Control: no-store and Referrer-Policy: no-referrer. Redact query strings in access logs. Navigator owns cookies, login, comparison and consent. The entry page needs no token interception, cross-origin session fetch or hooks.server.ts token exception.

#### Browser and deployment checklist

| Context | Check before enabling |
|---|---|
| Hosted HTTPS panel | Prefer same origin. For cross-origin requests allow the exact panel origin on both OAuth POSTs, error responses and required API routes. Test OPTIONS with Authorization and the actual API method. |
| Local file in Chrome, Edge and Firefox | Test Web Crypto, both form POSTs, polling error visibility, OPTIONS and an authenticated API request from an actual file in each supported browser. Record browser version and result. |
| Opaque origin blocked | Explain “Open the hosted panel to connect”. Offer a fixed HTTPS deployment link and start a fresh pairing there. Do not transfer pairing state. |

A file can send Origin: null. Other opaque origins share that value. Never treat it as trusted or enable credentialed CORS for it. Direct local mode requires explicit Core review of endpoints safe for arbitrary origins without cookies, including the resource API. Keep it disabled where those conditions fail. A successful browser login alone does not demonstrate API access. See [MDN CORS guidance](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin) and [RFC 8628 code comparison](https://www.rfc-editor.org/rfc/rfc8628.html#section-3.3.1).

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-16 | Jesus Lara | Initial design, template contracts and frontend guide |
