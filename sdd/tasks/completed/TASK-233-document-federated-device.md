# TASK-233: Documentation — wiki/oauth2/federated-device-authorization.md

**Feature**: FEAT-117 — OAuth2 Federated Device Authorization
**Spec**: `sdd/specs/oauth2-federated-device-authorization.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-227, TASK-228, TASK-229, TASK-230, TASK-231, TASK-232
**Assigned-to**: unassigned

## Context

§3 M4. §10 and docs.policy require a frontend guide and a matching techwiki reference.

## Scope

**Ladder**: R7 · reuses Poll semantics verified: navigator_auth/backends/oauth2/devicecode.py:70. Does NOT Exist D4, query `rg --files docs -g '*federated*device*'` · est. 110 LOC

Publish the panel contract and mirror it to the required wiki page from sdd/templates/techwiki-page.md. The estimate above covers the whole module.

**NOT in scope**: Core deployment, global CORS changes, Svelte source or a popup relay.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `docs/oauth2_federated_device_authorization.md` | CREATE | Frontend integration guide |
| `wiki/oauth2/federated-device-authorization.md` | CREATE | Deployment and API reference |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

No executable imports. Use the existing module navigator_auth.backends.oauth2.backend as the wiki reference target. Configuration is defined in navigator_auth/conf.py:813,833,880–901,946.

### Existing Signatures to Use

- `navigator_auth/backends/oauth2/backend.py` — `class Oauth2Provider(BaseAuthBackend):`
- `navigator_auth/backends/oauth2/backend.py` — `async def device_verification(self, request: web.Request):`
- `navigator_auth/backends/oauth2/backend.py` — `async def _handle_device_code(self, payload, request):`
- `navigator_auth/backends/oauth2/devicecode.py` — `def poll_decision(dc: "OauthDeviceCode", now: datetime) -> str:`
- `tests/test_oauth2_introspection_device_integration.py` — `async def test_full_device_flow():`

### Does NOT Exist

D4. Neither target exists. This repo has no assumed Svelte or Core deployment source.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "docs/oauth2_federated_device_authorization.md",
      "action": "CREATE"
    },
    {
      "path": "wiki/oauth2/federated-device-authorization.md",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.device_verification",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._handle_device_code",
    "sym:navigator_auth/backends/oauth2/devicecode.py#poll_decision",
    "sym:tests/test_oauth2_introspection_device_integration.py#test_full_device_flow"
  ]
}
```

## Implementation Notes

TASK-227: document provider callbacks and browser binding from ExternalAuth. TASK-228: document RedisDeviceCodeStorage expiry guarantees. TASK-229: describe the deployed device.html and consent screens. TASK-230: document Oauth2Provider.device_verification. TASK-231: document public exchange via _handle_device_code. TASK-232: verify examples against captured test_full_device_flow requests.

Use §2 for state and expiry invariants, §4 for synthetic fixtures and §7 for compatibility. Keep credentials and pairing data out of diagnostics.

## Implementation Blueprint

### Steps (in order)

1. Publish the panel contract and mirror it to the required wiki page from sdd/templates/techwiki-page.md.
2. Check the HTTP examples against both synthetic provider runs. Explain code comparison, PKCE, cancellation and scoped API errors to avoid leaking secrets.
3. Distinguish hosted HTTPS, optional Svelte navigation and file mode. Record issuance, polling, preflight and API results separately per browser version. Never mark untested combinations supported.
4. Link the defining module and record deployment and rollback gates. Keep registration values illustrative until Core confirms them and flag the public cap and repeat consent for product sign-off.

### `docs/oauth2_federated_device_authorization.md` (CREATE)

~~~~markdown
# OAuth2 Federated Device Authorization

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
~~~~

### `wiki/oauth2/federated-device-authorization.md` (CREATE)

~~~~markdown
---
title: OAuth2 Federated Device Authorization
summary: Connect a public panel through Navigator using Azure or ADFS and explicit device consent.
---

# OAuth2 Federated Device Authorization

## Purpose

Navigator authenticates the browser. The panel retains its PKCE verifier and polls independently.
A public client ID does not authenticate a local file.

## Public API

- [Oauth2Provider](ref:navigator_auth.backends.oauth2.backend) provides device issuance, verification and exchange.

## Configuration & Parameters

Enable the registered providers, shared Redis, HTTPS callbacks, deployed templates and public S256 enforcement.
Use a read-only scope allow-list without offline_access.

## Usage Examples

<!-- FILL IN: mirror the validated §10 form requests, status table and Svelte entry from the guide. -->

## Gotchas

Never trust Origin null. Require explicit comparison and consent for each pairing.
<!-- FILL IN: mirror the browser matrix and rollout gates. Disable issuance and drain outstanding codes before rollback. -->

## Related

- [Device authorization grant](https://www.rfc-editor.org/rfc/rfc8628.html)
- [CORS guidance](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin)
~~~~

### FILL IN checklist

- [ ] Check the HTTP examples against both synthetic provider runs. Explain code comparison, PKCE, cancellation and scoped API errors to avoid leaking secrets.
- [ ] Distinguish hosted HTTPS, optional Svelte navigation and file mode. Record issuance, polling, preflight and API results separately per browser version. Never mark untested combinations supported.
- [ ] Link the defining module and record deployment and rollback gates. Keep registration values illustrative until Core confirms them and flag the public cap and repeat consent for product sign-off.

## Acceptance Criteria

- [ ] AC7. Both pages cover the two POSTs, comparison, all poll outcomes, deadline, memory-only secrets, API recovery and the fixed HTTPS fallback.
- [ ] AC7. Document origin-specific verification and release checks without implying a successful login proves API access. Wiki validation passes.

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/oauth2-federated-device-authorization.spec.md --root .`

## Test Specification

Compare examples with TASK-232 captures. Include separate pending checks for Chrome, Edge and Firefox, both staging providers and accessibility. Run the wiki gate from repository root.

## Agent Instructions

1. Use the per-spec feature worktree provisioned by `$sdd-start`. Check dependencies in `sdd/tasks/index/oauth2-federated-device-authorization.json` and record the start through SDD.
2. Read the spec and recheck all anchors and imports after predecessor changes. Resolve every FILL IN item and keep edits within the table.
3. Run the listed checks, record evidence in artifacts/logs/ and commit only declared targets. Use `parrot sdd task finalize` with TaskCompletionEvidence and the implementation HEAD.

## Completion Note


- Task: TASK-233
- Feature: oauth2-federated-device-authorization
- Implementation SHA: f70e0448d2b31faff8fd901af2e755b9128b0b4f
- Closed at (UTC): 2026-12-16T21:25:12+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 25s · Tokens: n/a |
