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

### Device verification origin

Behind a TLS-terminating proxy, set `OAUTH_DEVICE_VERIFICATION_URI` to the public URL of the device page.
The Allow/Deny request must come from that URL's origin. When the setting is empty, the expected origin is
`PREFERRED_AUTH_SCHEME` plus the request host.
Set `PREFERRED_AUTH_SCHEME` to the scheme the browser uses (`http` only for plain-HTTP deployments).
If the proxy rewrites `Host`, `OAUTH_DEVICE_VERIFICATION_URI` is required.

## Usage Examples

### Issuance

`POST /oauth2/device_authorization` as a form with `client_id`, `scope`, `code_challenge` and `code_challenge_method=S256`. No client secret. The response carries `device_code` (private), `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in` and `interval`.

### Exchange

`POST /oauth2/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `client_id`, `device_code` and `code_verifier`. Read the JSON body even on HTTP 400.

| Result | Panel behavior |
|---|---|
| authorization_pending | Keep waiting at the current interval. |
| slow_down | Add five seconds to this and all subsequent waits. |
| Timeout | Double the current wait, bounded by the deadline. Never overlap polls. |
| access_denied | Stop and show "Access denied". |
| expired_token or local deadline | Stop, clear secrets, offer "Start again". |
| invalid_client, invalid_scope, invalid_grant, unexpected | Stop with a sanitized error. Never log the body. |
| Success | Check token_type, access_token and expires_in; stop polling and erase pairing secrets. |
| Cancel or unmount | Abort fetch, clear timers. The server transaction expires independently. |

The deadline is the initial request start plus `expires_in`. Show the user code as BCDF-BCDF for comparison, and link `verification_uri_complete` only after validating the exact configured HTTPS origin and path; otherwise fall back to the base URL with manual entry. Keep verifier, device_code and bearer in memory only. On API 401 clear the token and offer reconnection; on 403 show insufficient permissions.

### Optional Svelte entry

Set `OAUTH_DEVICE_VERIFICATION_URI` to a fixed HTTPS route without query or fragment. The entry page only forwards a normalized `user_code` to Navigator `/oauth2/device`; it needs no token interception.

### Verification errors

Failed verification re-renders the code form with a generic error and the original HTTP status (400, 429, 403, 503).

## Gotchas

Never trust Origin null. Require explicit comparison and consent for each pairing.

### Device pairing loss on transient failure

A device code is marked CONSUMED before the token exchange completes, so a transient 503 at that point loses the pairing and the device must start again.

### Consent CSRF

The server-rendered consent form carries a hidden `csrf_token` field that the CSRF middleware accepts for form posts.

### Browser matrix and rollout gates

| Context | Issuance | Polling | Preflight | API | Status |
|---|---|---|---|---|---|
| Hosted HTTPS, same origin | pending | pending | n/a | pending | not yet verified |
| Hosted HTTPS, cross origin | pending | pending | pending | pending | not yet verified |
| File in Chrome | pending | pending | pending | pending | not yet verified |
| File in Edge | pending | pending | pending | pending | not yet verified |
| File in Firefox | pending | pending | pending | pending | not yet verified |

Record browser version per result; never mark an untested combination supported. A successful browser login does not demonstrate API access. Registration values are illustrative until Core confirms them; the public-client cap and repeat consent need product sign-off. Before rollback, disable issuance and drain outstanding device codes.

## Related

- [Device authorization grant](https://www.rfc-editor.org/rfc/rfc8628.html)
- [CORS guidance](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin)
