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

5. For a Bearer response, call only the configured API over HTTPS with `Authorization: Bearer <access_token>` and credentials omitted. Honor the token response's own expires_in. If renewal is unavailable, clear the token on expiry or 401 and offer reconnection. On 403 show insufficient permissions. Never cache bearer responses, persist tokens in Web Storage or include them in analytics.

#### Optional dashboard renewal

Set `OAUTH_DEVICE_REFRESH_CLIENT_ID` on all auth workers to the exact ID of a dedicated, statically registered public dashboard client. Leave it empty to disable issuance and renewal. Keep PKCE S256 enabled and omit `offline_access`. Configure Core CORS for the dashboard origin on both POST endpoints.

After pairing, keep the returned `refresh_token` in memory. Before the access token expires, send one form request at a time with credentials omitted.

```http
POST /oauth2/token HTTP/1.1
Host: auth.example.org
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&client_id=reports-panel&refresh_token=<current-refresh-token>
```

Replace both tokens together after each success. Reusing an old refresh token can revoke the chain. On `invalid_grant`, discard both tokens and pair again. Reloading the page also requires pairing when using in-memory storage.

Redis stores the rotating refresh token for up to 30 days from pairing. Shorter server limits still apply. Rotation never extends the absolute deadline. Each access token lasts at most 600 seconds.

#### Optional Svelte entry

Set OAUTH_DEVICE_VERIFICATION_URI to a fixed HTTPS route such as https://app.example.org/auth/device without query or fragment. In the SvelteKit page accept only a single user_code, normalize it against the configured alphabet and length, and offer a Continue link to the fixed Navigator /oauth2/device path using URL.searchParams.set. Missing code opens manual entry. Reject arbitrary destinations. Send Cache-Control: no-store and Referrer-Policy: no-referrer. Redact query strings in access logs. Navigator owns cookies, login, comparison and consent. The entry page needs no token interception, cross-origin session fetch or hooks.server.ts token exception.

#### Browser and deployment checklist

| Context | Check before enabling |
|---|---|
| Hosted HTTPS panel | Prefer same origin. For cross-origin requests allow the exact panel origin on both OAuth POSTs, error responses and required API routes. Test OPTIONS with Authorization and the actual API method. |
| Local file in Chrome, Edge and Firefox | Test Web Crypto, both form POSTs, polling error visibility, OPTIONS and an authenticated API request from an actual file in each supported browser. Record browser version and result. |
| Opaque origin blocked | Explain “Open the hosted panel to connect”. Offer a fixed HTTPS deployment link and start a fresh pairing there. Do not transfer pairing state. |

A file can send Origin: null. Other opaque origins share that value. Never treat it as trusted or enable credentialed CORS for it. Direct local mode requires explicit Core review of endpoints safe for arbitrary origins without cookies, including the resource API. Keep it disabled where those conditions fail. A successful browser login alone does not demonstrate API access. See [MDN CORS guidance](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin) and [RFC 8628 code comparison](https://www.rfc-editor.org/rfc/rfc8628.html#section-3.3.1).
