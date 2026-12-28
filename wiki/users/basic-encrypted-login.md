---
title: BasicAuth login with encrypted credentials
summary: Encrypt username and password at the client before sending them to /api/v1/login.
---

# BasicAuth login with encrypted credentials

## Purpose

With `AUTH_BASIC_SECURITY=true`, the username and password of a BasicAuth login are encrypted in the client with a
single-use key. Proxies, gateways and request logs that see the request after TLS ends cannot read them.

`GET /api/v1/login` never accepts a plaintext password, whatever the setting says.

## Public API

- [`BasicAuth.handshake`](ref:navigator_auth.backends.basic) — issue a single-use public key.
- [`CredentialHandshake`](ref:navigator_auth.libs.credential_envelope) — create keys and open envelopes.

## Configuration & Parameters

| Setting | Default | Effect |
|---|---|---|
| `AUTH_BASIC_SECURITY` | `false` | Adds the handshake endpoint and requires encrypted credentials. Read at startup: needs a restart. |
| `AUTH_BASIC_HANDSHAKE_RATE` | `30/minute` | Handshakes allowed per client IP, as `count/window` (second, minute, hour or day). Empty: no limit. |

The handshake keys are stored in Redis at `REDIS_AUTH_URL`.

### Handshake endpoint

`POST /auth/basic/handshake` takes no body and needs no authentication.

- It is registered only when `AUTH_BASIC_SECURITY` is true at startup, and only by the BasicAuth backend that checks
  passwords. With the flag off the path answers `404`.
- Each call creates one ephemeral P-256 key pair. The private key is stored under `auth:basic:handshake:<kid>` for
  120 seconds.
- A `200` answer is JSON with `Cache-Control: no-store` and exactly these four fields:

```json
{
  "kid": "<base64url, 16 random bytes>",
  "alg": "ECDH-P256+HKDF-SHA256+A256GCM",
  "public_key": "<base64url, 65-byte uncompressed P-256 point>",
  "expires_in": 120
}
```

- A key works once. The server reads and deletes it in one step before it decrypts the envelope, so a key is spent
  even when the envelope then fails.

### Envelope format

The client generates its own ephemeral P-256 key pair and sends one string, in the field `credentials`:

```
v1.<kid>.<epk>.<iv>.<ciphertext>
```

| Part | Content (all base64url, no padding) |
|---|---|
| `v1` | Literal version string. |
| `kid` | The `kid` received from the handshake. |
| `epk` | The client ephemeral public key: 65-byte uncompressed P-256 point. |
| `iv` | 12 random bytes. |
| `ciphertext` | AES-256-GCM output with the 16-byte tag appended (the WebCrypto default layout). |

- Shared secret: ECDH between the client ephemeral private key and the server public key.
- Key: HKDF-SHA256, 32 bytes, `salt` = UTF-8 bytes of `kid`, `info` = `navigator-auth/basic-login/v1`.
- Additional data: UTF-8 bytes of the first three parts exactly as sent, `v1.<kid>.<epk>`.
- Plaintext: a UTF-8 JSON object `{"username": "...", "password": "..."}`. Both values must be non-empty strings. A server that sets
  `AUTH_USERNAME_ATTRIBUTE` or `AUTH_PASSWORD_ATTRIBUTE` expects those names instead.
- Each part must be canonical base64url: unused trailing bits are zero, as every standard encoder writes them.
- Maximum envelope length: 4096 characters. A longer envelope is refused.

### Rules by method and flag

These are the rules `/api/v1/login` applies to the credentials in the request.

| Request | `AUTH_BASIC_SECURITY` | Result |
|---|---|---|
| `GET` with `password` in the query string | on or off | `400`. Refused every time; the server logs one warning without any credential value. |
| `GET` with `credentials` only | on | The envelope is opened and the login continues. |
| `GET` with `credentials` only | off | The field is ignored: `401` "Missing Credentials". |
| `GET` with neither | on or off | `401` "Missing Credentials". |
| `POST` with `credentials` and no plaintext password | on | The envelope is opened and the login continues. |
| `POST` with `credentials` and a plaintext password | on | `400`. |
| `POST` with a plaintext password and no `credentials` | on | `400` "Encrypted credentials required", for every client. |
| `POST` with any body | off | Unchanged: a plaintext `username` and `password` log in. A `credentials` field is ignored. |

Send the header `X-Auth-Method: BasicAuth` to get the BasicAuth answer for a refused login without a Basic or
BasicEncrypted header. Without that header the server tries its backends in order, and when none accepts the request
the answer is `403` "Access Denied".

A password, in clear or in the envelope, is checked by a password backend only. Redirect backends (Azure, Google,
ADFS, Okta, GitHub, SAML and every other OAuth2 or OIDC backend) never receive it: without `X-Auth-Method` they are
skipped, and with one of their names in it the answer is `400`. A refused password never opens an anonymous session.

### Credentials in the Authorization header

A `POST /api/v1/login` can carry the credentials in one `Authorization` header instead of the body. The startup value
of `AUTH_BASIC_SECURITY` decides which format is accepted. `E` is a fresh envelope, as described above.

| `Authorization` value | Flag off | Flag on |
|---|---|---|
| `Basic ` + Base64 of `username:password` (UTF-8) | Logs in | `400` "Encrypted credentials required" |
| `Basic ` + Base64 of `encrypted:` + `E` | `400` | The envelope is opened and the login continues |
| `BasicEncrypted ` + `E` | `400` | The envelope is opened and the login continues |

With the flag off, `Authorization: Basic dGVzdDoxMjM0` is the user `test` with the password `1234`.

A client with Basic username and password fields supplies literal lowercase `encrypted` as the username and the whole
envelope as the password; the marker is not an account. `BasicEncrypted` is specific to Navigator and carries the
envelope directly, without another Base64 encoding. Either header selects BasicAuth, with or without
`X-Auth-Method: BasicAuth`, and a refusal never falls back to another backend or credential source.

A header login must be `POST` with exactly one `Authorization` value. A `GET`, a second Authorization value, another
selector, `X-Token`, `X-API-KEY`, `auth` or `apikey`, credentials in the query, or any body field other than `pow` and
`unlock_code` is `400`; the proof-only body may be JSON or URL-encoded. These transport conflicts are refused before
the envelope is opened, so they do not spend it.

### Errors

| Status | When | What the client does |
|---|---|---|
| `400` | An envelope is refused for any reason: bad shape or length over 4096, unknown, expired or used `kid`, a modified part, a bad tag, a malformed payload. Every case returns the same message, "Invalid encrypted credentials". Also a plaintext password on `GET`, or on `POST` with the flag on. | Build a new envelope from a new handshake. Do not retry the same envelope. |
| `400` | A Basic or BasicEncrypted header is refused: "Invalid Authorization header" (method or framing), "Conflicting login credentials" (a second source or selector), "Invalid Basic credentials" (malformed value), "Encrypted credentials are not enabled" (envelope with the flag off) or "Encrypted credentials required" (plain pair with the flag on). | Correct the request. With the flag off, send a plain `Basic` pair. With the flag on, send an envelope from a new handshake. |
| `413` | The body of a header login is over the server's request-size limit. | Send only `pow` and `unlock_code`, or no body. |
| `401` | No credentials in the request; or no password backend is enabled. Also the second-factor challenge (see the JavaScript module below). | Send credentials, or answer the challenge. |
| `403` | The account is disabled, or no backend accepted the request. An unknown user, a wrong password and an account without a password all answer "Invalid Credentials". | Do not retry with the same account. |
| `404` | `POST /auth/basic/handshake` while `AUTH_BASIC_SECURITY` is off. | Use a plaintext `POST` login, or turn the flag on and restart. |
| `429` | The handshake is over its per-IP limit (the answer has `Retry-After`, in seconds, equal to the window). Also when the limiter store fails while a limit is set. Also a login refused because of too many failed attempts (`Retry-After`). | Wait for `Retry-After`. |
| `503` | The handshake store is unavailable and no handshake limit is set, or an envelope login cannot reach the store. The answer says "Authentication temporarily unavailable". | Retry later. The client never falls back to a plaintext password. |

A Redis outage answers `429` on the handshake while `AUTH_BASIC_HANDSHAKE_RATE` is set, and `503` when the limit is
empty.

A refused request or a failed envelope does not count as a failed password login.

## Usage Examples

### JavaScript module

The module is `navigator_auth/assets/js/basic_login.js`. It has no dependencies and exports three functions:

- `requestHandshake(baseUrl, options?)` — `POST {baseUrl}/auth/basic/handshake`; returns the four handshake fields.
- `encryptCredentials(handshake, username, password, options?)` — builds the envelope; it makes no network call.
  `options.usernameField` and `options.passwordField` default to `"username"` and `"password"`.
- `basicLogin(baseUrl, username, password, options?)` — handshake, envelope and login in one call. `options.method`
  is `"POST"` (the default) or `"GET"`. `options.fetch` replaces `fetch`.

It needs a secure context in a browser (HTTPS or `localhost`), because WebCrypto is only available there. Node 20 or
later works without that restriction. There is no plaintext fallback: when the handshake fails, the promise rejects.

Browser. navigator-auth does not serve this file over HTTP: copy it into your application's static files. The
`/static/js/` path below is an example.

```html
<script type="module">
  import { basicLogin } from "/static/js/basic_login.js";

  try {
    const session = await basicLogin("https://auth.example.com", user.value, password.value);
    // session.token, session.refresh_token, session.expires_in, session.expires_at
  } catch (err) {
    // err.status and err.body, as listed below
  }
</script>
```

Node (Node 20 or later, in an ES module such as a `.mjs` file or a package with `"type": "module"`):

```js
import { basicLogin } from "./basic_login.js";

const session = await basicLogin("http://localhost:5000", "alice", process.env.PASSWORD);
console.log(session.expires_at);
```

Errors: every non-`200` answer throws an `Error` with `.status` (the HTTP status number) and `.body` (the parsed JSON,
or the raw text when the body is not JSON). When the account has a second factor, the login answers `401` with a
body like this one, and the promise rejects with it in `.body`:

```json
{"mfa_required": true, "challenge": "<token>", "providers": ["..."], "preferred": "...", "expires_in": 300}
```

```js
try {
  await basicLogin(baseUrl, username, password);
} catch (err) {
  if (err.status === 401 && err.body?.mfa_required) {
    // Second factor: err.body.challenge, err.body.providers, err.body.preferred, err.body.expires_in
  } else if (err.status === 404) {
    // The server has AUTH_BASIC_SECURITY off.
  }
}
```

TypeScript: the file has JSDoc types (`Handshake`, `LoginOptions`). A TypeScript project that allows JavaScript
reads them. No `.d.ts` file is shipped.

### Authorization header

Each example uses its own handshake. For a client that only has Basic username and password fields:

```js
import { requestHandshake, encryptCredentials } from "/static/js/basic_login.js";

const envelope = await encryptCredentials(await requestHandshake(baseUrl), username, password);
const response = await fetch(baseUrl + "/api/v1/login", {
  method: "POST",
  redirect: "error",
  headers: { Authorization: "Basic " + btoa("encrypted:" + envelope) },
});
```

For a client that can set the whole header:

```js
import { requestHandshake, encryptCredentials } from "/static/js/basic_login.js";

const envelope = await encryptCredentials(await requestHandshake(baseUrl), username, password);
const response = await fetch(baseUrl + "/api/v1/login", {
  method: "POST",
  redirect: "error",
  headers: { Authorization: "BasicEncrypted " + envelope },
});
```

For a second-factor challenge or proof, send `pow` and `unlock_code` in the body. A repeated encrypted login needs a
new handshake and envelope; never reuse the envelope from either example.

### Postman

The Postman pre-request script is `examples/postman/basic_login_prerequest.js`. It logs in when no token is stored or
the stored token has expired, and it keeps the token in collection variables.

Installation:

1. Open the collection and add these collection variables:
   - `DOMAIN` — base URL of the server, for example `https://auth.example.com`.
   - `USERNAME` and `PASSWORD` — the login.
   - `BASIC_SECURITY` — `true` (the default when empty) for a server with `AUTH_BASIC_SECURITY=true`, `false` for a
     server with the flag off.
   - `USERNAME_FIELD` and `PASSWORD_FIELD` — only for a server that changes `AUTH_USERNAME_ATTRIBUTE` or
     `AUTH_PASSWORD_ATTRIBUTE`; the default names are `username` and `password`.
   - `Token` and `tokenExpiry` — the script writes them; leave them empty at first.
2. Open the collection's **Pre-request Script** tab and paste the whole script below.
3. In requests that need the token, set the authorization to Bearer token with the value `{{Token}}`.

The script reads `DOMAIN`, `USERNAME`, `PASSWORD`, `BASIC_SECURITY`, `USERNAME_FIELD` and `PASSWORD_FIELD`. It writes `Token` and `tokenExpiry`, an
ISO-8601 instant made from the response's `expires_at`. With `BASIC_SECURITY` set to `false` it sends a plaintext
`POST`; it never uses that path as a fallback when the handshake fails. It prints the HTTP status on failure and no
credential.

Full script (copied byte for byte from `examples/postman/basic_login_prerequest.js`):

```javascript
// navigator-auth: BasicAuth login for Postman. Paste into the collection's "Pre-request Script".
//
// Collection variables read:    DOMAIN, USERNAME, PASSWORD, BASIC_SECURITY ("true" | "false", default "true"),
//                               USERNAME_FIELD, PASSWORD_FIELD (optional; the server's AUTH_USERNAME_ATTRIBUTE
//                               and AUTH_PASSWORD_ATTRIBUTE, default "username" and "password")
// Collection variables written: Token, tokenExpiry (ISO-8601)
//
// BASIC_SECURITY=true  -> handshake + encrypted envelope (server with AUTH_BASIC_SECURITY=true).
// BASIC_SECURITY=false -> plaintext POST (server with the flag off). Never used as a fallback.

const vars = pm.collectionVariables;

function send(request) {
  return new Promise((resolve, reject) => {
    pm.sendRequest(request, (error, response) => (error ? reject(error) : resolve(response)));
  });
}

function jsonPost(path, body) {
  return send({
    url: vars.get("DOMAIN").replace(/\/+$/, "") + path,
    method: "POST",
    header: { "Content-Type": "application/json", "x-auth-method": "BasicAuth" },
    body: { mode: "raw", raw: JSON.stringify(body) },
  });
}

function toBase64Url(data) {
  let binary = "";
  for (const byte of new Uint8Array(data)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text) {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function encryptCredentials(handshake, credentials) {
  const encoder = new TextEncoder();
  const curve = { name: "ECDH", namedCurve: "P-256" };
  const pair = await crypto.subtle.generateKey(curve, false, ["deriveBits"]);
  const serverKey = await crypto.subtle.importKey("raw", fromBase64Url(handshake.public_key), curve, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: serverKey }, pair.privateKey, 256);
  const secret = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: encoder.encode(handshake.kid),
      info: encoder.encode("navigator-auth/basic-login/v1"),
    },
    secret,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const epk = toBase64Url(await crypto.subtle.exportKey("raw", pair.publicKey));
  const header = `v1.${handshake.kid}.${epk}`;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(header) },
    key,
    encoder.encode(JSON.stringify(credentials)),
  );
  return `${header}.${toBase64Url(iv)}.${toBase64Url(ciphertext)}`;
}

async function login() {
  let body = {
    [vars.get("USERNAME_FIELD") || "username"]: vars.get("USERNAME"),
    [vars.get("PASSWORD_FIELD") || "password"]: vars.get("PASSWORD"),
  };
  if (String(vars.get("BASIC_SECURITY") ?? "true").toLowerCase() !== "false") {
    const handshake = await jsonPost("/auth/basic/handshake", {});
    if (handshake.code !== 200) {
      console.error(`BasicAuth handshake failed: ${handshake.code}`);
      return;
    }
    body = { credentials: await encryptCredentials(handshake.json(), body) };
  }
  const response = await jsonPost("/api/v1/login", body);
  if (response.code !== 200) {
    console.error(`BasicAuth login failed: ${response.code}`);
    return;
  }
  const session = response.json();
  vars.set("Token", session.token);
  vars.set("tokenExpiry", new Date(session.expires_at * 1000).toISOString());
}

const expiry = Date.parse(vars.get("tokenExpiry") ?? "");
if (!vars.get("Token") || !(Date.now() < expiry)) {
  // Postman ends a script when no timer or request is pending, and crypto.subtle promises do
  // not count. Without this timer the script stops, with no error, right after the handshake.
  const keepAlive = setInterval(() => {}, 200);
  try {
    await login();
  } finally {
    clearInterval(keepAlive);
  }
}
```

**Postman Desktop 12.42.3** on Linux is the earliest desktop version tested. In the Lightweight API Client,
the script ran as a request-level pre-request script with collection variables set by the test. A local server
opened the encrypted credentials, and the script stored the expected token and ISO-8601 expiry. A second run
with the same variables reused the token. Earlier desktop versions remain untested.

Separate checks under Node 24 used `postman-sandbox` 6.0.0 and 6.9.0 to verify `crypto.subtle` (ECDH P-256,
HKDF, AES-GCM) and top-level `await` (see `sdd/tasks/completed/TASK-322-postman-prerequest-script.md`).

### Migration from plaintext GET

`GET /api/v1/login?username=...&password=...` is refused with `400` in every configuration. Change the client to one
of these:

- **Flag off:** `POST /api/v1/login` with the header `X-Auth-Method: BasicAuth` and the JSON body
  `{"username": "...", "password": "..."}`.
- **Flag on:** `POST /api/v1/login` with the body `{"credentials": "<envelope>"}`. The `basicLogin` function of the
  JavaScript module, or the Postman script, builds it for you.

A GET with `credentials` in the query string also works when the flag is on, but prefer POST (see Gotchas).

## Gotchas

- This does not replace TLS. The handshake response is not authenticated, so without TLS an active attacker can
  substitute the key.
- Turning the setting on stops every BasicAuth client that sends a plaintext password, scripts and services included.
  It does not stop other password backends from accepting one; disable them if no plaintext password may be sent.
- Encrypted credentials need a secure context in the browser (HTTPS or `localhost`), because WebCrypto is not
  available elsewhere.
- Clients behind one NAT share the handshake limit. The client IP is resolved with `ALLOWED_IP_TRUSTED_PROXIES`
  applied. The default `30/minute` is per client IP.
- A static Basic username and password logs in only with the flag off. Base64 is not encryption: never send the real
  password that way to a server with the flag on. The refusal does not undo the exposure.
- A refused encrypted login may have spent its key. Always start from a new handshake, never retry in a weaker format,
  and never forward a credential across redirects.
- Proxies must forward exactly one Authorization value, allow about 5.5 KB for it, and redact it in logs.
- A stale Basic header next to a valid body is now a `400`; remove it before rollout.
- Prefer POST. An encrypted GET still puts the envelope in URLs and in logs. It stops working after first use or after
  120 seconds, because the key that opens it is deleted on use.
- The Postman script keeps a timer running while it waits. Postman ends a script when no timer or request is pending,
  and `crypto.subtle` promises do not count. Without the timer the script stops silently after the handshake.
- The handshake answers `429` when its per-IP limit is exceeded. Retry after `Retry-After`; do not loop on it.

## Related

- [BasicAuth token and session renewal](basic-session-renewal.md) — keep the session alive after this login.
