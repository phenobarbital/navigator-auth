# TASK-321: JavaScript ES module for encrypted BasicAuth login

**Feature**: FEAT-135 — BasicAuth — hard cut of plaintext GET and encrypted credentials
**Spec**: `sdd/specs/basicauth-hardcut-get-encrypted-credentials.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2-3h)
**Depends-on**: TASK-319
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4. Browsers and Node need a client for the handshake and the envelope. It has no dependency and no build step; JSDoc gives TypeScript users their types.

---

## Scope

**Ladder**: R7 · reuses WebCrypto and `fetch` of the runtime · est. 110 LOC

- Create the ES module with exactly three exports.
- Create `tests/test_basic_login_js.py`, which runs the module under `node` and opens the result in Python.

**NOT in scope**: the Postman script (TASK-322); `package.json`, a bundler or a JS test runner; serving the file over HTTP.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/assets/js/basic_login.js` | CREATE | ES module |
| `tests/test_basic_login_js.py` | CREATE | Interop tests run through node |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `a193a89` (dev). Use these names verbatim and verify anything not listed before using it.

### Verified Imports
```python
from navigator_auth.libs.credential_envelope import CredentialHandshake           # tests; created by TASK-319
```
The JavaScript module imports nothing.

### Existing Signatures to Use
```python
# navigator_auth/libs/credential_envelope.py (TASK-319)
class CredentialHandshake:
    async def create(self) -> dict                 # {"kid", "alg", "public_key", "expires_in"}
    async def open(self, envelope: str, fields: tuple[str, str]) -> tuple[str, str]
    async def close(self) -> None
```

### Does NOT Exist
- ~~`navigator_auth/assets/js/`~~ — created here; `assets/` holds only `templates/` today
- ~~`package.json`, a bundler, TypeScript, a JS test runner~~ — none exists and none is added
- ~~a plaintext fallback~~ — forbidden; a 404 from the handshake rejects the promise

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/assets/js/basic_login.js",
      "action": "CREATE"
    },
    {
      "path": "tests/test_basic_login_js.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- The module was run at task time under Node 24: its envelopes open in Python, with non-ASCII credentials and through GET.
- Packaging was checked at task time: setuptools lists `assets/js/basic_login.js` as package data (`graft navigator_auth` in `MANIFEST.in`). No packaging file needs a change. AC 19 still asks for a look at a built wheel.
- WebCrypto needs a secure context: HTTPS or localhost.
- **New symbols allowed**: only those the spec §3 skeletons declare, plus underscore-private helpers.

---

## Implementation Blueprint

### Steps (in order)
1. Write the module from its three blocks — *why*: consecutive parts of one file, split only for size.
2. Write the tests and complete the `FILL IN` ones.
3. Build a wheel into a temporary directory and look for the file — *why*: AC 19. If the native build is not possible where you run, say so in the Completion Note.

### `navigator_auth/assets/js/basic_login.js` (CREATE) — part 1 of 3
```javascript
/**
 * Encrypted BasicAuth login for navigator-auth (AUTH_BASIC_SECURITY=true).
 *
 * Dependency-free ES module for browsers (secure context) and Node >= 20.
 * It never logs or stores the password, the envelope or the token.
 *
 * @typedef {{kid: string, alg: string, public_key: string, expires_in: number}} Handshake
 * @typedef {{fetch?: typeof fetch, method?: "POST"|"GET", usernameField?: string, passwordField?: string}} LoginOptions
 */

const HKDF_INFO = "navigator-auth/basic-login/v1";
const P256 = { name: "ECDH", namedCurve: "P-256" };
const encoder = new TextEncoder();

/** @param {ArrayBuffer|Uint8Array} data */
function toBase64Url(data) {
  let binary = "";
  for (const byte of new Uint8Array(data)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** @param {string} text */
function fromBase64Url(text) {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

/** @param {string} baseUrl @param {string} path */
function endpoint(baseUrl, path) {
  return baseUrl.replace(/\/+$/, "") + path;
}

/**
 * Return the JSON body of a 200 answer; throw an Error with .status and .body otherwise.
 * @param {Response} response
 * @param {string} step
 */
async function readJson(response, step) {
  const text = await response.text();
  let body = text;
  try {
    body = JSON.parse(text);
  } catch {
    // Not JSON: keep the raw text as the error body.
  }
  if (response.status !== 200) {
    throw Object.assign(new Error(`${step} failed with status ${response.status}`), {
      status: response.status,
      body,
    });
  }
  return body;
}
```

### `navigator_auth/assets/js/basic_login.js` — part 2 of 3 (append)
```javascript
/**
 * Request a single-use key: POST {baseUrl}/auth/basic/handshake.
 * @param {string} baseUrl
 * @param {LoginOptions} [options]
 * @returns {Promise<Handshake>}
 * @throws {Error} with .status (404: AUTH_BASIC_SECURITY is off on the server; 429; 503).
 */
export async function requestHandshake(baseUrl, options = {}) {
  const send = options.fetch ?? globalThis.fetch;
  const response = await send(endpoint(baseUrl, "/auth/basic/handshake"), { method: "POST" });
  return readJson(response, "Handshake");
}

/**
 * Build the "v1.<kid>.<epk>.<iv>.<ciphertext>" envelope. Pure: no network.
 * @param {Handshake} handshake
 * @param {string} username
 * @param {string} password
 * @param {LoginOptions} [options] usernameField / passwordField default to "username" / "password".
 * @returns {Promise<string>}
 */
export async function encryptCredentials(handshake, username, password, options = {}) {
  const { usernameField = "username", passwordField = "password" } = options;
  const { subtle } = globalThis.crypto;
  const pair = await subtle.generateKey(P256, false, ["deriveBits"]);
  const serverKey = await subtle.importKey("raw", fromBase64Url(handshake.public_key), P256, false, []);
  const shared = await subtle.deriveBits({ name: "ECDH", public: serverKey }, pair.privateKey, 256);
  const secret = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const key = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: encoder.encode(handshake.kid), info: encoder.encode(HKDF_INFO) },
    secret,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const epk = toBase64Url(await subtle.exportKey("raw", pair.publicKey));
  const header = `v1.${handshake.kid}.${epk}`;
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = JSON.stringify({ [usernameField]: username, [passwordField]: password });
  const ciphertext = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(header) },
    key,
    encoder.encode(plaintext),
  );
  return `${header}.${toBase64Url(iv)}.${toBase64Url(ciphertext)}`;
}
```

### `navigator_auth/assets/js/basic_login.js` — part 3 of 3 (append)
```javascript
/**
 * Handshake + envelope + login on {baseUrl}/api/v1/login with "X-Auth-Method: BasicAuth".
 * There is no plaintext fallback: when the handshake fails the promise rejects.
 * @param {string} baseUrl
 * @param {string} username
 * @param {string} password
 * @param {LoginOptions} [options]
 * @returns {Promise<object>} the login response body (token, refresh_token, expires_in, expires_at, ...).
 * @throws {Error} with .status and .body for any non-200 answer (the MFA challenge included).
 */
export async function basicLogin(baseUrl, username, password, options = {}) {
  const send = options.fetch ?? globalThis.fetch;
  const handshake = await requestHandshake(baseUrl, options);
  const credentials = await encryptCredentials(handshake, username, password, options);
  const url = endpoint(baseUrl, "/api/v1/login");
  const headers = { "X-Auth-Method": "BasicAuth" };
  const response =
    options.method === "GET"
      ? await send(`${url}?${new URLSearchParams({ credentials })}`, { headers })
      : await send(url, {
          method: "POST",
          headers: { ...headers, "Content-Type": "application/json" },
          body: JSON.stringify({ credentials }),
        });
  return readJson(response, "Login");
}
```
**Why this shape**: exported names, parameters and error behaviour are fixed by spec §3. The HKDF salt is the `kid` text, not its decoded bytes, and the additional data is `v1.<kid>.<epk>`; both must match `CredentialHandshake.open`. There is no `console` call (AC 19).

### `tests/test_basic_login_js.py` (CREATE)
```python
"""JavaScript login clients (ES module and Postman script) against the Python implementation."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
import pytest_asyncio

from navigator_auth.libs.credential_envelope import CredentialHandshake

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "navigator_auth" / "assets" / "js" / "basic_login.js"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not on PATH")


def run_node(source: str, data: dict) -> dict:
    """Run an ES module source under node; ``input`` is the data, the last stdout line is the JSON result."""
    prelude = f"const input = {json.dumps(data)};\n"
    result = subprocess.run(
        ["node", "--input-type=module", "-"],
        input=prelude + source,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.splitlines()[-1])


@pytest_asyncio.fixture
async def store():
    """A CredentialHandshake on the configured Redis (REDIS_AUTH_URL)."""
    handshake = CredentialHandshake()
    yield handshake
    await handshake.close()


ENCRYPT = """
const { encryptCredentials } = await import(input.module);
const envelope = await encryptCredentials(input.handshake, input.username, input.password, input.options);
console.log(JSON.stringify({ envelope }));
"""


@pytest.mark.asyncio
async def test_js_envelope_opens_in_python(store):
    data = {
        "module": MODULE.as_uri(),
        "handshake": await store.create(),
        "username": "josé",
        "password": "contraseña ✓",
        "options": {},
    }
    envelope = run_node(ENCRYPT, data)["envelope"]
    assert await store.open(envelope, ("username", "password")) == ("josé", "contraseña ✓")
```
```python
# append to the same file
STUB_LOGIN = """
const { basicLogin } = await import(input.module);
const calls = [];
const stub = async (url, init) => {
  calls.push({ url, method: init?.method ?? "GET" });
  const answer = input.answers.shift();
  return new Response(JSON.stringify(answer.body), { status: answer.status });
};
const result = { calls };
try {
  result.value = await basicLogin(input.baseUrl, "ana", "s3cret", { fetch: stub, method: input.method });
} catch (error) {
  result.error = { status: error.status, body: error.body };
}
console.log(JSON.stringify(result));
"""


def test_js_login_has_no_plaintext_fallback():
    """A 404 from the handshake rejects, and the login endpoint is never called."""
    data = {
        "module": MODULE.as_uri(),
        "baseUrl": "http://api.test/",
        "method": "POST",
        "answers": [{"status": 404, "body": {"reason": "Not Found"}}],
    }
    result = run_node(STUB_LOGIN, data)
    assert result["error"] == {"status": 404, "body": {"reason": "Not Found"}}
    assert result["calls"] == [{"url": "http://api.test/auth/basic/handshake", "method": "POST"}]


# FILL IN: test_js_custom_field_names — ENCRYPT with options usernameField / passwordField; open() with the same
#          names succeeds; bounded by the LoginOptions typedef
# FILL IN: test_js_module_exports_and_is_silent — the module exports exactly requestHandshake, encryptCredentials and
#          basicLogin, and its source contains no "console." and no import statement; AC 18, AC 19
# FILL IN: test_js_login_sends_envelope — STUB_LOGIN with a real create() answer, for POST and GET; the login call
#          carries only the envelope and it opens in Python (extend the stub to record init.body); AC 18
```
**Why**: `run_node` feeds the source through stdin, so no secret appears in a process list. TASK-322 reuses `run_node`, `ROOT` and the `store` fixture: keep their names.

### FILL IN checklist
- [ ] `tests/test_basic_login_js.py` — three tests; bounded by the typedef, AC 18 and AC 19

---

## Acceptance Criteria

- [ ] Spec AC 18 and AC 19 hold.
- [ ] The tests are skipped, not failed, when `node` is not on `PATH`.

---

## Validation Commands

- `pytest tests/test_basic_login_js.py -q`

---

## Test Specification

See the blueprint. Needs `node` ≥ 20 and Redis.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug basicauth-hardcut-get-encrypted-credentials --feature-id FEAT-135`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/basicauth-hardcut-get-encrypted-credentials.json`
4. **Verify the Codebase Contract** before writing any code; if a line number moved, re-locate the anchor and update the contract first
5. **Update status** in `sdd/tasks/index/basicauth-hardcut-get-encrypted-credentials.json` → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** from the Implementation Blueprint; complete every `# FILL IN:` marker; never change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-321 basicauth-hardcut-get-encrypted-credentials verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-321
- Feature: basicauth-hardcut-get-encrypted-credentials
- Implementation SHA: 47a0ed73a4e1b44f923d9bff125063e12a126b1c
- Closed at (UTC): 2026-12-26T16:48:51+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_verified | AC 19 passed at `0d68d24`. A clean `python -m build --wheel --installer uv` produced `navigator_auth-0.31.0-cp311-cp311-linux_x86_64.whl` with one byte-identical copy of `navigator_auth/assets/js/basic_login.js` (5,080 bytes). All 12 tests in `tests/test_basic_login_js.py` passed. |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 345s · Tokens: n/a |
