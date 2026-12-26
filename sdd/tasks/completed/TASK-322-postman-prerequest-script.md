# TASK-322: Postman pre-request script for encrypted BasicAuth login

**Feature**: FEAT-135 — BasicAuth — hard cut of plaintext GET and encrypted credentials
**Spec**: `sdd/specs/basicauth-hardcut-get-encrypted-credentials.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (1-2h)
**Depends-on**: TASK-321
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 5, part (a). It replaces a plaintext pre-request script that printed the password and stored `expires_in` as if it were a date.

Open question Q6 of the spec was tested at task time with the published `postman-sandbox` package, versions 6.0.0 and 6.9.0, under Node 24: `crypto.subtle` provides ECDH P-256, HKDF and AES-GCM, and top-level `await` works. The script below completed the whole flow there and its envelope opened in Python. The Postman desktop app itself was not tested.

---

## Scope

**Ladder**: R7 · reuses the envelope algorithm of TASK-321 · est. 90 LOC

- Create the self-contained script.
- Add its test, with a stub `pm` object under `node`.

**NOT in scope**: the wiki page (TASK-323).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `examples/postman/basic_login_prerequest.js` | CREATE | Pre-request script |
| `tests/test_basic_login_js.py` | MODIFY | Postman test |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `a193a89` (dev). Use these names verbatim and verify anything not listed before using it.

### Verified Imports
None new. The script cannot import modules: the envelope code is inlined on purpose.

### Existing Signatures to Use
```text
tests/test_basic_login_js.py (created by TASK-321)
  ROOT, run_node(source: str, data: dict) -> dict, fixture store (a CredentialHandshake)

Postman sandbox: pm.collectionVariables.get/set, pm.sendRequest(request, callback) with callback(error, response),
  response.code, response.json(); globals crypto, btoa, atob, TextEncoder, setInterval
```

### Does NOT Exist
- ~~`examples/postman/`~~ — created here; `examples*` is not shipped in the wheel, which is intended
- ~~`response.status` as a number~~ — in Postman it is the reason text; use `response.code`
- ~~a plaintext fallback when the handshake fails~~ — forbidden
- ~~a new npm dependency~~ — do not add `postman-sandbox` to the repository

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "examples/postman/basic_login_prerequest.js",
      "action": "CREATE"
    },
    {
      "path": "tests/test_basic_login_js.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- **Keep the `setInterval`.** Postman ends a script as soon as no timer or request is pending, and `crypto.subtle` promises are not counted. Without it the script stopped right after the handshake, with no error, in both sandbox versions. A stub `pm` cannot reproduce this, so the test checks the source for it.
- The script must not print a credential, the envelope or the token (AC 20).
- **New symbols allowed**: only those the spec §3 skeletons declare, plus underscore-private helpers.

---

## Implementation Blueprint

### Steps (in order)
1. Write the script from its three blocks.
2. Append the test and complete the `FILL IN` ones.

### `examples/postman/basic_login_prerequest.js` (CREATE) — part 1 of 3
```javascript
// navigator-auth: BasicAuth login for Postman. Paste into the collection's "Pre-request Script".
//
// Collection variables read:    DOMAIN, USERNAME, PASSWORD, BASIC_SECURITY ("true" | "false", default "true")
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
```

### `examples/postman/basic_login_prerequest.js` — part 2 of 3 (append)
```javascript
async function encryptCredentials(handshake, username, password) {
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
    encoder.encode(JSON.stringify({ username, password })),
  );
  return `${header}.${toBase64Url(iv)}.${toBase64Url(ciphertext)}`;
}
```

### `examples/postman/basic_login_prerequest.js` — part 3 of 3 (append)
```javascript
async function login() {
  const username = vars.get("USERNAME");
  const password = vars.get("PASSWORD");
  let body = { username, password };
  if (String(vars.get("BASIC_SECURITY") ?? "true").toLowerCase() !== "false") {
    const handshake = await jsonPost("/auth/basic/handshake", {});
    if (handshake.code !== 200) {
      console.error(`BasicAuth handshake failed: ${handshake.code}`);
      return;
    }
    body = { credentials: await encryptCredentials(handshake.json(), username, password) };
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
**Why this shape**: variables and flow are fixed by the script contract in spec §3. `tokenExpiry` is built from `expires_at` (epoch seconds), and the check `!(Date.now() < expiry)` also logs in when the stored value is not a date, which is what the old script left behind.

### `tests/test_basic_login_js.py` (MODIFY)
```python
# occurrences: n/a — the file is created by TASK-321; append at the end of it
POSTMAN_SCRIPT = ROOT / "examples" / "postman" / "basic_login_prerequest.js"

# Runs the script as Postman does (top-level await) with a stub `pm` and a recording console.
POSTMAN = """
import { readFileSync } from "node:fs";
const vars = new Map(Object.entries(input.variables));
const requests = [];
const output = [];
const answers = [...input.answers];
const pm = {
  collectionVariables: { get: (key) => vars.get(key), set: (key, value) => vars.set(key, value) },
  sendRequest(request, callback) {
    requests.push({ url: request.url, body: JSON.parse(request.body.raw) });
    const { code, body } = answers.shift();
    callback(null, { code, json: () => body });
  },
};
const record = (...args) => output.push(args.join(" "));
const stubConsole = { log: record, info: record, warn: record, error: record };
const AsyncFunction = (async () => {}).constructor;
await new AsyncFunction("pm", "console", readFileSync(input.script, "utf8"))(pm, stubConsole);
console.log(JSON.stringify({ variables: Object.fromEntries(vars), requests, output }));
"""


@pytest.mark.asyncio
async def test_postman_script_envelope_opens_in_python(store):
    data = {
        "script": str(POSTMAN_SCRIPT),
        "variables": {"DOMAIN": "http://api.test/", "USERNAME": "ana", "PASSWORD": "s3cret-ñ"},
        "answers": [
            {"code": 200, "body": await store.create()},
            {"code": 200, "body": {"token": "tok-123", "expires_at": 1893456000}},
        ],
    }
    result = run_node(POSTMAN, data)
    handshake, login = result["requests"]
    assert handshake["url"] == "http://api.test/auth/basic/handshake"
    assert login["url"] == "http://api.test/api/v1/login"
    assert list(login["body"]) == ["credentials"]
    assert await store.open(login["body"]["credentials"], ("username", "password")) == ("ana", "s3cret-ñ")
    assert result["variables"]["Token"] == "tok-123"
    assert result["variables"]["tokenExpiry"] == "2030-01-01T00:00:00.000Z"
    assert result["output"] == []


def test_postman_script_keeps_the_sandbox_alive():
    """Postman ends the script during crypto.subtle calls unless a timer is pending."""
    source = POSTMAN_SCRIPT.read_text(encoding="utf-8")
    assert "setInterval(" in source and "clearInterval(" in source


# FILL IN: test_postman_script_skips_login_with_a_valid_token — Token set and tokenExpiry in the future: no request; AC 20
# FILL IN: test_postman_script_does_not_fall_back_to_plaintext — handshake answers 404: one request, no Token, the output
#          holds the status and neither USERNAME nor PASSWORD; AC 20
# FILL IN: test_postman_script_plaintext_only_when_disabled — BASIC_SECURITY "false": a single POST to /api/v1/login with
#          username and password; bounded by the script contract
```

### FILL IN checklist
- [ ] `tests/test_basic_login_js.py` — three tests; bounded by AC 20 and the script contract

---

## Acceptance Criteria

- [ ] Spec AC 20 holds as far as it can be tested outside the Postman app.
- [ ] The TASK-321 tests still pass.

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
9. **Close the task** with `parrot sdd task close TASK-322 basicauth-hardcut-get-encrypted-credentials verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-322
- Feature: basicauth-hardcut-get-encrypted-credentials
- Implementation SHA: c3f5c52b0a764fa2787035eef357570a0dd46fc7
- Closed at (UTC): 2026-12-26T16:55:54+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 286s · Tokens: n/a |
