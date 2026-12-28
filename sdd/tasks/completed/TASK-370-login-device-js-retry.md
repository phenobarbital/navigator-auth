# TASK-370: Solve a challenge and retry encrypted login once

**Feature**: FEAT-140 - Login brute-force protection — device cookie, proof-of-work challenge and e-mail unlock
**Spec**: `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-363
**Assigned-to**: unassigned

## Context

§3 M8. A challenge requires a fresh envelope because handshakes are single use. Clients also need to submit the emailed code alongside credentials.

## Scope

**Ladder**: R7 · reuses `basicLogin` and `readJson` — verified: `navigator_auth/assets/js/basic_login.js:112`; WebCrypto of the browser / Node runtime. The module does not solve a challenge: Does NOT Exist `solveChallenge` (query: `grep -n "solveChallenge|challenge_required" navigator_auth/assets/js/basic_login.js navigator_auth/assets/templates/oauth/login.html`) · est. ~55 LOC

- Export solveChallenge with injected WebCrypto and cancellation support. Extend LoginOptions with unlockCode and update JSDoc.
- Handle only a first login 401 carrying challenge_required. Preserve all unrelated errors.

**NOT in scope**: Postman, a new library, changing the server default or altering the OAuth2 form.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/assets/js/basic_login.js` | MODIFY | Export the solver and bound the retry |
| `tests/test_basic_login_js.py` | MODIFY | Extend export contract and exercise actual Node solver and retry |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from navigator_auth.libs.login_pow import issue_challenge, verify_solution
```

The Python interop test imports M3. The ES module continues to have no imports.

### Existing Signatures to Use

Verified against `5cde441`.

`navigator_auth/assets/js/basic_login.js:8,29,38,62,76,112` defines LoginOptions, endpoint(baseUrl, path), readJson(response, step) throwing with .status and .body, requestHandshake(baseUrl, options), encryptCredentials(handshake, username, password, options) and basicLogin(baseUrl, username, password, options). `tests/test_basic_login_js.py:19,35,104` supplies run_node(source: str, data: dict) -> dict, store(), STUB_LOGIN and the exact exports assertion. `navigator_auth/libs/credential_envelope.py:79,109` provides create() and open(envelope, fields).

### Does NOT Exist

- No solveChallenge export, automatic retry or username during handshake exists.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/assets/js/basic_login.js",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_basic_login_js.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/assets/js/basic_login.js#basicLogin",
    "sym:navigator_auth/assets/js/basic_login.js#readJson",
    "sym:navigator_auth/assets/js/basic_login.js#requestHandshake",
    "sym:navigator_auth/assets/js/basic_login.js#encryptCredentials",
    "sym:navigator_auth/assets/js/basic_login.js#endpoint",
    "sym:navigator_auth/assets/js/basic_login.js#LoginOptions",
    "sym:tests/test_basic_login_js.py#test_js_module_exports_and_is_silent",
    "sym:tests/test_basic_login_js.py#run_node",
    "sym:tests/test_basic_login_js.py#store",
    "sym:tests/test_basic_login_js.py#STUB_LOGIN",
    "sym:tests/test_basic_login_js.py#MODULE",
    "sym:navigator_auth/libs/credential_envelope.py#CredentialHandshake.create",
    "sym:navigator_auth/libs/credential_envelope.py#CredentialHandshake.open"
  ]
}
```

## Implementation Notes

TASK-363 supplies issue_challenge and verify_solution for Python/Node interoperability.

Use the existing encoder. Keep secrets out of logs and URLs. For options.method GET keep existing behavior for an ordinary handshake. Use POST when a proof or code must travel in the body. Measure Q4 on a mid-range phone if available, record the environment and timings or explicitly report the missing measurement.

## Implementation Blueprint

### Steps (in order)

1. Hash the exact ASCII challenge plus dot and decimal counter. Validate 1–32 bits and check partial bytes to match server verification.
2. Handle only the Login error from readJson, never a handshake failure. Rebuild the handshake and envelope on retry because a consumed key cannot be reused.
3. Extend the sorted export check and use captured requests to prove one retry, correct body placement and propagation of the second failure.

### `navigator_auth/assets/js/basic_login.js` (MODIFY)

```javascript
// occurrences: 1 (grep -Fc, navigator_auth/assets/js/basic_login.js:112) export async function basicLogin(baseUrl, username, password, options = {}) {
/**
 * Find the counter of a proof-of-work challenge.
 * @param {{challenge: string, bits: number}} challenge  body of a 401 challenge_required answer
 * @param {{crypto?: Crypto, signal?: AbortSignal}} [options]
 * @returns {Promise<string>} the solution "<challenge>.<counter>"
 */
export async function solveChallenge(challenge, options = {}) {
  const subtle = (options.crypto ?? globalThis.crypto)?.subtle;
  // FILL IN: handle unsupported runtimes and cancellation, then find the first
  // counter satisfying the signed bit count with subtle.digest("SHA-256", ...) (AC 35).
}

// Keep the original basicLogin JSDoc attached. Extend LoginOptions at line 8.
export async function basicLogin(baseUrl, username, password, options = {}) {
  const send = options.fetch ?? globalThis.fetch;
  const url = endpoint(baseUrl, "/api/v1/login");
  const headers = { "X-Auth-Method": "BasicAuth" };
  let pow;
  for (let attempt = 0; attempt < 2; attempt++) {
    const handshake = await requestHandshake(baseUrl, options);
    const credentials = await encryptCredentials(handshake, username, password, options);
    const body = JSON.stringify({ credentials, pow, unlock_code: options.unlockCode });
    // FILL IN: assign response via send, preserving GET only without proof/code (AC 25, 36).
    try {
      return await readJson(response, "Login");
    } catch (error) {
      if (attempt || error.status !== 401 || error.body?.code !== "challenge_required") throw error;
      pow = await solveChallenge(error.body, options);
    }
  }
}
```

**Why**: A two-attempt loop limits CPU and network use and preserves the existing error object.

### `tests/test_basic_login_js.py` (MODIFY)

```python
# occurrences: 1 (grep -Fc, tests/test_basic_login_js.py:104) def test_js_module_exports_and_is_silent():
from navigator_auth.libs.login_pow import issue_challenge, verify_solution

# Add "solveChallenge" after "requestHandshake" in the sorted export assertion.
def test_solve_challenge_interop() -> None:
    """Verify a Node solution with the Python verifier."""
    challenge = issue_challenge("ana", 5)
    # FILL IN: import the module by URI through run_node, print JSON only in the
    # test harness and assert verify_solution returns the issued id (AC 35).

@pytest.mark.asyncio
async def test_login_challenge_retry(store) -> None:
    """One new handshake, a body-only proof and the optional unlock code."""
    # FILL IN: adapt STUB_LOGIN locally to pass unlockCode and script two keys,
    # one challenge, then success or a second challenge (AC 36).
```

**Why**: Only the harness may emit test JSON. Two independently opened envelopes prove a real re-handshake occurred.

### FILL IN checklist

- [ ] Exercise missing WebCrypto, cancellation, full and partial byte checks and the exact browser/Node string encoding.
- [ ] Verify the retry cap, body-only fields, no plaintext fallback, unchanged MFA and 429 errors. Record Q4 measurement status.

## Acceptance Criteria

- [ ] AC 35 — `solveChallenge` returns a solution `verify_solution` accepts (browser and Node).
- [ ] AC 36 — `basicLogin` solves one challenge and repeats the login once; `options.unlockCode` is sent as `unlock_code`.
- [ ] No additional exports or client dependencies. The second challenge propagates with .status and .body.
- [ ] AC 38 — Stay within the declared targets and interfaces. The owner authorized §4 test files as edit sites. Add no dependencies.

## Validation Commands

- `pytest tests/test_basic_login_js.py -q`

## Test Specification

Use Node with the existing run_node harness and a browser smoke check. No real login or external network is needed.

- `test_solve_challenge_interop` — node solves a challenge from `issue_challenge`; `verify_solution` accepts it

## Agent Instructions

1. Use the FEAT-140 feature worktree. Read `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md` and verify dependencies in `sdd/tasks/index/login-bruteforce-device-cookie-challenge.json`.
2. Recheck anchors, signatures and imports after dependencies land. Follow the SDD start procedure and record in-progress status before edits.
3. Complete the blueprint and remove all planning markers. Run each validation command separately. Save logs under `artifacts/logs/`.
4. Commit only declared files. Use `parrot sdd task finalize` with the implementation HEAD and actual completion evidence. Let it record the completion note and move the task.

## Completion Note


- Task: TASK-370
- Feature: login-bruteforce-device-cookie-challenge
- Implementation SHA: 3305dfd9e311ff1110571e2d3a46c9e4d41125cc
- Closed at (UTC): 2026-12-27T10:26:39+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 199s · Tokens: n/a |
