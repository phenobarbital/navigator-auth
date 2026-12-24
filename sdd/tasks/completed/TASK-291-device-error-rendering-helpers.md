# TASK-291: Device error rendering and shared helpers

**Feature**: FEAT-130 — OAuth2 backend fixes (consent CSRF, device verification)
**Spec**: `sdd/specs/oauth2-backend-fixes.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-290
**Assigned-to**: unassigned
**Discovered-from**: `issue:dd376c654057`
**Discovered-from**: `issue:a161e0a2b6c3`

---

## Context

Spec §3 Module 3. `device_verification` answers recoverable failures with bare text, so the user cannot
retry; `oauth/device.html` already supports `{% if error %}`. The same code repeats the three security
headers in five places and builds the decision-nonce key inline twice.

---

## Scope

**Ladder**: R7 · reuses `self._parser.view` (`navigator_auth/backends/oauth2/backend.py:1823`) · est. 40 LOC

- Add static helpers `_device_headers(response)` and `_device_nonce_key(nonce)` on `Oauth2Provider`.
- Add the nested `device_error(status, text, user_code="")` in `device_verification` and switch the recoverable branches to it.
- Replace every literal header trio in `device_verification` and `_approve_device_code` with `_device_headers`.
- Tests: the four Module 3 rows of spec §4; update existing assertions that expect bare text.
- AC13: run `tests/test_oauth2_introspection_device_integration.py`; fix failures caused by device code, record the rest.

**NOT in scope**: the Origin rule (TASK-290); `_approve_device_code`'s JSON `_error_response` branches; login redirects; the access-gate response body.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Helpers, `device_error`, branch rewiring |
| `tests/test_device_verification.py` | MODIFY | New tests; updated text assertions |
| `tests/test_oauth2_introspection_device_integration.py` | MODIFY | Template double accepts `status`. Added at review: omitted from this table, in scope through AC13 |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
import hashlib   # already imported in navigator_auth/backends/oauth2/backend.py; used by the existing nonce key
from aiohttp import web
```

### Existing Signatures to Use
```python
# navigator_auth/backends/oauth2/backend.py — class Oauth2Provider (line numbers at 714697c; TASK-289/290 shift them slightly)
self.device_uri: str = "/oauth2/device"                         # line 327
async def device_verification(self, request: web.Request):      # line 3388
    def device_response(status: int, text: str) -> web.Response:   # line 3393 (nested; sets the header trio)
    async def render(filename: str, params: dict) -> web.Response: # line 3427 (nested; sets the header trio)
#   bare-text branches: 3437 (GET extra params), 3441 (GET render 503 — keep), 3444, 3447, 3449, 3452, 3456 (400),
#   3475 (429), 3482 (400), 3500 (403), 3507 (503), 3517 (400), 3530 (403), 3562 (503), 3568, 3571, 3576 (503),
#   3587 (403), 3594-3605 (deny loop), 3598 (200 "Authorization denied." — keep)
#   header trios: 3399-3403, 3430-3432, 3524-3526, 3608-3610
#   nonce keys: 3537 and 3572 — f"oauth2:device:decision:{hashlib.sha256(nonce.encode('utf-8')).hexdigest()}"
async def _approve_device_code(self, dc, user_obj, scopes, client, request):  # line 3625
#   header trios: 3687-3689 and 3695-3699

# templates/oauth/device.html: uses {{ error }}, {{ action_url }}, {{ user_code }} (all escaped)
# tests/test_device_verification.py: _make_provider records (filename, params) in provider.rendered_params;
#   provider._parser.view(filename, params=None) returns web.Response(status=200, ...) and takes no status argument
```

### Does NOT Exist
- ~~`Oauth2Provider._device_headers`~~, ~~`Oauth2Provider._device_nonce_key`~~ — created here.
- ~~a `status` keyword on the test double's `_view`~~ — the real `self._parser.view` accepts `status=` (see `_render_login_error`, `navigator_auth/backends/oauth2/backend.py:2037`); extend the test double to accept and apply it.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_device_verification.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_introspection_device_integration.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.device_verification",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._approve_device_code"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- HTTP statuses and message texts do not change; only the body becomes the rendered form.
- `text` passed to `device_error` is always one of the existing literals — never request data (AC8).
- `user_code` passed back is the raw typed value only when it is a single string; otherwise `""`.
- If rendering raises, fall back to `device_response(status, text)`.
- The nonce key format is unchanged (AC10).

---

## Implementation Blueprint

### Steps (in order)
1. Add the two static helpers — *why*: one definition each (AC9, AC10).
2. Make `device_response` and `render` use `_device_headers`; add `device_error` — *why*: every branch then goes through one of three small functions.
3. Switch the recoverable branches to `await device_error(...)` — *why*: AC7.
4. Replace the remaining header literals and both nonce keys.
5. Update and add tests.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'async def _record_device_attempt' navigator_auth/backends/oauth2/backend.py)
# BEFORE — insert above `async def _record_device_attempt(` (after TASK-290's _device_expected_origin)
    @staticmethod
    def _device_headers(response: web.StreamResponse) -> web.StreamResponse:
        """Set the device-flow browser security headers on a response and return it."""
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
        return response

    @staticmethod
    def _device_nonce_key(nonce: str) -> str:
        """Return the flow-store key of a device decision nonce."""
        return f"oauth2:device:decision:{hashlib.sha256(nonce.encode('utf-8')).hexdigest()}"
```
```python
# occurrences: 1 (verified: grep -c 'async def render(filename: str, params: dict) -> web.Response:' navigator_auth/backends/oauth2/backend.py)
# REPLACE the nested `render` (line 3427) and insert `device_error` below it:
        async def render(filename: str, params: dict, status: int = 200) -> web.Response:
            """Render a device page with browser security headers."""
            return self._device_headers(await self._parser.view(filename=filename, params=params, status=status))

        async def device_error(status: int, text: str, user_code: str = "") -> web.Response:
            """Re-render the code form with a generic error; bare text if the template fails."""
            try:
                return await render(
                    "oauth/device.html",
                    {"error": text, "user_code": user_code, "action_url": self.device_uri},
                    status,
                )
            except Exception:  # noqa: BLE001 - the page is best effort, the status is not
                return device_response(status, text)
```
```python
# occurrences: 2 (verified: grep -c "nonce_key = f\"oauth2:device:decision" navigator_auth/backends/oauth2/backend.py)
# FILL IN: disambiguate — first inside `if action == "review":` right after `nonce = secrets.token_urlsafe(32)`;
# second right after `if not nonce:\n            return device_response(403, "Device decision was rejected.")`.
# Replace both with: nonce_key = self._device_nonce_key(nonce)
```
```python
# FILL IN: switch each recoverable `return device_response(<status>, <text>)` in device_verification to
# `return await device_error(<status>, <text>, <typed code>)` — bounded by AC7/AC8 and the keep-list in the
# Codebase Contract (GET render 503 and the 200 "Authorization denied." stay). Before `raw_user_code` exists,
# pass data.get("user_code", "") only when it is a str and not duplicated, else "".
# FILL IN: replace the header trios at the gate-denied branch, after _approve_device_code returns, and inside
# _approve_device_code with self._device_headers(...) — bounded by AC9. device_response keeps building its
# web.Response but applies self._device_headers instead of the literal dict.
```
**Why**: `render` gains `status` so the error page keeps the original code (400/429/403/503), which clients and the lockout tests rely on.

### `tests/test_device_verification.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'async def _view(filename, params=None):' tests/test_device_verification.py)
# REPLACE the test double so it honours status:
    async def _view(filename, params=None, status=200):
        provider.rendered_params.append((filename, params or {}))
        return web.Response(status=status, text=f"TEMPLATE:{filename}")
# Existing assertions like `assert resp.text == "Invalid or expired user code."` (line 386) become checks on
# provider.rendered_params[-1] == ("oauth/device.html", {"error": ..., "user_code": ..., "action_url": "/oauth2/device"}).
# APPEND: test_device_invalid_code_rerenders_form, test_device_lockout_rerenders_form (use _RecordingRedis, line 632),
# test_device_error_falls_back_to_text (make provider._parser.view raise for oauth/device.html),
# test_device_nonce_key_format
# FILL IN: test bodies — bounded by spec §4 Module 3 rows.
```

### FILL IN checklist
- [ ] both nonce-key replacements (anchor disambiguation)
- [ ] branch rewiring to `device_error` — AC7/AC8, keep-list respected
- [ ] header trio replacements — AC9
- [ ] four test bodies and updated assertions — spec §4

---

## Acceptance Criteria

- [ ] Spec AC7–AC10 hold.
- [ ] `grep -c "frame-ancestors 'none'" navigator_auth/backends/oauth2/backend.py` prints 1.
- [ ] `grep -c 'oauth2:device:decision:' navigator_auth/backends/oauth2/backend.py` prints 1.
- [ ] Spec AC13: `tests/test_oauth2_introspection_device_integration.py` passes, or each remaining failure is shown to fail identically on `origin/dev` (`parrot sdd worktree baseline create --base origin/dev`) and is listed in the Completion Note.

---

## Validation Commands

- `pytest tests/test_device_verification.py -q`
- `pytest tests/test_oauth2_introspection_device_integration.py -q`

---

## Test Specification

See the blueprint block for `tests/test_device_verification.py`.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug oauth2-backend-fixes --feature-id FEAT-130`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/oauth2-backend-fixes.json`
4. **Verify the Codebase Contract** before writing any code; if a line number moved, re-locate the anchor and update the contract first
5. **Update status** in `sdd/tasks/index/oauth2-backend-fixes.json` → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** from the Implementation Blueprint; complete every `# FILL IN:` marker; never change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-291 oauth2-backend-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-291
- Feature: oauth2-backend-fixes
- Implementation SHA: 92037c72a851d22b4c8227e77102b0b2c4a01307
- Closed at (UTC): 2026-12-24T03:00:20+00:00
- Fix commits: a3919e6c8ac38a509f0a7d05bae0d560d16c0dd9

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| model_feedback | coder-feedback:ba5468e856c4a4091a563217 (TypeError shim for a test double; removed in a3919e6) |
| seat_summary | Seat: kimi-k3 · Backend: nova · Model: us.moonshotai.kimi-k3 · Attempts: 1 · Duration: 158.1s · Tokens: 1814796/10159 |
