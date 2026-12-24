# TASK-290: Device decision expected origin

**Feature**: FEAT-130 — OAuth2 backend fixes (consent CSRF, device verification)
**Spec**: `sdd/specs/oauth2-backend-fixes.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-289
**Assigned-to**: unassigned
**Discovered-from**: `issue:f0b3e2fafe7b`

---

## Context

Spec §3 Module 2. The device Allow/Deny check compares `Origin` with `request.scheme://request.host`.
Behind a TLS-terminating proxy `request.scheme` is `http`, so every decision gets 403. The expected origin
must come from configuration, the same way `device_authorization` builds `verification_uri`.

---

## Scope

**Ladder**: R7 · reuses `Oauth2Provider.get_domain` (`navigator_auth/backends/oauth2/backend.py:514`) · est. 12 LOC

- Add `Oauth2Provider._device_expected_origin(request) -> str`.
- Use it at the Origin check; stop reading `request.scheme`.
- Tests: the three Module 2 rows of spec §4; adjust `_make_post_request` so mocked requests have a real `url`.

**NOT in scope**: `X-Forwarded-Proto` handling; error rendering (TASK-291); the nonce key.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | New helper and its call site |
| `tests/test_device_verification.py` | MODIFY | Fixture `url`; three tests |
| `tests/test_oauth2_introspection_device_integration.py` | MODIFY | Fixture `url` only. Added at review: the file was omitted from this table, its mocked request needs the same `url` (spec §7, AC13) |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
# all already imported in navigator_auth/backends/oauth2/backend.py:
import hmac                                                               # line 34
from urllib.parse import urlencode, unquote_plus, urlparse, urlunparse   # line 39
# from ...conf: PREFERRED_AUTH_SCHEME (line 59), OAUTH_DEVICE_VERIFICATION_URI (line 75)
```

### Existing Signatures to Use
```python
# navigator_auth/backends/oauth2/backend.py — class Oauth2Provider
def get_domain(self, request: web.Request) -> str:   # line 514
#     uri = urlparse(str(request.url)); return f"{PREFERRED_AUTH_SCHEME}://{uri.netloc}"
async def device_verification(self, request: web.Request):   # line 3388
#   line 3565: origin = request.headers.get("Origin")
#   line 3566: expected_origin = f"{getattr(request, 'scheme', 'https')}://{getattr(request, 'host', '')}"
#   line 3567: if not origin or not request.host or not hmac.compare_digest(origin, expected_origin):
#   lines 3364-3368: verification_uri uses OAUTH_DEVICE_VERIFICATION_URI, else get_domain(request) + self.device_uri

# tests/test_device_verification.py
def _make_provider(client, device_store=None, grant_store=None, session_user=None, code_store=None)  # line 113
def _make_post_request(form_data: dict, remote: str = "127.0.0.1") -> MagicMock:                      # line 172
#   sets headers {"Origin": "https://testserver"}, host "testserver", scheme "https"; request.url is a MagicMock
async def _review_then_decide(provider, user_code: str, action: str)                                  # line 185
```
Line numbers shift after TASK-289 (it adds ~4 lines near line 1823 and one import); re-locate by the verbatim text.

### Does NOT Exist
- ~~`Oauth2Provider._device_expected_origin`~~ — created here.
- ~~a helper that reads `X-Forwarded-Proto`~~ — `navigator_auth/authorizations/_client_ip.py` resolves IPs only; do not add one.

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
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.get_domain"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- The check must not read `request.scheme` or any forwarding header (AC6).
- An empty expected origin is a rejection.
- Tests patch module globals with `monkeypatch.setattr("navigator_auth.backends.oauth2.backend.OAUTH_DEVICE_VERIFICATION_URI", ...)` (same for `PREFERRED_AUTH_SCHEME`); the helper must read the module globals at call time.

---

## Implementation Blueprint

### Steps (in order)
1. Add the helper next to `_record_device_attempt` — *why*: device helpers live together after `device_verification`.
2. Replace the f-string and the guard — *why*: one rule for the public origin.
3. Give `_make_post_request` a string `url` — *why*: `get_domain` parses `str(request.url)`; a MagicMock yields no netloc.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'async def _record_device_attempt' navigator_auth/backends/oauth2/backend.py)
# BEFORE — insert above `async def _record_device_attempt(self, attempt_key: str, lockout_key: str) -> None:` (verified: navigator_auth/backends/oauth2/backend.py:3613)
    def _device_expected_origin(self, request: web.Request) -> str:
        """Return the "scheme://host[:port]" a device decision's Origin header must equal.

        The origin of OAUTH_DEVICE_VERIFICATION_URI when it is configured and parses to a
        scheme and netloc; otherwise self.get_domain(request). Never reads request.scheme or
        forwarding headers. Returns "" when no host is known; the caller rejects that.
        """
        if OAUTH_DEVICE_VERIFICATION_URI:
            configured = urlparse(OAUTH_DEVICE_VERIFICATION_URI)
            if configured.scheme and configured.netloc:
                return f"{configured.scheme}://{configured.netloc}"
        # FILL IN: return self.get_domain(request), or "" when its netloc is empty — bounded by AC5/AC6.
```
```python
# occurrences: 1 (verified: grep -c "expected_origin = f\"{getattr(request, 'scheme'" navigator_auth/backends/oauth2/backend.py)
# REPLACE lines 3566-3567 with:
        expected_origin = self._device_expected_origin(request)
        if not origin or not expected_origin or not hmac.compare_digest(origin, expected_origin):
```
**Why**: `get_domain` already pairs `PREFERRED_AUTH_SCHEME` with the request host, which is how `verification_uri` is built, so the page the user opened and the origin we expect always agree.

### `tests/test_device_verification.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'def _make_post_request' tests/test_device_verification.py)
# AFTER — insert below `request.scheme = "https"` inside _make_post_request (verified: line 180)
    request.url = "https://testserver/oauth2/device"
# APPEND three tests: test_device_expected_origin_uses_configured_uri,
# test_device_decision_accepts_https_origin_behind_proxy (request.scheme = "http", request.url = "http://testserver/oauth2/device"),
# test_device_decision_rejects_foreign_origin
# FILL IN: test bodies using _make_provider / _review_then_decide — bounded by spec §4 Module 2 rows.
```
If `_routed_request` (line 463) feeds decision requests too, give it the same `url`.

### FILL IN checklist
- [ ] `_device_expected_origin` fallback branch — AC5/AC6
- [ ] three test bodies — spec §4

---

## Acceptance Criteria

- [ ] Spec AC5 and AC6 hold.
- [ ] `grep -c "request, 'scheme'" navigator_auth/backends/oauth2/backend.py` prints 0.
- [ ] All existing tests in `tests/test_device_verification.py` pass.

---

## Validation Commands

- `pytest tests/test_device_verification.py -q`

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
9. **Close the task** with `parrot sdd task close TASK-290 oauth2-backend-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-290
- Feature: oauth2-backend-fixes
- Implementation SHA: 8f9ef6de3196928b97666736b61b2caebdc2fdea
- Closed at (UTC): 2026-12-24T02:56:32+00:00
- Fix commits: 6ffbe45d8cb08b391afbb6397db66c1c1921711f, 4fa029f512f07a4bc9a968357c03922eaf14bfa9, 5f8eefd3cf2b5d4cdee3ddccb55ed983aada8d84

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 3 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 178.1s · Tokens: n/a |
