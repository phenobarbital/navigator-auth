# TASK-369: Verify OAuth2 challenge pages and shared API counters

**Feature**: FEAT-140 - Login brute-force protection — device cookie, proof-of-work challenge and e-mail unlock
**Spec**: `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-367, TASK-368
**Assigned-to**: unassigned

## Context

§3 M7. Only a test using both adapters can show that users cannot obtain a fresh counter by changing login paths.

## Scope

**Ladder**: R7 · reuses guard call sites — verified: `navigator_auth/backends/oauth2/backend.py:2458`; `_render_login_error` — verified: `navigator_auth/backends/oauth2/backend.py:2307`; WebCrypto `crypto.subtle.digest` of the browser. The form cannot show a challenge: Does NOT Exist `Oauth2Provider._render_login_challenge` (query: `grep -rn "_login_proof|_render_login_challenge" navigator_auth/`) · est. ~110 LOC

- Create the M7 test module. Render shipped templates, run both adapters against one user and verify all cookie completion paths.

**NOT in scope**: Changes to production, existing fixtures, the real IdP or a live SMTP server.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_oauth2_login_challenge.py` | CREATE | Form rendering, shared thresholds and cookie provenance |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from unittest.mock import AsyncMock
import pytest
from navigator_auth import conf as auth_conf
from navigator_auth.libs.login_device import DEVICE_COOKIE, decode_device_cookie, owner_tag
from navigator_auth.templates import TemplateParser
from tests.test_login_attempts import _guard, _login, login_app, pool, user
from tests.test_mfa_review_fixes_oauth2 import AUTHORIZE_PARAMS, TEMPLATES, _app, _request, provider, gate
from tests.test_login_pow import solve
```

The new cookie symbol and server renderer are M2 and M7 outputs. Reuse fixtures by direct import. Use the existing real template parser in place of the fixture’s fake view.

### Existing Signatures to Use

Verified against `5cde441`.

`navigator_auth/backends/oauth2/backend.py:2181,2207,2245,2262,2282,2307,2369,2424` defines get_login_form(request) returning username, password and data, _authorize_redirect(request, data), _publish_login(user), _second_factor_issuer(request, response) returning async _issue(fresh, extra), _oauth2_second_factor(request, user, data, response), _render_login_error(request, data, error, *, status=401), auth_login_mfa(request), auth_login(request). `navigator_auth/mfa/login.py:53` has GateResult(session, challenge, device). `navigator_auth/backends/idp/__init__.py:207` has async authenticate_credentials(login=None, password=None). `navigator_auth/templates.py:146` has async view(filename, params=None, content_type="text/html", charset="utf-8", status=200). `tests/test_mfa_review_fixes_oauth2.py:55–155` defines AUTHORIZE_PARAMS, _app(), _request(app, path, cookies), provider and gate. `tests/test_oauth2_login_action_url_xss.py:19,35` demonstrates TemplateParser(directory=TEMPLATES). `tests/test_login_attempts.py:47,62,67,219,259` provides pool, user, _guard, login_app and _login.

### Does NOT Exist

- No test_oauth2_login_challenge module exists. The MFA provider fixture returns a mocked view, not a rendered form.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_oauth2_login_challenge.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.get_login_form",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._second_factor_issuer",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._second_factor_issuer._issue",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._oauth2_second_factor",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._render_login_error",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.auth_login_mfa",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.auth_login",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._publish_login",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._authorize_redirect",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._upstream_providers",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._MFA_FORM_KEYS",
    "sym:navigator_auth/mfa/login.py#GateResult",
    "sym:navigator_auth/mfa/login.py#SecondFactorGate.decide",
    "sym:navigator_auth/mfa/login.py#SecondFactorGate.verify",
    "sym:navigator_auth/templates.py#TemplateParser.view",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.authenticate_credentials",
    "sym:tests/test_login_attempts.py#pool",
    "sym:tests/test_login_attempts.py#user",
    "sym:tests/test_login_attempts.py#login_app",
    "sym:tests/test_login_attempts.py#_guard",
    "sym:tests/test_login_attempts.py#_login",
    "sym:tests/test_mfa_review_fixes_oauth2.py#_app",
    "sym:tests/test_mfa_review_fixes_oauth2.py#_request",
    "sym:tests/test_mfa_review_fixes_oauth2.py#provider",
    "sym:tests/test_mfa_review_fixes_oauth2.py#gate",
    "sym:tests/test_mfa_review_fixes_oauth2.py#AUTHORIZE_PARAMS",
    "sym:tests/test_mfa_review_fixes_oauth2.py#TEMPLATES",
    "sym:navigator_auth/auth.py#AuthHandler.api_login",
    "sym:navigator_auth/backends/basic.py#BasicAuth.authenticate"
  ]
}
```

## Implementation Notes

TASK-367 supplies BasicAuth admission and the API challenge response. TASK-368 supplies the guarded OAuth2 form, renderer and completion paths.

Use distinct guards backed by one isolated Redis pool and a random test user. Populate request.cookies and set get_login_form results explicitly. Keep work at low difficulty. The fake verify issuer returns bob. Use that verified identity when checking the MFA cookie, and explicitly disable the gate for the plain case.

## Implementation Blueprint

### Steps (in order)

1. Install the real template parser so escaping, hidden fields and disabled controls are actually tested.
2. Mix failures over both adapters and addresses until the threshold. Verify no credential call on missing proof and no session on either refusal.
3. Use successful plain, trusted and verified MFA outcomes and a conflicting submitted username to check cookie provenance.

### `tests/test_oauth2_login_challenge.py` (CREATE)

```python
"""Exercise OAuth2 and BasicAuth against the same Redis identity."""
from unittest.mock import AsyncMock
import pytest
from navigator_auth import conf as auth_conf
from navigator_auth.libs.login_device import DEVICE_COOKIE, decode_device_cookie, owner_tag
from navigator_auth.templates import TemplateParser
from tests.test_login_attempts import _guard, _login, login_app, pool, user
from tests.test_mfa_review_fixes_oauth2 import AUTHORIZE_PARAMS, TEMPLATES, _app, _request, provider, gate
from tests.test_login_pow import solve

pytestmark = pytest.mark.asyncio

async def test_render_login_challenge_keeps_authorize_params(provider) -> None:
    """the 401 page carries `pow_challenge`, `pow_bits` and every authorize field, with `Cache-Control: no-store`."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_oauth2_form_challenge_and_lock_pages(provider, gate, pool, user, monkeypatch) -> None:
    """the form renders the challenge (401) and the unlock field (429), keeps the authorize parameters and sets the cookie on success."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

async def test_oauth2_form_shares_device_mode_counters(provider, pool, user, login_app, monkeypatch) -> None:
    """failures on the form and on `/api/v1/login` add up on one user."""
    # FILL IN: Arrange the case and assert the documented outcome (§4).

@pytest.mark.parametrize("flow", ["plain", "trusted", "verify"])
async def test_cookie_owner_on_completed_form(provider, gate, pool, user, monkeypatch, flow: str) -> None:
    """Only a successful password session sets the cookie for its verified user."""
    # FILL IN: drive the real issuer on each flow and compare owner tags (AC 33).
```

**Why**: The provider fixture supplies isolated identity and session doubles. Real templates and the guard expose differences hidden by response mocks.

### FILL IN checklist

- [ ] Assert status, no-store, Retry-After, all authorize parameters and conditional markup. Include unsupported-browser behavior, plain GET query injection and independently verify a solved low-bit submission.
- [ ] Show combined failures and successful redemptions in both directions. Assert no duplicate credential calls or session on blind success.

## Acceptance Criteria

- [ ] AC 31 — The OAuth2 login form applies the same rules with the same counters.
- [ ] AC 32 — The form renders the challenge with status 401 and the unlock field with status 429, keeps every authorize parameter and sets no session.
- [ ] AC 33 — The form sets the device cookie on each of its three completed-login responses.
- [ ] AC 34 — The template script fills `pow` before the form can be submitted and reports a browser without `crypto.subtle`.
- [ ] The cross-adapter case fails if the two implementations use separate key namespaces.
- [ ] AC 38 — Stay within the declared targets and interfaces. The owner authorized §4 test files as edit sites. Add no dependencies.

## Validation Commands

- `pytest tests/test_oauth2_login_challenge.py -q`

## Test Specification

Drive the existing test router and fake MFA gate. Include the device flow parameter and nonempty PKCE, nonce, resource, state and prompt. Check the cookie owner after completion.

- `test_render_login_challenge_keeps_authorize_params` — the 401 page carries `pow_challenge`, `pow_bits` and every authorize field, with `Cache-Control: no-store`
- `test_oauth2_form_challenge_and_lock_pages` — the form renders the challenge (401) and the unlock field (429), keeps the authorize parameters and sets the cookie on success
- `test_oauth2_form_shares_device_mode_counters` — failures on the form and on `/api/v1/login` add up on one user

## Agent Instructions

1. Use the FEAT-140 feature worktree. Read `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md` and verify dependencies in `sdd/tasks/index/login-bruteforce-device-cookie-challenge.json`.
2. Recheck anchors, signatures and imports after dependencies land. Follow the SDD start procedure and record in-progress status before edits.
3. Complete the blueprint and remove all planning markers. Run each validation command separately. Save logs under `artifacts/logs/`.
4. Commit only declared files. Use `parrot sdd task finalize` with the implementation HEAD and actual completion evidence. Let it record the completion note and move the task.

## Completion Note


- Task: TASK-369
- Feature: login-bruteforce-device-cookie-challenge
- Implementation SHA: 78ed5f3f238115711b08ca656c7345aff8aa8a76
- Closed at (UTC): 2026-12-27T11:24:40+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 2 · Duration: 604s · Tokens: n/a |
