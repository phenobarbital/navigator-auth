# TASK-368: Protect OAuth2 password submissions and render challenge and unlock forms

**Feature**: FEAT-140 - Login brute-force protection — device cookie, proof-of-work challenge and e-mail unlock
**Spec**: `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-362, TASK-365, TASK-366
**Assigned-to**: unassigned

## Context

§3 M7. The OAuth2 password form must use the same guard as BasicAuth and retain authorize parameters across a challenge, a lock and MFA.

## Scope

**Ladder**: R7 · reuses guard call sites — verified: `navigator_auth/backends/oauth2/backend.py:2458`; `_render_login_error` — verified: `navigator_auth/backends/oauth2/backend.py:2307`; WebCrypto `crypto.subtle.digest` of the browser. The form cannot show a challenge: Does NOT Exist `Oauth2Provider._render_login_challenge` (query: `grep -rn "_login_proof|_render_login_challenge" navigator_auth/`) · est. ~110 LOC

- Map both pre-check and post-check refusals before creating a session. Render only server-supplied challenge fields.
- Set one device cookie for each successful password response, including both MFA tails. Keep the passkey and upstream paths intact.

**NOT in scope**: New routes, changes to SecondFactorGate, new scripts outside the existing template and the separate API client.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Share admission, map signals and use the verified session owner |
| `navigator_auth/assets/templates/oauth/login.html` | MODIFY | Bound browser work and conditional code field |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from navigator_auth.exceptions import LoginChallengeRequired
from navigator_auth.libs.login_attempts import LoginProof, UNLOCK_FIELD
from navigator_auth.libs.login_pow import POW_FIELD
from navigator_auth.libs.login_device import set_device_cookie
from aiohttp import web
from navigator_auth.exceptions import TooManyAttempts, UserNotFound, FailedAuth
```

The added imports below are from M2–M4. Keep credential handling in the provider and browser work in the existing autoescaped template.

### Existing Signatures to Use

Verified against `5cde441`.

`navigator_auth/backends/oauth2/backend.py:2181,2207,2245,2262,2282,2307,2369,2424` defines get_login_form(request) returning username, password and data, _authorize_redirect(request, data), _publish_login(user), _second_factor_issuer(request, response) returning async _issue(fresh, extra), _oauth2_second_factor(request, user, data, response), _render_login_error(request, data, error, *, status=401), auth_login_mfa(request), auth_login(request). `navigator_auth/mfa/login.py:53` has GateResult(session, challenge, device). `navigator_auth/backends/idp/__init__.py:207` has async authenticate_credentials(login=None, password=None). `navigator_auth/templates.py:146` has async view(filename, params=None, content_type="text/html", charset="utf-8", status=200).

### Does NOT Exist

- There is no _render_login_challenge or GateResult.user. The verified fresh user exists inside the issuer callback.
- The template has no proof input, unlock input or automatic solver.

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
      "path": "navigator_auth/assets/templates/oauth/login.html",
      "action": "MODIFY"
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
    "sym:navigator_auth/exceptions.py#TooManyAttempts",
    "sym:navigator_auth/exceptions.py#UserNotFound",
    "sym:navigator_auth/exceptions.py#FailedAuth",
    "sym:navigator_auth/exceptions.py#IdentityStoreUnavailable",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.check",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.failure",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.success"
  ]
}
```

## Implementation Notes

TASK-362 supplies set_device_cookie. TASK-365 supplies admit, LoginProof and terminal challenge signals. TASK-366 supplies device-aware failure and success including blind 429 outcomes.

Use a server-derived action_url and the existing _MFA_FORM_KEYS allowlist, including PKCE, resource and device_user_code. Drop query-supplied pow_challenge, pow_bits and show_unlock before the GET render. Never echo the password, proof or code. Keep the existing 503 path.

## Implementation Blueprint

### Steps (in order)

1. Render the challenge as a 401 with no-store. Preserve only authorize parameters and existing provider choices so the form cannot redirect credentials to a caller-supplied action.
2. Wrap admit, failed verification and success in the same outer signal handling. A blind refusal can arise from either password outcome. Return the existing 429 page and Retry-After with show_unlock enabled only by err.unlock.
3. Set the cookie after plain session creation and in the successful shared issuer callback using fresh. Both MFA responses already return that response object, even if result.device is absent.
4. Gate submission while the script computes work. Report unavailability or failure clearly and leave the button disabled. Preserve passkey and upstream controls.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# occurrences: 1 (grep -Fc, navigator_auth/backends/oauth2/backend.py:2307) async def _render_login_error(
# occurrences: 1 (grep -Fc, navigator_auth/backends/oauth2/backend.py:2458) await guard.check(request, username)
# occurrences: 1 (grep -Fc, navigator_auth/backends/oauth2/backend.py:2470) await guard.failure(request, username)
# occurrences: 1 (grep -Fc, navigator_auth/backends/oauth2/backend.py:2478) await guard.success(request, username)
# occurrences: 1 (grep -Fc, navigator_auth/backends/oauth2/backend.py:2500) self._publish_login(user)
# occurrences: 1 (grep -Fc, navigator_auth/backends/oauth2/backend.py:2277) self._publish_login(fresh)
# occurrences: 2 (grep -Fc, navigator_auth/backends/oauth2/backend.py:2300) disambiguate by context
#             if result.device:
#                 response.set_cookie(
#                     TRUSTED_COOKIE, result.device["token"], **trusted_cookie_kwargs(result.device["max_age"])
#                 )
# occurrences: 2 (grep -Fc, navigator_auth/backends/oauth2/backend.py:2418) disambiguate by context
#         if result.device:
#             response.set_cookie(
#                 TRUSTED_COOKIE, result.device["token"], **trusted_cookie_kwargs(result.device["max_age"])
#             )
from navigator_auth.exceptions import LoginChallengeRequired
from navigator_auth.libs.login_attempts import LoginProof, UNLOCK_FIELD
from navigator_auth.libs.login_pow import POW_FIELD
from navigator_auth.libs.login_device import set_device_cookie

# BEFORE _render_login_error
async def _render_login_challenge(self, request: web.Request, data: dict,
                                  challenge: dict) -> web.Response:
    """Return a no-store proof challenge without creating a session."""
    params = {key: data.get(key) or "" for key in self._MFA_FORM_KEYS}
    params.update(action_url=str(request.app.router["nav_oauth2_login"].url_for()),
                  upstream_providers=self._upstream_providers(),
                  pow_challenge=challenge["challenge"], pow_bits=challenge["bits"])
    page = await self._parser.view(filename="oauth/login.html", params=params, status=401)
    page.headers["Cache-Control"] = "no-store"
    return page

# FILL IN: extend _render_login_error with keyword-only show_unlock=False and
# pass the boolean to the template. Remove server-only params from GET (AC 32).
# In auth_login POST after device code validation, preserve guard=None.
try:
    if guard is not None:
        # FILL IN: bounded optional strings from data using POW_FIELD and UNLOCK_FIELD.
        proof = LoginProof(pow=work, unlock_code=code)
        admission = await guard.admit(request, username, proof)
    # FILL IN: keep the current credential try/except and 503 branch (AC 31).
    # In its failed-password branch before raising the original error:
    # await guard.failure(request, username, admission, unknown_user=isinstance(exc, UserNotFound))
    # After correct credentials, before activity/session checks:
    # await guard.success(request, username, admission, user=user)
except LoginChallengeRequired as exc:
    return await self._render_login_challenge(request, data, exc.payload())
except TooManyAttempts as exc:
    page = await self._render_login_error(request, data, exc.message, status=429,
                                          show_unlock=bool(exc.unlock))
    page.headers["Retry-After"] = str(exc.retry_after)
    return page

# AFTER _publish_login(user) on the plain redirect
if guard is not None and guard.device_mode:
    set_device_cookie(response, user[self.username_attribute])
# AFTER _publish_login(fresh) in the shared _issue callback
guard = getattr(self, "_login_guard", None)
if guard is not None and guard.device_mode:
    set_device_cookie(response, fresh[self.username_attribute])
# Check the first result.device block under "if result.session is not None:"
# and the second just before auth_login_mfa returns response. Keep MFA cookies independent.
```

**Why**: The gate does not expose a user on its result. Its issuer receives the verified record and writes the same response returned by both MFA tails.

### `navigator_auth/assets/templates/oauth/login.html` (MODIFY)

```html
# occurrences: 1 (grep -Fc, navigator_auth/assets/templates/oauth/login.html:27) <input type="submit" value="Sign in">
{% if show_unlock %}
<label for="unlock_code">Code we e-mailed you</label>
<input type="text" name="unlock_code" id="unlock_code" autocomplete="one-time-code">
{% endif %}
<input type="hidden" name="pow" id="login-pow" value="">
<input type="submit" value="Sign in"{% if pow_challenge %} disabled{% endif %}>
{% if pow_challenge %}
<noscript>This browser cannot complete the check without JavaScript.</noscript>
<p id="work-status" role="status" data-challenge="{{ pow_challenge }}" data-bits="{{ pow_bits }}">
  Checking this sign-in…
</p>
<script>
(async function () {
  const box = document.getElementById("work-status");
  const field = document.getElementById("login-pow");
  const button = field.form.querySelector('input[type="submit"]');
  field.form.addEventListener("submit", event => { if (!field.value) event.preventDefault(); });
  if (!globalThis.crypto?.subtle) {
    box.textContent = "This browser cannot complete the check.";
    return;
  }
  // FILL IN: SHA-256 via crypto.subtle.digest over ASCII challenge.counter.
  // Validate bits, handle partial bytes and failures. Only after setting field.value
  // clear the status and enable button (AC 34).
})();
</script>
{% endif %}
```

**Why**: Autoescaped data attributes avoid interpolating request values into executable script. Gate the password form only.

### FILL IN checklist

- [ ] Verify both 429 paths and preserve original failure and outage behavior. Protect server-only template arguments on GET.
- [ ] Use the verified username on all three success responses with device_mode enabled. Confirm the login cookie is independent of remembered MFA.
- [ ] Implement partial-bit checking, bounded decimal counter and accessible unsupported-browser messaging.

## Acceptance Criteria

- [ ] AC 31 — The OAuth2 login form applies the same rules with the same counters.
- [ ] AC 32 — The form renders the challenge with status 401 and the unlock field with status 429, keeps every authorize parameter and sets no session.
- [ ] AC 33 — The form sets the device cookie on each of its three completed-login responses.
- [ ] AC 34 — The template script fills `pow` before the form can be submitted and reports a browser without `crypto.subtle`.
- [ ] No cookie on GET, an upstream redirect, a challenge, lock or failed MFA. Existing passkey and authorize markup remains functional.
- [ ] AC 38 — Stay within the declared targets and interfaces. The owner authorized §4 test files as edit sites. Add no dependencies.

## Validation Commands

- `pytest tests/test_login_attempts.py::test_oauth2_form_shares_the_lock -q`
- `pytest tests/test_login_attempts.py::test_oauth2_form_outage_is_503_and_not_counted -q`

## Test Specification

Run the existing lock and outage cases. Verify escaped form actions, scripts and MFA behavior with the real template and controlled issuer. Inspect actual rendered pages for support and missing WebCrypto. The separate integration task owns the new cross-path tests.

## Agent Instructions

1. Use the FEAT-140 feature worktree. Read `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md` and verify dependencies in `sdd/tasks/index/login-bruteforce-device-cookie-challenge.json`.
2. Recheck anchors, signatures and imports after dependencies land. Follow the SDD start procedure and record in-progress status before edits.
3. Complete the blueprint and remove all planning markers. Run each validation command separately. Save logs under `artifacts/logs/`.
4. Commit only declared files. Use `parrot sdd task finalize` with the implementation HEAD and actual completion evidence. Let it record the completion note and move the task.

## Completion Note


- Task: TASK-368
- Feature: login-bruteforce-device-cookie-challenge
- Implementation SHA: 63a979aded4a3202bf2c6bbb95ffbb3244fca390
- Closed at (UTC): 2026-12-27T11:07:11+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 181s · Tokens: n/a |
