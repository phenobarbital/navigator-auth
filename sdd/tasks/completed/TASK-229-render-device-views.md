# TASK-229: Render accessible device screens and provider choices

**Feature**: FEAT-117 — OAuth2 Federated Device Authorization
**Spec**: `sdd/specs/oauth2-federated-device-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

§3 M3. Users must compare the initiating code before authorizing a registered client.

## Scope

**Ladder**: R7 · reuses Login verified: templates/oauth/login.html:47. Does NOT Exist D3, query `rg --files templates/oauth -g 'device*.html'` · est. 145 LOC

Build four server-rendered screens and separate login choices using §3 inputs. The estimate above covers the whole module.

**NOT in scope**: Core deployment, global CORS changes, Svelte source or a popup relay.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `templates/oauth/login.html` | MODIFY | Provider choice forms |
| `templates/oauth/device.html` | CREATE | Code entry |
| `templates/oauth/device_consent.html` | CREATE | Decision form |
| `templates/oauth/device_approved.html` | CREATE | Approval receipt |
| `templates/oauth/device_denied.html` | CREATE | Denial receipt |
| `tests/test_device_verification.py` | MODIFY | Review and rendering assertions |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Reuse `import pytest` in each listed test module. No new template imports. Verify the configured parser against login.html:47 and backend.py:3357.

### Existing Signatures to Use

- `tests/test_device_verification.py` — `async def test_device_approval_binds_user():`

### Does NOT Exist

D3. All four device views are absent. Existing login suppresses providers for device_user_code.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "templates/oauth/login.html",
      "action": "MODIFY"
    },
    {
      "path": "templates/oauth/device.html",
      "action": "CREATE"
    },
    {
      "path": "templates/oauth/device_consent.html",
      "action": "CREATE"
    },
    {
      "path": "templates/oauth/device_approved.html",
      "action": "CREATE"
    },
    {
      "path": "templates/oauth/device_denied.html",
      "action": "CREATE"
    },
    {
      "path": "tests/test_device_verification.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:tests/test_device_verification.py#test_device_approval_binds_user"
  ]
}
```

## Implementation Notes

Independent. Owns templates/oauth/login.html, templates/oauth/device.html, templates/oauth/device_consent.html, templates/oauth/device_approved.html, templates/oauth/device_denied.html, tests/test_device_verification.py against the approved §3 contract.

Use §2 for state and expiry invariants, §4 for synthetic fixtures and §7 for compatibility. Keep credentials and pairing data out of diagnostics.

## Implementation Blueprint

### Steps (in order)

1. Build four server-rendered screens and separate login choices using §3 inputs.
2. Use server-owned local actions, explicit escaping and no scripts or third-party resources. Keep provider GET forms outside the password form to prevent field leakage.
3. Show the registered client, account, readable grouped code and each scope. Require an explicit button and put Deny first so Enter never grants access.
4. Render the deployed templates with adversarial labels, missing data and both provider configurations. Check keyboard focus, contrast, status icons with text, 320px and 200% zoom.

### `templates/oauth/login.html` (MODIFY)

```html
# templates/oauth/login.html:47 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: {% if upstream_providers and not device_user_code %}
<!-- INSERT before the ordinary provider branch. Retain the passkey guard. -->
{% if device_user_code and upstream_providers %}
{% for provider in upstream_providers %}
{% if provider in ['azure', 'adfs'] %}
<form method="get" action="{{ action_url|e }}">
<input type="hidden" name="device_user_code" value="{{ device_user_code|e }}">
<button name="provider" value="{{ provider|e }}">Continue with {{ 'Microsoft' if provider == 'azure' else 'ADFS' }}</button>
</form>
{% endif %}
{% endfor %}
{% endif %}
<!-- FILL IN: verify configured service names match server-provided choices. -->
```

### `templates/oauth/device.html` (CREATE)

```html
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect a device</title>
<style>main {max-width:30rem;margin:2rem auto;padding:1rem;overflow-wrap:anywhere}
:focus-visible {outline:3px solid #164ca2}
@media(max-width:30rem) {button {display:block;width:100%;margin-block:1rem}}</style>
</head><body><main><h1>Connect a device</h1>
{% if error %}<p role="alert">{{ error|e }}</p>{% endif %}
<form method="post" action="{{ action_url|e }}">
<label for="code">Device code</label>
<input id="code" name="user_code" autocomplete="one-time-code" value="{{ user_code|default('', true)|e }}" required>
<button name="action" value="review">Continue</button></form>
</main></body></html>
```

### `templates/oauth/device_consent.html` (CREATE)

```html
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Allow access?</title>
<style>main {max-width:30rem;margin:2rem auto;padding:1rem;overflow-wrap:anywhere}
:focus-visible {outline:3px solid #164ca2}
@media(max-width:30rem) {button {display:block;width:100%;margin-block:1rem}}</style>
</head><body><main><h1>Allow access?</h1>
<p>Signed in as {{ account_label|e }}</p><p>Application: {{ client_name|e }}</p>
<p>Compare this code with the one in your panel</p><strong>{{ user_code|e }}</strong>
<h2>Requested access</h2><ul>{% for scope in scopes %}<li>{{ scope|e }}</li>{% endfor %}</ul>
<p>Only approve a request you started. Navigator cannot verify the local file. If the codes differ, deny access.</p>
<form method="post" action="{{ action_url|e }}">
<input type="hidden" name="user_code" value="{{ user_code|e }}">
<input type="hidden" name="decision_nonce" value="{{ decision_nonce|e }}">
<button name="action" value="deny">Deny access</button>
<button name="action" value="approve">Allow access</button></form>
</main></body></html>
```

### `templates/oauth/device_approved.html` (CREATE)

```html
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Access approved</title>
<style>main {max-width:30rem;margin:2rem auto;padding:1rem;overflow-wrap:anywhere}
:focus-visible {outline:3px solid #164ca2}
@media(max-width:30rem) {button {display:block;width:100%;margin-block:1rem}}</style>
</head><body><main><h1>Access approved</h1>
<p role="status">Return to the requesting application. You can close this tab.</p>
</main></body></html>
```

### `templates/oauth/device_denied.html` (CREATE)

```html
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Access denied</title>
<style>main {max-width:30rem;margin:2rem auto;padding:1rem;overflow-wrap:anywhere}
:focus-visible {outline:3px solid #164ca2}
@media(max-width:30rem) {button {display:block;width:100%;margin-block:1rem}}</style>
</head><body><main><h1>Access denied</h1>
<p role="status">No access was granted. Start again in the application if needed.</p>
</main></body></html>
```

### `tests/test_device_verification.py` (MODIFY)

```python
# tests/test_device_verification.py:173 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def test_device_approval_binds_user():
# INSERT before the approval test and its decorators.
@pytest.mark.asyncio
async def test_device_templates_render():
    """Exercise installed templates independently of the verification handler."""
    # FILL IN: use the real template parser and §3 context matrix.
```

### FILL IN checklist

- [ ] Use server-owned local actions, explicit escaping and no scripts or third-party resources. Keep provider GET forms outside the password form to prevent field leakage.
- [ ] Show the registered client, account, readable grouped code and each scope. Require an explicit button and put Deny first so Enter never grants access.
- [ ] Render the deployed templates with adversarial labels, missing data and both provider configurations. Check keyboard focus, contrast, status icons with text, 320px and 200% zoom.

## Acceptance Criteria

- [ ] AC6. All four files render in a clean template root. No password, private code, token or authorize fields enter provider forms.
- [ ] AC6. No default approval, executable labels or unrecognized providers. Missing required data cannot produce an actionable consent.

## Validation Commands

- `pytest tests/test_device_verification.py::test_device_templates_render -q`

## Test Specification

Exercise manual and prefilled entry, invalid and throttled alerts, enabled and disabled choices, both receipts and malicious scope strings. Record keyboard and zoom checks for staging.

## Agent Instructions

1. Use the per-spec feature worktree provisioned by `$sdd-start`. Check dependencies in `sdd/tasks/index/oauth2-federated-device-authorization.json` and record the start through SDD.
2. Read the spec and recheck all anchors and imports after predecessor changes. Resolve every FILL IN item and keep edits within the table.
3. Run the listed checks, record evidence in artifacts/logs/ and commit only declared targets. Use `parrot sdd task finalize` with TaskCompletionEvidence and the implementation HEAD.

## Completion Note


- Task: TASK-229
- Feature: oauth2-federated-device-authorization
- Implementation SHA: 1076d520adb70e9e79be414070870dc75c5a2319
- Closed at (UTC): 2026-12-16T20:19:52+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 30s · Tokens: n/a |
