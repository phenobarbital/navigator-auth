# TASK-230: Require one explicit owner-bound decision per pairing

**Feature**: FEAT-117 — OAuth2 Federated Device Authorization
**Spec**: `sdd/specs/oauth2-federated-device-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-227, TASK-228, TASK-229
**Assigned-to**: unassigned

## Context

§3 M2. Prior grants and rendering errors currently permit implicit approval.

## Scope

**Ladder**: R7 · reuses Device verification verified: navigator_auth/backends/oauth2/backend.py:3228. Does NOT Exist D2, query `rg 'def compare_and_set_device' navigator_auth` · est. 155 LOC

Replace implicit device approval with authenticated review and single-use decisions. The estimate above covers the whole module.

**NOT in scope**: Core deployment, global CORS changes, Svelte source or a popup relay.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Device protocol handlers |
| `tests/test_device_verification.py` | MODIFY | Review and rendering assertions |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Existing `from aiohttp import web` in backend.py:43. Existing `from ...identity.flow_store import IdentityFlowStore` in backend.py:156. backend.py:3388 uses `from .models import OauthAuthorizationCode, DeviceCodeStatus, OauthGrant`. Reuse `import pytest` in each listed test module.

### Existing Signatures to Use

- `navigator_auth/backends/oauth2/backend.py` — `class Oauth2Provider(BaseAuthBackend):`
- `navigator_auth/backends/oauth2/backend.py` — `async def device_verification(self, request: web.Request):`
- `navigator_auth/backends/oauth2/backend.py` — `async def _approve_device_code(self, dc, user_obj, scopes, client, request):`
- `navigator_auth/identity/flow_store.py` — `async def set(self, key: str, payload: dict, ttl: int) -> None:`
- `navigator_auth/identity/flow_store.py` — `async def getdel(self, key: str) -> Optional[dict]:`
- `navigator_auth/backends/oauth2/code_backend.py` — `class MemoryDeviceCodeStorage:`
- `navigator_auth/backends/oauth2/code_backend.py` — `class RedisDeviceCodeStorage:`

### Does NOT Exist

D2. Conditional persistence comes from TASK-228. Existing consent rendering lacks a bound decision nonce.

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
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.device_verification",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._approve_device_code",
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore.set",
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore.getdel",
    "sym:navigator_auth/backends/oauth2/code_backend.py#MemoryDeviceCodeStorage",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RedisDeviceCodeStorage"
  ]
}
```

## Implementation Notes

TASK-227: consume the browser-bound resume reference in backend.py. TASK-228: use compare_and_set_device from code_backend.py. TASK-229: render device_consent.html and extend tests/test_device_verification.py.

Use §2 for state and expiry invariants, §4 for synthetic fixtures and §7 for compatibility. Keep credentials and pairing data out of diagnostics.

## Implementation Blueprint

### Steps (in order)

1. Replace implicit device approval with authenticated review and single-use decisions.
2. Accept only optional user_code on GET and default POST to review. Reject duplicate parameters, query decisions and unknown actions. Keep 400 indistinguishable for invalid or expired codes and 429 for throttling.
3. Recheck resumed identity, session, MFA, active owner, client, allow-list and access gate. Reauthenticate missing owners. Bind a random nonce to device, session, owner, client and displayed scopes until expiry. Require same-origin POST and atomic getdel for either choice. Reject invalid bindings with 403.
4. Publish denial without a carrier. On Allow persist an owner-bound candidate first, preserving generation, MFA and PKCE with expiry bounded by the device deadline. Publish its reference only through conditional replacement. Discard losing candidates and retry only eligible conflicts up to three attempts.
5. Save grant history only after victory. Return 503 on review render, storage or identity failure before commitment. After commitment keep the result even if history fails and provide truthful text if the receipt fails.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# navigator_auth/backends/oauth2/backend.py:3228 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def device_verification(self, request: web.Request):
# navigator_auth/backends/oauth2/backend.py:3386 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def _approve_device_code(self, dc, user_obj, scopes, client, request):
async def device_verification(self, request: web.Request):
    """Review or decide a live device. Validate session, owner, nonce and permissions."""
    # FILL IN: remove grant skip and render fallback, apply §2 form protocol.
    # Render only the §3 fields. Use no-store, no-referrer and frame-ancestors 'none'.
    # Call _approve_device_code only for validated approval.

async def _approve_device_code(self, dc, user_obj, scopes, client, request):
    """Publish a durable candidate before recording grant history."""
    # FILL IN: check save_code result and await conditional replacement.
    # Reconcile uncertain outcomes before cleanup. Never delete a winning carrier.
```

### `tests/test_device_verification.py` (MODIFY)

```python
# tests/test_device_verification.py:173 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def test_device_approval_binds_user():
# tests/test_device_verification.py:255 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def test_device_consent_skip_with_grant():
# REPLACE implicit assertions and rename the skip case.
@pytest.mark.asyncio
async def test_device_approval_binds_user():
    """Only explicit consent binds the authenticated owner."""
    # FILL IN: review, extract nonce, post approval and replay.

@pytest.mark.asyncio
async def test_device_prior_grant_requires_review():
    """An existing grant cannot authorize a different pairing."""
    # FILL IN: assert pending before a deliberate decision.
```

### FILL IN checklist

- [ ] Accept only optional user_code on GET and default POST to review. Reject duplicate parameters, query decisions and unknown actions. Keep 400 indistinguishable for invalid or expired codes and 429 for throttling.
- [ ] Recheck resumed identity, session, MFA, active owner, client, allow-list and access gate. Reauthenticate missing owners. Bind a random nonce to device, session, owner, client and displayed scopes until expiry. Require same-origin POST and atomic getdel for either choice. Reject invalid bindings with 403.
- [ ] Publish denial without a carrier. On Allow persist an owner-bound candidate first, preserving generation, MFA and PKCE with expiry bounded by the device deadline. Publish its reference only through conditional replacement. Discard losing candidates and retry only eligible conflicts up to three attempts.
- [ ] Save grant history only after victory. Return 503 on review render, storage or identity failure before commitment. After commitment keep the result even if history fails and provide truthful text if the receipt fails.

## Acceptance Criteria

- [ ] AC3. GET, login, old grants, mismatched sessions, missing nonce, renderer exceptions or outages create no authorization. Denial yields access_denied.
- [ ] AC4. One winner and no orphan grants under contention. No usable candidate after failed persistence.
- [ ] AC6. Safe HTML and security headers cover success and error paths. Never pass device_code to the renderer.

## Validation Commands

- `pytest tests/test_device_verification.py -q`

## Test Specification

Use two sessions, switched owner, changed permissions, reused code and malicious form fields. Test expired nonce, failed gate, renderer and history exceptions, conflicting decisions, missing carrier persistence and bounded contention. Preserve local MFA.

## Agent Instructions

1. Use the per-spec feature worktree provisioned by `$sdd-start`. Check dependencies in `sdd/tasks/index/oauth2-federated-device-authorization.json` and record the start through SDD.
2. Read the spec and recheck all anchors and imports after predecessor changes. Resolve every FILL IN item and keep edits within the table.
3. Run the listed checks, record evidence in artifacts/logs/ and commit only declared targets. Use `parrot sdd task finalize` with TaskCompletionEvidence and the implementation HEAD.

## Completion Note


- Task: TASK-230
- Feature: oauth2-federated-device-authorization
- Implementation SHA: b95e64e17ce7fb77c0a33aec03b9808063be28e8
- Closed at (UTC): 2026-12-16T20:28:12+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 463s · Tokens: n/a |
