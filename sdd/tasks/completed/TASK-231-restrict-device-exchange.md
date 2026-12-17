# TASK-231: Enforce single-use PKCE exchange and public token limits

**Feature**: FEAT-117 — OAuth2 Federated Device Authorization
**Spec**: `sdd/specs/oauth2-federated-device-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-230, TASK-228
**Assigned-to**: unassigned

## Context

§3 M2. Public device clients must not redeem a carrier via ordinary code exchange.

## Scope

**Ladder**: R7 · reuses Device verification verified: navigator_auth/backends/oauth2/backend.py:3228. Does NOT Exist D2, query `rg 'def compare_and_set_device' navigator_auth` · est. 155 LOC

Enforce scoped public issuance and a single authenticated redemption. The estimate above covers the whole module.

**NOT in scope**: Core deployment, global CORS changes, Svelte source or a popup relay.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Device protocol handlers |
| `tests/test_device_token_polling.py` | MODIFY | Exchange policy tests |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Existing `from aiohttp import web` in backend.py:43. backend.py:60–61 imports OAUTH_ACCESS_TOKEN_TTL and OAUTH_REQUIRE_PKCE_PUBLIC from navigator_auth.conf. Reuse `import pytest` in each listed test module.

### Existing Signatures to Use

- `navigator_auth/backends/oauth2/backend.py` — `class Oauth2Provider(BaseAuthBackend):`
- `navigator_auth/backends/oauth2/backend.py` — `async def device_authorization(self, request: web.Request):`
- `navigator_auth/backends/oauth2/backend.py` — `async def _handle_device_code(self, payload, request):`
- `navigator_auth/backends/oauth2/backend.py` — `async def _handle_authorization_code(self, payload, request):`
- `navigator_auth/backends/oauth2/devicecode.py` — `def poll_decision(dc: "OauthDeviceCode", now: datetime) -> str:`
- `navigator_auth/backends/oauth2/code_backend.py` — `class MemoryDeviceCodeStorage:`
- `navigator_auth/backends/oauth2/code_backend.py` — `class RedisDeviceCodeStorage:`

### Does NOT Exist

D2. Use TASK-228. The current payload _device_origin flag is not a trusted argument.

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
      "path": "tests/test_device_token_polling.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.device_authorization",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._handle_device_code",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._handle_authorization_code",
    "sym:navigator_auth/backends/oauth2/devicecode.py#poll_decision",
    "sym:navigator_auth/backends/oauth2/code_backend.py#MemoryDeviceCodeStorage",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RedisDeviceCodeStorage"
  ]
}
```

## Implementation Notes

TASK-230: serialize backend.py changes and consume the approved carrier from _approve_device_code. TASK-228: apply compare_and_set_device to poll cadence and consumption.

Use §2 for state and expiry invariants, §4 for synthetic fixtures and §7 for compatibility. Keep credentials and pairing data out of diagnostics.

## Implementation Blueprint

### Steps (in order)

1. Enforce scoped public issuance and a single authenticated redemption.
2. Validate the public registration and S256 challenge at device_authorization. Reject missing or unapproved scopes and offline_access for the panel. Keep authorized confidential clients working.
3. Use conditional cadence updates and approved-to-consumed transition. Re-read on conflicts, stop after three attempts with 503. Check client, resource and verifier before consumption and preserve mark_used.
4. Pass exchange origin privately from the device handler and cross-check stored response_type. Reject direct redemption of device carriers regardless of payload flags.
5. Apply min(OAUTH_ACCESS_TOKEN_TTL, 600) to public device issuance and persisted expiry. Derive expires_in from actual issuance. Preserve ordinary TTL and permitted offline flows.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# navigator_auth/backends/oauth2/backend.py:3124 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def device_authorization(self, request: web.Request):
# navigator_auth/backends/oauth2/backend.py:2670 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def _handle_device_code(self, payload, request):
# navigator_auth/backends/oauth2/backend.py:2189 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def _handle_authorization_code(self, payload, request):
async def device_authorization(self, request: web.Request):
    """Enforce the registration policy before issuing a code."""
    # FILL IN: bind request to registered scopes and S256.

async def _handle_device_code(self, payload, request):
    """Validate the polling client and atomically claim the approved device."""
    # FILL IN: replace update calls and remove injected _device_origin.
    # Delegate with an internal keyword only after successful consumption.

async def _handle_authorization_code(self, payload, request, *, device_origin: bool = False):
    """Exchange a carrier only through its intended grant."""
    # FILL IN: verify trusted origin, cap issuance and align recorded expiry.
```

### `tests/test_device_token_polling.py` (MODIFY)

```python
# tests/test_device_token_polling.py:333 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def test_device_poll_success_single_use():
# Extend the existing single-use test and add policy controls.
@pytest.mark.asyncio
async def test_device_poll_success_single_use():
    """Competing valid polls can mint only once."""
    # FILL IN: synchronize consumers, verify actual expiry and negative cases.
```

### FILL IN checklist

- [ ] Validate the public registration and S256 challenge at device_authorization. Reject missing or unapproved scopes and offline_access for the panel. Keep authorized confidential clients working.
- [ ] Use conditional cadence updates and approved-to-consumed transition. Re-read on conflicts, stop after three attempts with 503. Check client, resource and verifier before consumption and preserve mark_used.
- [ ] Pass exchange origin privately from the device handler and cross-check stored response_type. Reject direct redemption of device carriers regardless of payload flags.
- [ ] Apply min(OAUTH_ACCESS_TOKEN_TTL, 600) to public device issuance and persisted expiry. Derive expires_in from actual issuance. Preserve ordinary TTL and permitted offline flows.

## Acceptance Criteria

- [ ] AC4. Denial cannot be overwritten by a pending poll. Two redemptions yield at most one token.
- [ ] AC5. No panel refresh token. Actual TTL respects both limits. Invalid verifier, substituted resource, unauthorized scopes and direct carrier redemption fail.

## Validation Commands

- `pytest tests/test_device_token_polling.py -q`

## Test Specification

Use a fake clock with TTL below and above 600, two public registrations with disjoint permissions and a confidential control. Race denial and cadence, exercise slow_down, expiry, retry exhaustion and ordinary authorization-code TTL.

## Agent Instructions

1. Use the per-spec feature worktree provisioned by `$sdd-start`. Check dependencies in `sdd/tasks/index/oauth2-federated-device-authorization.json` and record the start through SDD.
2. Read the spec and recheck all anchors and imports after predecessor changes. Resolve every FILL IN item and keep edits within the table.
3. Run the listed checks, record evidence in artifacts/logs/ and commit only declared targets. Use `parrot sdd task finalize` with TaskCompletionEvidence and the implementation HEAD.

## Completion Note


- Task: TASK-231
- Feature: oauth2-federated-device-authorization
- Implementation SHA: f7c6acf836852c9c72d89f20dcd6212f5cd51a80
- Closed at (UTC): 2026-12-16T21:16:27+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| integration_fix | e174689: orchestrator updated stale tests/test_device_authorization.py (offline_access rejected for public device clients per spec); separate commit, not a coder defect |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 412s · Tokens: n/a |
