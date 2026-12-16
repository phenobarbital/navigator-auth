# TASK-227: Bind Azure and ADFS callbacks to the initiating browser

**Feature**: FEAT-117 — OAuth2 Federated Device Authorization
**Spec**: `sdd/specs/oauth2-federated-device-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

§3 M1. Ordinary authorization parking cannot identify a device or distinguish concurrent tabs.

## Scope

**Ladder**: R7 · reuses IdentityFlowStore.getdel verified: navigator_auth/identity/flow_store.py:33. Does NOT Exist D1, query `rg 'def .*device_resume' navigator_auth` · est. 115 LOC

Bind a validated device to provider state and resume only after local session creation. The estimate above covers the whole module.

**NOT in scope**: Core deployment, global CORS changes, Svelte source or a popup relay.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Device protocol handlers |
| `navigator_auth/backends/external.py` | MODIFY | Browser-bound continuation |
| `navigator_auth/backends/azure.py` | MODIFY | MSAL flow lifecycle |
| `navigator_auth/backends/adfs.py` | MODIFY | Direct callback and relay isolation |
| `tests/test_oauth2_upstream_idp.py` | MODIFY | Upstream state tests |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Existing `from aiohttp import web` in backend.py:43. Existing `from ...identity.flow_store import IdentityFlowStore` in backend.py:156. external.py:30 uses `from ..identity.flow_store import IdentityFlowStore`. Reuse `import pytest` in each listed test module.

### Existing Signatures to Use

- `navigator_auth/backends/oauth2/backend.py` — `class Oauth2Provider(BaseAuthBackend):`
- `navigator_auth/backends/oauth2/backend.py` — `async def auth_login(self, request: web.Request):`
- `navigator_auth/backends/external.py` — `async def _auth_callback_dispatch(self, request: web.Request):`
- `navigator_auth/backends/azure.py` — `async def auth_callback(self, request: web.Request):`
- `navigator_auth/backends/adfs.py` — `async def auth_callback(self, request: web.Request):`
- `navigator_auth/identity/flow_store.py` — `async def set(self, key: str, payload: dict, ttl: int) -> None:`
- `navigator_auth/identity/flow_store.py` — `async def getdel(self, key: str) -> Optional[dict]:`
- `tests/test_oauth2_upstream_idp.py` — `class _FakeFlowStore:`

### Does NOT Exist

D1. Neither resume helper exists. An ambient authorize cookie is insufficient.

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
      "path": "navigator_auth/backends/external.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/azure.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/adfs.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_upstream_idp.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.auth_login",
    "sym:navigator_auth/backends/external.py#ExternalAuth._auth_callback_dispatch",
    "sym:navigator_auth/backends/azure.py#AzureAuth.auth_callback",
    "sym:navigator_auth/backends/adfs.py#ADFSAuth.auth_callback",
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore.set",
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore.getdel",
    "sym:tests/test_oauth2_upstream_idp.py#_FakeFlowStore"
  ]
}
```

## Implementation Notes

Independent. Owns navigator_auth/backends/oauth2/backend.py, navigator_auth/backends/external.py, navigator_auth/backends/azure.py, navigator_auth/backends/adfs.py, tests/test_oauth2_upstream_idp.py against the approved §3 contract.

Use §2 for state and expiry invariants, §4 for synthetic fixtures and §7 for compatibility. Keep credentials and pairing data out of diagnostics.

## Implementation Blueprint

### Steps (in order)

1. Bind a validated device to provider state and resume only after local session creation.
2. Reject disabled, uninstalled, mixed or duplicate choices before parking. Normalize, throttle and reload the live device to prevent code substitution.
3. Store a 256-bit opaque handle with purpose, provider, immutable device ID, user code, client and browser digest. Bound TTL by remaining lifetime and OAUTH_UPSTREAM_FLOW_TTL. Use an independent Secure, HttpOnly, SameSite=Lax host-only cookie per flow at /.
4. Validate the binding before session mutation and claim once with getdel. Fail closed on missing cookies including cross-site POST, clear only the matching cookie and retain validated data on the request.
5. Return 303 to nav_oauth2_device with only user_code after confirmed success. Preserve session cookies and a short-lived browser-bound reference for the next review. Keep local MFA and unrelated provider flows intact.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# navigator_auth/backends/oauth2/backend.py:2079 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def auth_login(self, request: web.Request):
async def auth_login(self, request: web.Request):
    """Select a configured device provider before ordinary parking."""
    # FILL IN: handle provider + device_user_code GET first, preserve local POST.
    # Supply only available upstream_providers and redirect with an opaque handle.
```

### `navigator_auth/backends/external.py` (MODIFY)

```python
# navigator_auth/backends/external.py:392 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def _auth_callback_dispatch(self, request: web.Request):
# INSERT on ExternalAuth before dispatch.
async def _bind_device_resume(self, request: web.Request, flow: dict) -> None:
    """Bind the matching browser and provider to state before persistence."""
    # FILL IN: verify handle, purpose and cookie, attach private state.

async def _finish_device_resume(self, request: web.Request, flow: dict):
    """Resume the claimed device only after confirmed session creation."""
    # FILL IN: recheck original identity and issue the named redirect.
# Keep dispatcher from replacing device errors or success with authorize resumption.
```

### `navigator_auth/backends/azure.py` (MODIFY)

```python
# navigator_auth/backends/azure.py:150 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def authenticate(self, request: web.Request):
# navigator_auth/backends/azure.py:261 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def auth_callback(self, request: web.Request):
# In authenticate call await self._bind_device_resume(request, flow) before storage.
# In auth_callback validate and claim the bound record before authentication.
# FILL IN: strip private keys before MSAL, retain credential vault capture.
# On confirmed success only, return await self._finish_device_resume(request, flow).
```

### `navigator_auth/backends/adfs.py` (MODIFY)

```python
# navigator_auth/backends/adfs.py:127 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def authenticate(self, request: web.Request):
# navigator_auth/backends/adfs.py:172 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def auth_callback(self, request: web.Request):
# In authenticate call await self._bind_device_resume(request, flow) before storage.
# In auth_callback validate and claim the bound record before authentication.
# FILL IN: handle direct custom callback, bypass SAML relay only for this device.
# On confirmed success only, return await self._finish_device_resume(request, flow).
```

### `tests/test_oauth2_upstream_idp.py` (MODIFY)

```python
# tests/test_oauth2_upstream_idp.py:73 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: class TestParkPendingRequest:
# INSERT adjacent to TestParkPendingRequest using _FakeFlowStore.
@pytest.mark.asyncio
@pytest.mark.parametrize("provider_name", ["azure", "adfs"])
async def test_device_resume_binding(provider, monkeypatch, provider_name):
    """Only the initiating browser may resume each live pairing once."""
    # FILL IN: exercise both callback paths and negative cases below.
```

### FILL IN checklist

- [ ] Reject disabled, uninstalled, mixed or duplicate choices before parking. Normalize, throttle and reload the live device to prevent code substitution.
- [ ] Store a 256-bit opaque handle with purpose, provider, immutable device ID, user code, client and browser digest. Bound TTL by remaining lifetime and OAUTH_UPSTREAM_FLOW_TTL. Use an independent Secure, HttpOnly, SameSite=Lax host-only cookie per flow at /.
- [ ] Validate the binding before session mutation and claim once with getdel. Fail closed on missing cookies including cross-site POST, clear only the matching cookie and retain validated data on the request.
- [ ] Return 303 to nav_oauth2_device with only user_code after confirmed success. Preserve session cookies and a short-lived browser-bound reference for the next review. Keep local MFA and unrelated provider flows intact.

## Acceptance Criteria

- [ ] AC1. Both providers resume the original pairing without changing ordinary login, identity linking or SAML.
- [ ] AC2. Wrong provider, missing cookie, replay, recycled code and provider failure yield no device approval or bearer disclosure. Invalid binding returns 400, store outage 503.

## Validation Commands

- `pytest tests/test_oauth2_upstream_idp.py -q`

## Test Specification

Run two cookie jars and two tabs in reverse callback order. Freeze expiry, inject upstream error redirects and inspect sanitized Location, logs and cookie attributes. Assert no session mutation on invalid state.

## Agent Instructions

1. Use the per-spec feature worktree provisioned by `$sdd-start`. Check dependencies in `sdd/tasks/index/oauth2-federated-device-authorization.json` and record the start through SDD.
2. Read the spec and recheck all anchors and imports after predecessor changes. Resolve every FILL IN item and keep edits within the table.
3. Run the listed checks, record evidence in artifacts/logs/ and commit only declared targets. Use `parrot sdd task finalize` with TaskCompletionEvidence and the implementation HEAD.

## Completion Note


- Task: TASK-227
- Feature: oauth2-federated-device-authorization
- Implementation SHA: 1076d520adb70e9e79be414070870dc75c5a2319
- Closed at (UTC): 2026-12-16T20:19:46+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 369s · Tokens: n/a |
