# TASK-232: Exercise federated pairing through real Navigator routes

**Feature**: FEAT-117 — OAuth2 Federated Device Authorization
**Spec**: `sdd/specs/oauth2-federated-device-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-227, TASK-229, TASK-230, TASK-231
**Assigned-to**: unassigned

## Context

§3 M2. §4 requires deterministic federated-device-approval with stable selectors for both providers.

## Scope

**Ladder**: R7 · reuses Device verification verified: navigator_auth/backends/oauth2/backend.py:3228. Does NOT Exist D2, query `rg 'def compare_and_set_device' navigator_auth` · est. 155 LOC

Extend the existing full-flow test and update fixtures that assumed implicit consent. The estimate above covers the whole module.

**NOT in scope**: Core deployment, global CORS changes, Svelte source or a popup relay.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_oauth2_introspection_device_integration.py` | MODIFY | Federated scenario and controls |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Reuse `import pytest` in each listed test module. Reuse existing integration fixtures and installed provider classes at azure.py:83 and adfs.py:42.

### Existing Signatures to Use

- `tests/test_oauth2_introspection_device_integration.py` — `async def test_full_device_flow():`
- `tests/test_oauth2_introspection_device_integration.py` — `async def test_device_then_revoke_grant_cascade():`
- `navigator_auth/backends/oauth2/backend.py` — `class Oauth2Provider(BaseAuthBackend):`
- `navigator_auth/backends/azure.py` — `class AzureAuth(ExternalAuth):`
- `navigator_auth/backends/adfs.py` — `class ADFSAuth(ExternalAuth):`

### Does NOT Exist

The existing test_full_device_flow is unparameterized and has no federated browser round trip.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_oauth2_introspection_device_integration.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:tests/test_oauth2_introspection_device_integration.py#test_full_device_flow",
    "sym:tests/test_oauth2_introspection_device_integration.py#test_device_then_revoke_grant_cascade",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider",
    "sym:navigator_auth/backends/azure.py#AzureAuth",
    "sym:navigator_auth/backends/adfs.py#ADFSAuth"
  ]
}
```

## Implementation Notes

TASK-227: exercise AzureAuth and ADFSAuth callbacks. TASK-229: submit the rendered device_consent.html form. TASK-230: consume device_verification decision nonces. TASK-231: assert _handle_device_code issuance policy.

Use §2 for state and expiry invariants, §4 for synthetic fixtures and §7 for compatibility. Keep credentials and pairing data out of diagnostics.

## Implementation Blueprint

### Steps (in order)

1. Extend the existing full-flow test and update fixtures that assumed implicit consent.
2. Register real routes with a cookie jar, fake clock and mocked upstream transports. Use custom ADFS callback with SAML relay enabled so dispatcher-only handling cannot pass.
3. Drive the §10 forms from issuance to review, login, callback, renewed review, explicit Allow and one successful token exchange. Compare the captured synthetic requests to the documented fields.
4. Repeat with Deny, expiry, an existing session, local MFA and ordinary upstream authorization. Check owner, scopes, assurance and revocation without live credentials.

### `tests/test_oauth2_introspection_device_integration.py` (MODIFY)

```python
# tests/test_oauth2_introspection_device_integration.py:254 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def test_full_device_flow():
# tests/test_oauth2_introspection_device_integration.py:513 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def test_device_then_revoke_grant_cascade():
# REPLACE the original full-flow setup, retaining its introspection assertions.
@pytest.mark.asyncio
@pytest.mark.parametrize("provider_name", ["azure", "adfs"], ids=["azure", "adfs"])
async def test_full_device_flow(provider_name):
    """Drive real Navigator routes with mocked provider transports."""
    # FILL IN: submit actual forms, follow cookie redirects and assert one exchange.

# UPDATE the revoke case to review first and consume the returned decision nonce.
# FILL IN: migrate other implicit approvals in this file and preserve cascade checks.
```

### FILL IN checklist

- [ ] Register real routes with a cookie jar, fake clock and mocked upstream transports. Use custom ADFS callback with SAML relay enabled so dispatcher-only handling cannot pass.
- [ ] Drive the §10 forms from issuance to review, login, callback, renewed review, explicit Allow and one successful token exchange. Compare the captured synthetic requests to the documented fields.
- [ ] Repeat with Deny, expiry, an existing session, local MFA and ordinary upstream authorization. Check owner, scopes, assurance and revocation without live credentials.

## Acceptance Criteria

- [ ] AC1–AC5. Both provider nodes pass through registered callbacks with no bearer in browser redirects. No token before consent or after denial, expiry or replay.
- [ ] AC7. Captured requests match §10. Existing session, local MFA, ordinary authorization and revocation remain covered.

## Validation Commands

- `pytest tests/test_oauth2_introspection_device_integration.py -q`

## Test Specification

Required deterministic scenario `federated-device-approval`. Frozen node IDs are `tests/test_oauth2_introspection_device_integration.py::test_full_device_flow[azure]` and `tests/test_oauth2_introspection_device_integration.py::test_full_device_flow[adfs]`. Run the full module including the cascade control. Record live-provider checks separately on staging.

## Agent Instructions

1. Use the per-spec feature worktree provisioned by `$sdd-start`. Check dependencies in `sdd/tasks/index/oauth2-federated-device-authorization.json` and record the start through SDD.
2. Read the spec and recheck all anchors and imports after predecessor changes. Resolve every FILL IN item and keep edits within the table.
3. Run the listed checks, record evidence in artifacts/logs/ and commit only declared targets. Use `parrot sdd task finalize` with TaskCompletionEvidence and the implementation HEAD.

## Completion Note


- Task: TASK-232
- Feature: oauth2-federated-device-authorization
- Implementation SHA: e77038a9fa2336d8e32ca80a67a6ca03baf1a3d9
- Closed at (UTC): 2026-12-16T21:24:06+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 414s · Tokens: n/a |
