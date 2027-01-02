# TASK-453: Bind device review and consent to immutable targets

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-443, TASK-446, TASK-447, TASK-449, TASK-452
**Assigned-to**: unassigned

## Context

The owner arrives after device initiation. Only the winning decision may persist the reviewed target and carrier.

M5 · Browser and device consent. Spec §§2–4 and AC1, AC2, AC5, AC9 govern this slice.

## Scope

**Ladder**: R7 · reuses `device_verification` — verified: `navigator_auth/backends/oauth2/backend.py:4218`. Does NOT Exist `resource_consent` (query: `rg 'resource_consent' navigator_auth tests`) · est. ~190 LOC

The estimate covers the entire module. This task covers the following portion.

- Extend device request, review and winning approval.
- Render the device target safely.
- Bind the review helper to stored device state.
- Retain the full device and introspection flow.
- Exercise browser and device consent together.

**NOT in scope** — Polling consumption, minting and upstream login changes.

**Scheduling** — Race approvals in isolated sessions and device stores. Relies on device CAS and v3 carriers from TASK-443. Uses device policy in authorize_resource from TASK-446. Uses exact consent buckets from TASK-447. Uses safe gate and consent events wired by TASK-449. Shares backend.py and exercises browser approval from TASK-452.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Extend device request, review and winning approval |
| `navigator_auth/assets/templates/oauth/device_consent.html` | MODIFY | Render the device target safely |
| `tests/test_device_verification.py` | MODIFY | Bind the review helper to stored device state |
| `tests/test_oauth2_introspection_device_integration.py` | MODIFY | Retain the full device and introspection flow |
| `tests/test_oauth2_resource_consent.py` | CREATE | Exercise browser and device consent together |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from aiohttp import web  # verified: navigator_auth/backends/oauth2/backend.py:42
from ...identity.flow_store import IdentityFlowStore  # verified: navigator_auth/backends/oauth2/backend.py:179
from ...mfa.security import advisory_user_lock  # verified: navigator_auth/backends/oauth2/backend.py:139
import pytest  # verified: tests/test_oauth2_grant_serialization.py:7
```

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py:4098` | `Oauth2Provider.device_authorization` | `async def device_authorization(self, request: web.Request):` |
| `navigator_auth/backends/oauth2/backend.py:4218` | `Oauth2Provider.device_verification` | `async def device_verification(self, request: web.Request):` |
| `navigator_auth/backends/oauth2/backend.py:4480` | `Oauth2Provider._approve_device_code` | `async def _approve_device_code(self, dc, user_obj, scopes, client, request):` |
| `navigator_auth/backends/oauth2/code_backend.py:694` | `MemoryDeviceCodeStorage._valid_replacement` | `def _valid_replacement(expected, replacement) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:831` | `RedisDeviceCodeStorage.compare_and_set_device` | `async def compare_and_set_device(self, expected, replacement) -> bool:` |
| `navigator_auth/mfa/security.py:136` | `advisory_user_lock` | `async def advisory_user_lock(db_pool: Any, user_id: int, *, timeout: Optional[float] = None) -> AsyncIterator[Any]:` |
| `navigator_auth/identity/flow_store.py:24` | `IdentityFlowStore.set` | `async def set(self, key: str, payload: dict, ttl: int) -> None:` |
| `navigator_auth/identity/flow_store.py:33` | `IdentityFlowStore.getdel` | `async def getdel(self, key: str) -> Optional[dict]:` |
| `navigator_auth/events/dispatcher.py:120` | `publish` | `def publish(app: Any, event: AuthUserEvent) -> None:` |
| `tests/test_device_verification.py:75` | `_MemGrantStorage.get_grant` | `async def get_grant(self, user_id, client_id, *, resource=None):` |
| `tests/test_device_verification.py:70` | `_MemGrantStorage.save_grant` | `async def save_grant(self, grant) -> bool:` |
| `tests/test_device_verification.py:193` | `_review_then_decide` | `async def _review_then_decide(provider, user_code: str, action: str):` |
| `tests/test_oauth2_introspection_device_integration.py:102` | `_MemGrantStorage._key` | `def _key(self, user_id, client_id, resource=None):` |
| `tests/test_oauth2_introspection_device_integration.py:109` | `_MemGrantStorage.get_grant` | `async def get_grant(self, user_id, client_id, *, resource=None):` |
| `tests/test_oauth2_introspection_device_integration.py:105` | `_MemGrantStorage.save_grant` | `async def save_grant(self, grant) -> bool:` |
| `tests/test_oauth2_introspection_device_integration.py:301` | `test_full_device_flow` | `async def test_full_device_flow(provider_name, monkeypatch):` |
| `tests/test_oauth2_introspection_device_integration.py:112` | `_MemGrantStorage.revoke_grant` | `async def revoke_grant(self, user_id, client_id) -> bool:` |
| `tests/test_oauth2_introspection_device_integration.py:117` | `_MemGrantStorage.list_grants` | `async def list_grants(self, user_id) -> list:` |
| `tests/test_device_verification.py:78` | `_MemGrantStorage.revoke_grant` | `async def revoke_grant(self, user_id, client_id) -> bool:` |

### Does NOT Exist

- M5 — `resource_consent` (bound approval and carrier). Query `rg 'resource_consent' navigator_auth tests`.
- The old decision nonce omits tenant and target.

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
      "path": "navigator_auth/assets/templates/oauth/device_consent.html",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_device_verification.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_introspection_device_integration.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_resource_consent.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.device_authorization",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.device_verification",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._approve_device_code",
    "sym:navigator_auth/backends/oauth2/code_backend.py#MemoryDeviceCodeStorage._valid_replacement",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RedisDeviceCodeStorage.compare_and_set_device",
    "sym:navigator_auth/mfa/security.py#advisory_user_lock",
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore.set",
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore.getdel",
    "sym:navigator_auth/events/dispatcher.py#publish",
    "sym:tests/test_device_verification.py#_MemGrantStorage.get_grant",
    "sym:tests/test_device_verification.py#_MemGrantStorage.save_grant",
    "sym:tests/test_device_verification.py#_review_then_decide",
    "sym:tests/test_oauth2_introspection_device_integration.py#_MemGrantStorage._key",
    "sym:tests/test_oauth2_introspection_device_integration.py#_MemGrantStorage.get_grant",
    "sym:tests/test_oauth2_introspection_device_integration.py#_MemGrantStorage.save_grant",
    "sym:tests/test_oauth2_introspection_device_integration.py#test_full_device_flow",
    "sym:tests/test_oauth2_introspection_device_integration.py#_MemGrantStorage.revoke_grant",
    "sym:tests/test_oauth2_introspection_device_integration.py#_MemGrantStorage.list_grants",
    "sym:tests/test_device_verification.py#_MemGrantStorage.revoke_grant"
  ]
}
```

## Implementation Notes

Retain the decision nonce and user-code transport. Deny a changed tenant or resource even if independently authorized. Keep public-device restrictions distinct from origin. Never wait for the user while holding a transaction.

## Implementation Blueprint

### Steps (in order)

1. Extend device request, review and winning approval. A pending request has no authenticated owner until verification.
2. Render the device target safely. The code comparison and phishing warning remain necessary for informed approval.
3. Bind the review helper to stored device state. A replacement nonce or owner must fail before grant writes.
4. Retain the full device and introspection flow. A client-wide cascade must still invalidate all buckets.
5. Exercise browser and device consent together. The same owner can approve unrelated scopes in two ceremonies.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# MODIFY at `class Oauth2Provider(BaseAuthBackend):` (verified: navigator_auth/backends/oauth2/backend.py:390)
# occurrences: 1 (verified: grep -Fc -- 'class Oauth2Provider(BaseAuthBackend):' navigator_auth/backends/oauth2/backend.py)
async def device_authorization(self, request: web.Request):
    """Validate the device target, client, scopes and PKCE before storing the pending code."""

async def device_verification(self, request: web.Request):
    """Require the original owner, session, origin, nonce and immutable target before publishing a decision."""

async def _approve_device_code(self, dc, user_obj, scopes, client, request):
    """Publish only the winning approved carrier and bucket."""
    # Add to the existing code constructor alongside PKCE and generation.
    carrier_fields = {
        "tenant_id": dc.tenant_id,
        "resource": dc.resource,
        "resource_consent": dc.resource is not None,
        "device_origin": True,
    }
# FILL IN: Check exact target and device permission before storing pending state. Defer only the owner gate.
#   Bind tenant and target into both sides of the session nonce. Keep origin, code, expiry, PKCE and
#   backoff. Within a single user transaction recheck policy, stage the carrier with device_origin and
#   consent, CAS once, discard losers and save only winning consent. On mandatory failure leave no
#   usable partial grant. Audit after the lock. (AC1, AC2, AC5, AC9)
```

**Why** — A pending request has no authenticated owner until verification.

### `navigator_auth/assets/templates/oauth/device_consent.html` (MODIFY)

```html
<!-- MODIFY at `<h2>Requested access</h2>` (verified: navigator_auth/assets/templates/oauth/device_consent.html:9) -->
<!-- occurrences: 1 (verified: grep -Fc -- '<h2>Requested access</h2>' navigator_auth/assets/templates/oauth/device_consent.html) -->
{% if resource is not none %}
<p>{{ resource_name|e }} <code>{{ resource|e }}</code></p>
{% endif %}
<!-- FILL IN: Set context from stored device state. Label unknown resources in compatibility modes. Retain code, -->
<!--   account, warning, nonce and accessible buttons. (AC1, AC2, AC5, AC9) -->
```

**Why** — The code comparison and phishing warning remain necessary for informed approval.

### `tests/test_device_verification.py` (MODIFY)

```python
# MODIFY at `class _MemGrantStorage:` (verified: tests/test_device_verification.py:66)
# occurrences: 1 (verified: grep -Fc -- 'class _MemGrantStorage:' tests/test_device_verification.py)
# _MemGrantStorage.get_grant at line 75
async def get_grant(self, user_id, client_id, *, resource=None):
    """Bind the review helper to stored device state."""

# _MemGrantStorage.save_grant at line 70
async def save_grant(self, grant) -> bool:
    """Bind the review helper to stored device state."""

# _review_then_decide at line 193
async def _review_then_decide(provider, user_code: str, action: str):
    """Bind the review helper to stored device state."""

# _MemGrantStorage.revoke_grant at line 78
async def revoke_grant(self, user_id, client_id) -> bool:
    """Bind the review helper to stored device state."""
# FILL IN: Adapt _review_then_decide and the memory grant methods to target buckets. Check exact display,
#   origin, nonce and owner rejection. Revoke all of the matching client's buckets. (AC1, AC2, AC5, AC9)
```

**Why** — A replacement nonce or owner must fail before grant writes.

### `tests/test_oauth2_introspection_device_integration.py` (MODIFY)

```python
# MODIFY at `class _MemGrantStorage:` (verified: tests/test_oauth2_introspection_device_integration.py:98)
# occurrences: 1 (verified: grep -Fc -- 'class _MemGrantStorage:' tests/test_oauth2_introspection_device_integration.py)
# _MemGrantStorage._key at line 102
def _key(self, user_id, client_id, resource=None):
    """Retain the full device and introspection flow."""

# _MemGrantStorage.get_grant at line 109
async def get_grant(self, user_id, client_id, *, resource=None):
    """Retain the full device and introspection flow."""

# _MemGrantStorage.save_grant at line 105
async def save_grant(self, grant) -> bool:
    """Retain the full device and introspection flow."""

# test_full_device_flow at line 301
async def test_full_device_flow(provider_name, monkeypatch):
    """Retain the full device and introspection flow."""

# _MemGrantStorage.revoke_grant at line 112
async def revoke_grant(self, user_id, client_id) -> bool:
    """Retain the full device and introspection flow."""

# _MemGrantStorage.list_grants at line 117
async def list_grants(self, user_id) -> list:
    """Retain the full device and introspection flow."""
# FILL IN: Give the local double exact target keys, active listing and whole-client revoke. Keep
#   test_full_device_flow and foreign projection assertions intact. (AC1, AC2, AC5, AC9)
```

**Why** — A client-wide cascade must still invalidate all buckets.

### `tests/test_oauth2_resource_consent.py` (CREATE)

```python
"""FEAT-152 review regressions."""
import pytest

@pytest.mark.asyncio
async def test_browser_session_and_replay() -> None:
    """Verify browser session and replay."""
    # FILL IN: Arrange isolated review inputs and assert browser session and replay under AC1, AC2, AC5, AC9.

@pytest.mark.asyncio
async def test_device_nonce_race() -> None:
    """Verify device nonce race."""
    # FILL IN: Arrange isolated review inputs and assert device nonce race under AC1, AC2, AC5, AC9.

@pytest.mark.asyncio
async def test_cross_target_consent() -> None:
    """Verify cross target consent."""
    # FILL IN: Arrange isolated review inputs and assert cross target consent under AC1, AC2, AC5, AC9.
# FILL IN: Drive A/read then B/write. Assert A/read skips, A/write prompts, forced review, legacy no-target,
#   parallel tabs, expired and replayed handles, altered PKCE, cross-session rejection, unknown and
#   escaped targets, competing approval and denial, and whole-client withdrawal. (AC1, AC2, AC5, AC9)
```

**Why** — The same owner can approve unrelated scopes in two ceremonies.

### FILL IN checklist

- [ ] `navigator_auth/backends/oauth2/backend.py` — Extend device request, review and winning approval. Check AC1, AC2, AC5, AC9.
- [ ] `navigator_auth/assets/templates/oauth/device_consent.html` — Render the device target safely. Check AC1, AC2, AC5, AC9.
- [ ] `tests/test_device_verification.py` — Bind the review helper to stored device state. Check AC1, AC2, AC5, AC9.
- [ ] `tests/test_oauth2_introspection_device_integration.py` — Retain the full device and introspection flow. Check AC1, AC2, AC5, AC9.
- [ ] `tests/test_oauth2_resource_consent.py` — Exercise browser and device consent together. Check AC1, AC2, AC5, AC9.

## Acceptance Criteria

- [ ] Only the CAS winner can publish. Approval records exact displayed scope, tenant, origin and target. Device warnings, throttling and denial behavior remain intact.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_oauth2_resource_consent.py -q`
- `pytest tests/test_device_authorization.py -q`
- `pytest tests/test_device_verification.py -q`
- `pytest tests/test_oauth2_introspection_device_integration.py -q`

## Test Specification

Race approve and deny and repeat on mismatched session, owner, origin, nonce and target. Compare browser A/read with device B/write.

Verify per-target scope subsets and prompt, concurrent tabs, missing or tampered approval, escaped display, unknown targets, device owner/nonce, concurrent approval and denial.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-453
- Feature: oauth2-client-resource-authorization
- Implementation SHA: 1b3635d7a1cac5b03792d22b3c7bdd888349c797
- Closed at (UTC): 2027-01-02T01:14:00+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet (gpt-6.2-sol made an empty attempt 1) · Attempts: 2 · Duration: 504s · Tokens: 187287 |
