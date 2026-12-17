# TASK-228: Compare and replace live device snapshots atomically

**Feature**: FEAT-117 — OAuth2 Federated Device Authorization
**Spec**: `sdd/specs/oauth2-federated-device-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

§3 M2. Blind writes can overwrite a denial or extend a deadline.

## Scope

**Ladder**: R7 · reuses Device verification verified: navigator_auth/backends/oauth2/backend.py:3228. Does NOT Exist D2, query `rg 'def compare_and_set_device' navigator_auth` · est. 155 LOC

Add the same conditional write contract to memory and Redis. The estimate above covers the whole module.

**NOT in scope**: Core deployment, global CORS changes, Svelte source or a popup relay.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/code_backend.py` | MODIFY | Atomic device snapshots |
| `tests/test_device_code_storage.py` | MODIFY | Storage race tests |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

`import redis.asyncio as redis` (code_backend.py:26), local `from .models import OauthDeviceCode` (:490). tests/test_device_code_storage.py:29–30 imports DeviceCodeStatus, OauthDeviceCode and MemoryDeviceCodeStorage. RedisDeviceCodeStorage is defined at :462. Reuse `import pytest` in each listed test module.

### Existing Signatures to Use

- `navigator_auth/backends/oauth2/code_backend.py` — `class MemoryDeviceCodeStorage:`
- `navigator_auth/backends/oauth2/code_backend.py` — `class RedisDeviceCodeStorage:`
- `navigator_auth/backends/oauth2/models.py` — `class OauthDeviceCode(BaseModel):`
- `navigator_auth/backends/oauth2/models.py` — `class DeviceCodeStatus(str, Enum):`
- `tests/test_device_code_storage.py` — `def _make_dc(**kwargs) -> OauthDeviceCode:`

### Does NOT Exist

D2. Neither storage class has compare_and_set_device. update is unconditional.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/code_backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_device_code_storage.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/code_backend.py#MemoryDeviceCodeStorage",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RedisDeviceCodeStorage",
    "sym:navigator_auth/backends/oauth2/models.py#OauthDeviceCode",
    "sym:navigator_auth/backends/oauth2/models.py#DeviceCodeStatus",
    "sym:tests/test_device_code_storage.py#_make_dc"
  ]
}
```

## Implementation Notes

Independent. Owns navigator_auth/backends/oauth2/code_backend.py, tests/test_device_code_storage.py against the approved §3 contract.

Use §2 for state and expiry invariants, §4 for synthetic fixtures and §7 for compatibility. Keep credentials and pairing data out of diagnostics.

## Implementation Blueprint

### Steps (in order)

1. Add the same conditional write contract to memory and Redis.
2. Detach mutable records on memory reads and writes. Compare the entire expected snapshot under the lock to prevent aliasing.
3. Watch the Redis primary record, validate expiry, then MULTI/EXEC with remaining TTL and no index rewrite. Reject disappearance, conflict and stale snapshots without recreating keys.
4. Permit pending cadence changes, pending to approved or denied, and approved to consumed only. Freeze identity, client, scopes, PKCE and deadline so racing writes cannot change authorization.

### `navigator_auth/backends/oauth2/code_backend.py` (MODIFY)

```python
# navigator_auth/backends/oauth2/code_backend.py:408 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: class MemoryDeviceCodeStorage:
# navigator_auth/backends/oauth2/code_backend.py:462 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: class RedisDeviceCodeStorage:
# INSERT inside MemoryDeviceCodeStorage
async def compare_and_set_device(self, expected, replacement) -> bool:
    """Atomically replace a matching unexpired snapshot. Reject stale or illegal writes."""
    # FILL IN: compare under self._lock and publish a detached replacement.

# INSERT inside RedisDeviceCodeStorage
async def compare_and_set_device(self, expected, replacement) -> bool:
    """Atomically replace a matching unexpired snapshot. Reject stale or illegal writes."""
    # FILL IN: WATCH the key and preserve the original expiry through EXEC.
```

### `tests/test_device_code_storage.py` (MODIFY)

```python
# tests/test_device_code_storage.py:199 · occurrences: 1 (grep -Fc)
# REPLACE or extend at: async def test_device_storage_roundtrip():
# INSERT beside roundtrip. Preserve the existing roundtrip case.
@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["memory", "redis"])
async def test_device_snapshot_conflict(kind):
    """Two updates from one snapshot have at most one winner."""
    # FILL IN: race detached _make_dc records with isolated Redis keys.
```

### FILL IN checklist

- [ ] Detach mutable records on memory reads and writes. Compare the entire expected snapshot under the lock to prevent aliasing.
- [ ] Watch the Redis primary record, validate expiry, then MULTI/EXEC with remaining TTL and no index rewrite. Reject disappearance, conflict and stale snapshots without recreating keys.
- [ ] Permit pending cadence changes, pending to approved or denied, and approved to consumed only. Freeze identity, client, scopes, PKCE and deadline so racing writes cannot change authorization.

## Acceptance Criteria

- [ ] AC4. Committed state survives stale updates and read-side mutation on both stores.
- [ ] AC4. Expired and deleted records stay absent. Neither successful writes nor conflicts extend index or record TTL.

## Validation Commands

- `pytest tests/test_device_code_storage.py -q`

## Test Specification

Use barriers for approve versus deny, two approvals, cadence versus denial and two consumers. Advance a fake clock through expiry, verify normalized lookup, compare stored nested lists and clean only isolated test keys.

## Agent Instructions

1. Use the per-spec feature worktree provisioned by `$sdd-start`. Check dependencies in `sdd/tasks/index/oauth2-federated-device-authorization.json` and record the start through SDD.
2. Read the spec and recheck all anchors and imports after predecessor changes. Resolve every FILL IN item and keep edits within the table.
3. Run the listed checks, record evidence in artifacts/logs/ and commit only declared targets. Use `parrot sdd task finalize` with TaskCompletionEvidence and the implementation HEAD.

## Completion Note


- Task: TASK-228
- Feature: oauth2-federated-device-authorization
- Implementation SHA: 1076d520adb70e9e79be414070870dc75c5a2319
- Closed at (UTC): 2026-12-16T20:19:51+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 273s · Tokens: n/a |
