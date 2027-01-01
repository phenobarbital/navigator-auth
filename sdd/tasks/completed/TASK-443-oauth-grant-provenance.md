# TASK-443: Version grant records and protect device targets

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

A v2 carrier cannot attest to review of a target. Preserve its exact reader contract while introducing explicit v3 provenance and immutable device state.

M2 · Consent and credential storage. Spec §§2–4 and AC1, AC3, AC9 govern this slice.

## Scope

**Ladder**: R7 · reuses `save_grant_token` — verified: `navigator_auth/backends/oauth2/code_backend.py:520`. Does NOT Exist `revoke_resource_tokens` (query: `rg 'revoke_resource_tokens' navigator_auth tests`) · est. ~310 LOC

The estimate covers the entire module. This task covers the following portion.

- Extend only stored carriers and token records.
- Decode by version and enforce both CAS paths.
- Separate legacy reader fixtures from writer assertions.

**NOT in scope** — Consent persistence, target indexes and token issuance.

**Scheduling** — The model and codec changes use isolated store doubles and have no registry dependency.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/models.py` | MODIFY | Extend only stored carriers and token records |
| `navigator_auth/backends/oauth2/code_backend.py` | MODIFY | Decode by version and enforce both CAS paths |
| `tests/test_oauth2_grant_serialization.py` | MODIFY | Separate legacy reader fixtures from writer assertions |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from pydantic import BaseModel, ConfigDict, Field, field_validator  # verified: navigator_auth/backends/oauth2/models.py:27
from typing import Any, Literal, Optional, Union  # verified: navigator_auth/backends/oauth2/models.py:22
import json  # verified: navigator_auth/backends/oauth2/code_backend.py:18
import pytest  # verified: tests/test_oauth2_grant_serialization.py:7
```

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/backends/oauth2/code_backend.py:58` | `_dump_grant` | `def _dump_grant(grant: Any) -> str:` |
| `navigator_auth/backends/oauth2/code_backend.py:65` | `_load_grant` | `def _load_grant(model: Any, raw: str, field: str, expected: str) -> Any:` |
| `navigator_auth/backends/oauth2/code_backend.py:204` | `AuthorizationCodeStorage.consume_with_receipt` | `async def consume_with_receipt(self, code: str, expected: Any, issuance_id: str) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:694` | `MemoryDeviceCodeStorage._valid_replacement` | `def _valid_replacement(expected, replacement) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:831` | `RedisDeviceCodeStorage.compare_and_set_device` | `async def compare_and_set_device(self, expected, replacement) -> bool:` |
| `navigator_auth/backends/oauth2/models.py:235` | `_GrantEnvelope` | `class _GrantEnvelope(BaseModel):` |
| `navigator_auth/backends/oauth2/models.py:250` | `OauthAuthorizationCode` | `class OauthAuthorizationCode(_GrantEnvelope):` |
| `navigator_auth/backends/oauth2/models.py:309` | `OauthRefreshToken` | `class OauthRefreshToken(_GrantEnvelope):` |
| `navigator_auth/backends/oauth2/models.py:358` | `OauthGrant` | `class OauthGrant(BaseModel):` |
| `navigator_auth/backends/oauth2/models.py:381` | `OauthAccessTokenRecord` | `class OauthAccessTokenRecord(BaseModel):` |
| `navigator_auth/backends/oauth2/models.py:441` | `OauthDeviceCode` | `class OauthDeviceCode(BaseModel):` |
| `navigator_auth/backends/oauth2/code_backend.py:787` | `RedisDeviceCodeStorage.save` | `async def save(self, dc) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:798` | `RedisDeviceCodeStorage.get_by_device_code` | `async def get_by_device_code(self, device_code: str):` |
| `tests/test_oauth2_grant_serialization.py:143` | `test_all_writers_store_envelope_v2` | `async def test_all_writers_store_envelope_v2():` |
| `tests/test_oauth2_grant_serialization.py:318` | `test_partial_refresh_record_cannot_inherit_defaults` | `async def test_partial_refresh_record_cannot_inherit_defaults(field):` |

### Does NOT Exist

- M2 — `revoke_resource_tokens` (grant codecs, CAS and indexes). Query `rg 'revoke_resource_tokens' navigator_auth tests`.
- The v2 reader has no version-specific required-field sets.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/models.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/code_backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_grant_serialization.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/code_backend.py#_dump_grant",
    "sym:navigator_auth/backends/oauth2/code_backend.py#_load_grant",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AuthorizationCodeStorage.consume_with_receipt",
    "sym:navigator_auth/backends/oauth2/code_backend.py#MemoryDeviceCodeStorage._valid_replacement",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RedisDeviceCodeStorage.compare_and_set_device",
    "sym:navigator_auth/backends/oauth2/models.py#_GrantEnvelope",
    "sym:navigator_auth/backends/oauth2/models.py#OauthAuthorizationCode",
    "sym:navigator_auth/backends/oauth2/models.py#OauthRefreshToken",
    "sym:navigator_auth/backends/oauth2/models.py#OauthGrant",
    "sym:navigator_auth/backends/oauth2/models.py#OauthAccessTokenRecord",
    "sym:navigator_auth/backends/oauth2/models.py#OauthDeviceCode",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RedisDeviceCodeStorage.save",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RedisDeviceCodeStorage.get_by_device_code",
    "sym:tests/test_oauth2_grant_serialization.py#test_all_writers_store_envelope_v2",
    "sym:tests/test_oauth2_grant_serialization.py#test_partial_refresh_record_cannot_inherit_defaults"
  ]
}
```

## Implementation Notes

Separate reader rollout from writer activation. Upgrade all readers first or drain approvals and issuance for a coordinated switch. Preserve complete v2 input and distinguish absent provenance from a consented target. Never downgrade a v3 record to v2. For in-flight v2 consumers keep the original version visible until the authorization decision. Never promote legacy targeted state during rotation or reuse.

## Implementation Blueprint

### Steps (in order)

1. Extend only stored carriers and token records. The UID-only client reference and absolute deadlines must survive rotation.
2. Decode by version and enforce both CAS paths. Constructor defaults can silently replace missing expiry, MFA, generation or lineage.
3. Separate legacy reader fixtures from writer assertions. The current test assumes every writer emits v2.

### `navigator_auth/backends/oauth2/models.py` (MODIFY)

```python
# MODIFY at `class _GrantEnvelope(BaseModel):` (verified: navigator_auth/backends/oauth2/models.py:235)
# occurrences: 1 (verified: grep -Fc -- 'class _GrantEnvelope(BaseModel):' navigator_auth/backends/oauth2/models.py)
# _GrantEnvelope, inherited by codes and refresh tokens
envelope_version: Literal[2, 3] = 3
tenant_id: int | None = None
resource_consent: bool = Field(default=False, strict=True)
device_origin: bool = Field(default=False, strict=True)

# OauthGrant, OauthDeviceCode and OauthAccessTokenRecord each gain
tenant_id: int | None = None
resource: str | None = None
# OauthAccessTokenRecord additionally gains
device_origin: bool = Field(default=False, strict=True)
# FILL IN: Keep public_device independent. Reject coerced tenant IDs. Preserve a v2 marker on reads and never
#   infer provenance from the audience. Keep OAuthClient unchanged. (AC1, AC3, AC9)
```

**Why** — The UID-only client reference and absolute deadlines must survive rotation.

### `navigator_auth/backends/oauth2/code_backend.py` (MODIFY)

```python
# MODIFY at `class GrantStorage:` (verified: navigator_auth/backends/oauth2/code_backend.py:421)
# occurrences: 1 (verified: grep -Fc -- 'class GrantStorage:' navigator_auth/backends/oauth2/code_backend.py)
# Within _load_grant after checking that data is a mapping
version = data.get("envelope_version")
required = set(model.model_fields) - {"client"}
if version == 2:
    required -= {"tenant_id", "resource_consent", "device_origin"}
# FILL IN: Require all original keys, client_id and no embedded client. Reject injected v3 provenance on v2.
#   Require every v3 key including nulls. Distinguish unsupported versions from retryable corruption.
#   Use identical decoding for receipt comparison. Keep legacy devices targetless and compare tenant
#   and target before either CAS. (AC1, AC3, AC9)
```

**Why** — Constructor defaults can silently replace missing expiry, MFA, generation or lineage.

### `tests/test_oauth2_grant_serialization.py` (MODIFY)

```python
# MODIFY at `async def test_all_writers_store_envelope_v2():` (verified: tests/test_oauth2_grant_serialization.py:143)
# occurrences: 1 (verified: grep -Fc -- 'async def test_all_writers_store_envelope_v2():' tests/test_oauth2_grant_serialization.py)
# Check each code, mark-used, refresh and revoke write.
assert data["envelope_version"] == 3
assert {"tenant_id", "resource_consent", "device_origin"} <= data.keys()
# FILL IN: Exercise complete hand-built v2, each missing key, invalid version, mismatched key, UID-only v3
#   round trips and no leaked secret. Require a reader-first or fully drained deployment for all new
#   formats. (AC1, AC3, AC9)
```

**Why** — The current test assumes every writer emits v2.

### FILL IN checklist

- [ ] `navigator_auth/backends/oauth2/models.py` — Extend only stored carriers and token records. Check AC1, AC3, AC9.
- [ ] `navigator_auth/backends/oauth2/code_backend.py` — Decode by version and enforce both CAS paths. Check AC1, AC3, AC9.
- [ ] `tests/test_oauth2_grant_serialization.py` — Separate legacy reader fixtures from writer assertions. Check AC1, AC3, AC9.

## Acceptance Criteria

- [ ] Unsupported versions yield no grant. Incomplete live records are retryable. Neither device store accepts changed tenant or resource.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_oauth2_grant_serialization.py -q`
- `pytest tests/test_device_code_storage.py -q`

## Test Specification

Round-trip browser, device and refresh payloads. Compare v2 and v3 through ordinary reads and watched consumption.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-443
- Feature: oauth2-client-resource-authorization
- Implementation SHA: 2cfe2a190293e573c8cd9b725890b5c1276d2dee
- Closed at (UTC): 2027-01-01T02:09:09+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_device_code_storage.py::test_device_snapshot_conflict[redis] :: command=pytest tests/test_device_code_storage.py -q :: prerequisite=live Redis server |
| reuse | R6, extended _dump_grant, _load_grant and _valid_replacement in place; no new helper or dependency |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 236s · Tokens: 146468 total |
