# TASK-448: Index targeted credentials and drain withdrawals safely

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-443, TASK-447
**Assigned-to**: unassigned

## Context

Withdrawal must cover rotated descendants, implicit DCR access and machine tokens. Maintain bounded indexes without disturbing code replay evidence.

M2 · Consent and credential storage. Spec §§2–4 and AC2, AC3, AC7 govern this slice.

## Scope

**Ladder**: R7 · reuses `save_grant_token` — verified: `navigator_auth/backends/oauth2/code_backend.py:520`. Does NOT Exist `revoke_resource_tokens` (query: `rg 'revoke_resource_tokens' navigator_auth tests`) · est. ~310 LOC

The estimate covers the entire module. This task covers the following portion.

- Publish indexes with records and drain by verified owner.
- Test Redis recovery and sibling isolation.

**NOT in scope** — Admin transactions, new consent routes or changes to the code-reuse protocol.

**Scheduling** — Exercise Redis transactions in a unique namespace with deterministic expiry. Indexes the tenant and origin fields on refresh and JTI records from TASK-443. Shares code_backend.py and tests the bucket operations from TASK-447.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/code_backend.py` | MODIFY | Publish indexes with records and drain by verified owner |
| `tests/test_oauth2_resource_storage.py` | CREATE | Test Redis recovery and sibling isolation |
| `tests/test_oauth2_grant_serialization.py` | MODIFY | Add the sorted-set operations the indexes need to the Redis double |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
import hashlib  # verified: navigator_auth/backends/oauth2/code_backend.py:17
import json  # verified: navigator_auth/backends/oauth2/code_backend.py:18
import pytest  # verified: tests/test_oauth2_grant_serialization.py:7
```

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/backends/oauth2/code_backend.py:300` | `RefreshTokenStorage.save_token` | `async def save_token(self, token):` |
| `navigator_auth/backends/oauth2/code_backend.py:365` | `RefreshTokenStorage.revoke_chain` | `async def revoke_chain(self, refresh_token: str) -> None:` |
| `navigator_auth/backends/oauth2/code_backend.py:512` | `AccessTokenStorage.save` | `async def save(self, record) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:520` | `AccessTokenStorage.save_grant_token` | `async def save_grant_token(self, record) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:550` | `AccessTokenStorage.revoke_code_family` | `async def revoke_code_family(self, user_id: int, client_id: str, issuance_id: str) -> None:` |
| `navigator_auth/backends/oauth2/code_backend.py:631` | `AccessTokenStorage.revoke` | `async def revoke(self, jti: str, ttl: Optional[int] = None) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:657` | `AccessTokenStorage.is_revoked` | `async def is_revoked(self, jti: str) -> bool:` |
| `navigator_auth/backends/oauth2/models.py:309` | `OauthRefreshToken` | `class OauthRefreshToken(_GrantEnvelope):` |
| `navigator_auth/backends/oauth2/models.py:381` | `OauthAccessTokenRecord` | `class OauthAccessTokenRecord(BaseModel):` |
| `navigator_auth/backends/oauth2/code_backend.py:343` | `RefreshTokenStorage.revoke_token` | `async def revoke_token(self, refresh_token: str, reason: str = "revoked") -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:618` | `AccessTokenStorage.get` | `async def get(self, jti: str):` |

### Does NOT Exist

- M2 — `revoke_resource_tokens` (grant codecs, CAS and indexes). Query `rg 'revoke_resource_tokens' navigator_auth tests`.
- Existing replay indexes cannot enumerate all machine and implicit DCR tokens by target.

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
      "path": "tests/test_oauth2_resource_storage.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_oauth2_grant_serialization.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/code_backend.py#RefreshTokenStorage.save_token",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RefreshTokenStorage.revoke_chain",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.save",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.save_grant_token",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.revoke_code_family",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.revoke",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.is_revoked",
    "sym:navigator_auth/backends/oauth2/models.py#OauthRefreshToken",
    "sym:navigator_auth/backends/oauth2/models.py#OauthAccessTokenRecord",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RefreshTokenStorage.revoke_token",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.get"
  ]
}
```

## Implementation Notes

Maintain separate sorted sets for JTIs and refresh handles plus resource-to-pair membership. Never put raw URIs in key names. A missing, corrupt or short-lived mandatory record requires a safe failure. Keep handles inside the protected store. Use bounded WATCH retries on each batch. Advance the cursor only after confirmed writes and drop completed pairs only when both index families are empty.

## Implementation Blueprint

### Steps (in order)

1. Publish indexes with records and drain by verified owner. Separate access, refresh and resource-to-pair indexes include implicit DCR clients and null-user machine tokens.
2. Test Redis recovery and sibling isolation. A cleanup count can hide lost entries or revoked neighbors.

### `navigator_auth/backends/oauth2/code_backend.py` (MODIFY)

```python
# MODIFY at `class AccessTokenStorage:` (verified: navigator_auth/backends/oauth2/code_backend.py:611)
# occurrences: 1 (verified: grep -Fc -- 'class AccessTokenStorage:' navigator_auth/backends/oauth2/code_backend.py)
async def revoke_resource_tokens(self, tenant_id: int, resource: str,
                                 *, client_uid: str | None) -> tuple[int, int]:
    """AccessTokenStorage. Verify ownership and return confirmed JTI and refresh counts.
    None selects resource deactivation. Raise RuntimeError on incomplete cleanup for safe retry.
    """

# Keep the existing publication entry points and add indexing inside them.
# RefreshTokenStorage
async def save_token(self, token):
    """Write refresh state and its exact-target index atomically."""

# AccessTokenStorage
async def save(self, record) -> bool:
    """Publish the signed JTI and pair membership together."""

async def save_grant_token(self, record) -> bool:
    """Preserve issuance lineage alongside resource indexes."""
# FILL IN: On save, save_grant_token and save_token, atomically index collision-safe tenant/UID/URI tuples
#   with absolute expiry scores. Keep the longest TTL and independent replay indexes. Drain bounded
#   batches without SCAN, validate record ownership and TTL, mark signed JTIs through expiry and
#   invalidate every matching descendant. On corruption or partial failure preserve retry state and
#   raise RuntimeError. (AC2, AC3, AC7)
```

**Why** — Separate access, refresh and resource-to-pair indexes include implicit DCR clients and null-user machine tokens.

### `tests/test_oauth2_resource_storage.py` (CREATE)

```python
"""FEAT-152 credential storage regressions."""
import pytest

@pytest.mark.asyncio
async def test_legacy_reader_and_device_cas() -> None:
    """Verify legacy reader and device cas."""
    # FILL IN: Arrange isolated credential storage inputs and assert legacy reader and device cas under AC2, AC3, AC7.

@pytest.mark.asyncio
async def test_concurrent_buckets_and_rotation() -> None:
    """Verify concurrent buckets and rotation."""
    # FILL IN: Arrange isolated credential storage inputs and assert concurrent buckets and rotation under AC2, AC3, AC7.

@pytest.mark.asyncio
async def test_selective_cleanup_retry() -> None:
    """Verify selective cleanup retry."""
    # FILL IN: Arrange isolated credential storage inputs and assert selective cleanup retry under AC2, AC3, AC7.
# FILL IN: Test v2/v3 and device replacement in both stores, parallel hash migration, no resurrection,
#   sibling TTLs, rotation, two tenants, two targets, two owners, null user, missing pair rows,
#   interrupted drain, corrupt record, mandatory write failure and safe retry. (AC2, AC3, AC7)
```

**Why** — A cleanup count can hide lost entries or revoked neighbors.

### FILL IN checklist

- [ ] `navigator_auth/backends/oauth2/code_backend.py` — Publish indexes with records and drain by verified owner. Check AC2, AC3, AC7.
- [ ] `tests/test_oauth2_resource_storage.py` — Test Redis recovery and sibling isolation. Check AC2, AC3, AC7.

## Acceptance Criteria

- [ ] All matching JTIs and refresh descendants become invalid through expiry. No sibling is shortened or revoked, no global scan runs and incomplete cleanup cannot report success.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_oauth2_resource_storage.py -q`
- `pytest tests/test_oauth2_code_reuse.py -q`
- `pytest tests/test_oauth2_code_redemption.py -q`
- `pytest tests/test_oauth2_refresh.py -q`
- `pytest tests/test_oauth2_grant_serialization.py -q`

## Test Specification

Use a clock and isolated Redis namespace. Interrupt cleanup between batches and retry with another tenant and a sibling target present.

Exercise v2 completeness, v3 round trips, concurrent bucket updates, old consent, device CAS in both stores, index expiry, rotation and interrupted selective cleanup.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-448
- Feature: oauth2-client-resource-authorization
- Implementation SHA: 75d4335d67d810fa1663353eb8698b977e635f84
- Closed at (UTC): 2027-01-01T22:41:00+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_oauth2_resource_storage.py (live Redis tests skipped) :: command=pytest tests/test_oauth2_resource_storage.py -q :: prerequisite=OAUTH_TEST_REDIS_URL (isolated test Redis) |
| seat_summary | Seat: gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol · Attempts: 2 · Duration: 643s · Tokens: n/a |
