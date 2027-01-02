# TASK-447: Persist and revoke independent consent buckets

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-443
**Assigned-to**: unassigned

## Context

A single grant per registration mixes permissions. Migrate the old value once and preserve client-wide withdrawal.

M2 · Consent and credential storage. Spec §§2–4 and AC2, AC7 govern this slice.

## Scope

**Ladder**: R7 · reuses `save_grant_token` — verified: `navigator_auth/backends/oauth2/code_backend.py:520`. Does NOT Exist `revoke_resource_tokens` (query: `rg 'revoke_resource_tokens' navigator_auth tests`) · est. ~310 LOC

The estimate covers the entire module. This task covers the following portion.

- Migrate and update consent by exact target.
- Mirror bucket semantics in shared doubles.

**NOT in scope** — Authorization handlers, token cleanup and tests outside shared doubles.

**Scheduling** — Exclusive because tests/conftest.py supplies grant doubles loaded by other suites. Extends the OauthGrant fields and code_backend.py from TASK-443.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/code_backend.py` | MODIFY | Migrate and update consent by exact target |
| `tests/conftest.py` | MODIFY | Mirror bucket semantics in shared doubles |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
import json  # verified: navigator_auth/backends/oauth2/code_backend.py:18
from typing import Any  # verified: navigator_auth/migrations/cli.py:11
```

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/backends/oauth2/code_backend.py:432` | `GrantStorage.save_grant` | `async def save_grant(self, grant) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:443` | `GrantStorage.get_grant` | `async def get_grant(self, user_id: int, client_id: str):` |
| `navigator_auth/backends/oauth2/code_backend.py:456` | `GrantStorage.revoke_grant` | `async def revoke_grant(self, user_id: int, client_id: str) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:470` | `GrantStorage.list_grants` | `async def list_grants(self, user_id: int) -> list:` |
| `navigator_auth/backends/oauth2/models.py:358` | `OauthGrant` | `class OauthGrant(BaseModel):` |
| `tests/conftest.py:218` | `MemoryGrantStorage._key` | `def _key(self, user_id, client_id):` |
| `tests/conftest.py:221` | `MemoryGrantStorage.save_grant` | `async def save_grant(self, grant) -> bool:` |
| `tests/conftest.py:226` | `MemoryGrantStorage.get_grant` | `async def get_grant(self, user_id, client_id):` |
| `tests/conftest.py:229` | `MemoryGrantStorage.revoke_grant` | `async def revoke_grant(self, user_id, client_id) -> bool:` |
| `tests/conftest.py:234` | `MemoryGrantStorage.list_grants` | `async def list_grants(self, user_id) -> list:` |

### Does NOT Exist

- M2 — `revoke_resource_tokens` (grant codecs, CAS and indexes). Query `rg 'revoke_resource_tokens' navigator_auth tests`.
- The two-argument grant lookup has no target selector on base.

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
      "path": "tests/conftest.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/code_backend.py#GrantStorage.save_grant",
    "sym:navigator_auth/backends/oauth2/code_backend.py#GrantStorage.get_grant",
    "sym:navigator_auth/backends/oauth2/code_backend.py#GrantStorage.revoke_grant",
    "sym:navigator_auth/backends/oauth2/code_backend.py#GrantStorage.list_grants",
    "sym:navigator_auth/backends/oauth2/models.py#OauthGrant",
    "sym:tests/conftest.py#MemoryGrantStorage._key",
    "sym:tests/conftest.py#MemoryGrantStorage.save_grant",
    "sym:tests/conftest.py#MemoryGrantStorage.get_grant",
    "sym:tests/conftest.py#MemoryGrantStorage.revoke_grant",
    "sym:tests/conftest.py#MemoryGrantStorage.list_grants"
  ]
}
```

## Implementation Notes

Preserve the user-to-client index. Serialize approval and revocation under the caller’s existing user lock. Distinguish the Redis string and hash formats before reading. An unreadable value cannot authorize a skip.

## Implementation Blueprint

### Steps (in order)

1. Migrate and update consent by exact target. A plain SET overwrites grants held by other tabs and clients.
2. Mirror bucket semantics in shared doubles. The existing two-part key masks sibling grant loss.

### `navigator_auth/backends/oauth2/code_backend.py` (MODIFY)

```python
# MODIFY at `class GrantStorage:` (verified: navigator_auth/backends/oauth2/code_backend.py:421)
# occurrences: 1 (verified: grep -Fc -- 'class GrantStorage:' navigator_auth/backends/oauth2/code_backend.py)
async def save_grant(self, grant) -> bool:
    """Atomically update one validated bucket and its user index without losing sibling grants."""

async def get_grant(self, user_id: int, client_id: str, *, resource: str | None = None):
    """Return only the exact bucket. Missing, revoked or unreadable consent never permits a skip."""

async def revoke_grant(self, user_id: int, client_id: str) -> bool:
    """Withdraw every bucket including legacy state and report persistence errors."""

async def list_grants(self, user_id: int) -> list:
    """Expand the authenticated user's active grants by resource."""
# FILL IN: Watch the legacy value and hash, migrate once into a disjoint no-target field, delete old data and
#   maintain the user index atomically. Retry conflicts within a bound. Validate owner, UID, target
#   and active state. List active fields only, revoke all fields and legacy state together. Report
#   persistence failures safely. (AC2, AC7)
```

**Why** — A plain SET overwrites grants held by other tabs and clients.

### `tests/conftest.py` (MODIFY)

```python
# MODIFY at `class MemoryGrantStorage:` (verified: tests/conftest.py:212)
# occurrences: 1 (verified: grep -Fc -- 'class MemoryGrantStorage:' tests/conftest.py)
# MemoryGrantStorage
def _key(self, user_id, client_id, resource=None):
    """Distinguish a missing target from every supplied URI."""
    return (user_id, client_id, resource)

async def get_grant(self, user_id, client_id, *, resource=None):
    """Look up one exact scope bucket."""
    return self._grants.get(self._key(user_id, client_id, resource))
# FILL IN: Save using grant.resource, filter active grants by tuple owner and remove all matching
#   owner/client tuples on revoke. Exercise two-argument lookups as no-target only. (AC2, AC7)
```

**Why** — The existing two-part key masks sibling grant loss.

### FILL IN checklist

- [ ] `navigator_auth/backends/oauth2/code_backend.py` — Migrate and update consent by exact target. Check AC2, AC7.
- [ ] `tests/conftest.py` — Mirror bucket semantics in shared doubles. Check AC2, AC7.

## Acceptance Criteria

- [ ] Neither bucket overwrites the other. Two arguments resolve no-target only. Client-wide revoke clears all fields and prevents a legacy read from restoring them.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_oauth2_grants_revoke.py -q`
- `pytest tests/test_oauth2_mcp_conformance.py -q`

## Test Specification

Save A/read and B/write under one UID. Read each, omit the target and revoke the registration. Repeat with a legacy record.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-447
- Feature: oauth2-client-resource-authorization
- Implementation SHA: 2c9a06a38d92adc3fa05bbb18438dda2a91b3976
- Closed at (UTC): 2027-01-01T02:19:41+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | GrantStorage bucket and revocation scenario against real Redis (no automated test yet) :: command=pytest tests/test_oauth2_resource_storage.py -q (created by TASK-448) :: prerequisite=live Redis server |
| open_item | User-lock serialization of consent writes and client-wide revoke belongs to the handler tasks, not to GrantStorage |
| seat_summary | Seat: gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol · Attempts: 2 (first gpt-6.1-terra, empty delivery) · Duration: 449s · Tokens: n/a |
