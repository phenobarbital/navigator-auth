# TASK-446: Resolve exact tenant targets and enforce DCR ceilings

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-442
**Assigned-to**: unassigned

## Context

Only a trusted registration can select a tenant. Centralize exact URI checks and enforce the current ceiling even for previously registered clients.

M1 · Tenant registry and policy. Spec §§2–4 and AC1, AC4, AC8 govern this slice.

## Scope

**Ladder**: R7 · reuses `_introspection_registry` — verified: `navigator_auth/backends/oauth2/backend.py:217`. Does NOT Exist `oauth_client_resources` (query: `rg 'oauth_client_resources' navigator_auth tests`) · est. ~240 LOC

The estimate covers the entire module. This task covers the following portion.

- Read the mode and exact DCR ceiling.
- Decide policy on the caller connection.
- Test strict targets and policy outcomes.

**NOT in scope** — Grant consumption, user consent and changes to foreign introspection.

**Scheduling** — Use read-only decisions and isolated fixtures. This task owns the first conf.py update. Queries the oauth_resources and oauth_client_resources keys from TASK-442.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/conf.py` | MODIFY | Read the mode and exact DCR ceiling |
| `navigator_auth/backends/oauth2/resources.py` | CREATE | Decide policy on the caller connection |
| `tests/test_oauth2_resource_policy.py` | CREATE | Test strict targets and policy outcomes |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from typing import Any  # verified: navigator_auth/migrations/cli.py:11
from pydantic import BaseModel, ConfigDict  # verified: navigator_auth/backends/oauth2/models.py:27 (subset)
from navigator_auth.migrations.checks import qualified  # verified: navigator_auth/backends/oauth2/provisioning.py:11
from .models import OAuthClient  # verified: navigator_auth/backends/oauth2/client_backend.py:25
from navigator_auth.conf import AUTH_DB_SCHEMA  # verified: navigator_auth/backends/oauth2/provisioning.py:10
import orjson  # verified: navigator_auth/conf.py:10
import pytest  # verified: tests/test_oauth2_grant_serialization.py:7
```

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py:217` | `_introspection_registry` | `def _introspection_registry(raw: Any) -> dict[str, tuple[int, str]]:` |
| `navigator_auth/backends/oauth2/backend.py:287` | `validate_resource_uri` | `def validate_resource_uri(resource: str) -> bool:` |
| `navigator_auth/backends/oauth2/backend.py:1436` | `Oauth2Provider._gate_applies` | `def _gate_applies(self, client) -> bool:` |
| `navigator_auth/backends/oauth2/backend.py:1447` | `Oauth2Provider._gate_permits` | `async def _gate_permits(self, request: web.Request, client, user_id) -> bool:` |
| `navigator_auth/backends/oauth2/models.py:72` | `OAuthClient` | `class OAuthClient(BaseModel):` |
| `navigator_auth/backends/oauth2/client_access.py:382` | `PostgresClientAccessStorage.check` | `async def check(self, user_id, client_uid, request=None):` |
| `navigator_auth/conf.py:1160` | `OAUTH_DCR_ALLOWED_SCOPES` | `OAUTH_DCR_ALLOWED_SCOPES: list[str] = [s.strip() for s in _oauth_dcr_allowed_raw.split(",") if s.strip()]` |

### Does NOT Exist

- M1 — `oauth_client_resources` (migration, checks and decision). Query `rg 'oauth_client_resources' navigator_auth tests`.
- The existing introspection registry does not grant issuance rights.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/resources.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_oauth2_resource_policy.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#_introspection_registry",
    "sym:navigator_auth/backends/oauth2/backend.py#validate_resource_uri",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._gate_applies",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._gate_permits",
    "sym:navigator_auth/backends/oauth2/models.py#OAuthClient",
    "sym:navigator_auth/backends/oauth2/client_access.py#PostgresClientAccessStorage.check",
    "sym:navigator_auth/conf.py#OAUTH_DCR_ALLOWED_SCOPES"
  ]
}
```

## Implementation Notes

Use HTTPS with strict host and port parsing. Reject wildcard, userinfo, whitespace, controls, query, fragment and trailing slash. Compare path and escaping exactly. Accept internal stages only. Require an active tenant registration and an enabled, functioning positive user gate for targeted DCR with an owner. A granted row cannot widen a ceiling. Never check out a second connection under a user lock. Use authorize, consent, device request, approval, exchange, refresh, machine and live as a closed internal stage set. Evaluate the user check when the owner becomes known. Do not copy the deployment ceiling onto the registration.

## Implementation Blueprint

### Steps (in order)

1. Read the mode and exact DCR ceiling. A permissive fallback would silently widen policy.
2. Decide policy on the caller connection. The same decision must apply before and during the final issuance transaction.
3. Test strict targets and policy outcomes. Similar spellings and shared URIs stress different boundaries.

### `navigator_auth/conf.py` (MODIFY)

```python
# MODIFY at `OAUTH_DCR_ALLOWED_SCOPES: list[str] = [s.strip() for s in _oauth_dcr_allowed_raw.split(",") if s.strip()]` (verified: navigator_auth/conf.py:1160)
# occurrences: 1 (verified: grep -Fc -- 'OAUTH_DCR_ALLOWED_SCOPES: list[str] = [s.strip() for s in _oauth_dcr_allowed_raw.split(",") if s.strip()]' navigator_auth/conf.py)
OAUTH_RESOURCE_ENFORCEMENT = config.get("OAUTH_RESOURCE_ENFORCEMENT", fallback="audit")
OAUTH_DCR_ALLOWED_RESOURCES = config.get("OAUTH_DCR_ALLOWED_RESOURCES", fallback="[]")
# FILL IN: Validate off, audit and enforce plus exact JSON tenant/resource pairs at startup. Reject
#   duplicates, booleans and noncanonical URIs. Avoid importing the provider from conf.py. (AC1, AC4, AC8)
```

**Why** — A permissive fallback would silently widen policy.

### `navigator_auth/backends/oauth2/resources.py` (CREATE)

```python
"""Exact tenant-scoped OAuth resource decisions."""
from typing import Any
from pydantic import BaseModel, ConfigDict
from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.migrations.checks import qualified
from .models import OAuthClient

class ResourceDecision(BaseModel):
    """Frozen server decision. Only checked, allowed, targeted decisions can produce proof."""
    model_config = ConfigDict(frozen=True, strict=True)
    tenant_id: int | None
    client_uid: str
    resource: str | None
    resource_id: int | None
    name: str | None
    allowed: bool
    checked: bool
    reason: str

async def authorize_resource(conn: Any, client: OAuthClient, *, resource: str | None,
                             user_id: int | None, device: bool, stage: str) -> ResourceDecision:
    """Check trusted UID, tenant, origin, ceiling and gate. Distinguish outage from denial."""
# FILL IN: Parameterize lookups by UID, active registration, tenant and exact URI. Enforce static grant
#   versus DCR ceiling plus gate and denial precedence. Take shared transaction locks on target then
#   pair at final issuance using stable domain-separated keys even for absent rows. Re-read gate
#   status on conn. Keep live checks fail-closed. (AC1, AC4, AC8)
```

**Why** — The same decision must apply before and during the final issuance transaction.

### `tests/test_oauth2_resource_policy.py` (CREATE)

```python
"""FEAT-152 tenant policy regressions."""
import pytest

@pytest.mark.asyncio
async def test_exact_uri_and_modes() -> None:
    """Verify exact uri and modes."""
    # FILL IN: Arrange isolated tenant policy inputs and assert exact uri and modes under AC1, AC4, AC8.

@pytest.mark.asyncio
async def test_dcr_gate_precedence() -> None:
    """Verify dcr gate precedence."""
    # FILL IN: Arrange isolated tenant policy inputs and assert dcr gate precedence under AC1, AC4, AC8.

@pytest.mark.asyncio
async def test_registration_or_registry_unavailable() -> None:
    """Verify registration or registry unavailable."""
    # FILL IN: Arrange isolated tenant policy inputs and assert registration or registry unavailable under AC1, AC4, AC8.
# FILL IN: Cover trailing slash, whitespace, invalid port, userinfo, wildcard, query, fragment, escaping,
#   duplicate configuration, two tenants, inactive client, unavailable lookup, missing durable
#   registration, gate-off DCR, denial and reduced ceiling. (AC1, AC4, AC8)
```

**Why** — Similar spellings and shared URIs stress different boundaries.

### FILL IN checklist

- [ ] `navigator_auth/conf.py` — Read the mode and exact DCR ceiling. Check AC1, AC4, AC8.
- [ ] `navigator_auth/backends/oauth2/resources.py` — Decide policy on the caller connection. Check AC1, AC4, AC8.
- [ ] `tests/test_oauth2_resource_policy.py` — Test strict targets and policy outcomes. Check AC1, AC4, AC8.

## Acceptance Criteria

- [ ] Only an allowed targeted enforce decision is checked. Off bypasses policy. Audit distinguishes denial from outage. Defer the owner check only before identification and require active status on the held connection.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_oauth2_resource_policy.py -q`

## Test Specification

Use the same URI in two tenants. Repeat with no PK, empty ceiling, explicit denial, a disabled gate, blocked device and missing backend.

Verify 003 prerequisites and constraints, read-only grants, exact URI and configuration errors, duplicate/empty targets, two tenants, inactive clients, device permission, explicit deny precedence and gate-off DCR.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-446
- Feature: oauth2-client-resource-authorization
- Implementation SHA: 5e8189a4cec548c4e4115985aac350a49b82c79b
- Closed at (UTC): 2027-01-01T02:54:49+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_oauth2_resource_policy.py::test_live_decision_on_landed_schema :: command=pytest tests/test_oauth2_resource_policy.py -q :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN |
| open_item | Later tasks must confirm: audit mode keeps allowed=true with checked=false except at live; approval is treated as device approval; only the PostgreSQL gate tier is read, so gated clients on other tiers are denied |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 2 (first gpt-6.2-sol, empty delivery) · Duration: 299s · Tokens: 184107 total |
