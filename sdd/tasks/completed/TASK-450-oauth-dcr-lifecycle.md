# TASK-450: Audit confirmed registrations and unused DCR removals

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-445, TASK-446, TASK-449
**Assigned-to**: unassigned

## Context

Registration requests cannot assign rights. A reaper count alone loses the identity of each confirmed deletion.

M4 · Operator and registration lifecycle. Spec §§2–4 and AC4, AC5 govern this slice.

## Scope

**Ladder**: R7 · reuses `insert_oauth_client` — verified: `navigator_auth/backends/oauth2/provisioning.py:111`. Does NOT Exist `bind_resource` (query: `rg 'bind_resource' navigator_auth tests`) · est. ~245 LOC

The estimate covers the entire module. This task covers the following portion.

- Capture only confirmed DCR deletions.
- Publish one registration or removal outcome.

**NOT in scope** — New DCR request parameters and admin commands.

**Scheduling** — Use per-tier doubles and keep reaping separate from the admin withdrawal command. Serializes backend.py after the session writer in TASK-445. Respects tenant registry and DCR settings from TASK-446. Publishes through the application audit owner in TASK-449.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/client_backend.py` | MODIFY | Capture only confirmed DCR deletions |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Publish one registration or removal outcome |
| `tests/test_oauth2_clients_table.py` | MODIFY | Make the reaper double return deleted rows and assert their evidence (owner-approved 2027-01-02) |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from aiohttp import web  # verified: navigator_auth/backends/oauth2/backend.py:42
from .models import OAuthClient  # verified: navigator_auth/backends/oauth2/client_backend.py:25
from navigator_auth.migrations.checks import qualified  # verified: navigator_auth/backends/oauth2/provisioning.py:11
```

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py:1800` | `Oauth2Provider.register` | `async def register(self, request: web.Request):` |
| `navigator_auth/backends/oauth2/backend.py:1877` | `Oauth2Provider.reap_unused_dcr_clients` | `async def reap_unused_dcr_clients(self, request: web.Request = None) -> int:` |
| `navigator_auth/backends/oauth2/client_backend.py:186` | `PostgresClientStorage.get_client` | `async def get_client( self, client_id: str, request: Optional[web.Request] = None ) -> Optional[OAuthClient]:` |
| `navigator_auth/backends/oauth2/client_backend.py:337` | `PostgresClientStorage.reap_unused_dcr_clients` | `async def reap_unused_dcr_clients( self, ttl: int, *, is_used=None, request: Optional[web.Request] = None, ) -> int:` |
| `navigator_auth/backends/oauth2/dcr.py:191` | `validate_registration` | `def validate_registration( req: dict, policy: str, allowlist: list, allow_public: bool = True, ) -> ClientRegistrationRequest:` |
| `navigator_auth/events/dispatcher.py:120` | `publish` | `def publish(app: Any, event: AuthUserEvent) -> None:` |
| `navigator_auth/backends/oauth2/client_backend.py:98` | `MemoryClientStorage.reap_unused_dcr_clients` | `async def reap_unused_dcr_clients( self, ttl: int, *, is_used=None, request: Optional[web.Request] = None, ) -> int:` |
| `navigator_auth/backends/oauth2/client_backend.py:147` | `RedisClientStorage.reap_unused_dcr_clients` | `async def reap_unused_dcr_clients( self, ttl: int, *, is_used=None, request: Optional[web.Request] = None, ) -> int:` |

### Delivered by TASK-444 and TASK-449 (use, do not recreate)

- `project_oauth_event(event, tenant_id, fields, *, fingerprint_key)` — `navigator_auth/events/types.py`.
  Events `oauth.client.registered` and `oauth.client.reaped`; allowed keys are in `OAUTH_EVENT_FIELDS`.
- `AuthHandler.audit_oauth(app, event)` — `navigator_auth/auth.py`, reached as `app["auth"]`. It publishes and
  writes the audit record; producers go through it.
- `OAUTH_AUDIT_FINGERPRINT_KEY` — `navigator_auth/conf.py`.

### Does NOT Exist

- M4 — `bind_resource` (commands and cleanup). Query `rg 'bind_resource' navigator_auth tests`.
- The PostgreSQL command tag does not contain deleted client UIDs.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/client_backend.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_clients_table.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.register",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.reap_unused_dcr_clients",
    "sym:navigator_auth/backends/oauth2/client_backend.py#PostgresClientStorage.get_client",
    "sym:navigator_auth/backends/oauth2/client_backend.py#PostgresClientStorage.reap_unused_dcr_clients",
    "sym:navigator_auth/backends/oauth2/dcr.py#validate_registration",
    "sym:navigator_auth/events/dispatcher.py#publish",
    "sym:navigator_auth/backends/oauth2/client_backend.py#MemoryClientStorage.reap_unused_dcr_clients",
    "sym:navigator_auth/backends/oauth2/client_backend.py#RedisClientStorage.reap_unused_dcr_clients"
  ]
}
```

## Implementation Notes

Keep validate_registration, rate limits, scope ceilings and existing reaper eligibility. Never derive rights from a registration payload. Log controlled outcomes without the registration body, driver errors or client name.

Owner-approved 2027-01-02: each storage `reap_unused_dcr_clients` may take an optional per-removal
callback that the provider supplies, so a scheduled sweep with `request=None` is still audited
(the provider keeps its app). The return value stays an integer. Guard the audit call: registration
tests pass a mock request.

## Implementation Blueprint

### Steps (in order)

1. Capture only confirmed DCR deletions. A command tag cannot identify deleted clients and a preselection races other reapers.
2. Publish one registration or removal outcome. Public counts, confidential secret display and server-selected defaults are existing API contracts.

### `navigator_auth/backends/oauth2/client_backend.py` (MODIFY)

```python
# MODIFY at `class PostgresClientStorage(ClientStorage):` (verified: navigator_auth/backends/oauth2/client_backend.py:178)
# occurrences: 1 (verified: grep -Fc -- 'class PostgresClientStorage(ClientStorage):' navigator_auth/backends/oauth2/client_backend.py)
# Extend the PostgreSQL DELETE after its existing predicates
sql += """
RETURNING c.client_uid, c.client_id,
          EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - c.created_at)) AS age_seconds
"""
# FILL IN: Fetch returned rows with the existing connection adapter, preserve TTL, use and source predicates
#   and count actual deletions. Project UID, tenant and age per row at the deleting tier. For Redis
#   and memory publish only confirmed removals. Remove raw driver text. (AC4, AC5)
```

**Why** — A command tag cannot identify deleted clients and a preselection races other reapers.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# MODIFY at `class Oauth2Provider(BaseAuthBackend):` (verified: navigator_auth/backends/oauth2/backend.py:390)
# occurrences: 1 (verified: grep -Fc -- 'class Oauth2Provider(BaseAuthBackend):' navigator_auth/backends/oauth2/backend.py)
async def register(self, request: web.Request):
    """Never honor client-controlled rights, preserve DCR defaults and audit only confirmed registration."""

async def reap_unused_dcr_clients(self, request: web.Request = None) -> int:
    """Emit safe per-deletion evidence and return the actual count without changing eligibility."""
# FILL IN: Assign the configured tenant and ignore request-supplied rights. Audit only successful persistence
#   with safe redirect fingerprints. Replace untrusted client-name logging. Preserve the integer
#   reaper API and avoid double publication when the tier already emitted events. (AC4, AC5)
```

**Why** — Public counts, confidential secret display and server-selected defaults are existing API contracts.

### FILL IN checklist

- [ ] `navigator_auth/backends/oauth2/client_backend.py` — Capture only confirmed DCR deletions. Check AC4, AC5.
- [ ] `navigator_auth/backends/oauth2/backend.py` — Publish one registration or removal outcome. Check AC4, AC5.

## Acceptance Criteria

- [ ] Server tenant and scopes prevail. Only actual removals contribute one UID/age event each. Eligibility and integer counts stay intact.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_oauth2_clients_table.py -q`
- `pytest tests/test_oauth2_dcr.py -q`

## Test Specification

Register with attempted client-supplied rights and compare success with failed persistence. Reap unused, fresh, used and unknown-use clients.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-450
- Feature: oauth2-client-resource-authorization
- Implementation SHA: 12a167a67d22c9aa59da66497a6673ad81340238
- Closed at (UTC): 2027-01-02T00:10:40+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 3 (two empty in an earlier execution) · Duration: 194s · Tokens: n/a |
