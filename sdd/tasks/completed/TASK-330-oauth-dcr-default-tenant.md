# TASK-330: Assign the configured tenant during dynamic registration

**Feature**: FEAT-136 — OAuth2 clients in their own table (hard cut from auth.clients)
**Spec**: `sdd/specs/oauth2-clients-table.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (1–2h)
**Depends-on**: TASK-327
**Assigned-to**: unassigned

## Context

M5 assigns each RFC 7591 registration to the configured existing tenant. The server chooses ownership.

## Scope

**Ladder**: R6 · reuses `to_oauth_client` — verified: `navigator_auth/backends/oauth2/dcr.py:293` · est. ~8 LOC

Add the integer configuration key, pass it through register and the mapper, and test the saved record and failure behavior.

**NOT in scope**: Client-supplied tenant selection, a registration response field, grant policy changes or any new settings dependency.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/conf.py` | MODIFY | Read the integer DCR tenant with fallback 1. |
| `navigator_auth/backends/oauth2/dcr.py` | MODIFY | Pass tenant_id through the mapper. |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Wire the server-selected tenant into register. |
| `tests/test_oauth2_dcr.py` | MODIFY | Capture the persisted registration and cover failed persistence. |

## Codebase Contract (Anti-Hallucination)

Verified on `dev` at `0c50d0b` including PR #698. Recheck dependency outputs before editing.

### Verified Imports

```python
from navconfig import config, BASE_DIR
from typing import Optional
from .models import ClientRegistrationRequest, OAuthClient  # dcr.py
# Extend the existing backend.py import with the new setting defined here
from ...conf import OAUTH_DCR_DEFAULT_CLIENT_ID
from unittest.mock import AsyncMock, MagicMock
import pytest
from navigator_auth.backends.oauth2 import backend
from navigator_auth.backends.oauth2.backend import Oauth2Provider
```

### Existing Signatures to Use

- `navigator_auth/conf.py:1009` · `OAUTH_DCR_GATE_NEW_CLIENTS = config.getboolean("OAUTH_DCR_GATE_NEW_CLIENTS", fallback=True)`
- `navigator_auth/backends/oauth2/dcr.py:294` · `def to_oauth_client( reg: ClientRegistrationRequest, *, default_scopes: Optional[list] = None, gate_new_clients: bool = False, client_uid: Optional[str] = None, ) -> OAuthClient:`
- `navigator_auth/backends/oauth2/dcr.py:191` · `def validate_registration( req: dict, policy: str, allowlist: list, allow_public: bool = True, ) -> ClientRegistrationRequest:`
- `navigator_auth/backends/oauth2/dcr.py:340` · `def build_registration_response( reg: ClientRegistrationRequest, client: OAuthClient, *, issued_at: Optional[int] = None, ) -> ClientRegistrationResponse:`
- `navigator_auth/backends/oauth2/backend.py:1688` · `async def register(self, request: web.Request):`
- `navigator_auth/backends/oauth2/backend.py:1227` · `def _validate_scopes(self, client, scopes: list) -> Optional[web.Response]:`
- `navigator_auth/backends/oauth2/models.py:72` · `class OAuthClient(BaseModel):`
- `navigator_auth/backends/oauth2/models.py:153` · `class ClientRegistrationRequest(BaseModel):`
- `tests/test_oauth2_dcr.py:408` · `def provider_with_redis():`
- `tests/test_oauth2_dcr.py:417` · `def _request(ip="203.0.113.7"):`
- `tests/test_oauth2_dcr.py:44` · `def confidential_client_metadata():`
- `tests/test_oauth2_dcr.py:497` · `class TestRegisterRoute:`

### Does NOT Exist

No OAUTH_DCR_DEFAULT_CLIENT_ID exists on dev. No tenant ownership field belongs on ClientRegistrationRequest or in the public response.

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
      "path": "navigator_auth/backends/oauth2/dcr.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_dcr.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/conf.py#OAUTH_DCR_GATE_NEW_CLIENTS",
    "sym:navigator_auth/backends/oauth2/dcr.py#to_oauth_client",
    "sym:navigator_auth/backends/oauth2/dcr.py#validate_registration",
    "sym:navigator_auth/backends/oauth2/dcr.py#build_registration_response",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.register",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._validate_scopes",
    "sym:navigator_auth/backends/oauth2/models.py#OAuthClient",
    "sym:navigator_auth/backends/oauth2/models.py#ClientRegistrationRequest",
    "sym:tests/test_oauth2_dcr.py#provider_with_redis",
    "sym:tests/test_oauth2_dcr.py#_request",
    "sym:tests/test_oauth2_dcr.py#confidential_client_metadata",
    "sym:tests/test_oauth2_dcr.py#TestRegisterRoute"
  ]
}
```

## Implementation Notes

TASK-327 supplies OAuthClient.tenant_id consumed by to_oauth_client.

Keep the scope within the table. Preserve unrelated behavior and avoid logging credentials or raw database errors. Run each test file in a separate process.

## Implementation Blueprint

### Steps (in order)

1. Add the key next to gate settings to keep tenant ownership server-controlled.
2. Extend only the keyword-only tail of the mapper to preserve existing callers.
3. Pass the configured value before the merged scope check. Test the actual registration path because helper-only tests miss a dropped argument.

### `navigator_auth/conf.py` (MODIFY)

```python
# Anchor `OAUTH_DCR_GATE_NEW_CLIENTS = config.getboolean("OAUTH_DCR_GATE_NEW_CLIENTS", fallback=True)` (navigator_auth/conf.py:1009, occurrences: 1 via grep -Fxc)
# AFTER the anchored setting:
# Owning tenant for registrations created through RFC 7591.
OAUTH_DCR_DEFAULT_CLIENT_ID = config.getint("OAUTH_DCR_DEFAULT_CLIENT_ID", fallback=1)
```

**Why** — Use the same configuration layer as the adjacent DCR options.

### `navigator_auth/backends/oauth2/dcr.py` (MODIFY)

```python
# Anchor `def to_oauth_client(` (navigator_auth/backends/oauth2/dcr.py:294, occurrences: 1 via grep -Fxc)
# REPLACE signature only. Extend the existing Args docstring.
def to_oauth_client(
    reg: ClientRegistrationRequest,
    *,
    default_scopes: Optional[list] = None,
    gate_new_clients: bool = False,
    client_uid: Optional[str] = None,
    tenant_id: Optional[int] = None,
) -> OAuthClient:
    """Map metadata to a registration owned by the configured tenant."""
    # Add tenant_id=tenant_id beside client_id=uid in the existing OAuthClient call.
```

**Why** — Keep the optional default for memory-only callers. Retain the merged grant defaults and checks.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# Anchor `    OAUTH_DCR_GATE_NEW_CLIENTS,` (navigator_auth/backends/oauth2/backend.py:90, occurrences: 1 via grep -Fxc)
# Anchor `        client = to_oauth_client(` (navigator_auth/backends/oauth2/backend.py:1731, occurrences: 1 via grep -Fxc)
# AFTER OAUTH_DCR_GATE_NEW_CLIENTS in the conf import list:
    OAUTH_DCR_DEFAULT_CLIENT_ID,
# INSIDE the anchored call, after gate_new_clients:
            tenant_id=OAUTH_DCR_DEFAULT_CLIENT_ID,
```

**Why** — PR #698 validates scopes immediately after construction. Preserve that check and the existing server_error on a failed save.

### `tests/test_oauth2_dcr.py` (MODIFY)

```python
# Anchor `from unittest.mock import MagicMock` (tests/test_oauth2_dcr.py:9, occurrences: 1 via grep -Fxc)
# Anchor `class TestRegisterRoute:` (tests/test_oauth2_dcr.py:497, occurrences: 1 via grep -Fxc)
# Extend unittest.mock imports with AsyncMock and import backend as above.
# BEFORE TestRegisterRoute:
@pytest.mark.asyncio
async def test_dcr_assigns_default_tenant(
    provider_with_redis: Oauth2Provider,
    confidential_client_metadata: dict,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only server configuration determines ownership."""
    request = _request()
    request.method = "POST"
    request.json = AsyncMock(return_value=confidential_client_metadata)
    # FILL IN: AC 10, configure allowed scopes, patch backend settings to 1
    # and a non-default tenant, record save_client via AsyncMock, call register.
    # Inspect the saved object and public response. Repeat with save=False.
```

**Why** — Mock storage rather than database state so a failed insert reliably exercises the endpoint branch.

### FILL IN checklist

- [ ] `navigator_auth/conf.py` — Read the integer DCR tenant with fallback 1. Verify against AC 10.
- [ ] `navigator_auth/backends/oauth2/dcr.py` — Pass tenant_id through the mapper. Verify against AC 10.
- [ ] `navigator_auth/backends/oauth2/backend.py` — Wire the server-selected tenant into register. Verify against AC 10.
- [ ] `tests/test_oauth2_dcr.py` — Capture the persisted registration and cover failed persistence. Verify against AC 10.

## Acceptance Criteria

- [ ] AC 10 — The configuration defaults to 1. An explicit setting wins and the saved client carries it without exposing it in the response.
- [ ] A refused save returns server_error (500). Existing DCR grant, scope, rate and gate behavior still passes.

## Validation Commands

- `pytest tests/test_oauth2_dcr.py -q`

## Test Specification

Test register with POST JSON, default and custom ownership, a conflicting untrusted tenant property, and save failure. Do not silently relax the merged validation rules.

## Agent Instructions

1. Use the FEAT-136 worktree created by `$sdd-start TASK-330`. Check dependencies in `sdd/tasks/index/oauth2-clients-table.json` and record the in-progress state there.
2. Read the spec and recheck all anchors and imports. Refresh stale contracts before editing. Complete every planning gap within the listed targets.
3. Run the validation commands separately and record evidence, including skips, under `artifacts/logs/`. Commit only declared implementation files.
4. Use `parrot sdd task finalize` with real TaskCompletionEvidence and the implementation HEAD. It owns the state transition and completion note.

## Completion Note


- Task: TASK-330
- Feature: oauth2-clients-table
- Implementation SHA: 1885061bb05a186731cc6ac5701e2ff14483d6b4
- Closed at (UTC): 2026-12-26T16:45:16+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 38s · Tokens: 74127 |
