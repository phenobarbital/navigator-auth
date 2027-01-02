# TASK-454: Recheck permission and sign evidence at every mint

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-446, TASK-448, TASK-449, TASK-452, TASK-453
**Assigned-to**: unassigned

## Context

An approved target can be withdrawn before exchange. Serialize the final read with denial and hold the locks until every issued credential is indexed.

M6 · Issuance and live verification. Spec §§2–4 and AC1, AC3, AC5, AC7, AC9 govern this slice.

## Scope

**Ladder**: R7 · reuses `_resource_audience` — verified: `navigator_auth/backends/oauth2/backend.py:1391`. Does NOT Exist `check_resource_token` (query: `rg 'check_resource_token' navigator_auth tests`) · est. ~240 LOC

The estimate covers the entire module. This task covers the following portion.

- Protect code, device, refresh and machine issuance.

**NOT in scope** — Consumer verification, new endpoints or changes to the audience shape.

**Scheduling** — The three mint paths share a provider and must agree on proof and error handling. Evaluates authorize_resource under the transaction rules from TASK-446. Requires JTI and refresh index publication from TASK-448. Records issuance outcomes using the owner from TASK-449. Consumes the approved browser carrier from TASK-452. Moves polling consumption behind the device decision from TASK-453.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Protect code, device, refresh and machine issuance |

## Token Record Provenance (owner-approved 2027-01-02)

- Access records carry `tenant_id`, `resource` and `device_origin`.
- Refresh records carry `tenant_id`, `resource`, `resource_consent` and `device_origin`, copied on rotation.
- Set them in every enforcement mode, not only when proof is signed. Without `tenant_id` and `resource`
  no target index is written and unbinding a resource revokes nothing. Assert it in the tests you run.
- The new permission, consent and transaction checks apply only when the grant has a target.
- `tests/test_oauth2_conformance.py` inspects the source of `_handle_authorization_code` and
  `_issue_code_tokens` for `invalid_target` and `_resource_audience`; keep both there.

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from aiohttp import web  # verified: navigator_auth/backends/oauth2/backend.py:42
from ...mfa.security import advisory_user_lock  # verified: navigator_auth/backends/oauth2/backend.py:139
from collections.abc import AsyncIterator, Awaitable, Mapping  # verified: navigator_auth/backends/oauth2/backend.py:30
from typing import Any  # verified: navigator_auth/migrations/cli.py:11
```

Dependency import after TASK-446 lands — `from .resources import ResourceDecision, authorize_resource` (spec §3 M1). Verify its definitions before editing.

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py:1082` | `Oauth2Provider._user_generation` | `async def _user_generation(self, request: web.Request, user_id: int) -> AsyncIterator[tuple[Any, int]]:` |
| `navigator_auth/backends/oauth2/backend.py:1391` | `Oauth2Provider._resource_audience` | `def _resource_audience(self, marker: str, resource: Optional[str]):` |
| `navigator_auth/backends/oauth2/backend.py:2660` | `Oauth2Provider.token_request` | `async def token_request(self, request):` |
| `navigator_auth/backends/oauth2/backend.py:2749` | `Oauth2Provider._handle_authorization_code` | `async def _handle_authorization_code(self, payload, request, *, device_origin: bool = False):` |
| `navigator_auth/backends/oauth2/backend.py:2955` | `Oauth2Provider._issue_code_tokens` | `async def _issue_code_tokens( self, client, auth_code, session_claims: dict, resource: Optional[str], *, device_origin: bool, issuance_id ) -> dict:` |
| `navigator_auth/backends/oauth2/backend.py:3123` | `Oauth2Provider._signed_jti` | `def _signed_jti(access_token: str, fallback: str) -> str:` |
| `navigator_auth/backends/oauth2/backend.py:3142` | `Oauth2Provider._handle_client_credentials` | `async def _handle_client_credentials(self, payload, request):` |
| `navigator_auth/backends/oauth2/backend.py:3227` | `Oauth2Provider._handle_refresh_token` | `async def _handle_refresh_token(self, payload, request):` |
| `navigator_auth/backends/oauth2/backend.py:3416` | `Oauth2Provider._handle_device_code` | `async def _handle_device_code(self, payload, request):` |
| `navigator_auth/backends/oauth2/code_backend.py:204` | `AuthorizationCodeStorage.consume_with_receipt` | `async def consume_with_receipt(self, code: str, expected: Any, issuance_id: str) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:300` | `RefreshTokenStorage.save_token` | `async def save_token(self, token):` |
| `navigator_auth/backends/oauth2/code_backend.py:512` | `AccessTokenStorage.save` | `async def save(self, record) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:520` | `AccessTokenStorage.save_grant_token` | `async def save_grant_token(self, record) -> bool:` |
| `navigator_auth/backends/idp/__init__.py:477` | `IdentityProvider.create_token` | `def create_token( self, data: dict = None, issuer: str = None, expiration: int = None, audience: str = None, ) -> tuple:` |
| `navigator_auth/events/dispatcher.py:120` | `publish` | `def publish(app: Any, event: AuthUserEvent) -> None:` |
| `navigator_auth/backends/oauth2/backend.py:3132` | `Oauth2Provider._save_grant_token` | `async def _save_grant_token(self, record: OauthAccessTokenRecord) -> None:` |
| `navigator_auth/backends/oauth2/backend.py:2705` | `Oauth2Provider._dispatch_grant` | `async def _dispatch_grant(self, payload: dict, request: web.Request) -> web.Response:` |

### Does NOT Exist

- M6 — `check_resource_token` (mint decisions and proof). Query `rg 'check_resource_token' navigator_auth tests`.
- There is no shared signed resource proof across the three mint sites.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._user_generation",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._resource_audience",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.token_request",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._handle_authorization_code",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._issue_code_tokens",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._signed_jti",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._handle_client_credentials",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._handle_refresh_token",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._handle_device_code",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AuthorizationCodeStorage.consume_with_receipt",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RefreshTokenStorage.save_token",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.save",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.save_grant_token",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.create_token",
    "sym:navigator_auth/events/dispatcher.py#publish",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._save_grant_token",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._dispatch_grant"
  ]
}
```

## Implementation Notes

Use §2 approval steps 4–5 for lock order and compensation. Target omission inherits the stored value. Refresh cannot change audience. Compatibility introduction never inherits consent. Enforce refuses legacy targeted grants without provenance. Audit distinguishes lookup failures and would-be denials. Preserve stricter errors and no-store headers. Never recreate a consumed code.

| Grant | Protected transition | Required proof source |
|---|---|---|
| Code | Check ownership, PKCE, active grant, scope and generation before consume_with_receipt | Fresh decision on the approval target |
| Device | Verify immutable target and owner before the approved-device CAS and delegated carrier consumption | Fresh device decision even for confidential clients |
| Refresh | Inherit the stored target and recheck current ceiling before rotation | Current decision with original device origin and narrower or equal scope |
| Machine | Use a bounded auth-pool transaction without a user lock | Current registration and target, with no user subject |

Use the same private projection immediately before each create_token call. Extract the signed JTI afterwards. Only the outer token endpoint records issuance, including the original device grant type.

## Implementation Blueprint

### Steps (in order)

1. Protect code, device, refresh and machine issuance. A preflight check cannot prevent withdrawal between approval and signing. The signer may also replace a proposed JTI.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# MODIFY at `class Oauth2Provider(BaseAuthBackend):` (verified: navigator_auth/backends/oauth2/backend.py:390)
# occurrences: 1 (verified: grep -Fc -- 'class Oauth2Provider(BaseAuthBackend):' navigator_auth/backends/oauth2/backend.py)
from .resources import ResourceDecision, authorize_resource

async def token_request(self, request):
    """Preserve endpoint errors and no-store headers. Never return credentials on an index failure."""

# Add a private projection inside Oauth2Provider for all three create_token sites.
@staticmethod
def _apply_resource_proof(token_data: dict, decision: ResourceDecision) -> None:
    """Discard untrusted evidence before applying a fresh server decision."""
    token_data.pop("resource_authorization", None)
    if (
        decision.allowed and decision.checked and decision.resource is not None
        and type(decision.tenant_id) is int and decision.tenant_id > 0
    ):
        token_data["resource_authorization"] = {
            "tenant_id": decision.tenant_id,
            "resource": decision.resource,
        }
# FILL IN: Authenticate first. Reject duplicates before flattening and compare supplied target with the
#   stored value including absence. Inherit omissions. Reuse _user_generation or a bounded machine
#   transaction. Lock resource then pair, recheck registration, gate, consent, device permission and
#   policy on the same connection. Move approved polling CAS inside that exchange before carrier
#   consumption. Preserve generation, PKCE, MFA, receipts and rotation. Strip untrusted proof after
#   merges. Index the signed JTI and descendants before success, compensate partial writes, then audit
#   once outside locks. Pass a fresh decision into _issue_code_tokens, _handle_refresh_token and
#   _handle_client_credentials. Never reuse parent proof. Keep target errors at HTTP 400, invalid
#   authenticated state on its existing path and registry outage at 503 temporarily_unavailable in
#   enforce. (AC1, AC3, AC5, AC7, AC9)
```

**Why** — A preflight check cannot prevent withdrawal between approval and signing. The signer may also replace a proposed JTI.

### FILL IN checklist

- [ ] `navigator_auth/backends/oauth2/backend.py` — Protect code, device, refresh and machine issuance. Check AC1, AC3, AC5, AC7, AC9.

## Acceptance Criteria

- [ ] Enforce uses invalid_request for duplicates, invalid_target for changed or introduced targets and invalid_grant for missing targeted provenance. Registry failure returns 503 before consume. Only current allowed enforce issuance signs exact proof with [user, URI] or [app, URI]. Off, audit and targetless grants emit none.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_oauth2_code_reuse.py -q`
- `pytest tests/test_oauth2_code_redemption.py -q`
- `pytest tests/test_device_token_polling.py -q`
- `pytest tests/test_oauth2_refresh.py -q`
- `pytest tests/test_oauth2_owner_recheck.py -q`
- `pytest tests/test_oauth2_pkce.py -q`
- `pytest tests/test_oauth2_client_auth_policy.py -q`
- `pytest tests/test_oauth2_scope_enforcement.py -q`

## Test Specification

For code, device and refresh exercise omitted, duplicate, empty, changed, newly supplied and legacy targets. Include both public and confidential device renewal and machine issuance.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-454
- Feature: oauth2-client-resource-authorization
- Implementation SHA: d778e3b6046953ce88022090ca170863966bcbc1
- Closed at (UTC): 2027-01-02T01:36:17+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | live-service cases of the mint paths :: command=pytest tests/test_oauth2_code_reuse.py tests/test_oauth2_resource_storage.py -q :: prerequisite=live Redis and PostgreSQL settings |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet (gpt-6.2-sol made an empty attempt 1) · Attempts: 2 · Duration: 1087s · Tokens: 274674 |
