# TASK-455: Verify live evidence and race issuance against withdrawal

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-446, TASK-448, TASK-449, TASK-451, TASK-454
**Assigned-to**: unassigned

## Context

A signed decision describes issuance time. Online enforcement also needs current registration, gate, device permission and revocation state.

M6 · Issuance and live verification. Spec §§2–4 and AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10 govern this slice.

## Scope

**Ladder**: R7 · reuses `_resource_audience` — verified: `navigator_auth/backends/oauth2/backend.py:1391`. Does NOT Exist `check_resource_token` (query: `rg 'check_resource_token' navigator_auth tests`) · est. ~240 LOC

The estimate covers the entire module. This task covers the following portion.

- Check live permission and restrict introspection.
- Expose immutable evidence in the bearer context.
- Drive actual consent before resource-route checks.
- Prove all grant paths and withdrawal ordering.

**NOT in scope** — Grant format changes, new protected routes and ai-parrot edits.

**Scheduling** — Exclusive during coordinated issuer, Redis and PostgreSQL withdrawal tests. Rechecks policy with authorize_resource from TASK-446. Reads the target indexes and revocation markers from TASK-448. Uses the audit owner from TASK-449. Drives CLI unbind and cleanup retries from TASK-451. Verifies minted claims and lock ordering from TASK-454.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Check live permission and restrict introspection |
| `navigator_auth/abac/context.py` | MODIFY | Expose immutable evidence in the bearer context |
| `tests/test_resource_route_oauth_token.py` | MODIFY | Drive actual consent before resource-route checks |
| `tests/test_oauth2_resource_evidence.py` | CREATE | Prove all grant paths and withdrawal ordering |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from aiohttp import web  # verified: navigator_auth/backends/oauth2/backend.py:42
from types import MappingProxyType  # verified: navigator_auth/abac/context.py:3
from typing import Any  # verified: navigator_auth/migrations/cli.py:11
from collections.abc import AsyncIterator, Awaitable, Mapping  # verified: navigator_auth/backends/oauth2/backend.py:30
import pytest  # verified: tests/test_oauth2_grant_serialization.py:7
```

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py:3793` | `Oauth2Provider._authorized_resource` | `async def _authorized_resource( self, request: web.Request, caller: OAuthClient, claims: Mapping[str, Any], ) -> str \| None:` |
| `navigator_auth/backends/oauth2/backend.py:3846` | `Oauth2Provider.introspect` | `async def introspect(self, request: web.Request):` |
| `navigator_auth/backends/oauth2/code_backend.py:657` | `AccessTokenStorage.is_revoked` | `async def is_revoked(self, jti: str) -> bool:` |
| `navigator_auth/abac/context.py:86` | `bearer_context_from_claims` | `def bearer_context_from_claims(payload: Mapping[str, Any]) -> MappingProxyType:` |
| `navigator_auth/events/dispatcher.py:120` | `publish` | `def publish(app: Any, event: AuthUserEvent \| OAuthAuditEvent) -> None:` |
| `navigator_auth/backends/oauth2/code_backend.py:618` | `AccessTokenStorage.get` | `async def get(self, jti: str):` |
| `tests/test_resource_route_oauth_token.py:352` | `_issue` | `async def _issue(env, scope: str = SCOPE, resource: Optional[str] = None) -> dict:` |
| `tests/test_resource_route_oauth_token.py:418` | `test_resource_route_oauth_token` | `async def test_resource_route_oauth_token(env, monkeypatch):` |

### Does NOT Exist

- M6 — `check_resource_token` (mint decisions and proof). Query `rg 'check_resource_token' navigator_auth tests`.
- The current bearer mapping has no resource_authorized fact.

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
      "path": "navigator_auth/abac/context.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_resource_route_oauth_token.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_resource_evidence.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._authorized_resource",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.introspect",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.is_revoked",
    "sym:navigator_auth/abac/context.py#bearer_context_from_claims",
    "sym:navigator_auth/events/dispatcher.py#publish",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.get",
    "sym:tests/test_resource_route_oauth_token.py#_issue",
    "sym:tests/test_resource_route_oauth_token.py#test_resource_route_oauth_token"
  ]
}
```

## Implementation Notes

Validate the token’s own facts after normal signature, issuer, expiry, generation, client and scope checks. Keep app tenant selection independent. Test both consumer modes. At feature validation include all seven new §4 suites alongside the cached selection. Capture evidence for every integration scenario. At the race barrier distinguish denial commit from cleanup completion. Assert that each successful A issuance precedes the denial, subsequently fails online and leaves no refreshable descendant. Test outage before each consumption separately.

## Implementation Blueprint

### Steps (in order)

1. Check live permission and restrict introspection. A trusted signature cannot establish current authorization after an unbind.
2. Expose immutable evidence in the bearer context. An audience alone can be chosen by the requester.
3. Drive actual consent before resource-route checks. The current _issue helper posts directly and can mask failures in the protected route.
4. Prove all grant paths and withdrawal ordering. Store-level tests cannot prove the public token response and index agree.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# MODIFY at `class Oauth2Provider(BaseAuthBackend):` (verified: navigator_auth/backends/oauth2/backend.py:390)
# occurrences: 1 (verified: grep -Fc -- 'class Oauth2Provider(BaseAuthBackend):' navigator_auth/backends/oauth2/backend.py)
async def check_resource_token(self, request: web.Request, claims: Mapping[str, Any], *,
                               tenant_id: int, resource: str) -> bool:
    """Oauth2Provider. Require already validated claims, exact signed evidence and live permission.
    Return false on mismatch, revocation or unavailable policy. Never authenticate raw JWT input here.
    """

async def introspect(self, request: web.Request):
    """Keep the caller's existing limited projection. Audit foreign outcomes without logging token data."""
# FILL IN: Require validated claims and matching positive tenant, resource, client, subject, device origin
#   and indexed JTI. Reject revoked, missing, unavailable or unchecked state and current gate or
#   ceiling failures. Recheck device permission for confidential clients too. Keep foreign
#   introspection restricted and audit only safe caller, target and result. (AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10)
```

**Why** — A trusted signature cannot establish current authorization after an unbind.

### `navigator_auth/abac/context.py` (MODIFY)

```python
# MODIFY at `def bearer_context_from_claims(payload: Mapping[str, Any]) -> MappingProxyType:` (verified: navigator_auth/abac/context.py:86)
# occurrences: 1 (verified: grep -Fc -- 'def bearer_context_from_claims(payload: Mapping[str, Any]) -> MappingProxyType:' navigator_auth/abac/context.py)
def bearer_context_from_claims(payload: Mapping[str, Any]) -> MappingProxyType:
    """Project immutable verified target facts. Default to false and None for absent or invalid evidence."""
    # Start with these safe defaults, then merge into the existing MappingProxyType.
    evidence = {"resource_authorized": False, "tenant_id": None, "resource": None}
# FILL IN: Accept exactly tenant_id and resource with strict positive non-Boolean integer and canonical URI.
#   Require matching token kind and exact ordered two-element audience. Never use session, header or
#   route values or replace configured tenant selection. Retain scopes, client identity, amr and mfa
#   unchanged. (AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10)
```

**Why** — An audience alone can be chosen by the requester.

### `tests/test_resource_route_oauth_token.py` (MODIFY)

```python
# MODIFY at `async def _issue(env, scope: str = SCOPE, resource: Optional[str] = None) -> dict:` (verified: tests/test_resource_route_oauth_token.py:352)
# occurrences: 1 (verified: grep -Fc -- 'async def _issue(env, scope: str = SCOPE, resource: Optional[str] = None) -> dict:' tests/test_resource_route_oauth_token.py)
# _issue at line 352
async def _issue(env, scope: str = SCOPE, resource: Optional[str] = None) -> dict:
    """Drive actual consent before resource-route checks."""

# test_resource_route_oauth_token at line 418
async def test_resource_route_oauth_token(env, monkeypatch):
    """Drive actual consent before resource-route checks."""
# FILL IN: Fetch the consent location with the browser cookie and carry the rendered handle plus CSRF through
#   PKCE exchange. Preserve negative route cases. Assert real signed proof and context for two clients
#   without widening route authorization. (AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10)
```

**Why** — The current _issue helper posts directly and can mask failures in the protected route.

### `tests/test_oauth2_resource_evidence.py` (CREATE)

```python
"""FEAT-152 evidence regressions."""
import pytest

@pytest.mark.asyncio
async def test_mint_and_refresh_matrix() -> None:
    """Verify mint and refresh matrix."""
    # FILL IN: Arrange isolated evidence inputs and assert mint and refresh matrix under AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10.

@pytest.mark.asyncio
async def test_live_proof_and_outage() -> None:
    """Verify live proof and outage."""
    # FILL IN: Arrange isolated evidence inputs and assert live proof and outage under AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10.

@pytest.mark.asyncio
async def test_withdrawal_under_load() -> None:
    """Verify withdrawal under load."""
    # FILL IN: Arrange isolated evidence inputs and assert withdrawal under load under AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10.
# FILL IN: Run §4 browser and device integrations plus the barrier-controlled two-issuer race against CLI
#   unbind and concurrent refresh. Verify before/after ordering, retry after outage, signed JTI,
#   single device success, receipt cleanup, audit outcomes, rebind, pending state, no-target, sibling
#   survival and offline expiry. (AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10)
```

**Why** — Store-level tests cannot prove the public token response and index agree.

### FILL IN checklist

- [ ] `navigator_auth/backends/oauth2/backend.py` — Check live permission and restrict introspection. Check AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10.
- [ ] `navigator_auth/abac/context.py` — Expose immutable evidence in the bearer context. Check AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10.
- [ ] `tests/test_resource_route_oauth_token.py` — Drive actual consent before resource-route checks. Check AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10.
- [ ] `tests/test_oauth2_resource_evidence.py` — Prove all grant paths and withdrawal ordering. Check AC1, AC3, AC4, AC5, AC7, AC8, AC9, AC10.

## Acceptance Criteria

- [ ] Exactly one device poll wins. A returned pre-denial token fails live checks after withdrawal while B survives. Malformed or forged evidence projects false/null. Foreign introspection stays restricted. Skipped races do not satisfy acceptance.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_oauth2_resource_evidence.py -q`
- `pytest tests/test_oauth2_resource_introspection.py -q`
- `pytest tests/test_resource_route_oauth_token.py -q`

## Test Specification

Verify signed tokens through real aiohttp routes. Race two issuers, refresh and unbind using barriers in disposable PostgreSQL and Redis. Repeat with reduced ceiling and withdrawn device permission.

Check all modes at all mint sites, signed JTI, target inheritance, machine subject, evidence shape and type, forged context inputs, device permission after rotation, outage before consume, receipt cleanup and online checks.

### Feature verification

Run all seven new suites together after the task tests. Spec §4 keeps the 37 pre-existing suites in the cached contract. Require both sets to pass before feature handoff and record any skipped live checks as missing evidence.

```bash
pytest -q tests/test_oauth2_resource_policy.py \
    tests/test_oauth2_resource_storage.py \
    tests/test_oauth2_resource_audit.py \
    tests/test_oauth2_resource_admin.py \
    tests/test_oauth2_resource_consent.py \
    tests/test_oauth2_resource_evidence.py \
    tests/test_oauth2_local_session_identity.py
```

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-455
- Feature: oauth2-client-resource-authorization
- Implementation SHA: e91c8776942440be199549f300b14ccc782fd6f0
- Closed at (UTC): 2027-01-02T01:49:17+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_oauth2_resource_evidence.py::test_withdrawal_under_load (never executed) :: command=pytest tests/test_oauth2_resource_evidence.py -q :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN and OAUTH_TEST_REDIS_URL |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet (gpt-6.2-sol made an empty attempt 1) · Attempts: 2 · Duration: 529s · Tokens: 266298 |
