# TASK-357: Verify login outcomes, ownership and wire records

**Feature**: FEAT-139 - Audit access decisions and failed logins with OpenTelemetry and Grafana
**Spec**: `sdd/specs/audit-log-otel.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-356
**Assigned-to**: unassigned

## Context

M4 needs end-to-end evidence that control flow, redaction and the number of records agree. The existing verification fixture mocks the finalizer and cannot prove success emission.

## Scope

**Ladder**: R7 · reuses Handler at `navigator_auth/auth.py:1075`. Does NOT Exist terminal failure audit (query: `rg 'log_login_failure' navigator_auth`). HTTP status alone cannot identify MFA challenges. The password limiter observes individual credentials. · est. ~95 LOC

Module estimate for M4: Login outcome (G6, G7, AC8, AC9, AC10). Create the Redis-independent login matrix and wire tests in §4. Exercise failure isolation under saturation, slow writes and errors. Capture synthetic SQL and decoded OTLP for both verbs and MFA completion.

**NOT in scope**: Production edits, live credentials, modifying existing fixtures, requiring Redis for new tests or adding shared conftest hooks.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_login_failure_audit.py` | CREATE | Redis-independent handler and transport matrix |

## Codebase Contract (Anti-Hallucination)

Verified on dev at `0e1b619` against §6. Recheck dependency-provided interfaces when their tasks land.

### Verified Imports

```python
import asyncio
from unittest.mock import AsyncMock

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from navigator_auth import AuthHandler
from navigator_auth.abac.audit import AuditLog
from navigator_auth.exceptions import MFARefused, MFARequired, TooManyAttempts
# AuthHandler re-export at navigator_auth/__init__.py:9, AuditLog at abac/audit.py:189.
# aiohttp and pytest are declared at pyproject.toml:42,103–104.
```

### Existing Signatures to Use

- `async AuthHandler.api_login(self, request: web.Request) -> web.Response` (`navigator_auth/auth.py:1075`)
- `async AuthHandler.auth_startup(self, app)` (`navigator_auth/auth.py:212`)
- `async AuthHandler.on_cleanup(self, app)` (`navigator_auth/auth.py:270`)
- `async AuthHandler.finalize_login(self, request: web.Request, userdata: Any) -> web.Response` (`navigator_auth/auth.py:1130`)
- `async AuditLog.log(self, answer, status, user, *, tenant: str=None)` (`navigator_auth/abac/audit.py:277`)
- `async AuditLog.query(self, *, tenant: str, user_id=None, username: str=None, status: str=None, rule: str=None, since: datetime=None, until: datetime=None, limit: int=100, offset: int=0) -> list[dict]` (`navigator_auth/abac/audit.py:356`)
- `MFARequired` (`navigator_auth/exceptions.py:171`)
- `MFARefused` (`navigator_auth/exceptions.py:199`)
- `TooManyAttempts` (`navigator_auth/exceptions.py:96`)
- `async MfaHandler.verify(self, request: web.Request, services: Optional[MfaServices]) -> web.Response` (`navigator_auth/handlers/mfa.py:120`)
- `async LoginAttemptGuard.failure(self, request: web.Request, username: str) -> bool` (`navigator_auth/libs/login_attempts.py:155`)

Use the TASK-356 outcome boundary with TASK-354 keyword-only audit methods. Model isolated app setup on `tests/test_mfa_auth_login_integration.py:27–85` and verification on `tests/test_mfa_verify.py:250`. Use the fake connection pattern `tests/test_audit_backends.py:173–199` with an execute capture. Verify protobuf imports in the enabled extra before decoding.

### Does NOT Exist

No tests/test_login_failure_audit.py or shared live finalizer fixture exists in the listed test modules. The existing MFA client asserts a mocked call. No live collector or account lookup is required.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_login_failure_audit.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.api_login",
    "sym:navigator_auth/auth.py#AuthHandler.auth_startup",
    "sym:navigator_auth/auth.py#AuthHandler.on_cleanup",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login",
    "sym:navigator_auth/abac/audit.py#AuditLog.log",
    "sym:navigator_auth/abac/audit.py#AuditLog.query",
    "sym:navigator_auth/exceptions.py#MFARequired",
    "sym:navigator_auth/exceptions.py#MFARefused",
    "sym:navigator_auth/exceptions.py#TooManyAttempts",
    "sym:navigator_auth/handlers/mfa.py#MfaHandler.verify",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.failure"
  ]
}
```

## Implementation Notes

Exercises TASK-356 AuthHandler.api_login, finalize_login and startup/cleanup through the real routes. Owns only tests/test_login_failure_audit.py.

## Implementation Blueprint

### Steps (in order)

1. Build local fake backends, isolated storage and aiohttp test routes to compare the same requests with and without auditing. Preserve exception identity in direct method tests. Use barriers for concurrent requests so different stages can overlap.
2. Drive the entire §2 first-match table for GET and POST. Include typed 4xx refusal versus 5xx, unknown method versus rejected credentials, session 401, mandatory binding outage, terminal 429 and caller cancellation. Check cookies, bodies, status and all retry and cache headers, including no-store.
3. Simulate missing startup, repeated use, borrowed PDP and auth-only cleanup failures. Stall the primary beyond 250 ms, saturate the queue and raise from each destination separately to verify original responses and bounded waits.
4. Use the real finalizer after MFA verification and a local HTTP receiver. Decode the enabled exporter's protobuf and compare only sanitized records against SQL. Supply sentinel credentials and check every captured output including logs for leaks.

### `tests/test_login_failure_audit.py` (CREATE)

```python
"""Audit terminal login outcomes with fake backends and local transports."""
import asyncio
from unittest.mock import AsyncMock

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from navigator_auth import AuthHandler
from navigator_auth.abac.audit import AuditLog
from navigator_auth.exceptions import MFARefused, MFARequired, TooManyAttempts

@pytest.mark.asyncio
async def test_login_outcomes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify login outcomes."""
    # FILL IN: exercise the cases in Test Specification below for AC8–9.

@pytest.mark.asyncio
async def test_login_audit_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify login audit lifecycle."""
    # FILL IN: exercise the cases in Test Specification below for AC4.

@pytest.mark.asyncio
async def test_login_completed_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify login completed once."""
    # FILL IN: exercise the cases in Test Specification below for AC10.

@pytest.mark.asyncio
async def test_login_outcome_wire(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify login outcome wire."""
    # FILL IN: exercise the cases in Test Specification below for AC8–10.
```

**Why**: Use test-local fakes and the real handler to detect reclassification, loss and duplicate writes. Keep the optional wire decoder local to the enabled case.

### FILL IN checklist

- [ ] `tests/test_login_failure_audit.py` — Redis-independent handler and transport matrix. Implement the four local cases including real finalization and wire assertions under AC8–10.

## Acceptance Criteria

- [ ] AC8–9. The outcome matrix passes without Redis. Every terminal failure produces one attempt per selected destination, no other login produces failure, and all baseline HTTP and cancellation semantics survive.
- [ ] AC4. Ownership is unambiguous and borrowed resources remain open. No request creates a driver or exporter.
- [ ] AC10. Direct and MFA sessions each produce one INFO success after mandatory writes. Challenge and redirect produce neither outcome. Assert the exact rules, null tenant and ID, redacted subjects and absence of access-decision attributes.

## Validation Commands

- `pytest tests/test_login_failure_audit.py -q`

## Test Specification

Required regression (TASK-356 review): a backend raising an unexpected `RuntimeError` (loop and explicit
`X-Auth-Method`) keeps its HTTP 400 response but is audited as `service_error`; `InvalidAuth` from the
same paths stays `rejected`.

- `test_login_outcomes` — Exercise both verbs, explicit backend, token query, unknown method, fallback exhaustion, fallback success, returned errors, redirects, MFA challenge and refusal, lockout, session 401, 503, unexpected failure and cancellation. Compare status, exception identity, headers, body and cookies.
- `test_login_audit_lifecycle` — Exercise auth-only startup and borrowed PDP ownership, cleanup on errors, concurrent requests, one initialization and no closing of borrowed resources.
- `test_login_completed_once` — A successful finalizer emits once, including after a challenge. Verify session or mandatory binding failure, a redirect and the challenge itself never emit success.
- `test_login_outcome_wire` — Drive both login verbs through fake backends and capture SQL inserts and decoded OTLP logs. A rejection and a completed session each yield one matching event per sink. A challenge yields neither. Exercise MFA completion through the real finalizer. A failed sink leaves the original response intact.

## Agent Instructions

1. Use the FEAT-139 worktree provisioned by `$sdd-start TASK-357`. Read the approved spec and confirm dependencies are done in `sdd/tasks/index/audit-log-otel.json`.
2. Verify imports, signatures and anchor counts before editing. Refresh any stale contract first. Mark this task in-progress with its start time and commit only the index.
3. Complete every blueprint gap within the listed targets and §3 boundaries. Run the validation commands and save sanitized evidence in `artifacts/logs/`.
4. Commit only the declared changes. Use `parrot sdd task finalize` with real completion evidence and the exact implementation HEAD to record completion and move the task. Commit the resulting SDD state separately.

## Completion Note


- Task: TASK-357
- Feature: audit-log-otel
- Implementation SHA: acf7f9e3067db25309e974d55016caa052a91da9
- Closed at (UTC): 2026-12-26T19:12:22+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| deferred | issue:089cd8da0de3 (low, login audit test coverage gaps) |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 425s · Tokens: 166553 total |
