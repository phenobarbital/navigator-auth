# TASK-356: Audit terminal login failures and completed sessions

**Feature**: FEAT-139 - Audit access decisions and failed logins with OpenTelemetry and Grafana
**Spec**: `sdd/specs/audit-log-otel.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-354
**Assigned-to**: unassigned

## Context

M4 distinguishes a terminal authentication failure from a failed backend attempt or a pending second factor. Only the shared finalizer can confirm a completed session, including MFA.

## Scope

**Ladder**: R7 · reuses Handler at `navigator_auth/auth.py:1075`. Does NOT Exist terminal failure audit (query: `rg 'log_login_failure' navigator_auth`). HTTP status alone cannot identify MFA challenges. The password limiter observes individual credentials. · est. ~95 LOC

Module estimate for M4: Login outcome (G6, G7, AC8, AC9, AC10). Preserve both registered login verbs and every existing response. Add handler startup ownership, cleanup, the private backend selector and one terminal failure boundary. Emit success at the finalizer return after all required writes.

**NOT in scope**: Changing backend authentication, limiter state, MFA verification, token refresh, form login, route registration, authorization producers and test file ownership.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | Handler lifecycle, backend selection and terminal emissions |

## Codebase Contract (Anti-Hallucination)

Verified on dev at `0e1b619` against §6. Recheck dependency-provided interfaces when their tasks land.

### Verified Imports

```python
from typing import Any
from aiohttp import web
from .abac.audit import AuditLog
from .conf import (
    ENABLE_AUDIT_LOG, AUDIT_BACKEND, AUDIT_OTEL_ENABLED, AUDIT_OTEL_INCLUDE_CLIENT_IP,
    AUDIT_LOGIN_FAILURES, AUDIT_LOGIN_SUCCESSES,
)
from .exceptions import (
    AuthException, FailedAuth, InvalidAuth, MFARefused, MFARequired, MfaSignal,
    TooManyAttempts, UserNotFound,
)
from .responses import JSONResponse
# Existing imports at auth.py:19,25,57,84–94,100. Extend in place using TASK-354.
# MFARequired and MFARefused at exceptions.py:171,199. AuditLog at abac/audit.py:189.
```

### Existing Signatures to Use

- `async AuthHandler.auth_startup(self, app)` (`navigator_auth/auth.py:212`)
- `async AuthHandler.on_cleanup(self, app)` (`navigator_auth/auth.py:270`)
- `async AuthHandler.api_login(self, request: web.Request) -> web.Response` (`navigator_auth/auth.py:1075`)
- `async AuthHandler.finalize_login(self, request: web.Request, userdata: Any) -> web.Response` (`navigator_auth/auth.py:1130`)
- `AuthHandler.get_auth_backend(self, request: web.Request)` (`navigator_auth/auth.py:529`)
- `async AuthHandler._login_token(self, request: web.Request)` (`navigator_auth/auth.py:553`)
- `async AuthHandler._backend_auth(self, request: web.Request, backend)` (`navigator_auth/auth.py:572`)
- `AuthHandler.auth_error(self, reason: dict=None, exception: Exception=None, status: int=400, headers: dict=None, content_type: str='application/json', code: Optional[str]=None, **kwargs) -> web.HTTPError` (`navigator_auth/auth.py:1521`)
- `MfaSignal` (`navigator_auth/exceptions.py:163`)
- `MFARequired` (`navigator_auth/exceptions.py:171`)
- `MFARefused` (`navigator_auth/exceptions.py:199`)
- `TooManyAttempts` (`navigator_auth/exceptions.py:96`)
- `async MfaHandler.verify(self, request: web.Request, services: Optional[MfaServices]) -> web.Response` (`navigator_auth/handlers/mfa.py:120`)
- `async LoginAttemptGuard.failure(self, request: web.Request, username: str) -> bool` (`navigator_auth/libs/login_attempts.py:155`)
- `JSONResponse(content: Any, status: int=200, headers: Optional[dict]=None, reason: Optional[str]=None, content_type: str='application/json') -> web.Response` (`navigator_auth/responses.py:114`)
- `AuthException` (`navigator_auth/exceptions.py:6`)
- `FailedAuth` (`navigator_auth/exceptions.py:84`)
- `InvalidAuth` (`navigator_auth/exceptions.py:78`)
- `UserNotFound` (`navigator_auth/exceptions.py:52`)
- `AuditLog` (`navigator_auth/abac/audit.py:189`)

`navigator_auth/auth.py:1379,1381,1425–1426` registers lifecycle and routes api_login and api_login_post. `navigator_auth/handlers/mfa.py:44,100,150` maps mfa_verify to POST /auth/mfa/verify and calls the same finalizer. Use TASK-354 keyword-only `log_login_failure(method, status_code, kind, peer_ip=None)`, `log_login_success(method, route, peer_ip=None)` and `aclose()`. Session errors span `auth.py:1162–1167` and the mandatory binding error is at :1245.

### Does NOT Exist

No _authenticate_login, _audit_login_failure or handler-owned audit logger exists on dev. LoginAttemptGuard counts credential attempts only. An opaque backend StreamResponse is insufficient proof of session creation.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.auth_startup",
    "sym:navigator_auth/auth.py#AuthHandler.on_cleanup",
    "sym:navigator_auth/auth.py#AuthHandler.api_login",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login",
    "sym:navigator_auth/auth.py#AuthHandler.get_auth_backend",
    "sym:navigator_auth/auth.py#AuthHandler._login_token",
    "sym:navigator_auth/auth.py#AuthHandler._backend_auth",
    "sym:navigator_auth/auth.py#AuthHandler.auth_error",
    "sym:navigator_auth/exceptions.py#MfaSignal",
    "sym:navigator_auth/exceptions.py#MFARequired",
    "sym:navigator_auth/exceptions.py#MFARefused",
    "sym:navigator_auth/exceptions.py#TooManyAttempts",
    "sym:navigator_auth/handlers/mfa.py#MfaHandler.verify",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.failure",
    "sym:navigator_auth/responses.py#JSONResponse",
    "sym:navigator_auth/exceptions.py#AuthException",
    "sym:navigator_auth/exceptions.py#FailedAuth",
    "sym:navigator_auth/exceptions.py#InvalidAuth",
    "sym:navigator_auth/exceptions.py#UserNotFound",
    "sym:navigator_auth/abac/audit.py#AuditLog"
  ]
}
```

## Implementation Notes

Uses TASK-354 login switches, AuditLog.log_login_failure, log_login_success and aclose in auth.py. No producer changes in the PDP are required.

| Terminal outcome | Category | Treatment |
|---|---|---|
| Cancellation, successful response, redirect or typed `MFARequired` challenge (normally 401) | — | No failure. Preserve cancellation and challenge responses including `Cache-Control: no-store`. |
| Failure during session or token finalization, HTTP 5xx including MFA unavailability, or unexpected exception | `service_error` | ERROR (17). Record the actual HTTP status or 500 for an unmapped exception, then preserve the original outcome. |
| HTTP 429 including `TooManyAttempts` | `rate_limited` | WARN (13). Preserve `Retry-After`, `X-AUTH-CODE`, body and cache headers. |
| Typed `MFARefused` with 4xx | `mfa_refused` | WARN. Never emit a challenge or refusal payload. |
| Unknown requested auth method or other 4xx excluding 401 and 403 | `invalid_request` | WARN. Never copy the method header. |
| Other terminal 401 or 403 including exhaustion of all backends | `rejected` | WARN. Use the same category for unknown accounts and wrong credentials. |

## Implementation Blueprint

### Steps (in order)

1. During startup resolve switches exactly as in §2. Borrow app['abac']._auditlog when available or create one logger if either outcome is enabled. Keep absent startup state safe and never construct per request. Wrap existing cleanup in finally so only the owning handler drains even after a backend error.
2. Move explicit selection, auth query and ordered fallback to _authenticate_login. Keep typed signal and 503 precedence, exception translations, empty-result denial and StreamResponse handling. Detect unknown method by registry membership without retaining the header. Keep request stage in local state so overlapping requests cannot affect each other.
3. Observe returned errors and raised HTTP exceptions through one terminal path. Apply the first matching row in Implementation Notes before flattening typed signals. Preserve MFA payload and no-store handling and the existing 429 construction including Retry-After, X-AUTH-CODE and cache policy. Return the original object or re-raise the same exception. Never swallow caller cancellation.
4. At the finalizer's last successful return, map only api_login and api_login_post to /api/v1/login and mfa_verify to /auth/mfa/verify. Emit once, after session, cookie and mandatory binding work. No success on redirects, opaque backend returns, failed writes, token refresh or challenges.
5. Read only the method, canonical route, status, kind and opted-in transport peer. Guard both calls against audit errors without reclassifying the outcome. Do not copy credentials, bodies, claims, headers, raw paths, tenant, session or user data.

### `navigator_auth/auth.py` (MODIFY)

```python
# REPLACE at navigator_auth/auth.py:1075 (grep -Fxc, occurrences: 1)
# `    async def api_login(self, request: web.Request) -> web.Response:`
from typing import Any
from aiohttp import web
from .abac.audit import AuditLog
from .conf import (
    ENABLE_AUDIT_LOG, AUDIT_BACKEND, AUDIT_OTEL_ENABLED, AUDIT_OTEL_INCLUDE_CLIENT_IP,
    AUDIT_LOGIN_FAILURES, AUDIT_LOGIN_SUCCESSES,
)
from .exceptions import (
    AuthException, FailedAuth, InvalidAuth, MFARefused, MFARequired, MfaSignal,
    TooManyAttempts, UserNotFound,
)
from .responses import JSONResponse

# Also extend these exact signatures in place (grep -Fxc, occurrences: 1 each).
# :212  `    async def auth_startup(self, app):`
# :270  `    async def on_cleanup(self, app):`
# :1130 `    async def finalize_login(self, request: web.Request, userdata: Any) -> web.Response:`
class AuthHandler:  # verified: navigator_auth/auth.py:121
    """Audit the final login outcome while preserving the original response contract."""

    async def auth_startup(self, app: web.Application) -> None:  # verified: navigator_auth/auth.py:212
        """Borrow or create the audit logger once when login auditing is active."""
        # FILL IN: Resolve active outcomes, borrow or create once after current startup (AC8).

    async def on_cleanup(self, app: web.Application) -> None:  # verified: navigator_auth/auth.py:270
        """Preserve existing cleanup and drain only handler-owned telemetry."""
        # FILL IN: Preserve event/backend cleanup and drain only owned audit in finally (AC4).

    async def api_login(self, request: web.Request) -> web.Response:  # verified: navigator_auth/auth.py:1075
        """Audit one terminal failure. Preserve MFA, redirects, throttling and cancellation."""
        # FILL IN: Use request-local stage, route returned and raised outcomes through one boundary (AC8–9).

    async def finalize_login(  # verified: navigator_auth/auth.py:1130
        self, request: web.Request, userdata: Any,
    ) -> web.Response:
        """Audit success only after session and required binding writes, preserving the response."""
        # FILL IN: Add one guarded success emission at the verified return below (AC10).

    async def _authenticate_login(self, request: web.Request) -> Any:
        """Preserve backend selection, fall-through, typed signals and empty-result denial."""
        # FILL IN: Move selection from :1081–1109 unchanged, retaining empty-result denial (AC9).

    async def _audit_login_failure(self, request: web.Request, status_code: int, kind: str) -> None:
        """Forward safe fields only. An audit failure cannot replace the original login outcome."""
        # FILL IN: Guard missing startup, peer extraction and forwarding. Never suppress cancellation (AC9).

# `        return response` occurs 4 times. Only :1245–1248 matches this context:
                    raise web.HTTPServiceUnavailable(
                        reason="Error Creating User Session: unable to persist refresh binding"
                    ) from err
        return response
# Insert before that return inside the success-only audit boundary:
        await audit.log_login_success(method=request.method, route=route, peer_ip=peer_ip)
# In _audit_login_failure, after the disabled and missing-startup checks:
        await audit.log_login_failure(
            method=request.method, status_code=status_code, kind=kind, peer_ip=peer_ip,
        )
```

**Why**: MFA verification bypasses api_login on completion. Keeping success at the final return and failure at the login route avoids double counting and preserves the existing login envelope.

### FILL IN checklist

- [ ] `navigator_auth/auth.py` — Handler lifecycle, backend selection and terminal emissions. Complete first-match classification, stage tracking, ownership and guarded emissions under AC4 and AC8–10.

## Acceptance Criteria

- [ ] AC8. At most one terminal failure across all backends for both verbs. Suppress intermediate attempts, redirects, typed challenges and cancellations. Distinguish finalizer 401 from authentication rejection.
- [ ] AC9. Preserve headers, body, cookies, exception identity and limiter behavior even when auditing raises or times out. Disabled or unstarted handlers remain usable.
- [ ] AC4, AC10. Direct and MFA-completed sessions each emit one success. Auth-only ownership and borrowed PDP cleanup never close the same sink twice.

## Validation Commands

- `pytest tests/test_mfa_auth_login_integration.py tests/test_mfa_verify.py -q`
- `pytest tests/test_login_attempts.py -q`

## Test Specification

Use the challenge/refusal fixtures at tests/test_mfa_auth_login_integration.py:85,96, the finalizer assertion at tests/test_mfa_verify.py:250 and the lockout and outage cases at tests/test_login_attempts.py:245,281. Run lockout regressions against isolated Redis. Report unavailable Redis as missing evidence. The separate outcome matrix must run without Redis.

## Agent Instructions

1. Use the FEAT-139 worktree provisioned by `$sdd-start TASK-356`. Read the approved spec and confirm dependencies are done in `sdd/tasks/index/audit-log-otel.json`.
2. Verify imports, signatures and anchor counts before editing. Refresh any stale contract first. Mark this task in-progress with its start time and commit only the index.
3. Complete every blueprint gap within the listed targets and §3 boundaries. Run the validation commands and save sanitized evidence in `artifacts/logs/`.
4. Commit only the declared changes. Use `parrot sdd task finalize` with real completion evidence and the exact implementation HEAD to record completion and move the task. Commit the resulting SDD state separately.

## Completion Note


- Task: TASK-356
- Feature: audit-log-otel
- Implementation SHA: 453ceb7546d7801b03219b9b00f97782192c09dc
- Closed at (UTC): 2026-12-26T19:04:12+00:00
- Fix commits: 26e534ce565b26eb96b280d884b8484ea9717476

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| model_feedback | coder-feedback:a72fd5819cee565cc8459426 (unexpected errors classified by wrapper status; fixed) |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 468s · Tokens: n/a |
| unchecked | route-level login outcomes are verified by TASK-357 |
