# TASK-355: Forward PDP and guard context and drain the owned sink

**Feature**: FEAT-139 - Audit access decisions and failed logins with OpenTelemetry and Grafana
**Spec**: `sdd/specs/audit-log-otel.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-354
**Assigned-to**: unassigned

## Context

M3 must use the tenant and actor already selected by the authorization code. Existing primary calls omit the tenant keyword. Preserve that omission even when the export contains a resolved pair.

## Scope

**Ladder**: R7 · reuses `navigator_auth/abac/pdp.py:752` and `navigator_auth/handlers/guards.py:464`. Does NOT Exist context forwarding (query: `rg '_audit_context' navigator_auth/abac navigator_auth/handlers/guards.py`). The framework cannot infer the selected policy scope or actor. · est. ~55 LOC

Module estimate for M3: Decision producers (G2, G3, G4, AC2, AC5, AC6). Adapt the three PDP sites and guard audit boundary, register PDP cleanup and verify real dual dispatch. Keep extraction defensive, especially for explicit None actors and fallback guard sessions.

**NOT in scope**: Changing the evaluator, guard bypasses, actor arguments, tenant header trust configuration, storage shutdown, primary messages or the operator guide.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/pdp.py` | MODIFY | Forward context from all three decisions and install cleanup |
| `navigator_auth/handlers/guards.py` | MODIFY | Use resolved guard scope and a borrowed sink |
| `tests/test_audit_otel.py` | MODIFY | Exercise all sources and cleanup |

## Codebase Contract (Anti-Hallucination)

Verified on dev at `0e1b619` against §6. Recheck dependency-provided interfaces when their tasks land.

### Verified Imports

```python
from typing import Any, Optional
from aiohttp import web
from .audit import AuditContext, AuditLog  # pdp.py:36 plus TASK-354
from .context import EvalContext  # pdp.py:30
from .policies import PolicyEffect, PolicyResponse  # pdp.py:19–23
from .policies.resources import ResourceType  # pdp.py:28
# guards.py:20–22 plus context.py:30
from ..abac.audit import AuditContext, AuditLog
from ..abac.context import _resolve_tenant
from ..abac.policies import PolicyEffect
from ..abac.policies.abstract import PolicyResponse
# Tests
import pytest
from navigator_auth.abac.pdp import PDP
from navigator_auth.handlers.guards import OwnerOrSuperuserGuard
```

### Existing Signatures to Use

- `PDP.setup(self, app: web.Application)` (`navigator_auth/abac/pdp.py:607`)
- `async PDP.on_shutdown(self, app: web.Application)` (`navigator_auth/abac/pdp.py:510`)
- `async PDP.authorize(self, request: web.Request, session: SessionData=None, user: Any=None, effect: PolicyEffect=PolicyEffect.ALLOW)` (`navigator_auth/abac/pdp.py:648`)
- `async PDP.auditlog(self, answer, user)` (`navigator_auth/abac/pdp.py:752`)
- `async PDP.evaluate_resource(self, request: web.Request, ctx: EvalContext, resource_type: Union[ResourceType, str], resource_name: str, action: str, *, user: Any=_CTX_USER, owner_reports_to: Optional[str]=None, require_tenant_evaluator: bool=False) -> Tuple[PolicyResponse, PolicyEvaluator]` (`navigator_auth/abac/pdp.py:811`)
- `async PDP.filter_obj(self, request: web.Request, objects: Union[str, list], _type: str, session: SessionData=None, user: Any=None, effect: PolicyEffect=PolicyEffect.ALLOW)` (`navigator_auth/abac/pdp.py:918`)
- `async OwnerOrSuperuserGuard._session_info(self) -> tuple[Any, dict, Any]` (`navigator_auth/handlers/guards.py:91`)
- `async OwnerOrSuperuserGuard.audit_decision(self, action: str, allowed: bool, owner_id: Optional[int], reason: str) -> None` (`navigator_auth/handlers/guards.py:428`)
- `_resolve_tenant(request: web.Request, userinfo: Any, org_id: Any, client_id: Any) -> tuple[int, int]` (`navigator_auth/abac/context.py:30`)
- `EvalContext` (`navigator_auth/abac/context.py:217`)
- `PolicyEffect` (`navigator_auth/abac/policies/abstract.py:11`)
- `PolicyResponse` (`navigator_auth/abac/policies/abstract.py:19`)
- `ResourceType` (`navigator_auth/abac/policies/resources.py:15`)
- `PolicyAdapter` (`navigator_auth/abac/policies/adapter.py:34`)
- `async AuditLog.log(self, answer, status, user, *, tenant: str=None)` (`navigator_auth/abac/audit.py:277`)

These signatures describe dev before TASK-354 adds `context: AuditContext | None = None` to AuditLog.log and adds `AuditLog._for_guard()` and `await audit.aclose()`. See `pdp.py:126` for ownership, `context.py:286–288` for the resolved pair and `guards.py:192,280,452–465` for action overrides, protected-group policy and actor selection. `tests/test_pdp_evaluate_resource.py:118`, `tests/test_pdp_shutdown.py:25` and `tests/unit/handlers/test_owner_superuser_guard.py:302` pin absent actor, cancellation and write failures.

### Does NOT Exist

No _audit_context producer or PDP.on_cleanup exists at baseline. The guard constructs a temporary AuditLog and its existing response contains raw reason and owner data. Never forward that response to the queue.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/pdp.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/guards.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_audit_otel.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP.setup",
    "sym:navigator_auth/abac/pdp.py#PDP.on_shutdown",
    "sym:navigator_auth/abac/pdp.py#PDP.authorize",
    "sym:navigator_auth/abac/pdp.py#PDP.auditlog",
    "sym:navigator_auth/abac/pdp.py#PDP.evaluate_resource",
    "sym:navigator_auth/abac/pdp.py#PDP.filter_obj",
    "sym:navigator_auth/handlers/guards.py#OwnerOrSuperuserGuard._session_info",
    "sym:navigator_auth/handlers/guards.py#OwnerOrSuperuserGuard.audit_decision",
    "sym:navigator_auth/abac/context.py#_resolve_tenant",
    "sym:navigator_auth/abac/context.py#EvalContext",
    "sym:navigator_auth/abac/policies/abstract.py#PolicyEffect",
    "sym:navigator_auth/abac/policies/abstract.py#PolicyResponse",
    "sym:navigator_auth/abac/policies/resources.py#ResourceType",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter",
    "sym:navigator_auth/abac/audit.py#AuditLog.log"
  ]
}
```

## Implementation Notes

Requires TASK-354 AuditContext, AuditLog.log(context=...), _for_guard and aclose. Extends its projection cases in tests/test_audit_otel.py. The new tests and fallback extraction still require implementation judgment, so this task has no Delegation Contract.

## Implementation Blueprint

### Steps (in order)

1. Add private best-effort extraction inside the audit boundary. Limit context to scalar candidates from the evaluated objects, request method, resolved route template and transport peer. On extraction failure retain the known source and attempt the primary once. Keep the existing PolicyEffect conversion, notice and error isolation.
2. Attach authorize, resource and filter at the exact sites below. Use ctx.org_id and ctx.client_id even for 1:1. Keep the local action and matched rule. Send URI type without a path. Only pass numeric or UUID non-URI resource identifiers. Preserve the _CTX_USER distinction and the existing single filter summary, including mixed results. Keep early exits before audit.
3. Resolve guard scope with _resolve_tenant(self.request, userinfo, None, None). Pass only the validated session ID as actor fallback. Use the actual applicable policy including action overrides and protected group decisions. Keep user or actor for the existing primary and omit owner, raw reason and independent header reads. Sanitize fallback initialization failures.
4. Register cleanup separately from shutdown to avoid losing the drain if storage close fails. Drive both signals explicitly in the error test. Keep borrowing and PID-local guard ownership distinct.
5. Append integration tests with fake SQL and a capturing sink to prove counts, safe fields and failure isolation without a real collector.

### `navigator_auth/abac/pdp.py` (MODIFY)

```python
# REPLACE at navigator_auth/abac/pdp.py:752 (grep -Fxc, occurrences: 1)
# `    async def auditlog(self, answer, user):`
# Replace `from .audit import AuditLog` (:36, occurrences: 1).
from .audit import AuditContext, AuditLog

# PDP.setup AFTER `        self.app.on_shutdown.append(self.on_shutdown)` (:621, occurrences: 1).
        self.app.on_cleanup.append(self.on_cleanup)

    async def on_cleanup(self, app: web.Application) -> None:
        """Close the PDP audit sink after requests drain."""
        await self._auditlog.aclose()

    async def auditlog(
        self, answer: PolicyResponse, user: Any, *, context: AuditContext | None = None,
    ) -> None:
        """Preserve the audited actor, effect and the existing failure boundary."""
        try:
            self.logger.notice(f"Policy: {answer}")
            await self._auditlog.log(answer, PolicyEffect(answer.effect).name, user, context=context)
        except Exception:
            self.logger.warning("Error saving policy Log")

# `        await self.auditlog(response, user)` occurs twice. Match these exact contexts.
# :705–706
        self._debug_authorization(request, user, action, request.path, result)
        await self.auditlog(response, user)
# :966–968
            actions=[f"{_type}:read"],
        )
        await self.auditlog(response, user)
# :866 (occurrences: 1)
        await self.auditlog(response, audited)
# FILL IN: add context= to each existing call, preserving positional actors (AC2).
# Build from source, ctx pair, local action, resource and matched template inside
# a guarded extraction path. Never evaluate an unsafe expression before that guard.
```

**Why**: The identical user calls represent different decisions. Attaching metadata to the existing calls preserves evaluation order and the number of records.

### `navigator_auth/handlers/guards.py` (MODIFY)

```python
# REPLACE at navigator_auth/handlers/guards.py:464 (grep -Fxc, occurrences: 1)
# `            auditlog = getattr(pdp, "_auditlog", None) or AuditLog()`
# Replace `from ..abac.audit import AuditLog` (:20, occurrences: 1).
from ..abac.audit import AuditContext, AuditLog
from ..abac.context import _resolve_tenant

# Keep the enclosing method and existing session, answer and PDP lookup (:428, occurrences: 1).
    async def audit_decision(
        self, action: str, allowed: bool, owner_id: Optional[int], reason: str,
    ) -> None:
        """Audit a decision without exposing target or reason to telemetry."""
        # Inside the existing try, after the pdp lookup:
            auditlog = getattr(pdp, "_auditlog", None) or AuditLog._for_guard()
            context: AuditContext = {"source": "guard", "action": action}
            # FILL IN: best-effort pair, session ID, policy and HTTP context per AC2.
            await auditlog.log(answer, "ALLOW" if allowed else "DENY", user or actor, context=context)
        # FILL IN: retain outer isolation and sanitize diagnostics on initialization errors (AC4).
```

**Why**: The session ID can differ from both the target and the display name. Guard fallback shares only export state, leaving temporary primary behavior intact.

### `tests/test_audit_otel.py` (MODIFY)

```python
# APPEND AFTER `# End of projection cases` from TASK-354 (grep -Fxc in its blueprint, occurrences: 1).
# Recheck grep -Fxc after TASK-354 lands. Merge imports at the top.
from navigator_auth.abac.pdp import PDP
from navigator_auth.handlers.guards import OwnerOrSuperuserGuard

@pytest.mark.asyncio
async def test_decision_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify decision sources."""
    # FILL IN: exercise the cases in Test Specification below for AC2.

@pytest.mark.asyncio
async def test_dual_write_and_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dual write and cleanup."""
    # FILL IN: exercise the cases in Test Specification below for AC4.
```

**Why**: Use real producer methods with synthetic actor 42 in two tenant pairs to detect accidental cross-tenant reuse.

### FILL IN checklist

- [ ] `navigator_auth/abac/pdp.py` — Forward context from all three decisions and install cleanup. Disambiguate both user call sites and preserve the audited resource actor under AC2.
- [ ] `navigator_auth/handlers/guards.py` — Use resolved guard scope and a borrowed sink. Isolate extraction and select the session actor under AC2 and AC4.
- [ ] `tests/test_audit_otel.py` — Exercise all sources and cleanup. Prove one offer and write per existing call plus cleanup under AC2–4.

## Acceptance Criteria

- [ ] AC2. Preserve direct calls, all three PDP decisions and guard counts. Explicit None, global fallback, owner bypass, empty filters and mixed results keep their baseline behavior.
- [ ] AC2–4. A blocked sink cannot stall authorization. Malformed extraction or sink failure leaves the primary intact. Neither peer spoofing nor injected owner and reason strings appear in telemetry.
- [ ] AC4–5. Verify cleanup after storage failure, one fallback sink and bounded exit hook per process, borrowed ownership and unchanged scoped SQL reads.

## Validation Commands

- `pytest tests/test_audit_otel.py::test_decision_sources tests/test_audit_otel.py::test_dual_write_and_cleanup -q`
- `pytest tests/test_pdp_evaluate_resource.py tests/test_pdp_shutdown.py tests/unit/handlers/test_owner_superuser_guard.py -q`

## Test Specification

- `test_decision_sources` — Exercise each source, global and non-global pairs, actor versus target, explicit None, batch counts, borrowed sink and no-PDP repeated guard calls.
- `test_dual_write_and_cleanup` — Drive real PDP and guard audit calls with fake SQL and a capturing sink. Verify one primary and one offer per call, unchanged tenant queries, and drain on aiohttp cleanup even after a storage shutdown error.

## Agent Instructions

1. Use the FEAT-139 worktree provisioned by `$sdd-start TASK-355`. Read the approved spec and confirm dependencies are done in `sdd/tasks/index/audit-log-otel.json`.
2. Verify imports, signatures and anchor counts before editing. Refresh any stale contract first. Mark this task in-progress with its start time and commit only the index.
3. Complete every blueprint gap within the listed targets and §3 boundaries. Run the validation commands and save sanitized evidence in `artifacts/logs/`.
4. Commit only the declared changes. Use `parrot sdd task finalize` with real completion evidence and the exact implementation HEAD to record completion and move the task. Commit the resulting SDD state separately.

## Completion Note


- Task: TASK-355
- Feature: audit-log-otel
- Implementation SHA: 0ace225bc9bdf81ec30d17be76b6db4abd7b0b8f
- Closed at (UTC): 2026-12-26T19:04:11+00:00
- Fix commits: 07c8d6b2ec942b406c25b6a383fb6796501b41be

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| model_feedback | coder-feedback:796e13bb761f0d6d7c4e1732 (guard primary record changed; fixed) |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 516s · Tokens: n/a |
