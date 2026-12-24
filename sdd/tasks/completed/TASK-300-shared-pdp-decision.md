# TASK-300: Share one PDP decision path with the ABAC mixin

**Feature**: FEAT-132 — ABAC mixin follow-ups
**Spec**: `sdd/specs/abac-mixin-tech-debt.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:588cbbfab8ad`

---

## Context

Spec §3 Module 1. With `ABAC_TENANT_SQL_FILTERING` on, `mixin._evaluate` repeats the tail of `PDP.is_allowed` and
reads private PDP members. Both must decide through one public method.

---

## Scope

**Ladder**: R7 · reuses `PDP.is_allowed` (`navigator_auth/abac/pdp.py:807`), `PDP._get_tenant_evaluator` (`navigator_auth/abac/pdp.py:345`) · est. 40 LOC

- Add `PDP.evaluate_resource` and make `PDP.is_allowed` delegate to it.
- Make `mixin._evaluate` call it once, for both tenant modes.
- Update the `_PDP` double and its assertions in `tests/test_abac_action_mixin.py`.
- Add `tests/test_pdp_evaluate_resource.py`.

**NOT in scope**: `PDP.authorize`, `filter_files`, `filter_obj`; the `_index` lookup of the named restriction; new guard tests or docs (TASK-302); enforcing `conditions` in the engine.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/pdp.py` | MODIFY | New `evaluate_resource`; `is_allowed` delegates |
| `navigator_auth/abac/mixin.py` | MODIFY | One call replaces both branches |
| `tests/test_abac_action_mixin.py` | MODIFY | PDP double and assertions |
| `tests/test_pdp_evaluate_resource.py` | CREATE | Unit tests of the shared method |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
# already imported in navigator_auth/abac/pdp.py: Optional, Union, Any, Tuple, web, PolicyResponse,
# PolicyEvaluator, ResourceType, AccessDenied, EvalContext, ABAC_TENANT_SQL_FILTERING
from navigator_auth.abac.pdp import PDP                        # verified: navigator_auth/abac/pdp.py:91
from navigator_auth.abac.context import EvalContext            # verified: navigator_auth/abac/pdp.py:30
from navigator_auth.abac.policies.resources import ResourceType  # verified: navigator_auth/abac/pdp.py:27
from tests.conftest import build_evaluator_from_dicts          # verified: tests/conftest.py:113
```

### Existing Signatures to Use
```python
# navigator_auth/abac/pdp.py
async def _get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:  # line 345; returns self._evaluator when the build fails
async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:  # line 384
def _debug_authorization(self, request, user, action, resource, result):               # line 712
async def auditlog(self, answer, user):                                                 # line 748
async def is_allowed(self, request, session=None, user=None, org_id=None, client_id=None, **kwargs):  # line 807
# navigator_auth/abac/policies/evaluator.py
def check_access(self, ctx, resource_type, resource_name, action, env=None, owner_reports_to=None, org_id=1, client_id=1) -> EvaluationResult:  # line 520
# navigator_auth/abac/errors.py
def AccessDenied(reason, **kwargs) -> web.HTTPError:   # line 83 — a FUNCTION that returns web.HTTPForbidden
```

### Does NOT Exist
- ~~`PDP.evaluate_resource`~~ — this task creates it.
- ~~`AccessDenied` as an exception class~~ — `pytest.raises(AccessDenied)` fails; assert `web.HTTPForbidden`.
- ~~`PDP.get_tenant_evaluator`~~ — only the private `_get_tenant_evaluator` and the synchronous `get_evaluator_for`.

---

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
      "path": "navigator_auth/abac/mixin.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_abac_action_mixin.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_pdp_evaluate_resource.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP.is_allowed",
    "sym:navigator_auth/abac/mixin.py#_evaluate"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Read the module global `ABAC_TENANT_SQL_FILTERING` at call time; tests patch it on `navigator_auth.abac.pdp`.
- `is_allowed` must keep its result, its fallback to the shared evaluator and its audited `user`.

---

## Implementation Blueprint

### Steps (in order)
1. Insert `evaluate_resource` before `is_allowed` — *why*: it is the extracted tail of that method.
2. Replace the tail of `is_allowed` with a delegation — *why*: one decision path.
3. Replace both branches in `mixin._evaluate` — *why*: the mixin must not know about tenant modes or private PDP members.
4. Move the `_PDP` double to `evaluate_resource` — *why*: the mixin no longer calls `is_allowed`.
5. Write `tests/test_pdp_evaluate_resource.py`.

### `navigator_auth/abac/pdp.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '    async def is_allowed(' navigator_auth/abac/pdp.py)
# BEFORE — insert above `    async def is_allowed(` (verified: navigator_auth/abac/pdp.py:807)
    async def evaluate_resource(
        self,
        request: web.Request,
        ctx: EvalContext,
        resource_type: Union[ResourceType, str],
        resource_name: str,
        action: str,
        *,
        user: Any = None,
        owner_reports_to: Optional[str] = None,
        require_tenant_evaluator: bool = False,
    ) -> Tuple[PolicyResponse, PolicyEvaluator]:
        """Decide one action on one resource and audit the decision.

        Args:
            request: The incoming HTTP request (used for diagnostics only).
            ctx: Evaluation context carrying the resolved tenant pair.
            resource_type: Resource type, or a string for custom types.
            resource_name: Resource name matched against the policies.
            action: Qualified action.
            user: User recorded in the audit log; ``ctx.user`` when omitted.
            owner_reports_to: Optional manager of the resource owner.
            require_tenant_evaluator: Deny instead of using the shared evaluator when
                the evaluator of a non-global tenant cannot be built.

        Returns:
            The decision and the evaluator that took it, so callers can apply further
            checks against the same policies.

        Raises:
            web.HTTPForbidden: ``require_tenant_evaluator`` is set and the tenant
                evaluator is unavailable.
        """
        if ABAC_TENANT_SQL_FILTERING:
            evaluator = await self._get_tenant_evaluator(ctx.org_id, ctx.client_id)
            is_global = (ctx.org_id, ctx.client_id) == (1, 1)
            if require_tenant_evaluator and not is_global and evaluator is self._evaluator:
                raise AccessDenied("Access Denied: tenant policies are unavailable")
        else:
            evaluator = self._evaluator

        result = evaluator.check_access(
            ctx,
            resource_type,
            resource_name,
            action,
            owner_reports_to=owner_reports_to,
            org_id=ctx.org_id,
            client_id=ctx.client_id,
        )
        response = PolicyResponse(
            effect=result.effect, response=result.reason, rule=result.matched_policy or "default", actions=[action]
        )
        audited = user if user is not None else ctx.user
        self._debug_authorization(request, audited, action, f"{resource_type}:{resource_name}", result)
        await self.auditlog(response, audited)
        return response, evaluator

```
```python
# In is_allowed: keep everything up to and including the line
#             raise ValueError(f"Invalid type for Resource: {obj}:{type(obj)}")
# occurrences: 1 (verified: grep -cF 'Invalid type for Resource' navigator_auth/abac/pdp.py; line 849)
# REPLACE the rest of the method (lines 851-874, through its `return response`) with:
        response, _ = await self.evaluate_resource(
            request, ctx, rtype, rname, action, user=user, owner_reports_to=owner_reports_to
        )
        return response
```
**Why this shape**: the evaluator is returned because the named restriction must use the policies that took the primary
decision. The flag is off by default so `is_allowed` keeps its fallback. Do not touch the other three
"Select evaluator" blocks.

### `navigator_auth/abac/mixin.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'if pdp_module.ABAC_TENANT_SQL_FILTERING:' navigator_auth/abac/mixin.py; line 97)
# REPLACE from `resource = f"uri:{request.path}"` through `evaluator = getattr(pdp, "_evaluator", None)` with:
        response, evaluator = await pdp.evaluate_resource(
            request,
            ctx,
            ResourceType.URI,
            resource_name=request.path,
            action=qualified,
            require_tenant_evaluator=True,
        )
# and DELETE the now unused line `from navigator_auth.abac import pdp as pdp_module` (line 83)
```
**Why**: keyword arguments keep the test assertions readable. The `except Exception` below still denies on failure.

### `tests/test_abac_action_mixin.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'self.is_allowed = AsyncMock(return_value=response)' tests/test_abac_action_mixin.py; line 32)
# REPLACE lines 32-33 with:
        self._evaluator = object()
        self.evaluate_resource = AsyncMock(return_value=(response, self._evaluator))
# FILL IN: rename the assertions on pdp.is_allowed (lines 88-90, 112, 117, 444, 448, 452, 522) to
# pdp.evaluate_resource; kwargs["resource"] == "uri:/items/4" becomes kwargs["resource_name"] == "/items/4"
# — bounded by: no assertion is removed or weakened.
```
**Why**: `test_view_dispatch` replaces its stub with a real `PDP`; leave it alone.

### `tests/test_pdp_evaluate_resource.py` (CREATE)
```python
"""PDP.evaluate_resource: the decision path shared by is_allowed and ABACMixin."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.abac import pdp as pdp_module
from navigator_auth.abac.context import EvalContext
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.conf import AUTH_SESSION_OBJECT
from tests.conftest import build_evaluator_from_dicts

USERINFO = {"username": "alice", "groups": ["members"]}
POLICY = {
    "name": "item_read",
    "effect": "ALLOW",
    "resource": ["uri:/items**"],
    "actions": ["item:read"],
    "groups": ["members"],
}

# FILL IN: test_is_allowed_delegates, test_returns_deciding_evaluator (filtering off and on),
# test_tenant_fallback (default falls back; require_tenant_evaluator=True raises web.HTTPForbidden for tenant
# (9, 3); tenant (1, 1) never raises) — bounded by AC1, AC3, AC4. Build the PDP with
# PDP(storage=MagicMock(), evaluator=build_evaluator_from_dicts([POLICY])), replace pdp._build_tenant_evaluator
# with an AsyncMock, patch pdp_module.ABAC_TENANT_SQL_FILTERING and socket.gethostbyname with monkeypatch, and
# replace pdp.auditlog with an AsyncMock to count audits.
```
**Why**: a real evaluator proves the decision; only the tenant build is replaced.

### FILL IN checklist
- [ ] `tests/test_abac_action_mixin.py` — assertions renamed, none weakened
- [ ] `tests/test_pdp_evaluate_resource.py` — three tests; AC1, AC3, AC4

---

## Acceptance Criteria

- [ ] `grep -nE '_get_tenant_evaluator|_debug_authorization|pdp\._evaluator|ABAC_TENANT_SQL_FILTERING' navigator_auth/abac/mixin.py` prints nothing (AC2).
- [ ] `PDP.is_allowed` has no evaluator selection of its own (AC1).
- [ ] A non-global tenant without evaluator is denied by the mixin and still served by `is_allowed` (AC4).
- [ ] The Validation Commands pass.

---

## Validation Commands

- `pytest tests/test_pdp_evaluate_resource.py -q`
- `pytest tests/test_abac_action_mixin.py -q`
- `pytest tests/test_policy_allows.py tests/test_check_access.py tests/test_tenant_sql_filtering.py -q`

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug abac-mixin-tech-debt --feature-id FEAT-132`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/abac-mixin-tech-debt.json`
4. **Verify the Codebase Contract** before writing any code; if a line number moved, re-locate the anchor and update the contract first
5. **Update status** in `sdd/tasks/index/abac-mixin-tech-debt.json` → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** from the Implementation Blueprint; complete every `# FILL IN:` marker; never change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-300 abac-mixin-tech-debt verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-300
- Feature: abac-mixin-tech-debt
- Implementation SHA: ee43e421925dafc517f978c1643d7f5a8e364003
- Closed at (UTC): 2026-12-24T03:47:17+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 2 (attempt 1 glm rejected, feedback coder-feedback:f27893fddca233890cf4cc5c) · Duration: 359.9s · Tokens: n/a |
