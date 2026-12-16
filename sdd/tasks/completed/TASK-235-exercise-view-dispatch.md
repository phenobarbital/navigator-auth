# TASK-235: Verify aiohttp dispatch, tenant isolation and bearer decisions

**Feature**: FEAT-119 — ABAC business actions for class-based views
**Spec**: `sdd/specs/abac-action-mixin.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-234
**Assigned-to**: unassigned

## Context

§4 integration cases. Real dispatch, evaluator selection and bearer context can diverge from isolated checks. Observe both the response and each service invocation.

## Scope

**Ladder**: R7 · reuses `PDP.is_allowed` verified: `navigator_auth/abac/pdp.py:737`, `_decide_policies` verified: `navigator_auth/decorators.py:1126`, and `policy_allows` tuple contract verified: `navigator_auth/decorators.py:1377`. Gap A in §6, query `rg 'class ABACMixin' navigator_auth` · est. ≈180 LOC (M1 total)

Add integration tests in the declared test module with per-test clients, users, policy sets and recording services.

**NOT in scope**: Production changes, shared conftest edits, live databases and documentation.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_abac_action_mixin.py` | MODIFY | Dispatch and real policy regression cases |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

- From TASK-234 reuse `pytest`, `aiohttp.web`, `unittest.mock.AsyncMock`, `navigator_auth.abac.ABACMixin` and `require_action`. Validate the new symbols after the dependency lands.
- `aiohttp.test_utils.TestServer` and `TestClient` (installed test_utils.py:228,263), `navigator.views.BaseView` (views/__init__.py:7), `unittest.mock.MagicMock`.
- `navigator_auth.abac.pdp` module, `navigator_auth.abac.pdp.PDP` (75), `navigator_auth.abac.decorators.scope_required` (136), `navigator_auth.abac.middleware.abac_middleware` (28), `tests.conftest.build_evaluator_from_dicts` (113).

### Existing Signatures to Use

- `build_evaluator_from_dicts(policy_dicts: list) -> PolicyEvaluator` adapts and loads real policies. `PDP(storage, policies=None, yaml_storage=None, evaluator=None)` accepts that evaluator. `PDP.setup(self, app)` registers startup, shutdown and middleware (536–557).
- `await pdp._get_tenant_evaluator(org_id, client_id)` may return the shared evaluator on DB failure (311). Toggle `pdp_module.ABAC_TENANT_SQL_FILTERING` like tests/test_tenant_sql_filtering.py:275. `PolicyEvaluator.check_access(self, ctx, resource_type, resource_name, action, env=None, owner_reports_to=None, org_id=1, client_id=1)` is synchronous (462).
- `scope_required(*scopes: str, content_type: str = "application/json") -> Callable`. `abac_middleware(request, handler)` skips OPTIONS. Installed aiohttp dispatch awaits a zero-argument method (web_urldispatcher.py:956–964). Navigator views/base.py:654 defines `BaseView.connect(self, request)`.
- TASK-234 supplies `require_action(action: str) -> Callable` and `ABACMixin` with §3 attributes.

### Does NOT Exist

No integration class or mixin on the planning base. No OAuth scope enforcement in the policy evaluator. No need for a new fixture module.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_abac_action_mixin.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:tests/conftest.py#build_evaluator_from_dicts",
    "sym:navigator_auth/abac/pdp.py#PDP",
    "sym:navigator_auth/abac/pdp.py#PDP.setup",
    "sym:navigator_auth/abac/pdp.py#PDP._get_tenant_evaluator",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.check_access",
    "sym:navigator_auth/abac/decorators.py#scope_required",
    "sym:navigator_auth/abac/middleware.py#abac_middleware"
  ]
}
```

## Implementation Notes

Uses ABACMixin and require_action from TASK-234 and extends its tests/test_abac_action_mixin.py after the initial writer. Keep storage local to each test. Restore module flags via monkeypatch so independent cases cannot affect each other.

## Implementation Blueprint

### Steps (in order)

1. Recheck the dependency anchor after TASK-234 to preserve the unit suite. Use local imports for new cases so the insertion is isolated.
2. Build real evaluators with separate named grants and recording services to distinguish a true denial from a missing route. Route the §2 views through TestClient and TestServer.
3. Exercise SQL on and off with the same names and paths to expose cross-tenant leakage. Simulate storage failure while a shared grant exists so an unsafe fallback would be observable.
4. Compare middleware and view decisions, bearer contexts and explicit scope checks separately to locate the source of each denial.

### `tests/test_abac_action_mixin.py` (MODIFY)

```python
# BEFORE `class TestActionUnit:` in tests/test_abac_action_mixin.py
# occurrences: 1 in TASK-234 CREATE blueprint. Recheck after dependency:
# grep -Fxc 'class TestActionUnit:' tests/test_abac_action_mixin.py
class TestActionDispatch:
    """Verify real policy decisions and observable view effects."""

    @pytest.mark.asyncio
    async def test_view_dispatch(self) -> None:
        """Exercise all three entry modes and framework behavior."""
        from aiohttp.test_utils import TestClient, TestServer
        from navigator.views import BaseView
        from navigator_auth.abac.middleware import abac_middleware

        # FILL IN: serve §2 views and verify dispatch, errors and counts (AC1–3,6).

    @pytest.mark.asyncio
    @pytest.mark.parametrize("sql_filtering", [False, True])
    async def test_named_tenant_isolation(
        self, monkeypatch: pytest.MonkeyPatch, sql_filtering: bool
    ) -> None:
        """Deny foreign grants and failed tenant lookups."""
        from unittest.mock import MagicMock
        from navigator_auth.abac import pdp as pdp_module
        from navigator_auth.abac.pdp import PDP
        from tests.conftest import build_evaluator_from_dicts

        monkeypatch.setattr(pdp_module, "ABAC_TENANT_SQL_FILTERING", sql_filtering)
        # FILL IN: vary org, client, global inheritance and storage errors (AC5).

    @pytest.mark.asyncio
    async def test_bearer_context(self) -> None:
        """Exercise assurance, cache separation and explicit OAuth scope checks."""
        from navigator_auth.abac.decorators import scope_required

        # FILL IN: reuse identity with changed token assurance and scopes (AC5).
```

**Why** — Separate test classes provide narrow validation commands while retaining the single test path required by §6. Factor repeated setup into private helpers in this file.

### FILL IN checklist

- [ ] Cover read-only, delete and anonymous callers, unrelated paths and invoice approval (AC1–3).
- [ ] Exercise duplicate names, negated denies, shared YAML/registered policies, missing named grants and SQL fallback (AC5).
- [ ] Check effective bearer identity, distinct cache keys and insufficient scopes (AC5).
- [ ] Assert handler counts, 405 Allow, passive and mapped OPTIONS, DB helper compatibility and handler exceptions (AC6).

## Acceptance Criteria

- [ ] AC1–3. Each §2 example reaches the service once on allow and zero times on denial. Also exercise direct calls, inherited and explicit super calls.
- [ ] AC5. Read cannot authorize deletion. Named restrictions never elevate. Filtering both named and negated lists honors each tenant axis, permits global inheritance and rejects non-global SQL fallback.
- [ ] AC5–6. Bearer assurance and scopes remain isolated. Coarse middleware denial stops dispatch. Explicit URI grants still require the business decision. Framework behavior survives.

## Validation Commands

- `pytest tests/test_abac_action_mixin.py::TestActionDispatch -q`

## Test Specification

Use aiohttp test dispatch and real ABAC policies. Verify all examples in §2
with recording services. Exercise direct calls on a plain class, an inherited
CRUD method, `BaseView` subclass with `connect()`, passive `OPTIONS`, explicit
`OPTIONS`, 405 and handler exceptions. Test bearer assurance (`effective_userinfo`),
evaluator cache-key separation by token scopes, composition with `@scope_required`,
conflicting allow/deny, `abac_middleware` co-existence with explicit `uri:*`
grants, and a named `abac_policy` restriction that fails after a general grant.
Test cross-tenant `abac_policy` isolation in **both** default mode (shared
evaluator with YAML/registered/DB policies for multiple tenants) and
`ABAC_TENANT_SQL_FILTERING = True` mode (same URI and policy name across
tenants, plus a tenant DB lookup failure that must reject shared-evaluator
fallback). Check the handler call count on every denial.

Use a user with read only, another with delete and an unauthenticated caller.
Split grants into distinct policies on `uri:/api/v2/admin/users**` (double-star
glob so `rs_pep` covers `/api/v2/admin/users/42`) and include an unrelated path.
Use a separate approval policy for invoices. Assert the actual action received
by the PDP and the number of handler invocations.

## Agent Instructions

1. Use the FEAT-119 feature worktree. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-action-mixin.json`.
2. Recheck imports, signatures and anchors before editing. Record any drift first.
3. Follow the SDD start procedure, complete every blueprint gap and run the validation command. Keep logs under `artifacts/logs/`.
4. Commit only declared changes. Use `parrot sdd task finalize` with actual validation evidence and the implementation HEAD for completion.

## Completion Note


- Task: TASK-235
- Feature: abac-action-mixin
- Implementation SHA: 78f752b17b98e67b4d56d8f91b31251a9d4f9339
- Closed at (UTC): 2026-12-16T20:35:42+00:00
- Fix commits: 78f752b17b98e67b4d56d8f91b31251a9d4f9339

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-terra x2 then gpt-5.6-luna · Backend: codex · Attempts: 3 · Duration: 829.6s · Tokens: n/a. Tests fixed by orchestrator; TASK-234 mixin arity bug fixed in d102f53 (feedback coder-feedback:a1ef6d5218f78a2ef3d0a31f) |
