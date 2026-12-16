# TASK-234: Bind view actions to a shared ABAC decision and test the public API

**Feature**: FEAT-119 — ABAC business actions for class-based views
**Spec**: `sdd/specs/abac-action-mixin.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

§§2–3. A URI grant alone cannot distinguish reading a user from deleting one. Resolve the business action at method entry and share one decision path with inline checks.

## Scope

**Ladder**: R7 · reuses `PDP.is_allowed` verified: `navigator_auth/abac/pdp.py:737`, `_decide_policies` verified: `navigator_auth/decorators.py:1126`, and `policy_allows` tuple contract verified: `navigator_auth/decorators.py:1377`. Gap A in §6, query `rg 'class ABACMixin' navigator_auth` · est. ≈180 LOC (M1 total)

Implement M1, package exports, isolated unit tests and import-order checks. Apply §2 declaration rules at decoration, class construction and runtime respectively.

**NOT in scope**: Middleware changes, new caches, changes to PDP or row guards, live dispatch tests and the guide.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/mixin.py` | CREATE | Configuration, guard and decision path |
| `navigator_auth/abac/__init__.py` | MODIFY | Public imports |
| `tests/test_abac_action_mixin.py` | CREATE | Unit and import-order cases |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

- Standard library `collections.abc.Callable`, `Mapping`, `types.MappingProxyType`, `functools.wraps`, `inspect.getattr_static`, `inspect.iscoroutinefunction`, `inspect.signature`, `unittest.mock.AsyncMock`, `subprocess` and `sys`. Use `aiohttp.hdrs`, `aiohttp.web`, `aiohttp.test_utils.make_mocked_request` and `pytest` (pyproject.toml:43,102–103).
- `navigator_auth.abac.policies` exports `Environment`, `PolicyEffect` and `PolicyResponse`. `ResourceType` lives in `navigator_auth.abac.policies.resources:15`.
- Import `navigator_auth.decorators` helpers locally (lines 1023–1032,1126,1236), `navigator_auth.backends.noauth.AnonymousUser` (17) and the `navigator_auth.abac.pdp` module lazily. Read its SQL flag each call.
- Planned here: `.mixin.ABACMixin` and `.mixin.require_action`, then the same two from `navigator_auth.abac` in tests. Existing `Policy` and `PolicyEffect` exports stay intact.

### Existing Signatures to Use

- `_get_pdp(request)`, `await _abac_eval_context(request)`, `_pdp_policies(pdp)`, `_decide_policies(named, negated, ctx, env, action, resource, resource_type, request_path=None) -> tuple` (allowed, response). `policy_allows` at decorators.py:1377 supplies the three-value public result pattern only.
- `PDP.is_allowed(self, request, session=None, user=None, org_id=None, client_id=None, **kwargs)` (pdp.py:737). Pass context session, user and tenant pair plus `resource=f"uri:{request.path}"` and qualified `action` to avoid the HTTP fallback at 758.
- §7 SQL path: `await pdp._get_tenant_evaluator(org_id, client_id)` (311), `PolicyEvaluator.check_access(self, ctx, resource_type, resource_name, action, env=None, owner_reports_to=None, org_id=1, client_id=1)` (policies/evaluator.py:462), `PolicyIndex.get_all_by_name(self, name)` (137). Mirror response, debug and audit wiring at pdp.py:798–804.
- `EvalContext(request, user, userinfo, session, *args, org_id=None, client_id=None, **kwargs)` (context.py:168) carries effective identity and tenant. `PolicyEffect.ALLOW` is required explicitly (policies/abstract.py:11).

### Does NOT Exist

No ABACMixin, require_action, abac_actions or abac_enforce in navigator_auth at planning time. The existing named-policy finder does not tenant-filter. No action test module exists.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/mixin.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/abac/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_abac_action_mixin.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP.is_allowed",
    "sym:navigator_auth/abac/pdp.py#PDP._get_tenant_evaluator",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.check_access",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex.get_all_by_name",
    "sym:navigator_auth/abac/context.py#EvalContext",
    "sym:navigator_auth/decorators.py#_get_pdp",
    "sym:navigator_auth/decorators.py#_abac_eval_context",
    "sym:navigator_auth/decorators.py#_pdp_policies",
    "sym:navigator_auth/decorators.py#_decide_policies",
    "sym:navigator_auth/decorators.py#policy_allows",
    "sym:navigator_auth/backends/noauth.py#AnonymousUser",
    "sym:navigator_auth/abac/policies/abstract.py#PolicyEffect",
    "sym:navigator_auth/abac/policies/abstract.py#PolicyResponse",
    "sym:navigator_auth/abac/policies/environment.py#Environment",
    "sym:navigator_auth/abac/policies/resources.py#ResourceType",
    "sym:navigator_auth/abac/policies/policy.py#Policy"
  ]
}
```

## Implementation Notes

Owns the initial mixin, package exports and unit test module. Existing PDP and request helpers are read-only. Keep the private decision independent of mixin inheritance so standalone decorators work. Catch authorization failures only. Let cancellation and handler exceptions propagate.

## Implementation Blueprint

### Steps (in order)

1. Validate trusted class declarations and action syntax per §2 to prevent malformed configuration silently enabling access. Merge declared maps in reverse MRO into a fresh immutable mapping.
2. Use static inspection and wraps to protect inherited async instance handlers once on the consuming class. Track original targets and decorator metadata so dynamic child configuration wins without mutating bases. Explicit super calls are independent.
3. Build the identity and decision path before wiring entry guards so no side effect precedes authorization. Under SQL filtering resolve exactly once and use direct check_access for both tenant safety and consistency with §7. Otherwise use is_allowed and the shared index.
4. Apply any named restriction only after explicit ALLOW. Fetch every exact name and negated DENY, using policy lists only for indexless stubs. Filter both lists on each tenant axis (1 or current ID), then call _decide_policies with Environment(), ResourceType.URI and raw path. Require a matching named grant.
5. Export the API and test isolated import orders to catch initialization cycles.

### `navigator_auth/abac/mixin.py` (CREATE)

```python
"""Business action checks for async view methods."""
from collections.abc import Callable, Mapping
from functools import wraps
from inspect import getattr_static, iscoroutinefunction, signature
from types import MappingProxyType

from aiohttp import hdrs, web

from .policies import Environment, PolicyEffect, PolicyResponse
from .policies.resources import ResourceType


# FILL IN: private resolver and outcome helpers shared by all entry points (AC1–5).
# Inside the decision helper, defer the following imports until invocation:
# from navigator_auth import decorators
# from navigator_auth.backends.noauth import AnonymousUser
# from navigator_auth.abac import pdp as pdp_module


class ABACMixin:
    """Protect async instance methods using trusted class configuration and self.request."""

    abac_namespace: str | None = None
    abac_enforce: bool = False
    abac_actions: Mapping[str, str] = MappingProxyType({})
    abac_policy: str | None = None

    def __init_subclass__(cls, **kwargs) -> None:
        """Validate declarations, cooperate with bases and guard each effective handler once."""

        super().__init_subclass__(**kwargs)
        # FILL IN: validate, merge maps and guard eligible members once (AC1–3).

    async def evaluate_action(self, action: str | None = None) -> tuple[bool, str, PolicyResponse | None]:
        """Return allowed, internal reason and response. Deny missing identity or invalid decisions."""

        # FILL IN: project the private outcome onto the public tuple (AC4–5).

    async def can(self, action: str | None = None) -> bool:
        """Return False on any authorization failure including absent identity."""

        allowed, _, _ = await self.evaluate_action(action)
        return allowed

    async def enforce_action(self, action: str | None = None) -> None:
        """Require a grant or raise HTTPUnauthorized for absent identity, HTTPForbidden otherwise."""
        # FILL IN: enforce using the structured classification (AC4–5).


def require_action(action: str) -> Callable:
    """Guard one async instance method, enforcing the same 401/403 contract before entry."""
    # FILL IN: reject invalid declarations, then wrap once before entry (AC3).
    def decorate(method: Callable) -> Callable:
        """Bind one explicit action to an async instance method."""
        @wraps(method)
        async def guarded(self, *args, **kwargs):
            """Authorize this call before invoking the original method."""
            # FILL IN: enforce the selected action using self.request (AC3–5).
            return await method(self, *args, **kwargs)

        # FILL IN: record the original method and explicit action (AC3).
        return guarded

    return decorate
```

**Why** — A structured private outcome separates HTTP classification from diagnostics. Resolve against type(self) to honor inherited mappings.

### `navigator_auth/abac/__init__.py` (MODIFY)

```python
# REPLACE `__all__ = ['Policy', 'PolicyEffect']` (navigator_auth/abac/__init__.py:7)
# occurrences: 1 (grep -Fxc on the exact line)
from .mixin import ABACMixin, require_action

__all__ = ['Policy', 'PolicyEffect', 'ABACMixin', 'require_action']
```

**Why** — Retain both existing names and avoid eager imports of request helpers.

### `tests/test_abac_action_mixin.py` (CREATE)

```python
"""Business action checks for views."""
import subprocess
import sys
from unittest.mock import AsyncMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.abac import ABACMixin, require_action
from navigator_auth.abac.policies import PolicyEffect, PolicyResponse


class TestActionUnit:
    """Observe primary checks and handler side effects separately."""

    @pytest.mark.asyncio
    async def test_action_resolution(self) -> None:
        """Check exact action, URI and call count."""
        # FILL IN: parameterize the §4 method and inheritance matrix (AC1–3).

    @pytest.mark.asyncio
    async def test_decision_boundary(self) -> None:
        """Distinguish identity, authorization and application failures."""
        # FILL IN: exercise helpers, errors and cancellation (AC4–5).

    def test_declarations(self) -> None:
        """Reject invalid declarations at the documented stage."""
        # FILL IN: exercise §2 invalid declarations (AC1–3).

    def test_import_order(self) -> None:
        """Load decorators and the package in both orders in fresh interpreters."""
        # FILL IN: assert new and legacy exports in both processes (AC7).
```

**Why** — Recording doubles isolate wrapper counts from evaluator internals. Keep the class name stable for the integration test addition.

### FILL IN checklist

- [ ] Resolve decorator > map > CRUD once. Inline no-argument calls use map then CRUD even when interception is off (AC1–4).
- [ ] Reject invalid static declarations and unresolved runtime actions at §2 boundaries. Preserve passive OPTIONS, BaseView.connect, descriptors and absent handlers (AC1–3).
- [ ] Reject shared SQL fallback for non-global pairs. Preserve audit/debug hooks when available and never swap shared state (AC5).
- [ ] Use 401 for missing request, authentication or principal including AnonymousUser and empty mappings. Use 403 for other failures without leaking reasons (AC5).
- [ ] Complete all §4 unit rows and both import orders (AC1–7).

## Acceptance Criteria

- [ ] AC1–3. All six CRUD verbs, manual-only behavior, inheritance and decorator precedence match §2. No retries on denial or accidental double wrapping.
- [ ] AC4–5. The tuple returns a denying response or None on failure. Optional checks return False. Enforcement stops before side effects even for truthy denies, missing policies, exceptions, excluded paths and anonymous allowances.
- [ ] AC6–7. Both import orders work. Existing public names, URI middleware and row guards remain unchanged.

## Validation Commands

- `pytest tests/test_abac_action_mixin.py::TestActionUnit -q`

## Test Specification

| M1 cases in tests/test_abac_action_mixin.py | Expected behavior |
|---|---|
| Parameterize CRUD including HEAD, PUT and PATCH | Correct qualified action and path without query string. |
| Manual only, partial override, child map, sibling, plain base, intermediate base and `super()` | Only configured methods protected in manual mode. No shared mutations. Dynamic resolution on `type(self)`. |
| `BaseView` / `CorsViewMixin` compatibility | `BaseView.connect(self, request)` and unmapped `options()` are not broken in automatic mode; `trace()` fails closed with 403 unless mapped. |
| Decorated mapped automatic handler | Exactly one primary check for the decorated action, zero fallback attempts on denial. |
| Missing namespace, empty action, wildcard, malformed map, non-bool flag, invalid `abac_policy`, sync/descriptor method and repeated decorator | Reject invalid static declarations (`ValueError`/`TypeError`), deny standalone short-verb and runtime errors with 403. |
| Helpers (`evaluate_action`, `can`, `enforce_action`), qualified verbs and optional field | Consistent decisions, detailed tuple, no leaking reasons in errors. |
| Anonymous, `AnonymousUser`, no principal, `allow_anonymous`/excluded path, no PDP, exception, missing policy and truthy deny response | 401 or 403 before side effects (no bypass on `allow_anonymous`/excluded paths). Cancellation propagates. |

## Agent Instructions

1. Use the FEAT-119 feature worktree. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-action-mixin.json`.
2. Recheck imports, signatures and anchors before editing. Record any drift first.
3. Follow the SDD start procedure, complete every blueprint gap and run the validation command. Keep logs under `artifacts/logs/`.
4. Commit only declared changes. Use `parrot sdd task finalize` with actual validation evidence and the implementation HEAD for completion.

## Completion Note


- Task: TASK-234
- Feature: abac-action-mixin
- Implementation SHA: 94fc7fd6e17ea4e80244c97fa9a1c80da1ecc1f7
- Closed at (UTC): 2026-12-16T20:18:53+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 343.09s · Tokens: n/a |
