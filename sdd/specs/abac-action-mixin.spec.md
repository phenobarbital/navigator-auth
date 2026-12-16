---
type: feature
base_branch: dev
projects: [abac]
tags: [authorization, aiohttp, class-based-views, crud]
docs:
  policy: required
  pages: [wiki/abac/action-mixin.md]
  api_modules: [navigator_auth.abac.mixin]
---

# Feature Specification: ABAC business actions for class-based views

**Feature ID**: FEAT-119
**Date**: 2026-12-16
**Author**: Jesus Lara
**Status**: draft
**Target version**: next minor release (proposed)

## 1. Motivation & Business Requirements

### Problem Statement

A DELETE on `/api/v2/admin/users/42` must check `user:delete` for the
authenticated caller before the handler changes data. The URI pattern
`uri:/api/v2/admin/users*` selects a resource. Listing `user:read` and
`user:delete` in a policy does not tell a view which operation it performs.
The existing HTTP mapping selects `uri:delete` and groups POST, PUT and PATCH
under `uri:write`. A view knows when POST actually means `invoice:approve`.

### Goals

1. Enable automatic CRUD enforcement on a view with one namespace and an opt-in flag.
2. Allow per-class HTTP method mappings, including inherited CRUD methods.
3. Protect individual async methods with `@require_action(...)`, with or without the mixin.
4. Share one decision path with programmatic checks and preserve tenant and token context.

### Non-Goals (explicitly out of scope)

Keep middleware, policy formats, existing CRUD guards and row ownership checks
unchanged. No implicit grant from a route match, no new policy engine or cache.
Deferred: function handlers and dispatchers that bypass instance methods.

## Governing Decisions

Decision audit is not configured in this repository.

## 2. Architectural Design

### Overview

All three examples use the proposed public imports. The service methods stand
for application code. Each runs only after a successful check.

```python
from aiohttp import web
from navigator_auth.abac import ABACMixin, require_action


class Users(ABACMixin, web.View):
    abac_namespace = "user"
    abac_enforce = True

    async def delete(self):
        return await self.request.app["users"].delete(self.request.match_info["id"])


class ArchivedUsers(Users):
    abac_actions = {"DELETE": "archive"}


class Invoices(web.View):
    @require_action("invoice:approve")
    async def post(self):
        return await self.request.app["invoices"].approve(self.request.match_info["id"])
```

With a matching resource and subject, Users requires `user:delete`,
ArchivedUsers requires `user:archive` even though it inherits the handler,
and Invoices requires `invoice:approve`. A grant for `user:read` alone
cannot satisfy any of these checks.

### Component Diagram

```text
async method -> decorator > explicit HTTP map > automatic CRUD
             -> resolve one action -> authenticated request + path + tenant
             -> PDP decision -> optional named restriction -> handler or HTTP error
```

### Data Models

Class configuration is trusted application code. Never derive action names,
policy names or namespace from payloads, query strings or route parameters.

| Attribute | Default | Contract |
|---|---|---|
| abac_namespace | None | Required for short verbs including inferred CRUD. |
| abac_enforce | False | True protects every implemented HTTP method except implicit OPTIONS handling. |
| abac_actions | Empty mapping | Uppercase HTTP keys. Each entry enables enforcement for that method even with the flag off. |
| abac_policy | None | Optional single policy name that must additionally allow the same action and URI. |

| HTTP method | Automatic verb |
|---|---|
| GET, HEAD | read |
| POST | create |
| PUT, PATCH | update |
| DELETE | delete |

1. A decorator wins over a mapping, which wins over the automatic verb.
   Select once, before evaluation. A denial never retries a lower priority rule.
   In manual-only mode unlisted methods retain their original behavior. For full
   CRUD coverage enable the flag alongside the overrides.
2. Resolve a short verb against the namespace. Preserve a qualified
   `object:verb` even across namespaces. Reject empty components, whitespace,
   wildcards, extra separators and unknown mapping keys. Reject stacked action
   decorators and invalid static configuration at class definition with ValueError.
   Never fall back to read on unresolved input.
3. Automatic mode leaves undecorated, unmapped OPTIONS to the framework.
   Explicit OPTIONS rules apply. Unsupported implemented verbs in automatic
   mode require an override or return 403. Never synthesize missing methods,
   so framework 405 responses and Allow headers survive.
4. Inline checks such as `await self.require_action("delete")` are independent
   requirements. With no argument, use the HTTP map then CRUD defaults for
   the current request even when automatic interception is off. A method
   decorator applies only on entry. `await self.can("read_sensitive")`
   can control an optional field without denying the entire response.

### Integration Points

Use cooperative `__init_subclass__` and async wrappers with `functools.wraps`.
Place the mixin before the view base. Wrap existing HTTP instance methods on
the consuming class, including inherited ones, without altering base classes.
Resolve configuration on the concrete class. Merge maps from bases to child
in reverse MRO order into a fresh mapping. Recognize already guarded methods
and decorated handlers, avoiding nested guards when inheriting. Preserve
arguments, metadata, handler exceptions and return values. An override is a
new method and must receive its own automatic or mapped protection. Calling
another protected method explicitly remains a separate check.

For each check use the current `self.request`, authentication marker and
existing ABAC context builder. Missing request, authentication or principal
means 401. Use the same PDP, session, effective user, tenant pair and bearer
context as the host. Call `PDP.is_allowed` with explicit
`resource=f"uri:{request.path}"` and the qualified action. Omitting resource
would silently switch back to HTTP mapping. Require an explicit
`PolicyEffect.ALLOW`, never the truthiness of the response object.

If configured, apply `policy_allows` with the named policy, request, exact
action and raw path after the PDP grants access. Treat this as a restriction.
No named allow can overturn a PDP denial. Require tenant-consistent lookup.
When tenant SQL filtering is enabled, verify the named policy against the
same tenant evaluator or deny if it cannot be resolved safely. Never substitute
a global same-name policy. Keep existing middleware checks independent.
An earlier middleware denial still ends the request.

Missing PDP, no match, missing named policy, invalid runtime action, malformed
decision or evaluation error must deny with 403. Keep internal diagnostics out
of HTTP responses. Propagate cancellation. Do not catch handler errors inside
the authorization boundary. No decision state on the class or additional
cross-request caching.

### New Public Interfaces

Import both symbols from `navigator_auth.abac`. Standalone decorators on
async instance methods need only `self.request` and a qualified action.
A mixin class can use `@require_action("approve")` with its namespace.

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1 | R7 | PDP.is_allowed verified: navigator_auth/abac/pdp.py:737 and policy_allows verified: navigator_auth/decorators.py:1377. Gap A in §6, query `rg 'class ABACMixin' navigator_auth` | G1–4, AC1–7 | Mixin, resolver, async method decorator and exports | ~180 |

Totals: 1 module — reuse 0 · stdlib/platform 0 · dependency 0 · single change 0 · new 1 · deferred 1 · est. new LOC 180

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | no | §2 precedence, §3 signatures, 401/403 | Requires review of tenant lookup and inheritance behavior. |

### Module 1: View action authorization

**Path**: `navigator_auth/abac/mixin.py` with package exports in `__init__.py`.

**Responsibility**: Bind the three entry points to one resolver and decision
helper. Keep the helper private and callable without mixin inheritance.

**Depends on**: §6 PDP and request helpers. Avoid eager circular imports.

**Interface Skeleton**

```python
class ABACMixin:
    """Protect async instance methods using trusted class configuration and self.request."""

    abac_namespace: str | None = None
    abac_enforce: bool = False
    abac_actions: Mapping[str, str] = MappingProxyType({})
    abac_policy: str | None = None

    def __init_subclass__(cls, **kwargs) -> None:
        """Validate declarations, cooperate with bases and guard each effective handler once."""

    async def evaluate_action(self, action: str | None = None) -> tuple[bool, str, PolicyResponse | None]:
        """Return allowed, internal reason and response. Deny missing identity or invalid decisions."""

    async def can(self, action: str | None = None) -> bool:
        """Return False on any authorization failure including absent identity."""

    async def require_action(self, action: str | None = None) -> None:
        """Require a grant or raise HTTPUnauthorized for absent identity, HTTPForbidden otherwise."""


def require_action(action: str) -> Callable:
    """Guard one async instance method, enforcing the same 401/403 contract before entry."""
```

The tuple follows `policy_allows` (verified: navigator_auth/decorators.py:1377).
On failure return the denying response or None, never a previous grant.
Use a private structured outcome for HTTP classification, never reason-string matching.

## 4. Test Specification

### Unit Tests

| M1 cases in tests/test_abac_action_mixin.py | Expected behavior |
|---|---|
| Parameterize CRUD including HEAD, PUT and PATCH | Correct qualified action and path without query string. |
| Manual only, partial override, child map, sibling and plain base | Only configured methods protected in manual mode. No shared mutations. |
| Decorated mapped automatic handler | Exactly one primary check for the decorated action, zero fallback attempts on denial. |
| Missing namespace, empty action, wildcard, malformed map and repeated decorator | Reject invalid static declarations, deny runtime errors. |
| Helpers, qualified verbs and optional field | Consistent decisions, detailed tuple, no leaking reasons in errors. |
| Anonymous, no principal, no PDP, exception, missing policy and truthy deny response | 401 or 403 before side effects. Cancellation propagates. |

### Integration Tests

Use aiohttp test dispatch and real ABAC policies. Verify all examples in §2
with recording services. Exercise direct calls on a plain class, an inherited
CRUD method, passive OPTIONS, explicit OPTIONS, 405 and handler exceptions.
Test bearer scopes, conflicting allow/deny and a named restriction that fails
after a general grant. With SQL filtering enabled, repeat the same URI and
policy name for different tenants. Include a tenant lookup failure and a
same-name global grant. Check the handler call count on every denial.

### Validation Contract

tests:
- tests/test_abac_action_mixin.py
- tests/test_policy_allows.py
- tests/test_check_access.py
markers: none

### Test Data / Fixtures

Use a user with read only, another with delete and an unauthenticated caller.
Split grants into distinct policies on `uri:/api/v2/admin/users*` and include
an unrelated path. Use a separate approval policy for invoices. Assert the
actual action received by the PDP and the number of handler invocations.

## 5. Acceptance Criteria

- [ ] AC1 Automatic CRUD checks the caller before any handler side effect.
- [ ] AC2 Manual maps work independently and can override inherited CRUD verbs.
- [ ] AC3 Decorators work standalone and win over both class rules without double checks.
- [ ] AC4 Inline helpers distinguish optional checks from mandatory authorization.
- [ ] AC5 A read grant cannot authorize deletion. Missing context, tenant mismatch, insufficient scopes and evaluation failures never grant access.
- [ ] AC6 Existing views and URI middleware retain behavior. Validation contract passes.
- [ ] AC7 Public imports work in either import order. Documentation includes all three modes and the partial-map warning.

## 6. Codebase Contract

### Verified Imports

- `navigator_auth.abac.policies.PolicyEffect` exported at `navigator_auth/abac/__init__.py:4`. ALLOW and DENY are defined at `navigator_auth/abac/policies/abstract.py:11`, PolicyResponse at line 19.
- `navigator_auth.decorators.policy_allows` at `navigator_auth/decorators.py:1377` returns the decision tuple. Existing test imports at `tests/test_policy_allows.py:13`.
- Standard library imports for the skeleton are collections.abc.Callable, collections.abc.Mapping and types.MappingProxyType.

### Existing Class Signatures

- `PDP.is_allowed(self, request, session=None, user=None, org_id=None, client_id=None, **kwargs)` at `navigator_auth/abac/pdp.py:737`. Resource fallback at line 758, evaluator selection at 782 and response at 798.
- `EvalContext(request, user, userinfo, session, *args, org_id=None, client_id=None, **kwargs)` at `navigator_auth/abac/context.py:168` applies effective token identity and resolves tenant at line 229.
- `PolicyEvaluator.check_access(self, ctx, resource_type, resource_name, action, env=None, owner_reports_to=None, org_id=1, client_id=1)` at `navigator_auth/abac/policies/evaluator.py:462`.

### Integration Points

- `navigator_auth/abac/policies/adapter.py:38` and `navigator_auth/abac/pdp.py:607` define the unchanged URI mapping.
- `navigator_auth/decorators.py:1023` and `navigator_auth/decorators.py:1236` resolve PDP and context. Use local imports to avoid package initialization cycles.
- `navigator_auth/decorators.py:1054` looks up shared names. For tenant SQL filtering use the exception to the shared helper path described below.
- Installed aiohttp `web_urldispatcher.py:956` dispatches by lowercase method name. No changes to its private dispatcher.

### Does NOT Exist (Anti-Hallucination)

Gap A. `rg 'class ABACMixin' navigator_auth` and
`rg 'def require_action|abac_actions|abac_enforce' navigator_auth` returned no matches.
The named decorator at `navigator_auth/decorators.py:1426` requires policy names.
Standard wraps preserves metadata and aiohttp dispatch selects a method.
Neither supplies the business action binding. No declared dependency supplies
the Navigator PDP integration. A single config edit cannot intercept methods.

### Edit Sites (Blueprint Anchors)

Verified against local dev at `4c4047ca4a1cc1bbbdb512c73ff72e416cf0655c`.

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| navigator_auth/abac/__init__.py | MODIFY | `__all__ = ['Policy', 'PolicyEffect']` | navigator_auth/abac/__init__.py:7 | 1 |
| navigator_auth/abac/mixin.py | CREATE | — | — | — |
| tests/test_abac_action_mixin.py | CREATE | — | — | — |
| wiki/abac/action-mixin.md | CREATE | — | — | — |

## 7. Implementation Notes & Constraints

### Patterns to Follow

Use a cooperative class hook without a constructor. Follow the wraps pattern
at `navigator_auth/decorators.py:1`. Keep enforcement separate from application
code and preserve existing row guards.

### Known Risks / Gotchas

Under tenant SQL filtering, `navigator_auth/abac/pdp.py:311` can return the
shared evaluator on database errors. For this mode bind the primary decision
and named check to one resolved evaluator. Reject shared fallback for non-global
tenants. Use check_access directly with URI, raw path, action and tenant IDs,
preserving PDP audit behavior from `navigator_auth/abac/pdp.py:625`.
For a named restriction use that evaluator's index
(`navigator_auth/abac/policies/evaluator.py:137`) with all same-name entries
and derived negated denies, then `_decide_policies` at
`navigator_auth/decorators.py:1126`. Never swap shared PDP state.
This replaces the §2 shared helper calls only in SQL-filtered mode.

### External Dependencies

None added. Python >=3.10.1 and aiohttp >=3.9.5 are declared in
`pyproject.toml:15` and `pyproject.toml:43`.

### Worktree Strategy

Isolation: per-spec. Keep public exports, guards, tests and usage examples together.

### Known Shortcuts

None planned.

## Consequences

Decision audit is not configured in this repository.

## 8. Open Questions

- [x] Support automatic dispatch, manual mapping and a decorator together.
- [x] Use decorator, mapping, then CRUD precedence for the same method.
- [x] Preserve opt-in operation and allow explicit checks inside application code.

## 9. Design Research Cross-Check

Skipped. Direct request with no accepted brainstorm, proposal or completed intake transcript for independent review.

## 10. Documentation

- **Policy**: required
- **Pages**: `wiki/abac/action-mixin.md` — create with the three examples, precedence, inheritance, 401/403, tenant behavior, optional named restriction and unlisted methods in manual mode.
- **API modules**: `navigator_auth.abac.mixin`

## Revision History

| Date | Change |
|---|---|
| 2026-12-16 | Initial draft for three forms of view authorization. |
