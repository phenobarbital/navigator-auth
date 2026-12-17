---
type: feature
base_branch: dev
projects: [abac]
tags: [authorization, aiohttp, class-based-views, crud]
docs:
  policy: required
  pages: [docs/abac_action_mixin.md]
  api_modules: [navigator_auth.abac.mixin]
---

# Feature Specification: ABAC business actions for class-based views

**Feature ID**: FEAT-119
**Date**: 2026-12-16
**Author**: Jesus Lara
**Status**: approved
**Target version**: next minor release (proposed)

## 1. Motivation & Business Requirements

### Problem Statement

A DELETE on `/api/v2/admin/users/42` must check `user:delete` for the
authenticated caller before the handler changes data. The URI pattern
`uri:/api/v2/admin/users**` selects the resource subtree (in Rust `rs_pep`,
a single `*` does not cross `/`). Listing `user:read` and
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
Deferred: function handlers and dispatchers that bypass instance methods — revisit
only if non-view function endpoints adopt business-action ABAC checks beyond `@check_access`.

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
| abac_namespace | None | Required when resolving short verbs including inferred CRUD. Must be `None` or a non-empty `str` with no whitespace, `:`, `*`, or `?`. |
| abac_enforce | False | Strictly `bool`. `True` protects every implemented HTTP handler method except undecorated, unmapped `OPTIONS` and `BaseView.connect` (which is a DB helper, not an HTTP handler). |
| abac_actions | Empty mapping | `Mapping[str, str]` with uppercase HTTP keys in `aiohttp.hdrs.METH_ALL`. Each entry enables enforcement for that method even with `abac_enforce = False`. |
| abac_policy | None | Optional single non-empty, non-blank `str` policy name that must additionally allow the same action and URI. Compatible with `require_policy(app, View.abac_policy, ...)` for startup diagnostics. |

| HTTP method | Automatic verb |
|---|---|
| GET, HEAD | read |
| POST | create |
| PUT, PATCH | update |
| DELETE | delete |

1. A decorator wins over a mapping, which wins over the automatic verb.
   Select once, before evaluation. A denial never retries a lower priority rule.
   In manual-only mode unlisted methods retain their original behavior. For full
   CRUD coverage enable `abac_enforce = True` alongside the overrides.
2. Resolve a short verb against `abac_namespace`. Preserve a qualified
   `object:verb` even across namespaces. Reject empty components, whitespace,
   wildcards (`*`, `?`), extra separators (`:`), invalid attribute types/values
   (e.g. non-`bool` `abac_enforce`, non-`Mapping` `abac_actions`, blank/list
   `abac_policy`, invalid `abac_namespace`), and unknown mapping keys.
   Validation timing:
   - At decoration time (`@require_action`): validate action syntax, reject
     stacked `@require_action` decorators (`ValueError`), and reject
     non-coroutine functions, `staticmethod`, and `classmethod` (`TypeError`).
   - At class definition (`ABACMixin.__init_subclass__`): validate all four
     class attributes (`ValueError`/`TypeError`), and reject a missing
     `abac_namespace` whenever the concrete class implements or inherits a
     guarded HTTP handler whose effective action is a short verb. Intermediate
     mixin base classes with no guarded HTTP handlers may omit `abac_namespace`
     until subclassed.
   - At runtime: a standalone `@require_action("approve")` short verb on a
     plain `web.View` (no `ABACMixin` hook) and any unresolved runtime action
     fail closed with 403. Never fall back to `read` on unresolved input.
3. Automatic mode always leaves undecorated, unmapped `OPTIONS` to the
   framework (whether inherited from `CorsViewMixin` or defined on the class).
   Explicit `abac_actions["OPTIONS"]` or `@require_action` rules apply.
   Skip `navigator.views.BaseView.connect(self, request)` (a DB connection
   helper taking a required `request` parameter, not a zero-arg aiohttp HTTP
   handler) unless explicitly mapped or decorated. Any other implemented
   `hdrs.METH_ALL` HTTP handler (e.g. `trace` or a zero-arg `connect`) in
   automatic mode requires an override or returns 403. Never synthesize missing
   methods, so framework 405 responses and `Allow` headers survive.
4. Inline checks such as `await self.enforce_action("delete")` are independent
   requirements. With no argument, use the HTTP map then CRUD defaults for
   the current request even when automatic interception is off. A method
   decorator applies only on entry. `await self.can("read_sensitive")`
   can control an optional field without denying the entire response.

### Integration Points

Use cooperative `__init_subclass__` and async wrappers with `functools.wraps`.
Place the mixin before the view base. Inspect candidate methods with
`inspect.getattr_static` across the MRO, skipping `staticmethod`, `classmethod`,
`property`, and non-coroutine members. Wrap existing async HTTP instance
methods on the consuming class, including inherited ones, without altering base
classes. Resolve configuration on the concrete class (`type(self)` at call time)
and record the unwrapped target on guarded wrappers so subclasses recognize
already-guarded and decorated handlers without nesting guards. Merge
`abac_actions` maps from bases to child in reverse MRO order into a fresh
immutable mapping. Preserve arguments, metadata, handler exceptions and return
values. An override is a new method and receives its own automatic or mapped
protection. Calling another protected method explicitly (including
`await super().delete()` from an overridden method) remains a separate check,
evaluating against `type(self)`'s resolved configuration.

For each check use the current `self.request`, authentication marker
(`request.get("authenticated", False)`), and existing ABAC context builder
(`_abac_eval_context`). Missing request, unauthenticated request, or missing
principal (`ctx.user is None`, `isinstance(ctx.user, AnonymousUser)`, or empty
user mapping) means 401. Unlike `@check_access`, `ABACMixin` and
`@require_action` intentionally do **not** bypass on `AUTH_EXCLUDE_LIST_KEY` or
`request.allow_anonymous` (fail-closed by design). Use the same PDP, session,
effective user (`effective_userinfo` bearer assurance), tenant pair and bearer
context as the host. Call `PDP.is_allowed` with explicit
`resource=f"uri:{request.path}"` and the qualified action. Omitting `resource`
would silently switch back to HTTP mapping. Require an explicit
`PolicyEffect.ALLOW`, never the truthiness of the `PolicyResponse` object
(`ClassDict` is truthy even on `DENY`).

If `abac_policy` is configured, evaluate the named policy restriction against
the exact action and raw `request.path` (as `ResourceType.URI`) only after the
primary PDP check grants access. Treat this as a restriction: no named allow
can overturn a PDP denial. In **both** default and SQL-filtered modes, look up
all same-name entries plus `<name>_negated` denies from the resolved evaluator's
index (`get_all_by_name`, falling back to `_pdp_policies` only on stub PDPs
without an index) and filter both lists by tenant scope using the same
`matches_tenant` rule as `rs_pep` (`getattr(p, "org_id", 1) in (1, ctx.org_id)`
and `getattr(p, "client_id", 1) in (1, ctx.client_id)`) before calling
`_decide_policies`. This prevents cross-tenant leakage from shared-index, YAML,
or programmatically registered policies. Under `ABAC_TENANT_SQL_FILTERING`, if
tenant lookup for a non-global tenant `(org_id, client_id) != (1, 1)` falls
back to `pdp._evaluator`, reject the fallback and deny with 403 rather than
substituting the shared global evaluator; when tenant lookup succeeds, global
`(1, 1)` policies remain inheritable just as in `rs_pep`.

Keep existing `abac_middleware` checks independent: an earlier middleware
denial still ends the request. Because `PDP.setup(app)` installs
`abac_middleware` enforcing coarse `uri:read`/`uri:write`/`uri:delete` before
views run, routes protected by both `abac_middleware` and `ABACMixin` must
carry explicit `uri:*` grants alongside business-action grants—never empty
`actions: []` or wildcard `actions: ["*"]`, which match every business action
in `rs_pep` and defeat `ABACMixin`—or run without `abac_middleware` on those
routes.

OAuth2 bearer scopes are not evaluated inside `rs_pep` / `PolicyEvaluator`
(`PolicyAdapter.from_policy` rejects classic `Policy(scopes=...)`). `ABACMixin`
preserves `EvalContext` bearer assurance (`effective_userinfo`) and evaluator
cache-key isolation across differing token `scopes`, and composes cleanly with
`@scope_required(...)` (`navigator_auth/abac/decorators.py:136`) when endpoints
require OAuth2 scope enforcement.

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
| M1 | R7 | `PDP.is_allowed` verified: `navigator_auth/abac/pdp.py:737`, `_decide_policies` verified: `navigator_auth/decorators.py:1126`, and `policy_allows` tuple contract verified: `navigator_auth/decorators.py:1377`. Gap A in §6, query `rg 'class ABACMixin' navigator_auth` | G1–4, AC1–7 | Mixin, resolver, async method decorator and exports | ~180 |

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

    async def enforce_action(self, action: str | None = None) -> None:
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
| Manual only, partial override, child map, sibling, plain base, intermediate base and `super()` | Only configured methods protected in manual mode. No shared mutations. Dynamic resolution on `type(self)`. |
| `BaseView` / `CorsViewMixin` compatibility | `BaseView.connect(self, request)` and unmapped `options()` are not broken in automatic mode; `trace()` fails closed with 403 unless mapped. |
| Decorated mapped automatic handler | Exactly one primary check for the decorated action, zero fallback attempts on denial. |
| Missing namespace, empty action, wildcard, malformed map, non-bool flag, invalid `abac_policy`, sync/descriptor method and repeated decorator | Reject invalid static declarations (`ValueError`/`TypeError`), deny standalone short-verb and runtime errors with 403. |
| Helpers (`evaluate_action`, `can`, `enforce_action`), qualified verbs and optional field | Consistent decisions, detailed tuple, no leaking reasons in errors. |
| Anonymous, `AnonymousUser`, no principal, `allow_anonymous`/excluded path, no PDP, exception, missing policy and truthy deny response | 401 or 403 before side effects (no bypass on `allow_anonymous`/excluded paths). Cancellation propagates. |

### Integration Tests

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

### Validation Contract

tests:
- tests/test_abac_action_mixin.py
- tests/test_policy_allows.py
- tests/test_check_access.py
markers: none

### Test Data / Fixtures

Use a user with read only, another with delete and an unauthenticated caller.
Split grants into distinct policies on `uri:/api/v2/admin/users**` (double-star
glob so `rs_pep` covers `/api/v2/admin/users/42`) and include an unrelated path.
Use a separate approval policy for invoices. Assert the actual action received
by the PDP and the number of handler invocations.

## 5. Acceptance Criteria

- [ ] AC1 Automatic CRUD checks the caller before any handler side effect, without breaking `BaseView.connect` or framework `OPTIONS`.
- [ ] AC2 Manual maps work independently and can override inherited CRUD verbs.
- [ ] AC3 Decorators work standalone and win over both class rules without double checks.
- [ ] AC4 Inline helpers (`evaluate_action`, `can`, `enforce_action`) distinguish optional checks from mandatory authorization.
- [ ] AC5 A read grant cannot authorize deletion. Missing context, `AnonymousUser`, tenant mismatch (including cross-tenant `abac_policy` in both default and SQL-filtered modes), bearer assurance mismatch, insufficient `@scope_required` scopes and evaluation failures never grant access.
- [ ] AC6 Existing views and URI middleware retain behavior. Validation contract passes.
- [ ] AC7 Public imports work in either import order. Documentation includes all three modes, `**` URI glob rules, `abac_middleware` co-existence, `require_policy` startup checks and the partial-map warning.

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

- `navigator_auth/abac/policies/adapter.py:38` and `navigator_auth/abac/pdp.py:607` define the unchanged URI mapping; `navigator_auth/abac/pdp.py:557` installs `abac_middleware`.
- `navigator_auth/decorators.py:1023`, `navigator_auth/decorators.py:1126`, and `navigator_auth/decorators.py:1236` resolve PDP, combine named policies (`_decide_policies`), and build `EvalContext`. Use local imports to avoid package initialization cycles.
- `navigator_auth/decorators.py:1054` looks up shared names without tenant filtering; `navigator_auth/abac/pdp.py:362` loads all YAML/registered policies into per-tenant evaluators. Filter `named`/`negated` by `org_id`/`client_id` matching `navigator_auth/rs_pep/src/lib.rs:303` in both default and SQL-filtered modes.
- `navigator_auth/rs_pep/src/lib.rs:679` pins Rust `glob_match` semantics (single `*` does not cross `/`; use `**` or anchored regex for subtrees).
- `navigator_auth/backends/noauth.py:17` (`AnonymousUser`) and `navigator_auth/decorators.py:180` (`_is_restored_guest`) define guest principals rejected with 401.
- `navigator_auth/abac/decorators.py:136` (`scope_required`) enforces OAuth2 bearer scopes; `navigator_auth/abac/required_policies.py:19` (`require_policy`) registers startup missing-policy warnings.
- Installed aiohttp `web_urldispatcher.py:956` dispatches by lowercase method name with zero args (`await method()`). No changes to its private dispatcher. `navigator.views.BaseView.connect(self, request)` is a DB helper and must not be wrapped as HTTP `CONNECT`.

### Does NOT Exist (Anti-Hallucination)

Gap A. `rg 'class ABACMixin' navigator_auth` and
`rg 'def require_action|abac_actions|abac_enforce' navigator_auth` returned no matches.
The named decorator at `navigator_auth/decorators.py:1426` requires policy names.
Standard wraps preserves metadata and aiohttp dispatch selects a method.
Neither supplies the business action binding. No declared dependency supplies
the Navigator PDP integration. A single config edit cannot intercept methods.

### Edit Sites (Blueprint Anchors)

Verified against local dev at `fefde5570c33ab0eb0e80a47b277c1117de17fd2`.

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| navigator_auth/abac/__init__.py | MODIFY | `__all__ = ['Policy', 'PolicyEffect']` | navigator_auth/abac/__init__.py:7 | 1 |
| docs/index.rst | MODIFY | `   auth_crud_authorization` | docs/index.rst:48 | 1 |
| navigator_auth/abac/mixin.py | CREATE | — | — | — |
| tests/test_abac_action_mixin.py | CREATE | — | — | — |
| docs/abac_action_mixin.md | CREATE | — | — | — |

## 7. Implementation Notes & Constraints

### Patterns to Follow

Use a cooperative class hook without a constructor. Follow the wraps pattern
at `navigator_auth/decorators.py:1` and `inspect.getattr_static` method
inspection from `navigator_auth/decorators.py:1016`. Keep enforcement separate
from application code and preserve existing row guards.

### Known Risks / Gotchas

1. **Tenant SQL filtering & named policy isolation**: Read
   `navigator_auth.abac.pdp.ABAC_TENANT_SQL_FILTERING` dynamically at call time
   (tests monkeypatch it on the `pdp` module, e.g.
   `tests/test_tenant_sql_filtering.py:275`). Under SQL filtering,
   `navigator_auth/abac/pdp.py:311` (`_get_tenant_evaluator`) can return
   `pdp._evaluator` on database errors; bind the primary decision and named
   check to one resolved evaluator and reject `evaluator is pdp._evaluator` for
   non-global tenants `(org_id, client_id) != (1, 1)`. Call
   `evaluator.check_access` directly with `ResourceType.URI`, raw `request.path`,
   action and tenant IDs, and invoke `pdp._debug_authorization` /
   `await pdp.auditlog` defensively (matching `navigator_auth/abac/pdp.py:798`)
   when present on the PDP. For `abac_policy` in **both** default and
   SQL-filtered modes, look up `get_all_by_name(name)` and
   `get_all_by_name(f"{name}_negated")` on the resolved evaluator's index
   (`navigator_auth/abac/policies/evaluator.py:137`), filter both lists to
   policies matching `(org_id in (1, ctx.org_id)) and (client_id in (1, ctx.client_id))`
   so YAML/registered/shared-index policies from other tenants never leak, then
   evaluate with `_decide_policies` (`navigator_auth/decorators.py:1126`). Never
   swap shared PDP state.
2. **URI glob `*` vs `**`**: Rust `rs_pep` `glob_match` does not cross `/` with
   single `*`, whereas Python `ResourcePattern` (`fnmatch`) does. Policies
   targeting URI subtrees must use `**` or anchored regex `^/prefix.*` so
   `PDP.is_allowed` and `abac_policy` agree.
3. **`BaseView.connect` collision**: `navigator.views.BaseView` defines
   `async def connect(self, request)` for DB pool acquisition. Skipping methods
   with required positional parameters beyond `self` (or `BaseView.connect`
   explicitly) prevents breaking `BaseView`/`ModelHandler` subclasses.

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
- **Pages**: `docs/abac_action_mixin.md` (linked from `docs/index.rst`) — create with the three examples, precedence, inheritance (`super()`), `BaseView` compatibility, 401/403 (`AnonymousUser`, no bypass on `allow_anonymous`), tenant behavior, optional named restriction (`abac_policy` + `require_policy` startup check), `**` URI glob semantics, `abac_middleware` co-existence, `@scope_required` composition, and unlisted methods in manual mode.
- **API modules**: `navigator_auth.abac.mixin`

## Revision History

| Date | Change |
|---|---|
| 2026-12-16 | Initial draft for three forms of view authorization. |
| 2026-12-16 | Code review fixes: `**` URI globs for `rs_pep`, tenant filtering on `abac_policy` in both modes, `BaseView.connect` & `OPTIONS` alignment, `abac_middleware` & `@scope_required` contracts, `AnonymousUser`/validation timing details, inline `enforce_action` rename, and `docs/` target path. |
