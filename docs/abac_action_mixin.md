---
title: Authorize business actions on views
summary: Choose automatic CRUD checks, explicit method maps or an async method decorator.
---

# Authorize business actions on views

## Purpose

Require a business action before an aiohttp class-based view invokes its service.
`ABACMixin` uses the request's authenticated principal, tenant context and the
same PDP as the rest of navigator-auth. It makes the action being protected
explicit, so a `DELETE` cannot accidentally be authorized by a read grant.

## Public API

- [ABACMixin and require_action](ref:navigator_auth.abac.mixin) — protect view methods and standalone async instance methods.

`ABACMixin.evaluate_action(action=None)` returns `(allowed, reason, response)`.
It is useful when application code needs the decision details. `can(action=None)`
returns only a boolean and is appropriate for optional behavior. `enforce_action`
returns `None` when allowed and raises HTTP 401 for a missing identity or HTTP
403 for another denial. All three accept an optional qualified action such as
`"user:delete"`; without an argument, the current request method is resolved
from the configured mapping or CRUD defaults.

## Configuration & Parameters

The four class attributes are trusted application configuration:

- `abac_namespace` defaults to `None`. It is required for short actions such as
  `delete`, and must be a non-empty string without whitespace, `:`, `*`, or `?`.
- `abac_enforce` defaults to `False`. Set it to `True` to protect implemented
  HTTP handlers with the CRUD mapping (`GET`/`HEAD` read, `POST` create,
  `PUT`/`PATCH` update, and `DELETE` delete). Undecorated, unmapped `OPTIONS`
  remains a framework handler, and `BaseView.connect(request)` remains a
  database helper unless explicitly guarded.
- `abac_actions` defaults to an empty mapping. It maps uppercase aiohttp HTTP
  methods to actions and enables those methods even when `abac_enforce` is
  false. Its keys must be known HTTP methods.
- `abac_policy` defaults to `None`. When set to a non-blank policy name, that
  named policy is an additional restriction on the same action and raw URI;
  it cannot turn a primary PDP denial into an allow.

Rules are selected once in this order: a `@require_action` decorator wins over
an `abac_actions` mapping, which wins over the automatic CRUD action. A denial
never retries a lower-priority rule. In manual-only mode, unlisted handlers
keep their original behavior, so enable `abac_enforce` for complete CRUD
coverage. A short action is qualified with the namespace; an already-qualified
`object:verb` is preserved.

Validation happens early: decorators validate action syntax and async instance
methods when they are declared; `ABACMixin` validates all four attributes at
class definition. A standalone decorator using a short action on a plain
`web.View` has no namespace hook and therefore fails closed at runtime with
403. Missing or malformed runtime context also fails closed.

## Usage Examples

The following application uses the public exports and deliberately shows three
different coverage choices:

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

`Users.delete` resolves its automatic CRUD verb to `user:delete`, so it needs a
grant for `user:delete` before the users service is called. `ArchivedUsers`
inherits the guarded handler but its mapping has higher priority, so its delete
operation requires `user:archive` (the short action uses the inherited
namespace). `Invoices.post` uses the explicit qualified action
`invoice:approve`; it does not need `ABACMixin` because `require_action` can
guard an async instance method by itself.

For example, the policy set must grant the exact business actions used by the
views. A separate URI grant can be required by the coarse middleware:

```yaml
- name: user_actions
  resource: "uri:/api/v2/admin/users**"
  actions: ["user:delete", "user:archive"]
  effect: allow
- name: invoice_actions
  resource: "uri:/api/v2/invoices**"
  actions: ["invoice:approve"]
  effect: allow
```

The `**` suffix matches the URI subtree, including deeper paths. Prefer
explicit coarse URI actions (`uri:read`, `uri:write`, or `uri:delete`) and
explicit business actions when `abac_middleware` is enabled. Do not use
`actions: []` or `actions: ["*"]`: an empty or wildcard action list can make
every business action match and defeat the purpose of the mixin. A missing
business grant, a grant for only `user:read`, or a tenant mismatch denies the
operation with 403.

An override is a new handler and gets its own effective rule. A granted check is
remembered for the request, the view class and the action, so when an override
calls `await super().delete()` and both resolve to the same action, the PDP is
asked once. A different action, for example from `@require_action` on the parent
handler, is a separate check. Inline checks are always evaluated:

```python
async def delete(self):
    await self.enforce_action("user:delete")
    if await self.can("user:delete_sensitive"):
        return await self.request.app["users"].delete_sensitive(self.request.match_info["id"])
    return await self.request.app["users"].delete(self.request.match_info["id"])
```

Calling `enforce_action()` without an argument resolves the current request
method even when automatic interception is off. A method decorator applies on
entry; it does not protect unrelated methods. In manual mode, every handler
not mapped, decorated, or otherwise checked remains unguarded—list every
operation that needs protection or use automatic mode.

## Gotchas

- **401 versus 403:** a missing request, unauthenticated marker, missing
  principal, `AnonymousUser`, or empty user mapping is 401. A missing PDP,
  missing grant, invalid action, tenant mismatch, malformed decision, missing
  named policy, or evaluation error is 403. `allow_anonymous` and the normal
  authentication exclusion list do not bypass these checks.
- **Tenant context:** decisions retain the effective bearer identity and the
  `(org_id, client_id)` tenant pair. Named `abac_policy` entries and their
  negated denies are filtered to the same tenant; global `(1, 1)` entries may
  still be inherited. A failed non-global tenant lookup cannot fall back to the
  shared evaluator.
- **Named restrictions:** register a configured policy at startup with
  `require_policy(app, View.abac_policy, "Users.delete")`. This produces a
  startup diagnostic if the policy is absent; the request still fails closed.
  The restriction is evaluated only after the primary action and exact raw URI
  grant succeeds. On a native `ResourcePolicy`, `conditions` such as
  `{"mfa": True}` are evaluated only through `abac_policy`, against the bearer
  token's assurance for bearer requests; the primary decision does not evaluate
  them.
- **Middleware and scopes:** `PDP.setup(app)` may install `abac_middleware`
  before the view. Its coarse URI decision is independent, so configure both
  the coarse URI action and the business action. OAuth2 scopes are also a
  separate concern; compose `@scope_required("users:delete")` with the action
  guard when the endpoint requires a bearer scope. The PDP does not interpret
  classic policy `scopes` as a substitute for this decorator.
- **Framework handlers:** automatic mode leaves ordinary `OPTIONS` alone and
  does not synthesize missing methods, preserving aiohttp 405 responses and
  `Allow` headers. `BaseView.connect(request)` is a database helper, not an
  HTTP handler; map or decorate it only when that is intentional. Other
  implemented HTTP methods need an explicit action or are denied in automatic
  mode.
- **Inheritance:** put `ABACMixin` before `web.View`. Child action maps are
  merged into a fresh mapping; a child override does not mutate sibling or base
  classes. Explicit decorators take precedence over inherited mappings.

## Related

[CRUD authorization](auth_crud_authorization.rst)

A named policy object that exposes no `org_id` or `client_id` attribute is treated as global `(1, 1)` when tenant filtering is applied.
