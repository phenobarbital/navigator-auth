# TASK-236: Documentation — docs/abac_action_mixin.md

**Feature**: FEAT-119 — ABAC business actions for class-based views
**Spec**: `sdd/specs/abac-action-mixin.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-234
**Assigned-to**: unassigned

## Context

§10 requires a guide that helps view authors choose enforcement coverage and configure overlapping URI and business grants safely.

## Scope

**Ladder**: R7 · reuses `PDP.is_allowed` verified: `navigator_auth/abac/pdp.py:737`, `_decide_policies` verified: `navigator_auth/decorators.py:1126`, and `policy_allows` tuple contract verified: `navigator_auth/decorators.py:1377`. Gap A in §6, query `rg 'class ABACMixin' navigator_auth` · est. ≈180 LOC (M1 total)

Create the declared page from sdd/templates/techwiki-page.md and link it beside the CRUD authorization guide. Use the exact docs.pages path.

**NOT in scope**: Additional wiki pages, new exports or changes to policy formats.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `docs/abac_action_mixin.md` | CREATE | Usage guide |
| `docs/index.rst` | MODIFY | Add to the toctree |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

- Example imports `from aiohttp import web` and `from navigator_auth.abac import ABACMixin, require_action` (TASK-234). API reference target `ref:navigator_auth.abac.mixin`.
- `navigator_auth.abac.required_policies.require_policy` (19) and `navigator_auth.abac.decorators.scope_required` (136).

### Existing Signatures to Use

- `require_policy(app: Any, name: str, required_by: str) -> None` registers startup diagnostics. `scope_required(*scopes: str, content_type: str = "application/json") -> Callable` checks bearer scopes.
- TASK-234 provides `require_action(action: str) -> Callable` and async `evaluate_action`, `can`, `enforce_action` taking `action: str | None = None` and returning a decision tuple, bool and None respectively.
- `PDP.setup(self, app)` installs URI middleware at pdp.py:557. Rust lib.rs:303 and 679 define tenant matching and subtree glob behavior.

### Does NOT Exist

The page and its toctree entry are absent on dev. No automatic method coverage for unlisted operations in manual mode.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "docs/abac_action_mixin.md",
      "action": "CREATE"
    },
    {
      "path": "docs/index.rst",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/required_policies.py#require_policy",
    "sym:navigator_auth/abac/decorators.py#scope_required",
    "sym:navigator_auth/abac/pdp.py#PDP.setup",
    "sym:navigator_auth/rs_pep/src/lib.rs.py#matches_tenant"
  ]
}
```

## Implementation Notes

Documents ABACMixin and require_action exported by TASK-234. Writes only the guide and docs/index.rst. The examples are illustrative application services. Explain what each service must return and how it is supplied.

## Implementation Blueprint

### Steps (in order)

1. Check public imports against TASK-234 to keep the guide executable in a configured application.
2. Use the template sections and §2 examples to show which action each request requires. Include grant and denial examples so a partial map cannot be mistaken for full protection.
3. Link the page under the existing CRUD guide and verify both discovery and the required page check.

### `docs/abac_action_mixin.md` (CREATE)

````markdown
---
title: Authorize business actions on views
summary: Choose automatic CRUD checks, explicit method maps or an async method decorator.
---

# Authorize business actions on views

## Purpose

Require a business action before a view invokes a service.

## Public API

- [ABACMixin and require_action](ref:navigator_auth.abac.mixin)
- FILL IN: describe evaluate_action, can and enforce_action with optional fields (AC4).

## Configuration & Parameters

FILL IN: describe all four defaults, validation timing and precedence (AC1–3).

## Usage Examples

Supply users and invoices services in the aiohttp application.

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
FILL IN: explain each required action and inherited behavior (AC1–3).

## Gotchas

FILL IN: cover §10 tenant, scope, URI, middleware and error cases (AC5–7).

## Related

[CRUD authorization](auth_crud_authorization.rst)
````

**Why** — Keeping the three views together makes the differences in coverage visible.

### `docs/index.rst` (MODIFY)

```rst
.. AFTER `   auth_crud_authorization` (docs/index.rst:48)
.. occurrences: 1 (grep -Fxc '   auth_crud_authorization' docs/index.rst)
   abac_action_mixin
```

**Why** — Insert only the indented page stem so the existing toctree includes the guide.

### FILL IN checklist

- [ ] Explain decorator > mapping > automatic, no denial fallback, explicit super calls, inline checks, BaseView.connect, OPTIONS and manual gaps (AC1–4).
- [ ] Explain 401 versus 403, AnonymousUser, no anonymous/exclusion bypass, tenant scope, named restrictions and require_policy startup diagnostics (AC5–7).
- [ ] Show a double-star subtree, explicit coarse URI and business actions, no empty or wildcard action lists, and separate scope_required composition (AC7).

## Acceptance Criteria

- [ ] AC7. All three examples use the public imports and identify user:delete, user:archive and invoice:approve. Warn explicitly that unlisted manual handlers remain unguarded.
- [ ] AC7. Every §10 topic is present. The guide is discoverable in docs/index.rst and the required page check reports no missing page.

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/abac-action-mixin.spec.md --root .`

## Test Specification

Compare examples against the §2 outcomes, inspect the toctree entry and verify the check reports the declared page present. A missing-page warning fails acceptance even if the CLI exits zero.

## Agent Instructions

1. Use the FEAT-119 feature worktree. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-action-mixin.json`.
2. Recheck imports, signatures and anchors before editing. Record any drift first.
3. Follow the SDD start procedure, complete every blueprint gap and run the validation command. Keep logs under `artifacts/logs/`.
4. Commit only declared changes. Use `parrot sdd task finalize` with actual validation evidence and the implementation HEAD for completion.

## Completion Note

- Task: TASK-236 (closed via `parrot sdd task close`; `finalize` refused because the review head predated the merge order)
- Implementation: a4b2e20 (merged 14abe71). Seat: gpt-5.6-luna · Backend: codex · Attempts: 1 · Duration: 131.1s · Tokens: n/a
- Review: docs read against mixin behavior; fix commits: none (review ref 863868485c5f…)
- Validation: merge tier green, 37 passed; techwiki check ok.
