# TASK-247: Bind the authorized POST reload view

**Feature**: FEAT-122 — Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload
**Spec**: `sdd/specs/abac-policy-admin-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (1–2h)
**Depends-on**: TASK-244, TASK-245, TASK-246
**Assigned-to**: unassigned

## Context

The unbound handler fails on authorized requests. FEAT-119 can enforce the named action before the view runs.

## Scope

**Ladder**: R2 · reuses `require_action` — verified: `abac/mixin.py:300`; `ABACMixin.abac_policy` — `abac/mixin.py:231` · est. ~30 LOC

Module 3 estimate covers the whole module. TASK-244 supplies the admin grant and previous policyhandler.py edit. TASK-245 supplies PolicyReloadError and PDP.reload_status. TASK-246 supplies the preceding pdp.py tenant publication edit.

**NOT in scope**: Schema changes, new dependencies, extra routes or files outside the table.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/policyhandler.py` | MODIFY | Replace the decorated reload method with a standalone view to bind the request once. |
| `navigator_auth/abac/pdp.py` | MODIFY | Register only POST to avoid inherited HEAD dispatch to a missing get method. |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

aiohttp.web, navigator.views.BaseView, navigator_auth.abac.mixin.ABACMixin and require_action. Dependency imports navigator_auth.exceptions.PolicyReloadError and .policyhandler.PolicyReloadView (defined here).

### Existing Signatures to Use

Existing symbols verified at `26f63e3`. Imports supplied by dependencies must be verified after those tasks land. Recheck anchors after dependencies land.

- `navigator_auth/abac/policyhandler.py` — `PolicyHandler.reload`
- `navigator_auth/abac/pdp.py` — `PDP.setup`, `PDP.reload_policies`
- `navigator_auth/abac/mixin.py` — `ABACMixin`, `require_action`

#### Call signatures

- `async PolicyHandler.reload(self, request: web.Request) -> web.Response`
- `PDP.setup(self, app: web.Application)`
- `async PDP.reload_policies(self) -> int`
- `require_action(action: str) -> Callable`

### Does NOT Exist

PolicyReloadView is new. No extra middleware exemption or missing-PDP response is needed.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/policyhandler.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/pdp.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/policyhandler.py#PolicyHandler.reload",
    "sym:navigator_auth/abac/pdp.py#PDP.setup",
    "sym:navigator_auth/abac/pdp.py#PDP.reload_policies",
    "sym:navigator_auth/abac/mixin.py#ABACMixin",
    "sym:navigator_auth/abac/mixin.py#require_action"
  ]
}
```

## Implementation Notes

Follow §2 and the module skeleton in §3. Use the existing interfaces listed above and keep the test boundaries in §4.

## Implementation Blueprint

### Steps (in order)

1. Replace the decorated reload method with a standalone view to bind the request once.
2. Register only POST to avoid inherited HEAD dispatch to a missing get method.
3. Exercise AC4/5 with the checks below to catch regressions at the boundary.

### `navigator_auth/abac/policyhandler.py` (MODIFY)

- `async def reload(self, request: web.Request) -> web.Response:` (navigator_auth/abac/policyhandler.py:18, occurrences: 1 via grep -Fc)

```python
# Remove groups_protected import and decorated method.
from navigator.views import BaseView
from navigator_auth.abac.mixin import ABACMixin, require_action
from navigator_auth.exceptions import PolicyReloadError

class PolicyReloadView(ABACMixin, BaseView):
    '''POST /api/v1/abac/reload.'''
    abac_policy = "abac_policies_admin_access"

    @require_action("policy:reload")
    async def post(self) -> web.Response:
        '''Return the published count or a stale response.'''
        pdp = self.request.app["abac"]
        try:
            count = await pdp.reload_policies()
        except PolicyReloadError as exc:
            last = pdp.reload_status.last_success_at
            # FILL IN: AC5 JSON with status stale, error str(exc),
            # last_success_at as last.isoformat() or None and HTTP 503.
        return web.json_response({"status": "ok", "reloaded": count})
```

**Why** — Replace the decorated reload method with a standalone view to bind the request once.

### `navigator_auth/abac/pdp.py` (MODIFY)

- `self.app.router.add_post("/api/v1/abac/reload", PolicyHandler.reload)` (navigator_auth/abac/pdp.py:563, occurrences: 1 via grep -Fc)

```python
from .policyhandler import PolicyHandler, PolicyReloadView
# Replace old registration in setup
self.app.router.add_post("/api/v1/abac/reload", PolicyReloadView)
```

**Why** — Register only POST to avoid inherited HEAD dispatch to a missing get method.

### FILL IN checklist

- [ ] Complete `navigator_auth/abac/policyhandler.py` against AC4/5 and verify the behavior below.
- [ ] Complete `navigator_auth/abac/pdp.py` against AC4/5 and verify the behavior below.
- [ ] Resolve every marked decision and remove planning markers before committing.

## Acceptance Criteria

- [ ] Preserve the reload middleware exception and decorator 401/403 behavior. Other methods get 405.
- [ ] Map successful reloads to 200 and only PolicyReloadError to 503. Leave cancellation alone.

## Validation Commands

- `pytest tests/test_abac_action_mixin.py tests/test_pdp_required_policies.py -q`

## Test Specification

Exercise the existing action mixin and setup. Check GET and HEAD dispatch, stale timestamp before first success and after a successful reload.

## Agent Instructions

Use the feature worktree and read the approved spec. Check dependencies in `sdd/tasks/index/abac-policy-admin-hardening.json`, verify the contract and mark this task in progress. Commit only declared files. Record validation evidence and use `parrot sdd task finalize` with the implementation HEAD.

## Completion Note


- Task: TASK-247
- Feature: abac-policy-admin-hardening
- Implementation SHA: c2c3fbed39363f902080ed1829ca7156d24344d9
- Closed at (UTC): 2026-12-17T00:55:31+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: n/a · Tokens: n/a |
