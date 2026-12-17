# TASK-244: Guard policy CRUD and register the admin pack

**Feature**: FEAT-122 — Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload
**Spec**: `sdd/specs/abac-policy-admin-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-241
**Assigned-to**: unassigned

## Context

Application URI permission alone currently reaches the model. Separate named grants keep policy writes restricted to security_admin.

## Scope

**Ladder**: R2 · reuses M1; verb pattern `handlers/permissions.py`; `require_policy` — verified: `abac/required_policies.py` · est. ~110 LOC

Module 2 estimate covers the whole module. TASK-241 supplies requires_superuser and action_policies on OwnerOrSuperuserGuard.

**NOT in scope**: Schema changes, new dependencies, extra routes or files outside the table.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/policyhandler.py` | MODIFY | Authorize all six verbs before dispatch because POST may insert or update. |
| `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml` | MODIFY | Append three sibling entries after users_grant_role so the middleware and named checks both work. |
| `navigator_auth/abac/pdp.py` | MODIFY | Declare both names in setup so startup reports missing routes. |
| `tests/unit/handlers/test_auth_crud_policy_pack.py` | MODIFY | Extend exact pack assertions so the old separation of duties remains covered. |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

typing.Mapping and Optional, aiohttp.web, navigator_auth.handlers.guards.OwnerOrSuperuserGuard, navigator_auth.handlers.model.ModelHandler, navigator_auth.abac.storages.pg.ModelPolicy, navigator_auth.abac.required_policies.require_policy and navigator_auth.abac.storages.yaml_storage.YAMLStorage.

### Existing Signatures to Use

Existing symbols verified at `26f63e3`. Imports supplied by dependencies must be verified after those tasks land. Recheck anchors after dependencies land.

- `navigator_auth/abac/policyhandler.py` — `PolicyHandler`
- `navigator_auth/handlers/guards.py` — `OwnerOrSuperuserGuard.authorize_row`
- `navigator_auth/abac/storages/pg.py` — `ModelPolicy`
- `navigator_auth/handlers/model.py` — `ModelHandler`
- `navigator_auth/handlers/permissions.py` — `PermissionHandler`
- `navigator_auth/abac/pdp.py` — `PDP.setup`, `PDP.missing_required_policies`
- `navigator_auth/abac/required_policies.py` — `require_policy`
- `tests/unit/handlers/test_auth_crud_policy_pack.py` — `TestPolicyPack`
- `navigator_auth/abac/storages/yaml_storage.py` — `YAMLStorage._parse_file`

#### Call signatures

- `async OwnerOrSuperuserGuard.authorize_row(self, action: str, owner_id: Optional[int], *, not_found_on_deny: bool=False, payload: Optional[Iterable[str]]=None, creating: bool=False) -> bool`
- `PDP.setup(self, app: web.Application)`
- `PDP.missing_required_policies(self, app: web.Application) -> dict[str, set[str]]`
- `require_policy(app: Any, name: str, required_by: str) -> None`
- `YAMLStorage._parse_file(path: Path) -> list[dict]`

### Does NOT Exist

No shipped abac_policies_* grants, policy group setting or guarded PolicyHandler exists.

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
      "path": "navigator_auth/abac/default_policies/auth_crud_admin_access.yaml",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/pdp.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_auth_crud_policy_pack.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/policyhandler.py#PolicyHandler",
    "sym:navigator_auth/handlers/guards.py#OwnerOrSuperuserGuard.authorize_row",
    "sym:navigator_auth/abac/storages/pg.py#ModelPolicy",
    "sym:navigator_auth/handlers/model.py#ModelHandler",
    "sym:navigator_auth/handlers/permissions.py#PermissionHandler",
    "sym:navigator_auth/abac/pdp.py#PDP.setup",
    "sym:navigator_auth/abac/pdp.py#PDP.missing_required_policies",
    "sym:navigator_auth/abac/required_policies.py#require_policy",
    "sym:tests/unit/handlers/test_auth_crud_policy_pack.py#TestPolicyPack",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage._parse_file"
  ]
}
```

## Implementation Notes

Follow §2 and the module skeleton in §3. Use the existing interfaces listed above and keep the test boundaries in §4.

## Implementation Blueprint

### Steps (in order)

1. Authorize all six verbs before dispatch because POST may insert or update.
2. Append three sibling entries after users_grant_role so the middleware and named checks both work.
3. Declare both names in setup so startup reports missing routes.
4. Extend exact pack assertions so the old separation of duties remains covered.
5. Exercise AC1–3/9/13 with the checks below to catch regressions at the boundary.

### `navigator_auth/abac/policyhandler.py` (MODIFY)

- `class PolicyHandler(ModelHandler):` (navigator_auth/abac/policyhandler.py:8, occurrences: 1 via grep -Fc)

```python
from typing import Mapping, Optional
from navigator_auth.handlers.guards import OwnerOrSuperuserGuard

class PolicyHandler(OwnerOrSuperuserGuard, ModelHandler):
    '''Guard auth.policies with separate read and write policies.'''
    # Retain model, model_name, name, pk and current reload until route swap.
    owner_column: Optional[str] = None
    requires_superuser: bool = False
    policy_name: str = "abac_policies_admin_access"
    action_policies: Mapping[str, str] = {
        action: "abac_policies_write_access"
        for action in ("policy:create", "policy:update", "policy:delete")
    }
    superuser_actions: frozenset[str] = frozenset({"policy:read", *action_policies})
    privileged_columns: frozenset[str] = frozenset({"policy_id", "created_at", "updated_at"})
    writable_by_admin: frozenset[str] = frozenset({
        "policy_type", "name", "resource", "actions", "method", "effect", "groups",
        "context", "environment", "objects", "objects_attr", "description", "enforcing",
        "priority", "org_id", "client_id", "scopes", "enabled",
    })

    async def _client_keys(self) -> frozenset[str]:
        '''Return raw object keys or raise 400.'''
        # FILL IN: mirror PermissionHandler.json_data handling (AC2).

    async def head(self) -> web.Response:
        '''Authorize read before model dispatch.'''
        await self.authorize_row("policy:read", None)
        return await super().head()

    async def get(self) -> web.Response:
        '''Authorize read before model dispatch.'''
        await self.authorize_row("policy:read", None)
        return await super().get()

    async def put(self) -> web.Response:
        '''Authorize create before model dispatch.'''
        keys = await self._client_keys()
        await self.authorize_row("policy:create", None, payload=keys, creating=True)
        return await super().put()

    async def patch(self) -> web.Response:
        '''Authorize update before model dispatch.'''
        keys = await self._client_keys()
        await self.authorize_row("policy:update", None, payload=keys)
        return await super().patch()

    async def post(self) -> web.Response:
        '''Authorize create and update before model dispatch.'''
        keys = await self._client_keys()
        await self.authorize_row("policy:create", None, payload=keys, creating=True)
        await self.authorize_row("policy:update", None, payload=keys)
        return await super().post()

    async def delete(self) -> web.Response:
        '''Authorize delete before model dispatch.'''
        await self.authorize_row("policy:delete", None)
        return await super().delete()
```

**Why** — Authorize all six verbs before dispatch because POST may insert or update.

### `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml` (MODIFY)

- `- name: users_grant_role` (navigator_auth/abac/default_policies/auth_crud_admin_access.yaml:66, occurrences: 1 via grep -Fc)

```yaml
# security_admin is not provisioned. Seed a member out of band to enable writes.
  - name: abac_policies_admin_access
    effect: allow
    priority: 90
    enforcing: true
    resources: ["uri:/api/v1/abac/policies/**", "uri:/api/v1/abac/reload"]
    actions: ["policy:read", "policy:reload"]
    subjects: {groups: ["superuser", "security_admin"]}
  - name: abac_policies_write_access
    effect: allow
    priority: 90
    enforcing: true
    resources: ["uri:/api/v1/abac/policies/**"]
    actions: ["policy:create", "policy:update", "policy:delete"]
    subjects: {groups: ["security_admin"]}
  - name: abac_policies_uri_access
    effect: allow
    priority: 90
    enforcing: true
    resources: ["uri:/api/v1/abac/policies/**"]
    actions: ["uri:read", "uri:write", "uri:delete"]
    subjects: {groups: ["superuser", "security_admin"]}
```

**Why** — Append three sibling entries after users_grant_role so the middleware and named checks both work.

### `navigator_auth/abac/pdp.py` (MODIFY)

- `## Policy Handler:` (navigator_auth/abac/pdp.py:568, occurrences: 1 via grep -Fc)

```python
from .required_policies import require_policy, required_policies

# Before the existing policy views
require_policy(self.app, "abac_policies_admin_access", "/api/v1/abac/policies")
require_policy(self.app, "abac_policies_admin_access", "/api/v1/abac/reload")
require_policy(self.app, "abac_policies_write_access", "/api/v1/abac/policies (writes)")
```

**Why** — Declare both names in setup so startup reports missing routes.

### `tests/unit/handlers/test_auth_crud_policy_pack.py` (MODIFY)

- `EXPECTED_ACTIONS = {` (tests/unit/handlers/test_auth_crud_policy_pack.py:19, occurrences: 1 via grep -Fc)
- `EXPECTED_RESOURCES = {` (tests/unit/handlers/test_auth_crud_policy_pack.py:27, occurrences: 1 via grep -Fc)
- `assert len(parsed) == 6` (tests/unit/handlers/test_auth_crud_policy_pack.py:52, occurrences: 1 via grep -Fc)
- `def test_surface_policies_grant_superuser_only(self, parsed):` (tests/unit/handlers/test_auth_crud_policy_pack.py:70, occurrences: 1 via grep -Fc)

```python
# Extend the two dictionaries with §2 point 5 values.
# FILL IN: compare exact groups for all nine names (AC2), keeping the five
# original surface checks and users_grant_role security_admin-only.
assert len(parsed) == 9
```

**Why** — Extend exact pack assertions so the old separation of duties remains covered.

### FILL IN checklist

- [ ] Complete `navigator_auth/abac/policyhandler.py` against AC1–3/9/13 and verify the behavior below.
- [ ] Complete `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml` against AC1–3/9/13 and verify the behavior below.
- [ ] Complete `navigator_auth/abac/pdp.py` against AC1–3/9/13 and verify the behavior below.
- [ ] Complete `tests/unit/handlers/test_auth_crud_policy_pack.py` against AC1–3/9/13 and verify the behavior below.
- [ ] Resolve every marked decision and remove planning markers before committing.

## Acceptance Criteria

- [ ] Keep routes unchanged, skip meta special cases, deny DELETE with 403 and reject non-object writes with 400. Grant writes only to security_admin.
- [ ] Use policies/** for all three grants. Leave URI grant optional in startup checks.

## Validation Commands

- `pytest tests/unit/handlers/test_auth_crud_policy_pack.py tests/test_pdp_required_policies.py tests/test_auth_crud_write_envelope.py -q`

## Test Specification

Check both import orders of pdp and policyhandler in fresh interpreters. Parse all nine policies and verify names, resources, actions, groups, enforcing, priority and effect.

## Agent Instructions

Use the feature worktree and read the approved spec. Check dependencies in `sdd/tasks/index/abac-policy-admin-hardening.json`, verify the contract and mark this task in progress. Commit only declared files. Record validation evidence and use `parrot sdd task finalize` with the implementation HEAD.

## Completion Note


- Task: TASK-244
- Feature: abac-policy-admin-hardening
- Implementation SHA: d355e3688b252e707086278b029b57ef05f010a5
- Closed at (UTC): 2026-12-17T00:46:12+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: n/a · Tokens: n/a |
