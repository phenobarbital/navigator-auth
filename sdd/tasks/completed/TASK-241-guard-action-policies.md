# TASK-241: Select guard policies by action

**Feature**: FEAT-122 — Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload
**Spec**: `sdd/specs/abac-policy-admin-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (1–2h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

The unconditional superuser check rejects a security administrator before the named policy runs.

## Scope

**Ladder**: R6 · reuses `authorize_row` — verified: `handlers/guards.py:137` · est. ~15 LOC

Module 1 estimate covers the whole module. This change is independent.

**NOT in scope**: Schema changes, new dependencies, extra routes or files outside the table.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/guards.py` | MODIFY | Keep the owner path intact so existing handlers retain their defaults. |
| `tests/unit/handlers/test_owner_superuser_guard.py` | MODIFY | Exercise an ownerless host so the owner shortcut cannot hide errors. |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

types.MappingProxyType, typing.Mapping, navigator_auth.decorators.policy_allows, pytest, unittest.mock.patch and aiohttp.web.

### Existing Signatures to Use

Existing symbols verified at `26f63e3`. Imports supplied by dependencies must be verified after those tasks land. Recheck anchors after dependencies land.

- `navigator_auth/handlers/guards.py` — `OwnerOrSuperuserGuard`, `OwnerOrSuperuserGuard.authorize_row`, `OwnerOrSuperuserGuard.authorize_columns`
- `navigator_auth/decorators.py` — `policy_allows`
- `tests/unit/handlers/test_owner_superuser_guard.py` — `OwnerlessHost`, `_request`, `_session`

#### Call signatures

- `async OwnerOrSuperuserGuard.authorize_row(self, action: str, owner_id: Optional[int], *, not_found_on_deny: bool=False, payload: Optional[Iterable[str]]=None, creating: bool=False) -> bool`
- `async OwnerOrSuperuserGuard.authorize_columns(self, payload: Iterable[str], *, is_owner: bool, creating: bool=False, action: Optional[str]=None, owner_id: Optional[int]=None) -> None`
- `async policy_allows(policy: Union[str, list], request: web.Request, action: str=None, resource: str=None, resource_type: Any=None, require_all: bool=False) -> tuple[bool, str, Any]`
- `_request(pdp=None, path='/api/v1/user_identity/abc')`
- `_session(user_id=42, groups=('users',), **extra)`

### Does NOT Exist

Neither requires_superuser nor action_policies exists on the base guard.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/guards.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_owner_superuser_guard.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/guards.py#OwnerOrSuperuserGuard",
    "sym:navigator_auth/handlers/guards.py#OwnerOrSuperuserGuard.authorize_row",
    "sym:navigator_auth/handlers/guards.py#OwnerOrSuperuserGuard.authorize_columns",
    "sym:navigator_auth/decorators.py#policy_allows",
    "sym:tests/unit/handlers/test_owner_superuser_guard.py#OwnerlessHost",
    "sym:tests/unit/handlers/test_owner_superuser_guard.py#_request",
    "sym:tests/unit/handlers/test_owner_superuser_guard.py#_session"
  ]
}
```

## Implementation Notes

Follow §2 and the module skeleton in §3. Use the existing interfaces listed above and keep the test boundaries in §4.

## Implementation Blueprint

### Steps (in order)

1. Keep the owner path intact so existing handlers retain their defaults.
2. Exercise an ownerless host so the owner shortcut cannot hide errors.
3. Exercise AC9 with the checks below to catch regressions at the boundary.

### `navigator_auth/handlers/guards.py` (MODIFY)

- `superuser_actions: frozenset[str] = frozenset({"read", "revoke", "delete"})` (navigator_auth/handlers/guards.py:68, occurrences: 1 via grep -Fc)
- `if not is_superuser:` (navigator_auth/handlers/guards.py:179, occurrences: 1 via grep -Fc)
- `if not self.policy_name:` (navigator_auth/handlers/guards.py:185, occurrences: 1 via grep -Fc)

```python
from types import MappingProxyType
from typing import Mapping

# After superuser_actions in OwnerOrSuperuserGuard
requires_superuser: bool = True
action_policies: Mapping[str, str] = MappingProxyType({})

# In authorize_row(self, action, owner_id, *, not_found_on_deny=False,
#                  payload=None, creating=False) -> bool
if self.requires_superuser and not is_superuser:
    # FILL IN: keep existing audit and refusal (AC9)
# Preserve action allowlist before lookup.
policy_name = self.action_policies.get(action, self.policy_name)
if not policy_name:
    # FILL IN: keep audited refusal including not_found_on_deny (AC9)
allowed, reason, _ = await policy_allows(
    policy_name, self.request, action=action, resource=self.request.path
)
# Keep audit, denial and payload checks. Update class and method docs.
```

**Why** — Keep the owner path intact so existing handlers retain their defaults.

### `tests/unit/handlers/test_owner_superuser_guard.py` (MODIFY)

- `class OwnerlessHost(Host):` (tests/unit/handlers/test_owner_superuser_guard.py:76, occurrences: 1 via grep -Fc)

```python
# Append at module scope using existing imports.
@pytest.mark.asyncio
async def test_policy_only_path() -> None:
    '''Exercise named decisions without superuser membership.'''
    # FILL IN: drive OwnerlessHost(_request()) with _session() and patch
    # navigator_auth.handlers.guards.policy_allows for AC9.

@pytest.mark.asyncio
async def test_action_policies_select_name() -> None:
    '''Verify mapped and default policy names.'''
    # FILL IN: assert awaited arguments for listed actions (AC9).
```

**Why** — Exercise an ownerless host so the owner shortcut cannot hide errors.

### FILL IN checklist

- [ ] Complete `navigator_auth/handlers/guards.py` against AC9 and verify the behavior below.
- [ ] Complete `tests/unit/handlers/test_owner_superuser_guard.py` against AC9 and verify the behavior below.
- [ ] Resolve every marked decision and remove planning markers before committing.

## Acceptance Criteria

- [ ] Defaults preserve superuser, owner, session, audit, action and column checks. Leave safe_filter unchanged.
- [ ] Opting out permits only a positive named decision. Missing names and unlisted actions fail closed.

## Validation Commands

- `pytest tests/unit/handlers/test_owner_superuser_guard.py -q`

## Test Specification

Check allow, deny, absent name, unmapped fallback and mapped override. A false decision must raise HTTPForbidden.

## Agent Instructions

Use the feature worktree and read the approved spec. Check dependencies in `sdd/tasks/index/abac-policy-admin-hardening.json`, verify the contract and mark this task in progress. Commit only declared files. Record validation evidence and use `parrot sdd task finalize` with the implementation HEAD.

## Completion Note


- Task: TASK-241
- Feature: abac-policy-admin-hardening
- Implementation SHA: f1974e1e7f02aa0146f4bbd5e2347d953d9742b4
- Closed at (UTC): 2026-12-17T00:42:44+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: n/a · Tokens: n/a |
