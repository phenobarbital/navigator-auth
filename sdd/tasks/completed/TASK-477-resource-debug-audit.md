# TASK-477: Normalize resource debug labels and verify actor identity

**Feature**: FEAT-158 — Tenant policy reload and decision diagnostics
**Spec**: `sdd/specs/abac-pdp-tech-debt-2.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S
**Depends-on**: TASK-476
**Assigned-to**: unassigned
**Discovered-from**: `issue:32e5c3fdb19e`
**Discovered-from**: `issue:7feef881a1ad`

## Context

The sentinel already distinguishes explicit None from omitted user. Debug output formats the enum name while audit context uses its value.

## Scope


Reuse the enum value for debug and audit context, keep custom resource strings unchanged and preserve the existing actor sentinel. Verify the original bearer regression before asserting resolution.

**Out of scope** — Policy selection rules, new configuration, storage formats and changes to the decision API.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/pdp.py` | MODIFY | Compute the resource value once for debug and audit while retaining the original evaluator input. |
| `tests/test_pdp_evaluate_resource.py` | MODIFY | Assert the delegated user and cover both enum and custom debug labels. |

## Codebase Contract

### Verified Imports

- `from .policies.resources import CredentialSubjectError, ResourceType` at `navigator_auth/abac/pdp.py:28`
- `from unittest.mock import AsyncMock, MagicMock` at `tests/test_pdp_evaluate_resource.py:3`
- `from aiohttp.test_utils import make_mocked_request` at `tests/test_pdp_evaluate_resource.py:7`

### Existing Signatures to Use

- `PDP.evaluate_resource` at `navigator_auth/abac/pdp.py:915` — `async def evaluate_resource( self, request: web.Request, ctx: EvalContext, resource_type: Union[ResourceType, str], resource_name: str, action: str, *, user: Any = _CTX_USER, owner_reports_to: Optional[str] = None, require_tenant_evaluator: bool = False, ) -> Tuple[PolicyResponse, PolicyEvaluator]:`
- `PDP.is_allowed` at `navigator_auth/abac/pdp.py:988` — `async def is_allowed( self, request: web.Request, session: SessionData = None, user: Any = None, org_id: Any = None, client_id: Any = None, **kwargs, ):`
- `PDP._debug_authorization` at `navigator_auth/abac/pdp.py:806` — `def _debug_authorization(self, request, user, action, resource, result):`
- `test_is_allowed_delegates` at `tests/test_pdp_evaluate_resource.py:42` — `async def test_is_allowed_delegates(monkeypatch: pytest.MonkeyPatch) -> None:`
- `test_is_allowed_audits_the_user_it_resolved` at `tests/test_pdp_evaluate_resource.py:118` — `async def test_is_allowed_audits_the_user_it_resolved(monkeypatch: pytest.MonkeyPatch) -> None:`
- `_pdp` at `tests/test_pdp_evaluate_resource.py:27` — `def _pdp(monkeypatch: pytest.MonkeyPatch) -> PDP:`

### Does NOT Exist

There is no _resource_label helper. Use the existing ResourceType.value normalization.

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
      "path": "tests/test_pdp_evaluate_resource.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP.evaluate_resource",
    "sym:navigator_auth/abac/pdp.py#PDP.is_allowed",
    "sym:navigator_auth/abac/pdp.py#PDP._debug_authorization",
    "sym:tests/test_pdp_evaluate_resource.py#test_is_allowed_delegates",
    "sym:tests/test_pdp_evaluate_resource.py#test_is_allowed_audits_the_user_it_resolved",
    "sym:tests/test_pdp_evaluate_resource.py#_pdp"
  ]
}
```

## Implementation Blueprint

### Steps (in order)

1. Compute the resource value once for debug and audit while retaining the original evaluator input. Formatting must leave authorization semantics unchanged.
2. Assert the delegated user and cover both enum and custom debug labels. The current delegation assertion only counts calls.

### `navigator_auth/abac/pdp.py` (MODIFY)

```python
# occurrences: 1 (verified with grep -Fc at navigator_auth/abac/pdp.py:969)
# EDIT at `self._debug_authorization(request, audited, action, f"{resource_type}:{resource_name}", result)`
resource_value = resource_type.value if isinstance(resource_type, ResourceType) else resource_type
self._debug_authorization(request, audited, action, f"{resource_value}:{resource_name}", result)
# Remove the duplicate normalization inside the context builder.
# FILL IN: Compute the resource value once for debug and audit while retaining the original evaluator input. (AC3)
```

**Why** — Formatting must leave authorization semantics unchanged.

### `tests/test_pdp_evaluate_resource.py` (MODIFY)

```python
# occurrences: 1 (verified with grep -Fc at tests/test_pdp_evaluate_resource.py:42)
# EDIT at `async def test_is_allowed_delegates(monkeypatch: pytest.MonkeyPatch) -> None:`
assert pdp.auditlog.await_args.args[1] is USERINFO
# FILL IN: Assert the delegated user and cover both enum and custom debug labels. (AC3)
```

**Why** — The current delegation assertion only counts calls.

### FILL IN checklist

- [ ] `navigator_auth/abac/pdp.py` — Compute the resource value once for debug and audit while retaining the original evaluator input.
- [ ] `tests/test_pdp_evaluate_resource.py` — Assert the delegated user and cover both enum and custom debug labels.

## Acceptance Criteria

- [ ] AC3 — Debug labels contain uri:/items/4 for the URI enum and preserve a custom type. Anonymous bearer, session and omitted actors reach audit exactly once as None, the resolved user and ctx.user respectively.
- [ ] Spy on _debug_authorization and auditlog in the existing local PDP fixture. Assert labels, identity, unchanged effects and one audit call for each path.

## Validation Commands

- `pytest tests/test_pdp_evaluate_resource.py -q`

## Test Specification

Spy on _debug_authorization and auditlog in the existing local PDP fixture. Assert labels, identity, unchanged effects and one audit call for each path.

## Dependencies

Shares navigator_auth/abac/pdp.py with TASK-476.

## Completion Note

- Task: TASK-477
- Feature: abac-pdp-tech-debt-2
- Implementation SHA: 0b21fe1ae8e9c61e0bb5dfb40232269576553648
- Closed at (UTC): 2027-01-02T11:44:20+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 139.635s · Tokens: n/a |
