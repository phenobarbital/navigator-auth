# TASK-375: Reject lossy credential conversions in policy batches

**Feature**: FEAT-118 - Credential constraints for ABAC resource policies
**Spec**: `sdd/specs/abac-auth-methods.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (1–2h)
**Depends-on**: TASK-373
**Assigned-to**: unassigned

## Context

§3 M2. A skipped constrained deny could leave a broader allow active. File and object projections also route through the classic adapter.

## Scope

**Ladder**: R7 · reuses Does NOT Exist D1, query `rg 'auth_methods|api_keys' navigator_auth/abac` · est. 105 LOC

Protect classic conversion and prevalidate the whole constrained batch. Retain the single-row diagnostic and legacy warning contracts.

**NOT in scope**: Editing `PolicyAdapter.adapt`, changing legacy restriction semantics or loading policies into a live evaluator.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/policies/adapter.py` | MODIFY | Check before projection and batch publication |

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0524ef8`. Recheck line numbers after dependencies land.

### Verified Imports

Use `from collections.abc import Mapping`, `from typing import List, Tuple` and `from navigator_auth.abac.policies.resource_policy import ResourcePolicy` (adapter.py:3–6). Extend `from navigator_auth.abac.policies.resources import SubjectSpec` (line 10) with CredentialSubjectError from TASK-373. AdapterResult is local.

### Existing Signatures to Use

- `navigator_auth/abac/policies/adapter.py:189` · `PolicyAdapter._adapt_classic` — `def _adapt_classic(policy_dict: dict) -> AdapterResult:`
- `navigator_auth/abac/policies/adapter.py:682` · `PolicyAdapter.adapt_batch` — `def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:`
- `navigator_auth/abac/policies/adapter.py:106` · `PolicyAdapter.adapt` — `def adapt(policy_dict: dict) -> AdapterResult:`
- `navigator_auth/abac/policies/adapter.py:159` · `PolicyAdapter._adapt_resource` — `def _adapt_resource(policy_dict: dict) -> AdapterResult:`
- `navigator_auth/abac/policies/adapter.py:312` · `PolicyAdapter._adapt_object` — `def _adapt_object(policy_dict: dict) -> AdapterResult:`
- `navigator_auth/abac/policies/adapter.py:305` · `PolicyAdapter._adapt_file` — `def _adapt_file(policy_dict: dict) -> AdapterResult:`
- `navigator_auth/abac/policies/adapter.py:16` · `AdapterResult` — `class AdapterResult:`
- `navigator_auth/abac/policies/resources.py:137` · `SubjectSpec.from_dict` — `def from_dict(cls, data: dict) -> 'SubjectSpec':`

### Does NOT Exist

D1/D3. CredentialSubjectError is supplied by the dependency. The single-row adapter catches exceptions and supplies no atomic batch guarantee.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/policies/adapter.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._adapt_classic",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.adapt_batch",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.adapt",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._adapt_resource",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._adapt_object",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._adapt_file",
    "sym:navigator_auth/abac/policies/adapter.py#AdapterResult",
    "sym:navigator_auth/abac/policies/resources.py#SubjectSpec.from_dict"
  ]
}
```

## Implementation Notes

TASK-373 supplies SubjectSpec.from_dict validation and CredentialSubjectError to adapter.py.

Use the estimates above for the whole module. Follow §2 for wire values and §7 for compatibility. Keep raw credentials out of examples, logs, errors and cache keys.

## Implementation Blueprint

### Steps (in order)

1. Identify credentials by key presence in subjects before projection. Reject non-resource rows, including missing type, DB/classic, file and object, because these formats lose structured selectors.
2. Validate resource selectors and malformed constrained rows before conversion. Raise a constant sanitized error for failed conversions because a skipped rule can widen access.
3. Leave unconstrained warnings and additional negated denies intact so earlier behavior remains testable.

### `navigator_auth/abac/policies/adapter.py` (MODIFY)

```python
# anchor `    def _adapt_classic(policy_dict: dict) -> AdapterResult:` (verified: navigator_auth/abac/policies/adapter.py:189, occurrences: 1 via grep -Fc)
# anchor `    def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:` (verified: navigator_auth/abac/policies/adapter.py:682, occurrences: 1 via grep -Fc)
from navigator_auth.abac.policies.resources import CredentialSubjectError, SubjectSpec

# INSIDE _adapt_classic before resource projection
# FILL IN: AC2 detect selector keys even with falsey values and return
# AdapterResult(skipped=True, reason="Credential subjects require a resource policy")

# INSIDE adapt_batch before any conversion
# FILL IN: AC2 preflight all constrained dicts and validate with SubjectSpec.from_dict
# INSIDE the existing loop after result = PolicyAdapter.adapt(d)
# FILL IN: AC2 raise CredentialSubjectError for skipped or absent constrained output
```

**Why** — Keep adapt as the existing diagnostic boundary. Guard its inputs and results in the batch so partial lists never reach a caller.

### FILL IN checklist

- [ ] AC2 — cover falsey inputs, classic projections and both preflight and post-adapt checks.

## Acceptance Criteria

- [ ] AC2 — single adaptation returns a skipped diagnostic where appropriate and a constrained batch raises CredentialSubjectError without echoing raw values.
- [ ] AC4 — ordinary skipped rows, warnings and derived denies behave as before.

## Validation Commands

- `pytest tests/test_pdp_add_policy.py::test_add_policy_unadaptable_raises tests/test_pdp_add_policy.py::test_load_policies_runs_with_only_registered -q`

## Test Specification

Also run `pytest tests/test_policy_adapter_invalid_resources.py tests/test_policy_adapter_storage_restrictions.py -q` for the affected legacy paths. Record both results.

Run both adapter regression suites. Check a valid allow followed by a malformed constrained deny, explicit empty selectors, and each non-resource shape through the activation tests in §4.

## Agent Instructions

1. Use the FEAT-118 feature worktree provisioned by `parrot sdd worktree ensure --slug abac-auth-methods --feature-id FEAT-118`. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-auth-methods.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any shifted locations. Mark TASK-375 in progress with its start time and commit only the index.
3. Complete the blueprint within the declared files. Resolve every FILL IN item and preserve existing behavior outside the scope above.
4. Run the validation commands and check each criterion. Record evidence under `artifacts/logs/`. Stage only the declared changes and commit them.
5. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note, task move and index update. Commit the resulting SDD state.

## Completion Note


- Task: TASK-375
- Feature: abac-auth-methods
- Implementation SHA: 5941c075c913991fab3b05ad8b8ec08e40f631e9
- Closed at (UTC): 2026-12-27T12:59:27+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: n/a · Tokens: n/a |
