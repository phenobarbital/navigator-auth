# TASK-381: Compare Python, native and cached credential decisions

**Feature**: FEAT-118 - Credential constraints for ABAC resource policies
**Spec**: `sdd/specs/abac-auth-methods.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-373, TASK-378
**Assigned-to**: unassigned

## Context

§4 test_credential_subject_matrix, test_native_credential_contract and test_credential_cache_isolation. A denial alone cannot distinguish a correct nonmatch from a broken engine.

## Scope

**Ladder**: R7 · reuses Does NOT Exist D1, query `rg 'auth_methods|api_keys' navigator_auth/abac` · est. 105 LOC

**Ladder**: R7 · reuses Does NOT Exist D2, query `rg 'auth_methods|api_keys' navigator_auth/rs_pep/src` · est. 80 LOC

**Ladder**: R2 · reuses verified: navigator_auth/abac/policies/evaluator.py:442 and :513 · est. 25 LOC

Add common fixtures for policy decisions, native boundary assertions and isolated cache transitions to the scope regression module.

**NOT in scope**: Changing production paths, compiling extensions, duplicating the request middleware suite or changing legacy assertions.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_scope_abac.py` | MODIFY | Cover constrained decisions and cache variants |

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0524ef8`. Recheck line numbers after dependencies land.

### Verified Imports

Use `import pytest` from TASK-373, `from unittest.mock import MagicMock` at line 12, `import json` (stdlib) and existing evaluator.py:21–34 imports for native exports, Environment, ResourcePolicy, PolicyEffect and ResourceType. PolicyEvaluator is imported in this suite at line 243.

Confirmed imports for this test block include `import json`, `from navigator_auth.abac.policies import PolicyEffect`, `from navigator_auth.abac.policies.environment import Environment`, `from navigator_auth.abac.policies.evaluator import PolicyEvaluator`, `from navigator_auth.abac.policies.resource_policy import ResourcePolicy`, `from navigator_auth.abac.policies.resources import ResourceType`, `from navigator_auth.rs_pep import evaluate_single, filter_resources_batch`.

### Existing Signatures to Use

- `tests/test_scope_abac.py:239` · `TestCacheKeyRegression` — `class TestCacheKeyRegression:`
- `tests/test_scope_abac.py:242` · `TestCacheKeyRegression._make_evaluator` — `def _make_evaluator(self):`
- `tests/test_scope_abac.py:27` · `_make_eval_ctx` — `def _make_eval_ctx(scopes: list, username: str = "alice", groups: list = None):`
- `tests/test_scope_abac.py:15` · `_make_mock_request` — `def _make_mock_request():`
- `navigator_auth/abac/policies/evaluator.py:408` · `PolicyEvaluator._build_user_context` — `def _build_user_context(self, ctx: EvalContext) -> dict:`
- `navigator_auth/abac/policies/evaluator.py:362` · `PolicyEvaluator._serialize_policies_from_index` — `def _serialize_policies_from_index(self, index: PolicyIndex) -> str:`
- `navigator_auth/abac/policies/evaluator.py:527` · `PolicyEvaluator.check_access` — `def check_access( self, ctx: EvalContext, resource_type: ResourceType, resource_name: str, action: str, env: Environment = None, owner_reports_to: str = None, org_id: int = 1, client_id: int = 1, ) -> EvaluationResult:`
- `navigator_auth/abac/policies/evaluator.py:639` · `PolicyEvaluator.filter_resources` — `def filter_resources( self, ctx: EvalContext, resource_type: ResourceType, resource_names: List[str], action: str, env: Environment = None, org_id: int = 1, client_id: int = 1, ) -> FilteredResources:`
- `navigator_auth/abac/policies/evaluator.py:513` · `PolicyEvaluator.invalidate_cache` — `def invalidate_cache(self, user_id: str = None) -> None:`
- `navigator_auth/abac/policies/evaluator.py:442` · `PolicyEvaluator._make_cache_key` — `def _make_cache_key( self, user_id: str, user_groups: Set[str], resource_type: ResourceType, resource_name: str, action: str, env_dict: dict = None, org_id: int = 1, client_id: int = 1, scope_key: "frozenset[str]" = frozenset(), client_uid: str = None, authenticated: bool = True, ) -> CacheKey:`
- `navigator_auth/abac/policies/evaluator.py:334` · `PolicyEvaluator.load_policies` — `def load_policies(self, policies: List[ResourcePolicy]) -> None:`
- `navigator_auth/abac/policies/evaluator.py:488` · `PolicyEvaluator._check_cache` — `def _check_cache(self, cache_key: CacheKey) -> Optional[EvaluationResult]:`
- `navigator_auth/abac/policies/resource_policy.py:109` · `ResourcePolicy.matches_subject` — `def matches_subject(self, ctx: EvalContext) -> bool:`
- `navigator_auth/abac/policies/resources.py:147` · `SubjectSpec.matches_user` — `def matches_user( self, username: str, user_groups: Set[str], user_roles: Set[str] = None, authenticated: bool = True, ) -> bool:`
- `navigator_auth/rs_pep/src/lib.rs:437` · `filter_resources_batch` — `fn filter_resources_batch( py: Python<'_>, policies_json: &str, resources: Vec<String>, user_context: &Bound<'_, PyDict>, environment: &Bound<'_, PyDict>, default_effect: &str, ) -> PyResult<Py<PyAny>>`
- `navigator_auth/rs_pep/src/lib.rs:559` · `evaluate_single` — `fn evaluate_single( py: Python<'_>, policies_json: &str, resource: &str, action: &str, user_context: &Bound<'_, PyDict>, environment: &Bound<'_, PyDict>, owner_reports_to: Option<String>, default_effect: &str, ) -> PyResult<Py<PyAny>>`
- `navigator_auth/abac/context.py:224` · `EvalContext.__init__` — `def __init__( self, request: web.Request, user: Any, userinfo: Any, session: Any, *args, org_id: Any = None, client_id: Any = None, **kwargs, ):`

### Does NOT Exist

D1/D2. Existing tests supply no credential matrix. The two native functions return different shapes. The batch path has no decision cache.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_scope_abac.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:tests/test_scope_abac.py#TestCacheKeyRegression",
    "sym:tests/test_scope_abac.py#TestCacheKeyRegression._make_evaluator",
    "sym:tests/test_scope_abac.py#_make_eval_ctx",
    "sym:tests/test_scope_abac.py#_make_mock_request",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._build_user_context",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._serialize_policies_from_index",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.check_access",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.filter_resources",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.invalidate_cache",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._make_cache_key",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.load_policies",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._check_cache",
    "sym:navigator_auth/abac/policies/resource_policy.py#ResourcePolicy.matches_subject",
    "sym:navigator_auth/abac/policies/resources.py#SubjectSpec.matches_user",
    "sym:navigator_auth/rs_pep/src/lib.rs#filter_resources_batch",
    "sym:navigator_auth/rs_pep/src/lib.rs#evaluate_single",
    "sym:navigator_auth/abac/context.py#EvalContext.__init__"
  ]
}
```

## Implementation Notes

TASK-373 adds selector tests in tests/test_scope_abac.py and the Python predicate. TASK-378 supplies wire serialization, optional cache arguments and credential-aware decisions on the rebuilt engine.

Use the estimates above for the whole module. Follow §2 for wire values and §7 for compatibility. Keep raw credentials out of examples, logs, errors and cache keys.

## Implementation Blueprint

### Steps (in order)

1. Fix resource, action, environment, username, groups, tenant and scopes. Use canonical A and B UUIDs and owners 42/43. Assert applicability separately from the policy effect so a default denial cannot mask an engine error.
2. Run the same cases through Python, native single and batch. Inspect serialized subjects and pass intentionally partial wire contexts directly to both native functions to expose bool coercion and empty-array behavior.
3. Use fresh evaluators for A/B/A and B/A/B. Change one dimension at a time and verify actual counter deltas. Inspect retained entries after username and numeric-owner invalidation to rule out global clearing.

### `tests/test_scope_abac.py` (MODIFY)

```python
# anchor `class TestCacheKeyRegression:` (verified: tests/test_scope_abac.py:239, occurrences: 1 via grep -Fc)
# ADD imports and insert at module level BEFORE TestCacheKeyRegression
import json
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.environment import Environment
from navigator_auth.abac.policies.evaluator import PolicyEvaluator
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.rs_pep import evaluate_single, filter_resources_batch

def test_credential_subject_matrix() -> None:
    """Compare direct subject applicability with both native decision paths."""
    # FILL IN: AC3–5 run identical inputs for allow and deny using opposite defaults

def test_native_credential_contract() -> None:
    """Check exact wire objects, empty arrays and malformed context values."""
    # FILL IN: AC5 exercise both exports directly so coercions cannot be masked

def test_credential_cache_isolation() -> None:
    """Vary exactly one dimension per lookup and measure hit and miss deltas."""
    evaluator = PolicyEvaluator()
    env = Environment()
    # FILL IN: AC6–7 check decision, counters, scoped eviction and activation
```

**Why** — Compare both allowed and denied outcomes with controlled defaults. Read hit counters immediately because cached EvaluationResult instances are mutable and shared.

### FILL IN checklist

- [ ] AC3–5 — positive and negative predicate rows, both effects, defaults and raw PyO3 inputs.
- [ ] AC6–7 — cache transitions, role order, no secrets, hierarchy bypass and eviction.

## Acceptance Criteria

- [ ] AC3–5 — constrained outcomes agree across engines for every matrix row. The original unconstrained empty-inclusion behavior remains specific to each engine.
- [ ] AC6 — every independent change misses, repeated equivalent evidence hits, and mock values never enter the tuple.
- [ ] AC7 — successful addition clears prior variants, failed activation preserves them, scoped invalidation keeps unrelated entries and tenant regressions pass.

## Validation Commands

- `pytest tests/test_scope_abac.py -q`

## Test Specification

Also run `pytest tests/test_tenant_scoping.py -q` for the affected legacy paths. Record both results.

Check `navigator_auth.rs_pep.CREDENTIAL_SUBJECTS_V1 is True` in this worktree before running parity checks. Require the compiled cases to run without skips. Grant (42,A) and (43,B), reject crossed pairs, test owner-only with both devices, six methods, mixed lists, role intersection, exclusions, wildcard, missing evidence, None userinfo/groups/roles, anonymous denial and overlapping grants. Inspect sorted deduplicated JSON with absent versus empty selectors. Send bool owner, missing half and invalid device. Vary method, owner, device, roles and removed evidence independently. Check batch leaves cache statistics unchanged. The activation suite covers reload.

## Agent Instructions

1. Use the FEAT-118 feature worktree provisioned by `parrot sdd worktree ensure --slug abac-auth-methods --feature-id FEAT-118`. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-auth-methods.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any shifted locations. Mark TASK-381 in progress with its start time and commit only the index.
3. Complete the blueprint within the declared files. Resolve every FILL IN item and preserve existing behavior outside the scope above.
4. Run the validation commands and check each criterion. Record evidence under `artifacts/logs/`. Stage only the declared changes and commit them.
5. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note, task move and index update. Commit the resulting SDD state.

## Completion Note


- Task: TASK-381
- Feature: abac-auth-methods
- Implementation SHA: ced730a55fcf8b8cc65b7e05f0c0ee2d2a583e9c
- Closed at (UTC): 2026-12-27T13:25:54+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 640s · Tokens: n/a |
