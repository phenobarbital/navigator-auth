# TASK-378: Serialize credential policies and isolate cached decisions

**Feature**: FEAT-118 - Credential constraints for ABAC resource policies
**Spec**: `sdd/specs/abac-auth-methods.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-372, TASK-374, TASK-376
**Assigned-to**: unassigned

## Context

§3 M3–4 and §7. A single snapshot must drive native evaluation and cache lookup. Without this, an allow for one key could be reused by another key before the predicate runs.

## Scope

**Ladder**: R7 · reuses Does NOT Exist D2, query `rg 'auth_methods|api_keys' navigator_auth/rs_pep/src` · est. 80 LOC

**Ladder**: R2 · reuses verified: navigator_auth/abac/policies/evaluator.py:442 and :513 · est. 25 LOC

Wire selectors and evidence, guard extension compatibility, preserve the first eleven cache dimensions, and invalidate by subject and owner on the existing staged evaluator path.

**NOT in scope**: PolicyLoader edits, changes to TTL, capacity, hierarchy, tenant selection, PyO3 signatures, native rebuild or batch caching.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | Integrate serialization, user snapshot, lookup and invalidation |

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0524ef8`. Recheck line numbers after dependencies land.

### Verified Imports

Reuse `from typing import Optional, List, Set, Tuple`, `import json`, `from navigator_auth.rs_pep import evaluate_single, filter_resources_batch`, `from navigator_auth.abac.context import EvalContext, subject_is_authenticated`, `from navigator_auth.abac.policies.environment import Environment`, `from navigator_auth.abac.policies.resources import ResourceType, CredentialSubjectError` (error added via TASK-376), and `from navigator_auth.abac.policies.resource_policy import ResourcePolicy` (evaluator.py:11–34). Resolve `import navigator_auth.rs_pep as rs_pep_module` lazily from the existing extension. UUID normalization uses `from uuid import UUID` (stdlib).

### Existing Signatures to Use

- `navigator_auth/abac/policies/evaluator.py:40` · `CacheKey` — `CacheKey = Tuple[str, frozenset, str, str, str, str, int, int, frozenset, str, bool]`
- `navigator_auth/abac/policies/evaluator.py:362` · `PolicyEvaluator._serialize_policies_from_index` — `def _serialize_policies_from_index(self, index: PolicyIndex) -> str:`
- `navigator_auth/abac/policies/evaluator.py:408` · `PolicyEvaluator._build_user_context` — `def _build_user_context(self, ctx: EvalContext) -> dict:`
- `navigator_auth/abac/policies/evaluator.py:334` · `PolicyEvaluator.load_policies` — `def load_policies(self, policies: List[ResourcePolicy]) -> None:`
- `navigator_auth/abac/policies/evaluator.py:442` · `PolicyEvaluator._make_cache_key` — `def _make_cache_key( self, user_id: str, user_groups: Set[str], resource_type: ResourceType, resource_name: str, action: str, env_dict: dict = None, org_id: int = 1, client_id: int = 1, scope_key: "frozenset[str]" = frozenset(), client_uid: str = None, authenticated: bool = True, ) -> CacheKey:`
- `navigator_auth/abac/policies/evaluator.py:513` · `PolicyEvaluator.invalidate_cache` — `def invalidate_cache(self, user_id: str = None) -> None:`
- `navigator_auth/abac/policies/evaluator.py:527` · `PolicyEvaluator.check_access` — `def check_access( self, ctx: EvalContext, resource_type: ResourceType, resource_name: str, action: str, env: Environment = None, owner_reports_to: str = None, org_id: int = 1, client_id: int = 1, ) -> EvaluationResult:`
- `navigator_auth/abac/policies/evaluator.py:391` · `PolicyEvaluator.swap_index` — `def swap_index(self, new_index: PolicyIndex, new_json: str = None) -> None:`
- `navigator_auth/abac/policies/evaluator.py:639` · `PolicyEvaluator.filter_resources` — `def filter_resources( self, ctx: EvalContext, resource_type: ResourceType, resource_names: List[str], action: str, env: Environment = None, org_id: int = 1, client_id: int = 1, ) -> FilteredResources:`
- `navigator_auth/abac/policies/evaluator.py:154` · `PolicyIndex.copy` — `def copy(self) -> "PolicyIndex":`
- `navigator_auth/abac/policies/evaluator.py:150` · `PolicyIndex.all` — `def all(self) -> List[ResourcePolicy]:`
- `navigator_auth/abac/policies/evaluator.py:102` · `PolicyIndex.add` — `def add(self, policy: ResourcePolicy) -> None:`
- `navigator_auth/abac/policies/evaluator.py:116` · `PolicyIndex.finalize` — `def finalize(self) -> None:`
- `navigator_auth/abac/policies/evaluator.py:488` · `PolicyEvaluator._check_cache` — `def _check_cache(self, cache_key: CacheKey) -> Optional[EvaluationResult]:`
- `navigator_auth/abac/policies/evaluator.py:502` · `PolicyEvaluator._update_cache` — `def _update_cache(self, cache_key: CacheKey, result: EvaluationResult) -> None:`
- `navigator_auth/abac/context.py:185` · `subject_is_authenticated` — `def subject_is_authenticated(ctx: Any) -> bool:`
- `navigator_auth/abac/context.py:334` · `EvalContext.__getattr__` — `def __getattr__(self, key):`
- `navigator_auth/abac/policies/resources.py:128` · `SubjectSpec` — `class SubjectSpec:`
- `navigator_auth/rs_pep/src/lib.rs:658` · `rs_pep` — `fn rs_pep(m: &Bound<'_, PyModule>) -> PyResult<()>`
- `navigator_auth/rs_pep/src/lib.rs:559` · `evaluate_single` — `fn evaluate_single( py: Python<'_>, policies_json: &str, resource: &str, action: &str, user_context: &Bound<'_, PyDict>, environment: &Bound<'_, PyDict>, owner_reports_to: Option<String>, default_effect: &str, ) -> PyResult<Py<PyAny>>`
- `navigator_auth/rs_pep/src/lib.rs:437` · `filter_resources_batch` — `fn filter_resources_batch( py: Python<'_>, policies_json: &str, resources: Vec<String>, user_context: &Bound<'_, PyDict>, environment: &Bound<'_, PyDict>, default_effect: &str, ) -> PyResult<Py<PyAny>>`

### Does NOT Exist

D1/D2. The original extension exports only single and batch functions. The old CacheKey ends at authenticated (10). No role or credential slot exists. The capability is supplied by TASK-374.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/policies/evaluator.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/policies/evaluator.py#CacheKey",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._serialize_policies_from_index",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._build_user_context",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.load_policies",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._make_cache_key",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.invalidate_cache",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.check_access",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.swap_index",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.filter_resources",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex.copy",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex.all",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex.add",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex.finalize",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._check_cache",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._update_cache",
    "sym:navigator_auth/abac/context.py#subject_is_authenticated",
    "sym:navigator_auth/abac/context.py#EvalContext.__getattr__",
    "sym:navigator_auth/abac/policies/resources.py#SubjectSpec",
    "sym:navigator_auth/rs_pep/src/lib.rs#rs_pep",
    "sym:navigator_auth/rs_pep/src/lib.rs#evaluate_single",
    "sym:navigator_auth/rs_pep/src/lib.rs#filter_resources_batch"
  ]
}
```

## Implementation Notes

TASK-372 provides context.auth_mechanism and api_key_identity. TASK-374 exports CREDENTIAL_SUBJECTS_V1. TASK-376 modifies evaluator.py first and brings in the TASK-373 selector error.

Use the estimates above for the whole module. Follow §2 for wire values and §7 for compatibility. Keep raw credentials out of examples, logs, errors and cache keys.

## Implementation Blueprint

### Steps (in order)

1. Check the capability before serializing any constrained set, including when a legacy rule is added to it. Sort methods lexically. Sort entries by owner then device using an explicit key such as `(owner, device or "")` to handle mixed owner-only and paired entries. Omit absent devices and selectors to preserve legacy JSON.
2. Build one typed snapshot using `getattr`. Match the Python username fallback, normalize None groups and roles, and ignore mock, unauthenticated or unknown mechanisms. Emit `api_key_user_id` and `api_key_device_id` together only for a valid apikey tuple of non-bool i64 and canonical UUID. Batch already calls the helper.
3. Use the snapshot on both sides of the lookup to avoid inconsistent keys. Keep the action, environment, scope, public client UID and tenant dimensions separate. Keep owner hierarchy uncached.
4. Compare both subject and owner as strings on scoped invalidation, including numeric zero. Clear all when no ID is supplied. Publish through `swap_index` only after staging succeeds so failed loads leave cached decisions intact.

### `navigator_auth/abac/policies/evaluator.py` (MODIFY)

```python
# anchor `CacheKey = Tuple[str, frozenset, str, str, str, str, int, int, frozenset, str, bool]` (verified: navigator_auth/abac/policies/evaluator.py:40, occurrences: 1 via grep -Fc)
# anchor `    def load_policies(self, policies: List[ResourcePolicy]) -> None:` (verified: navigator_auth/abac/policies/evaluator.py:334, occurrences: 1 via grep -Fc)
# anchor `    def _serialize_policies_from_index(self, index: PolicyIndex) -> str:` (verified: navigator_auth/abac/policies/evaluator.py:362, occurrences: 1 via grep -Fc)
# anchor `    def _build_user_context(self, ctx: EvalContext) -> dict:` (verified: navigator_auth/abac/policies/evaluator.py:408, occurrences: 1 via grep -Fc)
# anchor `    def _make_cache_key(` (verified: navigator_auth/abac/policies/evaluator.py:442, occurrences: 1 via grep -Fc)
# anchor `    def invalidate_cache(self, user_id: str = None) -> None:` (verified: navigator_auth/abac/policies/evaluator.py:513, occurrences: 1 via grep -Fc)
# anchor `    def check_access(` (verified: navigator_auth/abac/policies/evaluator.py:527, occurrences: 1 via grep -Fc)
# REPLACE CacheKey and update its adjacent comment
CacheKey = Tuple[str, frozenset, str, str, str, str, int, int, frozenset, str, bool,
                 Optional[str], Optional[tuple[int, str]], frozenset[str]]

# INSIDE _serialize_policies_from_index, only for a constrained policy
import navigator_auth.rs_pep as rs_pep_module
if getattr(rs_pep_module, "CREDENTIAL_SUBJECTS_V1", False) is not True:
    raise CredentialSubjectError("Native credential subjects are unavailable")
# FILL IN: AC2/5 omit absent selectors and attach sorted wire objects to subjects

def _build_user_context(self, ctx: EvalContext) -> dict:
    """Normalize identity, memberships and verified evidence for both native calls."""
    # FILL IN: AC1/5 strict getattr guards, normalized roles and all-or-none pair

def _make_cache_key(
    self, user_id: str, user_groups: Set[str], resource_type: ResourceType,
    resource_name: str, action: str, env_dict: dict = None, org_id: int = 1,
    client_id: int = 1, scope_key: "frozenset[str]" = frozenset(),
    client_uid: str = None, authenticated: bool = True, *,
    auth_mechanism: Optional[str] = None,
    api_key_identity: Optional[tuple[int, str]] = None,
    roles: frozenset[str] = frozenset(),
) -> CacheKey:
    """Separate decisions by verified credential and effective role set."""
    # FILL IN: AC6 retain 0–10, append auth_mechanism, api_key_identity,
    # frozenset(roles or ()) as slots 11–13

# INSIDE check_access move context building before lookup and remove the second read
user_ctx = self._build_user_context(ctx)
# FILL IN: AC6 reconstruct pair from both normalized wire fields or use None
# Keep scope_key, oauth_client_uid, tenant coercion and hierarchy bypass
cache_key = self._make_cache_key(
    user_ctx["username"], set(user_ctx["groups"]), resource_type, resource_name, action,
    env_dict=env_dict, org_id=org_id, client_id=client_id, scope_key=scope_key,
    client_uid=oauth_client_uid, authenticated=user_ctx["authenticated"],
    auth_mechanism=user_ctx.get("auth_mechanism"), api_key_identity=pair,
    roles=frozenset(user_ctx["roles"] or ()),
)
# On miss add action and tenant IDs to this same user_ctx for evaluate_single

# INSIDE invalidate_cache, scoped eviction predicate
# FILL IN: AC7 k[0] == uid or (k[12] is not None and str(k[12][0]) == uid)

# INSIDE load_policies replace the two live assignments after serialization
self.swap_index(staged, staged_json)
```

**Why** — Publishing support and cache separation together prevents credential-blind hits. Keep the existing top-level extension import so an older binary can still load legacy policies.

### FILL IN checklist

- [ ] AC2/5 — gated deterministic wire format and exact normalized snapshot for both native calls.
- [ ] AC6 — identical evidence and memberships for key construction and evaluation.
- [ ] AC7 — scoped eviction and successful publication only.

## Acceptance Criteria

- [ ] AC5 — old extension accepts legacy policies and rejects constrained loads before changing state.
- [ ] AC6 — method, owner, device or role changes miss independently. Equivalent sets hit. Cache entries contain no secret or mutable evidence.
- [ ] AC7 — owner and username evict all their variants without disturbing unrelated subjects. Legacy scope, tenant and hierarchy behavior persists.

## Validation Commands

- `pytest tests/test_scope_abac.py::TestCacheKeyRegression tests/test_pdp_add_policy.py::test_add_policy_invalidates_cache -q`

## Test Specification

Also run `pytest tests/test_tenant_scoping.py::TestEvaluatorTenantSerialization -q` for the affected legacy paths. Record both results.

Check `navigator_auth.rs_pep.CREDENTIAL_SUBJECTS_V1 is True` in this worktree before running parity checks. Require the compiled cases to run without skips. Compare staged JSON before and after a rejected add. Verify tuple indices 0 through 13 and exercise mixed owner-only and full entries for one owner. The matrix tests independently measure actual hits and misses.

## Agent Instructions

1. Use the FEAT-118 feature worktree provisioned by `parrot sdd worktree ensure --slug abac-auth-methods --feature-id FEAT-118`. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-auth-methods.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any shifted locations. Mark TASK-378 in progress with its start time and commit only the index.
3. Complete the blueprint within the declared files. Resolve every FILL IN item and preserve existing behavior outside the scope above.
4. Run the validation commands and check each criterion. Record evidence under `artifacts/logs/`. Stage only the declared changes and commit them.
5. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note, task move and index update. Commit the resulting SDD state.

## Completion Note


- Task: TASK-378
- Feature: abac-auth-methods
- Implementation SHA: e28a7c3cd51231149719ca6477b90d9830305b30
- Closed at (UTC): 2026-12-27T13:09:28+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | native parity of constrained decisions :: command=uv run --no-sync --with 'setuptools-rust>=1.10.2' python setup.py build_ext --inplace :: prerequisite=setuptools-rust |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: n/a · Tokens: n/a |
