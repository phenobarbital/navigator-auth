# TASK-377: Keep startup, tenant builds and reloads atomic

**Feature**: FEAT-118 - Credential constraints for ABAC resource policies
**Spec**: `sdd/specs/abac-auth-methods.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-375, TASK-376
**Assigned-to**: unassigned

## Context

§3 M2. Startup currently installs DB rows before reading YAML. A catch in the tenant path can return a broader evaluator on a validation error.

## Scope

**Ladder**: R7 · reuses Does NOT Exist D1, query `rg 'auth_methods|api_keys' navigator_auth/abac` · est. 105 LOC

Stage DB and YAML together. Propagate CredentialSubjectError across registration, startup, both tenant methods and both reload catch sites. Preserve active snapshots and unrelated error handling.

**NOT in scope**: Changing ordinary failure policy, periodic scheduling, storage schemas or middleware.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/pdp.py` | MODIFY | Propagate credential failures before fallback or publication |

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0524ef8`. Recheck line numbers after dependencies land.

### Verified Imports

Extend `from .policies.resources import ResourceType` with CredentialSubjectError (TASK-373). Reuse `from .policies.adapter import PolicyAdapter`, `from .policies.abstract import AbstractPolicy`, `from .policies.evaluator import PolicyEvaluator, PolicyIndex` and `from .policies.resource_policy import ResourcePolicy` (pdp.py:24–28).

### Existing Signatures to Use

- `navigator_auth/abac/pdp.py:170` · `PDP.add_policy` — `def add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]:`
- `navigator_auth/abac/pdp.py:286` · `PDP._load_policies` — `async def _load_policies(self):`
- `navigator_auth/abac/pdp.py:349` · `PDP._get_tenant_evaluator` — `async def _get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:`
- `navigator_auth/abac/pdp.py:388` · `PDP._build_tenant_evaluator` — `async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:`
- `navigator_auth/abac/pdp.py:519` · `PDP.reload_policies` — `async def reload_policies(self) -> int:`
- `navigator_auth/abac/pdp.py:324` · `PDP._load_policy_dicts` — `def _load_policy_dicts(self, policies: list, source: str = "storage"):`
- `navigator_auth/abac/pdp.py:493` · `PDP.on_startup` — `async def on_startup(self, app: web.Application):`
- `navigator_auth/abac/pdp.py:439` · `PDP._invalidate_tenant_evaluators` — `def _invalidate_tenant_evaluators(self) -> int:`
- `navigator_auth/abac/policies/adapter.py:588` · `PolicyAdapter.from_policy` — `def from_policy(policy: AbstractPolicy) -> AdapterResult:`
- `navigator_auth/abac/policies/adapter.py:682` · `PolicyAdapter.adapt_batch` — `def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:`
- `navigator_auth/abac/storages/yaml_storage.py:99` · `YAMLStorage.reload` — `async def reload(self) -> list[dict]:`
- `navigator_auth/abac/storages/yaml_storage.py:37` · `YAMLStorage.load_policies` — `async def load_policies(self) -> list[dict]:`
- `navigator_auth/abac/policies/evaluator.py:334` · `PolicyEvaluator.load_policies` — `def load_policies(self, policies: List[ResourcePolicy]) -> None:`
- `navigator_auth/abac/policies/evaluator.py:391` · `PolicyEvaluator.swap_index` — `def swap_index(self, new_index: PolicyIndex, new_json: str = None) -> None:`
- `navigator_auth/abac/policies/evaluator.py:362` · `PolicyEvaluator._serialize_policies_from_index` — `def _serialize_policies_from_index(self, index: PolicyIndex) -> str:`

### Does NOT Exist

D3. The new exception comes from TASK-373. Startup has no joint staging step. The current reload reader wraps generic failures in PolicyReloadError.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/pdp.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP.add_policy",
    "sym:navigator_auth/abac/pdp.py#PDP._load_policies",
    "sym:navigator_auth/abac/pdp.py#PDP._get_tenant_evaluator",
    "sym:navigator_auth/abac/pdp.py#PDP._build_tenant_evaluator",
    "sym:navigator_auth/abac/pdp.py#PDP.reload_policies",
    "sym:navigator_auth/abac/pdp.py#PDP._load_policy_dicts",
    "sym:navigator_auth/abac/pdp.py#PDP.on_startup",
    "sym:navigator_auth/abac/pdp.py#PDP._invalidate_tenant_evaluators",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.from_policy",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.adapt_batch",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.reload",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.load_policies",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.load_policies",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.swap_index",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._serialize_policies_from_index"
  ]
}
```

## Implementation Notes

TASK-375 raises CredentialSubjectError from adapt_batch. TASK-376 raises it from YAMLStorage.load_policies and strict reload. Both paths feed PDP publication.

Use the estimates above for the whole module. Follow §2 for wire values and §7 for compatibility. Keep raw credentials out of examples, logs, errors and cache keys.

## Implementation Blueprint

### Steps (in order)

1. Retain the external evaluator guard and registered rows. Collect successful source lists before invoking `_load_policy_dicts` once so any constraint error aborts publication. Keep the existing warning and status handling for unrelated source failures.
2. Reraise the credential exception before generic catches, including the nested reader. Preserve cancellation cleanup and use only a safe failure description for status. Keep tenant generation checks and avoid any shared fallback or partial tenant insert on this error.
3. Commit index, JSON, compatibility lists, generation and tenant invalidation only after successful validation because an earlier snapshot must keep serving requests.

### `navigator_auth/abac/pdp.py` (MODIFY)

```python
# anchor `    def add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]:` (verified: navigator_auth/abac/pdp.py:170, occurrences: 1 via grep -Fc)
# anchor `    async def _load_policies(self):` (verified: navigator_auth/abac/pdp.py:286, occurrences: 1 via grep -Fc)
# anchor `    async def _get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:` (verified: navigator_auth/abac/pdp.py:349, occurrences: 1 via grep -Fc)
# anchor `    async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:` (verified: navigator_auth/abac/pdp.py:388, occurrences: 1 via grep -Fc)
# anchor `    async def reload_policies(self) -> int:` (verified: navigator_auth/abac/pdp.py:519, occurrences: 1 via grep -Fc)
from .policies.resources import CredentialSubjectError, ResourceType

# _load_policies AFTER the external policy guard
staged: list[dict] = []
# FILL IN: AC2 read both configured sources in DB then YAML order into staged
# Move both _load_policy_dicts calls to a single guarded call after reads
self._load_policy_dicts(staged, "DB and YAML storage")

# INSERT before the broad handlers in add_policy, _load_policies,
# _get_tenant_evaluator, _build_tenant_evaluator and reload_policies
# (both read_sources and the outer index build). Keep cancellation handling.
except CredentialSubjectError:
    raise

# FILL IN: AC2 retain prior snapshot and sanitized failure status on reload
# Keep existing swap_index, publication, generation and tenant eviction on success only
```

**Why** — A dedicated error must escape before wrapping, fallback or tolerant logging. A single evaluator load prevents a successful DB half from becoming visible alone.

### FILL IN checklist

- [ ] AC2 — cover all five methods and both nested reload boundaries.
- [ ] AC7 — check registered policies, cached decisions, published YAML and tenant snapshots across failures.

## Acceptance Criteria

- [ ] AC2 — startup cannot expose a DB-only prefix after a credential error. Neither tenant builder nor lookup swallows a credential failure.
- [ ] AC2/7 — rejected registration and reload preserve the previous evaluator, lists, generation and tenant cache. Successful reload publishes and invalidates as before.

## Validation Commands

- `pytest tests/test_pdp_add_policy.py -q`

## Test Specification

Also run `pytest tests/test_pdp_reload_atomic.py tests/test_tenant_sql_filtering.py::TestPDPTenantEvaluatorLRU -q` for the affected legacy paths. Record both results.

Run registration, reload and tenant regression cases, including cancellation during source reads. The activation suite adds the constrained fixtures after the native capability is available.

## Agent Instructions

1. Use the FEAT-118 feature worktree provisioned by `parrot sdd worktree ensure --slug abac-auth-methods --feature-id FEAT-118`. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-auth-methods.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any shifted locations. Mark TASK-377 in progress with its start time and commit only the index.
3. Complete the blueprint within the declared files. Resolve every FILL IN item and preserve existing behavior outside the scope above.
4. Run the validation commands and check each criterion. Record evidence under `artifacts/logs/`. Stage only the declared changes and commit them.
5. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note, task move and index update. Commit the resulting SDD state.

## Completion Note


- Task: TASK-377
- Feature: abac-auth-methods
- Implementation SHA: 3666dca42d075e8fd2a4807742ea2f6fa1190dcf
- Closed at (UTC): 2026-12-27T13:09:27+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 424s · Tokens: n/a |
