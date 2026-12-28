# TASK-380: Verify rejection and snapshot retention across policy sources

**Feature**: FEAT-118 - Credential constraints for ABAC resource policies
**Spec**: `sdd/specs/abac-auth-methods.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-375, TASK-376, TASK-377, TASK-378
**Assigned-to**: unassigned

## Context

§4 test_credential_policy_activation. Failed activation must leave earlier decisions intact across startup, registration, tenant loading and reload.

## Scope

**Ladder**: R7 · reuses Does NOT Exist D1, query `rg 'auth_methods|api_keys' navigator_auth/abac` · est. 105 LOC

Use existing mocked PDP storage and temporary YAML to exercise valid and malformed allow and deny rules, failed capability checks, and successful replacement.

**NOT in scope**: New fixtures outside the test module, deployment changes and production edits.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_pdp_add_policy.py` | MODIFY | Assert exact errors and atomicity on every source |

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0524ef8`. Recheck line numbers after dependencies land.

### Verified Imports

Reuse `import pytest`, `from navigator_auth.abac.pdp import PDP`, `from unittest.mock import AsyncMock, MagicMock` and `from navigator_auth.abac.policies.resources import ResourceType` (test_pdp_add_policy.py:3–13). `from pathlib import Path` is stdlib. Use the modules below, with CredentialSubjectError from TASK-373 and the marker from TASK-374.

Confirmed imports for this test block include `from pathlib import Path`, `import navigator_auth.rs_pep as rs_pep_module`, `from navigator_auth.abac.policies.adapter import PolicyAdapter`, `from navigator_auth.abac.policies.evaluator import PolicyLoader`, `from navigator_auth.abac.policies.resource_policy import ResourcePolicy`, `from navigator_auth.abac.policies.resources import CredentialSubjectError`, `from navigator_auth.abac.storages.yaml_storage import YAMLStorage`.

### Existing Signatures to Use

- `tests/test_pdp_add_policy.py:46` · `pdp_with_storage` — `def pdp_with_storage(_stub_audit_log):`
- `tests/test_pdp_add_policy.py:55` · `test_add_policy_loads_into_evaluator` — `def test_add_policy_loads_into_evaluator(pdp_with_storage):`
- `tests/test_pdp_add_policy.py:125` · `test_add_policy_rejection_is_atomic` — `def test_add_policy_rejection_is_atomic(pdp_with_storage):`
- `tests/test_pdp_add_policy.py:32` · `_ctx` — `def _ctx(username: str = "someone@acme.com", groups=None):`
- `navigator_auth/abac/storages/yaml_storage.py:37` · `YAMLStorage.load_policies` — `async def load_policies(self) -> list[dict]:`
- `navigator_auth/abac/storages/yaml_storage.py:99` · `YAMLStorage.reload` — `async def reload(self) -> list[dict]:`
- `navigator_auth/abac/policies/adapter.py:106` · `PolicyAdapter.adapt` — `def adapt(policy_dict: dict) -> AdapterResult:`
- `navigator_auth/abac/policies/adapter.py:682` · `PolicyAdapter.adapt_batch` — `def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:`
- `navigator_auth/abac/policies/evaluator.py:221` · `PolicyLoader.load_from_dict` — `def load_from_dict(data: dict) -> List[ResourcePolicy]:`
- `navigator_auth/abac/policies/evaluator.py:334` · `PolicyEvaluator.load_policies` — `def load_policies(self, policies: List[ResourcePolicy]) -> None:`
- `navigator_auth/abac/policies/evaluator.py:527` · `PolicyEvaluator.check_access` — `def check_access( self, ctx: EvalContext, resource_type: ResourceType, resource_name: str, action: str, env: Environment = None, owner_reports_to: str = None, org_id: int = 1, client_id: int = 1, ) -> EvaluationResult:`
- `navigator_auth/abac/pdp.py:170` · `PDP.add_policy` — `def add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]:`
- `navigator_auth/abac/pdp.py:286` · `PDP._load_policies` — `async def _load_policies(self):`
- `navigator_auth/abac/pdp.py:349` · `PDP._get_tenant_evaluator` — `async def _get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:`
- `navigator_auth/abac/pdp.py:388` · `PDP._build_tenant_evaluator` — `async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:`
- `navigator_auth/abac/pdp.py:519` · `PDP.reload_policies` — `async def reload_policies(self) -> int:`
- `navigator_auth/rs_pep/src/lib.rs:658` · `rs_pep` — `fn rs_pep(m: &Bound<'_, PyModule>) -> PyResult<()>`
- `navigator_auth/abac/policies/resource_policy.py:27` · `ResourcePolicy.__init__` — `def __init__( self, name: str, effect: PolicyEffect = PolicyEffect.ALLOW, description: str = None, resources: List[str] = None, actions: List[str] = None, subjects: Union[dict, SubjectSpec] = None, conditions: dict = None, environment: dict = None, priority: int = 0, enforcing: bool = False, org_id: int = 1, client_id: int = 1, **kwargs ):`

### Does NOT Exist

D3. Plain ValueError and PolicyReloadError cannot establish the required dedicated type. The original extension has no credential marker.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_pdp_add_policy.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:tests/test_pdp_add_policy.py#pdp_with_storage",
    "sym:tests/test_pdp_add_policy.py#test_add_policy_loads_into_evaluator",
    "sym:tests/test_pdp_add_policy.py#test_add_policy_rejection_is_atomic",
    "sym:tests/test_pdp_add_policy.py#_ctx",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.load_policies",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.reload",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.adapt",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.adapt_batch",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyLoader.load_from_dict",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.load_policies",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.check_access",
    "sym:navigator_auth/abac/pdp.py#PDP.add_policy",
    "sym:navigator_auth/abac/pdp.py#PDP._load_policies",
    "sym:navigator_auth/abac/pdp.py#PDP._get_tenant_evaluator",
    "sym:navigator_auth/abac/pdp.py#PDP._build_tenant_evaluator",
    "sym:navigator_auth/abac/pdp.py#PDP.reload_policies",
    "sym:navigator_auth/rs_pep/src/lib.rs#rs_pep",
    "sym:navigator_auth/abac/policies/resource_policy.py#ResourcePolicy.__init__"
  ]
}
```

## Implementation Notes

TASK-375 supplies batch rejection, TASK-376 the two YAML readers, TASK-377 the PDP propagation boundaries and TASK-378 the native capability gate and cache publication.

Use the estimates above for the whole module. Follow §2 for wire values and §7 for compatibility. Keep raw credentials out of examples, logs, errors and cache keys.

## Implementation Blueprint

### Steps (in order)

1. Run both direct loaders, strict YAML reload and adapter calls on matching input so any lossy projection is visible. Assert skipped single diagnostics separately from batch exceptions.
2. Start with a valid DB prefix and invalid YAML deny. Then seed a known active index, YAML rule, hit and tenant entry. Snapshot JSON, object identities, registered and compatibility lists, generation, cache and LRU before each rejection.
3. Force a cold tenant build before publication and a lookup with an empty LRU so fallback is detectable. Test storage, nested reader, adapter and serialization failures separately. Restore the capability and verify a valid reload replaces the prior decisions.

### `tests/test_pdp_add_policy.py` (MODIFY)

```python
# anchor `def test_add_policy_loads_into_evaluator(pdp_with_storage):` (verified: tests/test_pdp_add_policy.py:55, occurrences: 1 via grep -Fc)
# ADD imports and insert module-level test BEFORE the anchored test
from pathlib import Path
import navigator_auth.rs_pep as rs_pep_module
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.evaluator import PolicyLoader
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.resources import CredentialSubjectError
from navigator_auth.abac.storages.yaml_storage import YAMLStorage

@pytest.mark.asyncio
async def test_credential_policy_activation(
    pdp_with_storage: PDP, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Confirm invalid credentials cannot publish part of a policy set."""
    pdp = pdp_with_storage
    pdp.yaml_storage = YAMLStorage(tmp_path)
    # FILL IN: AC2 isolated startup, registration, tenant and reload failures
    # FILL IN: AC5/7 simulate an old extension, then restore and publish
```

**Why** — Use the same native evaluator and local audit stub as the existing atomic registration tests. Simulate an old binary by masking only the capability, leaving both exports usable.

### FILL IN checklist

- [ ] AC2 — both YAML paths, classic dicts, startup, add, tenant and reload rejection matrix.
- [ ] AC5/7 — capability absent or false, preserved live state, sanitized logs and successful retry.

## Acceptance Criteria

- [ ] AC2 — each constrained failure raises CredentialSubjectError without sentinel text. No partial startup, tenant fallback or lost active YAML policy occurs.
- [ ] AC5/7 — stale capability blocks constrained additions and reloads, legacy policies remain usable, successful activation evicts prior decisions.

## Validation Commands

- `pytest tests/test_pdp_add_policy.py -q`

## Test Specification

Check `navigator_auth.rs_pep.CREDENTIAL_SUBJECTS_V1 is True` in this worktree before running parity checks. Require the compiled cases to run without skips. Include missing names, conditions null, malformed selectors, explicit non-resource and inferred classic YAML, classic/file/object dicts and a skipped constrained entry. Assert no invalid input value appears in errors or captured logs.

## Agent Instructions

1. Use the FEAT-118 feature worktree provisioned by `parrot sdd worktree ensure --slug abac-auth-methods --feature-id FEAT-118`. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-auth-methods.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any shifted locations. Mark TASK-380 in progress with its start time and commit only the index.
3. Complete the blueprint within the declared files. Resolve every FILL IN item and preserve existing behavior outside the scope above.
4. Run the validation commands and check each criterion. Record evidence under `artifacts/logs/`. Stage only the declared changes and commit them.
5. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note, task move and index update. Commit the resulting SDD state.

## Completion Note


- Task: TASK-380
- Feature: abac-auth-methods
- Implementation SHA: 0857811e7e391fe8f99223f291c9466507ca1096
- Closed at (UTC): 2026-12-27T13:25:53+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 293s · Tokens: n/a |
