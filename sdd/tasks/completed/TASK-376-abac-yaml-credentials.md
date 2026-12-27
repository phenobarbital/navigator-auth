# TASK-376: Preserve credential subjects through both YAML loaders

**Feature**: FEAT-118 - Credential constraints for ABAC resource policies
**Spec**: `sdd/specs/abac-auth-methods.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-373
**Assigned-to**: unassigned

## Context

§3 M2. YAMLStorage projects a fixed set of fields and marks unknown keys as restrictions. PolicyLoader independently catches entry errors and assumes a resource shape.

## Scope

**Ladder**: R7 · reuses Does NOT Exist D1, query `rg 'auth_methods|api_keys' navigator_auth/abac` · est. 105 LOC

Handle nested selectors before normalization in both loaders. Preserve valid objects, reject non-resource and malformed constrained entries, and stage YAML storage results.

**NOT in scope**: Changes to YAML schema outside the two nested fields, classic syntax, evaluator decision logic or dependencies.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | Protect nested selectors from projection and tolerant skips |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | Enforce the same contract in PolicyLoader |

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0524ef8`. Recheck line numbers after dependencies land.

### Verified Imports

Use `from pathlib import Path`, `from typing import Optional, List` as applicable and the existing `ResourcePolicy` import in evaluator.py:33. Add `from navigator_auth.abac.policies.resources import CredentialSubjectError, SubjectSpec` (TASK-373) in both files. Use `from navigator_auth.abac.storages.yaml_storage import YAMLStorage` locally if sharing the existing type inference (yaml_storage.py:22).

### Existing Signatures to Use

- `navigator_auth/abac/storages/yaml_storage.py:181` · `YAMLStorage._parse_file` — `def _parse_file( path: Path, errors: Optional[list[str]] = None ) -> list[dict]:`
- `navigator_auth/abac/storages/yaml_storage.py:37` · `YAMLStorage.load_policies` — `async def load_policies(self) -> list[dict]:`
- `navigator_auth/abac/storages/yaml_storage.py:170` · `YAMLStorage._infer_type` — `def _infer_type(policy_data: dict) -> str:`
- `navigator_auth/abac/storages/yaml_storage.py:99` · `YAMLStorage.reload` — `async def reload(self) -> list[dict]:`
- `navigator_auth/abac/storages/yaml_storage.py:159` · `YAMLStorage._union` — `def _union(*values) -> list:`
- `navigator_auth/abac/storages/yaml_storage.py:150` · `YAMLStorage._SUBJECT_KEYS` — `_SUBJECT_KEYS = {'groups': 'groups', 'users': 'subject', 'roles': 'roles', 'exclude_groups': 'exclude_groups', 'exclude_users': 'exclude_users'}`
- `navigator_auth/abac/policies/evaluator.py:221` · `PolicyLoader.load_from_dict` — `def load_from_dict(data: dict) -> List[ResourcePolicy]:`
- `navigator_auth/abac/policies/evaluator.py:185` · `PolicyLoader._stored_form` — `def _stored_form(policy_data: dict) -> Tuple[dict, dict]:`
- `navigator_auth/abac/policies/resources.py:137` · `SubjectSpec.from_dict` — `def from_dict(cls, data: dict) -> 'SubjectSpec':`
- `navigator_auth/abac/policies/adapter.py:517` · `PolicyAdapter._stored_restriction_error` — `def _stored_restriction_error(policy_dict: dict) -> Tuple[Optional[dict], Optional[str]]:`

### Does NOT Exist

D1. `_SUBJECT_KEYS` carries only legacy flat aliases. `_stored_form` hardcodes resource and cannot detect classic YAML. D3 is provided by TASK-373.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/storages/yaml_storage.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/policies/evaluator.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage._parse_file",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.load_policies",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage._infer_type",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.reload",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage._union",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage._SUBJECT_KEYS",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyLoader.load_from_dict",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyLoader._stored_form",
    "sym:navigator_auth/abac/policies/resources.py#SubjectSpec.from_dict",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._stored_restriction_error"
  ]
}
```

## Implementation Notes

TASK-373 provides CredentialSubjectError and SubjectSpec.from_dict for both YAML readers. First writer of evaluator.py.

Use the estimates above for the whole module. Follow §2 for wire values and §7 for compatibility. Keep raw credentials out of examples, logs, errors and cache keys.

## Implementation Blueprint

### Steps (in order)

1. Detect either selector by membership before validation, even for empty arrays or null. Use the same explicit and inferred policy type in both paths so classic input cannot shed its constraints.
2. Validate the selectors with SubjectSpec and retain their original wire shape in resource subjects. Preserve legacy unions, unknown restriction detection and tenant fields. Distinguish missing conditions from explicit null before `or {}` masks the latter.
3. Raise sanitized CredentialSubjectError from None for other constrained parse errors. Preserve the dedicated type through strict reload and tolerant startup, staging lists locally to avoid partial results. Leave legacy warning paths intact.

### `navigator_auth/abac/storages/yaml_storage.py` (MODIFY)

```python
# anchor `    def _parse_file(` (verified: navigator_auth/abac/storages/yaml_storage.py:181, occurrences: 1 via grep -Fc)
# anchor `    async def load_policies(self) -> list[dict]:` (verified: navigator_auth/abac/storages/yaml_storage.py:37, occurrences: 1 via grep -Fc)
from navigator_auth.abac.policies.resources import CredentialSubjectError, SubjectSpec

# INSIDE _parse_file per entry, BEFORE name validation or conditions coercion
# FILL IN: AC2 detect constrained mappings, check _infer_type, name and conditions
# FILL IN: AC2 validate raw selectors, preserve them alongside legacy subject unions
# and exempt only those two validated keys from the unknown-field check
# BEFORE the per-entry broad catch
except CredentialSubjectError:
    raise
# FILL IN: AC2 convert other constrained parse errors before strict or tolerant handling

# INSIDE load_policies stage locally instead of clearing live data up front
staged: list[dict] = []
# FILL IN: AC2 extend staged, propagate CredentialSubjectError ahead of logging,
# then publish only after the directory succeeds
```

**Why** — The existing union drops falsey values and the extra-condition loop can misclassify valid selectors. Keep selector validation distinct from legacy flattening.

### `navigator_auth/abac/policies/evaluator.py` (MODIFY)

```python
# anchor `    def load_from_dict(data: dict) -> List[ResourcePolicy]:` (verified: navigator_auth/abac/policies/evaluator.py:221, occurrences: 1 via grep -Fc)
from navigator_auth.abac.policies.resources import CredentialSubjectError, SubjectSpec

# INSIDE PolicyLoader.load_from_dict before _stored_form
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
# FILL IN: AC2 check original type, presence, name, conditions and SubjectSpec
# FILL IN: AC2 reject a constrained skip before any continue
# BEFORE the existing catch
except CredentialSubjectError:
    raise
# FILL IN: AC2 sanitize any other constrained entry failure before logging
```

**Why** — Detect the original entry shape before _stored_form overwrites it. Both loaders must reject a malformed deny without installing the remaining grants.

### FILL IN checklist

- [ ] AC2 — guard both error paths and preserve the original exceptions only for unrelated rows.
- [ ] AC2/4 — carry validated subjects through resource projection and verify both load modes.

## Acceptance Criteria

- [ ] AC2 — missing name, null conditions, invalid selectors, classic shape or a skipped constrained entry abort the load. A failed parse leaves earlier YAML data usable.
- [ ] AC4 — valid entries retain exclusions, tenants and legacy restrictions. Unconstrained loader regressions pass.

## Validation Commands

- `pytest tests/test_scope_abac.py::test_credential_selectors tests/test_pdp_add_policy.py::test_reload_keeps_registered -q`

## Test Specification

Also run `pytest tests/test_yaml_storage_lossless.py tests/test_yaml_storage_restrictions.py tests/test_policy_loader_restrictions.py -q` for the affected legacy paths. Record both results.

Check lossless round trips and rejected entries for both YAML paths. Use a valid first file and malformed second file in startup and strict reload. Confirm the pre-existing warning behavior for legacy rows.

## Agent Instructions

1. Use the FEAT-118 feature worktree provisioned by `parrot sdd worktree ensure --slug abac-auth-methods --feature-id FEAT-118`. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-auth-methods.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any shifted locations. Mark TASK-376 in progress with its start time and commit only the index.
3. Complete the blueprint within the declared files. Resolve every FILL IN item and preserve existing behavior outside the scope above.
4. Run the validation commands and check each criterion. Record evidence under `artifacts/logs/`. Stage only the declared changes and commit them.
5. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note, task move and index update. Commit the resulting SDD state.

## Completion Note


- Task: TASK-376
- Feature: abac-auth-methods
- Implementation SHA: 1e5e6588020ff3ae54671ab30c7c27e96cc5fbc1
- Closed at (UTC): 2026-12-27T12:59:53+00:00
- Fix commits: 4e6920044cb907028c1dc86dd91c6d1b30bccab7

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 347s · Tokens: n/a |
