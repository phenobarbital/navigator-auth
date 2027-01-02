---
type: feature
base_branch: dev
tags: [abac, ledger-fix]
docs:
  policy: none
---

# Feature Specification: YAML policy reload and tenant scope

**Feature ID**: FEAT-159
**Date**: 2027-01-02
**Status**: approved

## 1. Motivation and goals

An empty pack must never silently clear the live policy set. Explicit YAML null tenant fields currently reach PolicyAdapter._tenant, which coerces them to 1. A malformed ALLOW can thereby acquire global scope.

Out of scope — Changing DB policy semantics, adapter defaults, tenant selection or the policy schema.

## 2. Architectural design

Use the existing strict error accumulator and atomic staging in YAMLStorage.reload. Keep tolerant startup for ordinary errors and the existing credential selector exception boundary. Handle null tenant fields at the YAML boundary before adaptation. Preserve the adapter’s existing default for omitted fields.

## 3. Module breakdown

### M1 — Guard YAML tenant scope and verify strict pack reloads

`issue:42cafebca3e7`, `issue:9a1ecd04ca22`

Strict document guards and test_strict_yaml_document already cover empty documents, missing keys and explicit empty lists. Null tenant keys still pass the presence check and become global IDs in the adapter. Verify the existing envelope rules and document them in reload. In strict mode reject explicit null org_id or client_id through the existing error path. At tolerant startup skip a malformed ALLOW, preserve DENY with the null key omitted and keep any valid axis. Retain the fatal credential validation boundary. Document and test a bare blank exclude_users with no positive subject.

- `navigator_auth/abac/storages/yaml_storage.py` — Detect explicit nulls after credential checks and effect resolution, before copying tenant IDs. Explain the strict envelope and blank exclusion rules.
- `tests/test_yaml_storage_lossless.py` — Exercise tenant scope for classic and resource entries and add a blank exclusion regression.

### Interface skeletons

- `YAMLStorage._parse_file` at `navigator_auth/abac/storages/yaml_storage.py:238` — `def _parse_file( path: Path, errors: Optional[list[str]] = None ) -> list[dict]:`
- `YAMLStorage.reload` at `navigator_auth/abac/storages/yaml_storage.py:104` — `async def reload(self) -> list[dict]:`
- `YAMLStorage.load_policies` at `navigator_auth/abac/storages/yaml_storage.py:39` — `async def load_policies(self) -> list[dict]:`
- `YAMLStorage._check_subjects` at `navigator_auth/abac/storages/yaml_storage.py:164` — `def _check_subjects(policy_data: dict) -> bool:`
- `test_yaml_tenant_is_kept` at `tests/test_yaml_storage_lossless.py:109` — `def test_yaml_tenant_is_kept(tmp_path, policy_type):`
- `_adapt` at `tests/test_yaml_storage_lossless.py:33` — `def _adapt(tmp_path, **entry):`
- `test_yaml_uncarried_fields_fail_closed` at `tests/test_yaml_storage_lossless.py:126` — `def test_yaml_uncarried_fields_fail_closed(tmp_path, extra):`

## 4. Test specification

- M1 — Parameterize both tenant keys and policy shapes for null, omitted and present values. Check parsed rows and adapted decisions, including the opposite axis. Test a mixed valid/invalid directory, previous cache, policy decisions and recovery. Run the existing strict envelope matrix.

### Validation Contract

tests:
- tests/test_yaml_storage_lossless.py
- tests/test_pdp_reload_atomic.py
- tests/test_yaml_storage_double_load.py
- tests/test_yaml_storage_restrictions.py
markers: none

## 5. Acceptance criteria

- [ ] AC1 — Strict reload rejects empty, missing, malformed and null-tenant input without replacing the cache or decisions. Explicit policies: [] clears YAML. Omitted tenant IDs retain defaults. Null tenant fields never become global grants. Blank exclude_users alone skips ALLOW and keeps DENY.

## 6. Codebase contract

### Verified imports

- `from navigator_auth.exceptions import ConfigError` at `navigator_auth/abac/storages/yaml_storage.py:17`
- `import pytest` at `tests/test_yaml_storage_lossless.py:7`
- `import yaml` at `tests/test_yaml_storage_lossless.py:8`
- `from navigator_auth.abac.storages.yaml_storage import YAMLStorage` at `tests/test_yaml_storage_lossless.py:15`
- `from navigator_auth.abac.policies.adapter import PolicyAdapter` at `tests/test_yaml_storage_lossless.py:12`

### Does NOT Exist

- No _normalize_tenant or _validate_envelope helper exists in YAML storage. Use the existing entry validation and strict accumulator.

### Edit Sites (Blueprint Anchors)

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `{key: policy_data[key] for key in ('org_id', 'client_id') if key in policy_data}` | `navigator_auth/abac/storages/yaml_storage.py:391` | 1 |
| `tests/test_yaml_storage_lossless.py` | MODIFY | `def test_yaml_tenant_is_kept(tmp_path, policy_type):` | `tests/test_yaml_storage_lossless.py:109` | 1 |

## 7. Implementation constraints

Preserve explicit non-null IDs including the other axis, retain DENY protection and avoid logging policy contents. Never publish a partial strict pack. No new dependencies or public interfaces.

## Worktree Strategy

Use `feat-FEAT-159-storages-yaml-storage-fixes` from origin/dev. Serialize writers to the same module. Run each test file separately.

## 8. Open questions

None.

## 9. Design research

Skipped under the repository reviewer setting.

## 10. Documentation

Keep the behavioral contract in the existing docstrings and tests.
