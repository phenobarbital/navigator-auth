# TASK-478: Guard YAML tenant scope and verify strict pack reloads

**Feature**: FEAT-159 — YAML policy reload and tenant scope
**Spec**: `sdd/specs/storages-yaml-storage-fixes.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:42cafebca3e7`
**Discovered-from**: `issue:9a1ecd04ca22`

## Context

Strict document guards and test_strict_yaml_document already cover empty documents, missing keys and explicit empty lists. Null tenant keys still pass the presence check and become global IDs in the adapter.

## Scope


Verify the existing envelope rules and document them in reload. In strict mode reject explicit null org_id or client_id through the existing error path. At tolerant startup skip a malformed ALLOW, preserve DENY with the null key omitted and keep any valid axis. Retain the fatal credential validation boundary. Document and test a bare blank exclude_users with no positive subject.

**Out of scope** — Changing DB policy semantics, adapter defaults, tenant selection or the policy schema.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | Detect explicit nulls after credential checks and effect resolution, before copying tenant IDs. Explain the strict envelope and blank exclusion rules. |
| `tests/test_yaml_storage_lossless.py` | MODIFY | Exercise tenant scope for classic and resource entries and add a blank exclusion regression. |

## Codebase Contract

### Verified Imports

- `from navigator_auth.exceptions import ConfigError` at `navigator_auth/abac/storages/yaml_storage.py:17`
- `import pytest` at `tests/test_yaml_storage_lossless.py:7`
- `import yaml` at `tests/test_yaml_storage_lossless.py:8`
- `from navigator_auth.abac.storages.yaml_storage import YAMLStorage` at `tests/test_yaml_storage_lossless.py:15`
- `from navigator_auth.abac.policies.adapter import PolicyAdapter` at `tests/test_yaml_storage_lossless.py:12`

### Existing Signatures to Use

- `YAMLStorage._parse_file` at `navigator_auth/abac/storages/yaml_storage.py:238` — `def _parse_file( path: Path, errors: Optional[list[str]] = None ) -> list[dict]:`
- `YAMLStorage.reload` at `navigator_auth/abac/storages/yaml_storage.py:104` — `async def reload(self) -> list[dict]:`
- `YAMLStorage.load_policies` at `navigator_auth/abac/storages/yaml_storage.py:39` — `async def load_policies(self) -> list[dict]:`
- `YAMLStorage._check_subjects` at `navigator_auth/abac/storages/yaml_storage.py:164` — `def _check_subjects(policy_data: dict) -> bool:`
- `test_yaml_tenant_is_kept` at `tests/test_yaml_storage_lossless.py:109` — `def test_yaml_tenant_is_kept(tmp_path, policy_type):`
- `_adapt` at `tests/test_yaml_storage_lossless.py:33` — `def _adapt(tmp_path, **entry):`
- `test_yaml_uncarried_fields_fail_closed` at `tests/test_yaml_storage_lossless.py:126` — `def test_yaml_uncarried_fields_fail_closed(tmp_path, extra):`

### Does NOT Exist

No _normalize_tenant or _validate_envelope helper exists in YAML storage. Use the existing entry validation and strict accumulator.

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
      "path": "tests/test_yaml_storage_lossless.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage._parse_file",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.reload",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.load_policies",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage._check_subjects",
    "sym:tests/test_yaml_storage_lossless.py#test_yaml_tenant_is_kept",
    "sym:tests/test_yaml_storage_lossless.py#_adapt",
    "sym:tests/test_yaml_storage_lossless.py#test_yaml_uncarried_fields_fail_closed"
  ]
}
```

## Implementation Blueprint

### Steps (in order)

1. Detect explicit nulls after credential checks and effect resolution, before copying tenant IDs. Explain the strict envelope and blank exclusion rules. Treating a missing constraint as global can widen an ALLOW.
2. Exercise tenant scope for classic and resource entries and add a blank exclusion regression. The adapter currently hides nulls by coercion. Use the raw parser for a skipped entry.

### `navigator_auth/abac/storages/yaml_storage.py` (MODIFY)

```python
# occurrences: 1 (verified with grep -Fc at navigator_auth/abac/storages/yaml_storage.py:391)
# EDIT at `{key: policy_data[key] for key in ('org_id', 'client_id') if key in policy_data}`
tenant_keys = ("org_id", "client_id")
null_scope = any(key in policy_data and policy_data[key] is None for key in tenant_keys)
if null_scope and (strict or effect == "ALLOW"):
    raise ValueError("Tenant IDs cannot be null")
# At the existing tenant copy site
policy_dict.update({key: policy_data[key] for key in tenant_keys if policy_data.get(key) is not None})
# FILL IN: Detect explicit nulls after credential checks and effect resolution, before copying tenant IDs. Explain the strict envelope and blank exclusion rules. (AC1)
```

**Why** — Treating a missing constraint as global can widen an ALLOW.

### `tests/test_yaml_storage_lossless.py` (MODIFY)

```python
# occurrences: 1 (verified with grep -Fc at tests/test_yaml_storage_lossless.py:109)
# EDIT at `def test_yaml_tenant_is_kept(tmp_path, policy_type):`
# Add to the existing uncarried-fields parameter list
{"exclude_users": None},
# For a file containing an ALLOW with an explicit null tenant
errors = []
assert YAMLStorage._parse_file(path, errors) == []
assert errors
# FILL IN: Exercise tenant scope for classic and resource entries and add a blank exclusion regression. (AC1)
```

**Why** — The adapter currently hides nulls by coercion. Use the raw parser for a skipped entry.

### FILL IN checklist

- [ ] `navigator_auth/abac/storages/yaml_storage.py` — Detect explicit nulls after credential checks and effect resolution, before copying tenant IDs. Explain the strict envelope and blank exclusion rules.
- [ ] `tests/test_yaml_storage_lossless.py` — Exercise tenant scope for classic and resource entries and add a blank exclusion regression.

## Acceptance Criteria

- [ ] AC1 — Strict reload rejects empty, missing, malformed and null-tenant input without replacing the cache or decisions. Explicit policies: [] clears YAML. Omitted tenant IDs retain defaults. Null tenant fields never become global grants. Blank exclude_users alone skips ALLOW and keeps DENY.
- [ ] Parameterize both tenant keys and policy shapes for null, omitted and present values. Check parsed rows and adapted decisions, including the opposite axis. Test a mixed valid/invalid directory, previous cache, policy decisions and recovery. Run the existing strict envelope matrix.

## Validation Commands

- `pytest tests/test_yaml_storage_lossless.py -q`
- `pytest tests/test_pdp_reload_atomic.py -q`

## Test Specification

Parameterize both tenant keys and policy shapes for null, omitted and present values. Check parsed rows and adapted decisions, including the opposite axis. Test a mixed valid/invalid directory, previous cache, policy decisions and recovery. Run the existing strict envelope matrix.

## Dependencies

Independent edits for Guard YAML tenant scope and verify strict pack reloads in navigator_auth/abac/storages/yaml_storage.py.

## Completion Note

- Task: TASK-478
- Feature: storages-yaml-storage-fixes
- Implementation SHA: 782b95665ab826d2d8f6b30d10414f1eefd0a41c
- Closed at (UTC): 2027-01-02T11:43:25+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol · Attempts: 1 · Duration: 209.661s · Tokens: n/a |
