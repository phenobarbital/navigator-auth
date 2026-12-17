# TASK-239: Pass YAML scopes and extra conditions to the policy adapter

**Feature**: FEAT-121 — Stored policies fail closed on restrictions the engine cannot enforce
**Spec**: `sdd/specs/fixgroup-a23317ac9485.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-238
**Assigned-to**: unassigned
**Discovered-from**: `issue:6f0fa4c6b36c`

---

## Context

`YAMLStorage._parse_file` drops `scopes` and any `conditions` key other than `context`/`environment`, so the adapter's check
(TASK-238) never sees them and the ALLOW is widened. Implements spec §3 Module 2.

---

## Scope

**Ladder**: R6 · reuses `YAMLStorage._parse_file` (`yaml_storage.py:105`) · est. 10 LOC

- Emit `scopes` in both branches of `_parse_file` and merge extra `conditions` keys into `conditions`.
- Write the tests.

**NOT in scope**: `adapter.py`, `PolicyLoader`, `save_policy`, and subject fields (`roles`, `exclude_*`).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | pass the dropped fields through |
| `tests/test_yaml_storage_restrictions.py` | CREATE | parser and adapter tests |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth.abac.policies.adapter import PolicyAdapter      # tests/test_yaml_storage_double_load.py:18
from navigator_auth.abac.storages.yaml_storage import YAMLStorage   # yaml_storage.py:21
```

### Existing Signatures to Use
```python
# navigator_auth/abac/storages/yaml_storage.py
def _parse_file(path: Path) -> list[dict]   # line 105, staticmethod
#   conditions = policy_data.get('conditions', {})                  line 138
#   native branch: 'conditions': conditions.get('context', {})      line 150 (no 'context' key)
#   classic branch: 'context' and 'conditions' both hold conditions.context   lines 165, 167
# navigator_auth/abac/policies/adapter.py (after TASK-238)
def adapt(policy_dict: dict) -> AdapterResult   # skips an ALLOW with truthy context/conditions/scopes
```

### Does NOT Exist
- ~~`YAMLStorage._parse_conditions`~~ — do not add a helper; edit `_parse_file` in place

---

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
      "path": "tests/test_yaml_storage_restrictions.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage._parse_file",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.adapt"
  ]
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Insert the pass-through before the policy is appended — *why*: one edit covers both branches.
2. Update the docstring and write the tests — *why*: the docstring lists the keys the parser understands.

### `navigator_auth/abac/storages/yaml_storage.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'policies.append(policy_dict)' navigator_auth/abac/storages/yaml_storage.py)
# BEFORE — insert above "                policies.append(policy_dict)" (verified: yaml_storage.py:171)
                # PolicyAdapter decides what to do with restrictions the engine
                # cannot enforce, so every one of them must reach it.
                policy_dict['scopes'] = policy_data.get('scopes', [])
                extra = {
                    key: value
                    for key, value in conditions.items()
                    if key not in ('context', 'environment')
                }
                if extra:
                    context = policy_dict['conditions'] or {}
                    if not isinstance(context, dict):
                        context = {'context': context}
                    policy_dict['conditions'] = {**context, **extra}
```
**Why**: with no extra keys `conditions` is exactly today's value. The `isinstance` guard matters because an exception here
would make the parser drop the policy, which for a DENY opens access. A native `conditions: {is_manager: true}` now
reaches the engine, which enforces it.

### `tests/test_yaml_storage_restrictions.py` (CREATE)
```python
"""YAMLStorage passes every restriction to PolicyAdapter (FEAT-121 M2)."""

import pytest
import yaml

from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.storages.yaml_storage import YAMLStorage


def _parse(tmp_path, **policy) -> dict:
    """Write one YAML policy and return its parsed dict."""
    path = tmp_path / "policy.yaml"
    data = {"name": "p", "effect": "allow", "resources": ["uri:/a"], "actions": ["uri:read"], **policy}
    path.write_text(yaml.safe_dump({"version": "1.0", "policies": [data]}))
    parsed = YAMLStorage._parse_file(path)
    assert len(parsed) == 1
    return parsed[0]


@pytest.mark.parametrize("policy_type", ["policy", "resource"])
@pytest.mark.parametrize(
    "extra,field",
    [({"scopes": ["read"]}, "scopes"), ({"conditions": {"username": "alice"}}, "conditions")],
)
def test_yaml_scopes_and_extra_conditions_reach_adapter(tmp_path, policy_type, extra, field):
    result = PolicyAdapter.adapt(_parse(tmp_path, policy_type=policy_type, **extra))
    assert result.skipped
    assert field in result.reason


# FILL IN: the same matrix with effect="deny": policy loaded, not skipped — bounded by G2
# FILL IN: test_yaml_output_unchanged_without_extras — conditions {"context": {...}, "environment": {...}} gives
#   conditions == context, for both types — bounded by spec §3 M2
# FILL IN: test_yaml_non_mapping_context_with_extra_is_not_dropped — context: ["x"] plus an extra key, effect deny, is parsed
#   and loaded — bounded by spec §3 M2
# FILL IN: test_yaml_native_is_manager_condition_is_enforced — conditions {"is_manager": True} on type "resource" loads with
#   result.policy.conditions == {"is_manager": True} — bounded by spec §3 M1 rule 1
```
**Why this shape**: the tests go through the real parser and adapter, so a field lost in either place fails them.

### FILL IN checklist
- [ ] The four tests listed in the test block
- [ ] `_parse_file` docstring mentions `scopes` and the extra `conditions` keys

---

## Acceptance Criteria

- [ ] A YAML ALLOW with `scopes` or an extra condition key is skipped; the DENY version loads.
- [ ] Output is unchanged, apart from the new `scopes` key, for policies without extra keys.
- [ ] `tests/test_yaml_storage_double_load.py` passes unchanged.

---

## Validation Commands

- `pytest tests/test_yaml_storage_restrictions.py -q`
- `pytest tests/test_yaml_storage_double_load.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug fixgroup-a23317ac9485 --feature-id FEAT-121`).
2. Read the spec, then check every `Depends-on` task is `"done"` in `sdd/tasks/index/fixgroup-a23317ac9485.json`.
3. Verify the Codebase Contract before writing code; correct it first if something moved.
4. Implement from the blueprint, complete every `# FILL IN:` marker, and change no signature or path it fixes.
5. Run the Validation Commands, then commit only the files this task lists.
6. Close with `parrot sdd task close TASK-<NNN> fixgroup-a23317ac9485 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-239
- Feature: fixgroup-a23317ac9485
- Implementation SHA: 45663fff9faebf9a08885dc7a841b129a61017c2
- Closed at (UTC): 2026-12-17T00:14:22+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 190.7s · Tokens: n/a |
