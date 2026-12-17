# TASK-242: Stage and validate YAML reloads

**Feature**: FEAT-122 — Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload
**Spec**: `sdd/specs/abac-policy-admin-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

The startup parser skips unreadable entries. Reload must report partial reads before replacing the cache.

## Scope

**Ladder**: R2 · reuses `reload_policies` — `pdp.py:466`; `YAMLStorage.reload` — `yaml_storage.py:88` · est. ~165 LOC

Module 4 estimate covers the whole module. This change is independent.

**NOT in scope**: Schema changes, new dependencies, extra routes or files outside the table.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | Stage the directory and reuse the FEAT-121 converter to retain scopes and extra conditions. |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

pathlib.Path, typing.Optional, yaml.safe_load and navigator_auth.exceptions.ConfigError.

### Existing Signatures to Use

Existing symbols verified at `26f63e3`. Imports supplied by dependencies must be verified after those tasks land. Recheck anchors after dependencies land.

- `navigator_auth/abac/storages/yaml_storage.py` — `YAMLStorage`, `YAMLStorage.reload`, `YAMLStorage._parse_file`, `YAMLStorage.load_policies`
- `navigator_auth/exceptions.py` — `ConfigError`

#### Call signatures

- `async YAMLStorage.reload(self) -> list[dict]`
- `YAMLStorage._parse_file(path: Path) -> list[dict]`
- `async YAMLStorage.load_policies(self) -> list[dict]`

### Does NOT Exist

There is no strict error accumulator or separate strict parser.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/storages/yaml_storage.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.reload",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage._parse_file",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.load_policies",
    "sym:navigator_auth/exceptions.py#ConfigError"
  ]
}
```

## Implementation Notes

Follow §2 and the module skeleton in §3. Use the existing interfaces listed above and keep the test boundaries in §4.

## Implementation Blueprint

### Steps (in order)

1. Stage the directory and reuse the FEAT-121 converter to retain scopes and extra conditions.
2. Exercise AC5/6/9 with the checks below to catch regressions at the boundary.

### `navigator_auth/abac/storages/yaml_storage.py` (MODIFY)

- `async def reload(self) -> list[dict]:` (navigator_auth/abac/storages/yaml_storage.py:90, occurrences: 1 via grep -Fc)
- `def _parse_file(path: Path) -> list[dict]:` (navigator_auth/abac/storages/yaml_storage.py:107, occurrences: 1 via grep -Fc)

```python
from navigator_auth.exceptions import ConfigError

async def reload(self) -> list[dict]:
    '''Stage every YAML file and report all failures together.'''
    errors: list[str] = []
    staged: list[dict] = []
    # FILL IN: handle missing directory per AC5/6, scan sorted .yaml/.yml,
    # extend staged from self._parse_file(path, errors), collect IO/parse errors.
    if errors:
        raise ConfigError("\n".join(errors))
    self._policies = staged
    self._loaded = True
    return staged

@staticmethod
def _parse_file(path: Path, errors: Optional[list[str]] = None) -> list[dict]:
    '''Collect strict diagnostics only when a list is supplied.'''
    strict = errors is not None
    # FILL IN: validate before null/default handling, enumerate entries,
    # append path and position on error. Keep tolerant logging for startup (AC9).
```

**Why** — Stage the directory and reuse the FEAT-121 converter to retain scopes and extra conditions.

### FILL IN checklist

- [ ] Complete `navigator_auth/abac/storages/yaml_storage.py` against AC5/6/9 and verify the behavior below.
- [ ] Resolve every marked decision and remove planning markers before committing.

## Acceptance Criteria

- [ ] Reject blank, comment-only, null, non-mapping, absent/misspelled or non-list policies and malformed or nameless entries. Aggregate diagnostics and preserve cache on error.
- [ ] Explicit empty lists and existing empty directories clear the cache. A missing directory fails only after loading. Never mark a never-present directory loaded.

## Validation Commands

- `pytest tests/test_yaml_storage_double_load.py -q`

## Test Specification

Compare startup and reload on a mixed directory. Inspect cache after two bad files, repair with policies: [] and verify FEAT-121 passthrough against the cases in `tests/test_yaml_storage_restrictions.py`.

## Agent Instructions

Use the feature worktree and read the approved spec. Check dependencies in `sdd/tasks/index/abac-policy-admin-hardening.json`, verify the contract and mark this task in progress. Commit only declared files. Record validation evidence and use `parrot sdd task finalize` with the implementation HEAD.

## Completion Note


- Task: TASK-242
- Feature: abac-policy-admin-hardening
- Implementation SHA: f1974e1e7f02aa0146f4bbd5e2347d953d9742b4
- Closed at (UTC): 2026-12-17T00:43:01+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 211.8s · Tokens: n/a |
