# TASK-254: Fail closed on unenforceable restrictions in PolicyLoader.load_from_dict

**Feature**: FEAT-123 — PolicyLoader fails closed on restrictions the engine cannot enforce
**Spec**: `sdd/specs/fixgroup-4e1f3b339a07.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:a275768cdefb`

---

## Context

`PolicyLoader.load_from_dict` pre-loads YAML policies into a `PolicyEvaluator` without the `PolicyAdapter`, so FEAT-121's check never runs on
it: an ALLOW restricted by `conditions.context`, other `conditions` keys, `scopes` or an unknown environment key loads without that
restriction and grants more than it says. Implements spec `3 Module 1. This is a security fix: the rules in the spec are binding.

---

## Scope

**Ladder**: R6 · reuses `PolicyAdapter._stored_restriction_error` (FEAT-121, `navigator_auth/abac/policies/adapter.py`) · est. 45 LOC

- Add `PolicyLoader._stored_form` and use it in `load_from_dict`.
- Skip an ALLOW (ERROR log) and keep a DENY without its restriction (ERROR log) when `_stored_restriction_error` reports a reason.
- Give an ALLOW that loads the normalised environment (`day_of_week` → `dow`); leave a DENY's environment as written.
- Write `tests/test_policy_loader_restrictions.py` and the CHANGELOG entry.

**NOT in scope**: `PolicyAdapter` and `YAMLStorage` (FEAT-121), `documentation/pdp.md` (TASK-255), the Rust engine, resource-pattern validation.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | loader check |
| `tests/test_policy_loader_restrictions.py` | CREATE | unit and evaluation tests |
| `CHANGELOG.md` | MODIFY | "Unreleased" entry |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from collections.abc import Mapping                                            # add; adapter.py:3 uses the same import
from navigator_auth.abac.policies.adapter import PolicyAdapter                 # add; adapter.py imports nothing from evaluator.py (no cycle)
from navigator_auth.abac.policies import PolicyEffect                          # evaluator.py:31 (already imported)
from navigator_auth.abac.policies.resource_policy import ResourcePolicy        # evaluator.py:32 (already imported)
# Tuple, List, Dict, Any are already imported from typing at evaluator.py:11
```

### Existing Signatures to Use
```python
# navigator_auth/abac/policies/evaluator.py
logger = logging.getLogger(__name__)
class PolicyLoader:                                                            # line 170
    @staticmethod
    def load_from_file(path: Path) -> List[ResourcePolicy]: ...                # line 176
    @staticmethod
    def load_from_dict(data: dict) -> List[ResourcePolicy]: ...                # line 183; ResourcePolicy(...) call at line 197
    @staticmethod
    def load_from_directory(directory: Path) -> List[ResourcePolicy]: ...      # line 220
# evaluator.py:323 — the engine reads is_manager from policy.conditions or policy._env_conditions

# navigator_auth/abac/policies/adapter.py (FEAT-121)
class PolicyAdapter:
    @staticmethod
    def _stored_restriction_error(policy_dict: dict) -> Tuple[Optional[dict], Optional[str]]: ...
    # (normalized environment, None) when all enforced, else (None, reason); never raises.
    # For policy_type == "resource" a boolean conditions["is_manager"] is exempt; environment day_of_week -> dow.
```

### Does NOT Exist
- ~~`PolicyLoader._stored_form`~~ — created by this task
- ~~a `scopes` argument on `ResourcePolicy`~~ — the loader has never read `scopes`
- ~~`ResourcePolicy.environment` holding the native environment~~ — it is `_env_conditions`
- ~~a setting to disable the check~~ — do not add one

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/abac/policies/evaluator.py", "action": "MODIFY"},
    {"path": "tests/test_policy_loader_restrictions.py", "action": "CREATE"},
    {"path": "CHANGELOG.md", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyLoader",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- The decision and the reasons come from `PolicyAdapter._stored_restriction_error`; never re-implement its rules.
- Keep the check inside the existing `try`: an unexpected error still lands in the existing `except` log (a policy whose `conditions` is not a mapping keeps today's behaviour).
- A DENY's environment is never normalised: a `day_of_week` ignored today would start to apply and narrow it.
- A boolean `is_manager` in `conditions.context` or `conditions` is enforced today and must keep working.
- Log with the module `logger` (`logger.error`), never `print`. Do not mutate the input dict.

### References in Codebase
- `tests/test_unified_evaluation.py` — evaluating through `PolicyEvaluator.check_access`
- `tests/test_pdp_add_policy.py:32` — `_ctx(username, groups)` builds an evaluation context
- `tests/test_yaml_storage_double_load.py` — `policy_dir` fixture and the loader-vs-storage parity test

---

## Implementation Blueprint

### Steps (in order)
1. Add the two imports — *why*: the loader needs `Mapping` and the adapter's check.
2. Add `_stored_form` above `load_from_dict` — *why*: it maps the YAML shape to the stored shape the check understands.
3. Rewrite the loop body of `load_from_dict` — *why*: it is the only place the loader builds a policy.
4. Write the tests, then the CHANGELOG entry.

### `navigator_auth/abac/policies/evaluator.py` (MODIFY) — imports
```python
# occurrences: 1 (verified: grep -cF 'from collections import defaultdict' navigator_auth/abac/policies/evaluator.py)
# AFTER — insert below `from collections import defaultdict` (verified: navigator_auth/abac/policies/evaluator.py:14)
from collections.abc import Mapping

# occurrences: 1 (verified: grep -cF 'from navigator_auth.abac.policies.resource_policy import ResourcePolicy' navigator_auth/abac/policies/evaluator.py)
# AFTER — insert below `from navigator_auth.abac.policies.resource_policy import ResourcePolicy` (verified: navigator_auth/abac/policies/evaluator.py:32)
from navigator_auth.abac.policies.adapter import PolicyAdapter
```
**Why**: no cycle — `adapter.py` imports only `resource_policy`, `abstract`, `obj`, `file` and `resources`. If an import error appears anyway, import inside `_stored_form`'s caller instead and say so in the Completion Note.

### `navigator_auth/abac/policies/evaluator.py` (MODIFY) — `_stored_form` and `load_from_dict`
```python
# occurrences: 1 (verified: grep -cF "        default_effect = data.get('defaults', {}).get('effect', 'deny')" navigator_auth/abac/policies/evaluator.py)
# BEFORE — insert the helper above the `@staticmethod` line of `load_from_dict` (verified: evaluator.py:182-183)
    @staticmethod
    def _stored_form(policy_data: dict) -> Tuple[dict, dict]:
        """Describe a YAML policy the way the storage path hands it to the adapter.

        Args:
            policy_data: One entry of the YAML ``policies`` list. Never mutated.

        Returns:
            ``(stored, enforced)``. ``stored`` is the mapping for
            ``PolicyAdapter._stored_restriction_error``; ``enforced`` holds the one
            condition the engine reads from ``ResourcePolicy.conditions`` (a boolean
            ``is_manager``), empty when there is none.
        """
        conditions_data = policy_data.get('conditions', {})
        context = conditions_data.get('context') or {}
        extra = {
            key: value
            for key, value in conditions_data.items()
            if key not in ('context', 'environment')
        }
        enforced: dict = {}
        if isinstance(context, Mapping):
            context = dict(context)
            if isinstance(context.get('is_manager'), bool):
                enforced['is_manager'] = context.pop('is_manager')
        if isinstance(extra.get('is_manager'), bool):
            enforced['is_manager'] = extra['is_manager']
        stored = {
            'policy_type': 'resource',
            'context': context,
            'conditions': extra,
            'scopes': policy_data.get('scopes'),
            'environment': conditions_data.get('environment'),
        }
        return stored, enforced

# REPLACE the `policy = ResourcePolicy(...)` statement inside the `try` of load_from_dict (verified: evaluator.py:194-208) with:
                stored, enforced = PolicyLoader._stored_form(policy_data)
                environment, restriction_error = PolicyAdapter._stored_restriction_error(stored)
                if restriction_error:
                    if effect == PolicyEffect.ALLOW:
                        logger.error(
                            "Pre-loaded ALLOW policy '%s' was not loaded: %s",
                            policy_data['name'], restriction_error
                        )
                        continue
                    logger.error(
                        "Pre-loaded DENY policy '%s' was loaded without its restriction, "
                        "so it denies more than written: %s",
                        policy_data['name'], restriction_error
                    )
                # An ALLOW takes the normalised environment (day_of_week -> dow); a DENY keeps
                # what it has always had, because normalising could narrow it.
                if effect == PolicyEffect.ALLOW:
                    environment = environment or {}
                else:
                    environment = stored['environment'] or {}
                policy = ResourcePolicy(
                    name=policy_data['name'],
                    description=policy_data.get('description'),
                    effect=effect,
                    resources=policy_data.get('resources', []),
                    actions=policy_data.get('actions', []),
                    subjects=subjects_data,
                    conditions=enforced,
                    environment=environment,
                    priority=policy_data.get('priority', 0),
                    enforcing=policy_data.get('enforcing', False)
                )
```
**Why**: the first block keeps every rule of the spec in one place; the second keeps the `try/except`, `effect` and `subjects_data` lines and the `policies.append` below it exactly as they are. The ALLOW with a reason is skipped with `continue` — do not append it. Never change the signature of `load_from_dict`.

### `tests/test_policy_loader_restrictions.py` (CREATE)
```python
"""Tests for PolicyLoader's fail-closed handling of unenforceable restrictions (FEAT-123)."""
from __future__ import annotations

import logging
from pathlib import Path

import pytest

from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.evaluator import PolicyEvaluator, PolicyLoader

ROOT = Path(__file__).resolve().parent.parent


def _doc(effect: str, **conditions) -> dict:
    """One-policy YAML document with the given effect and `conditions` block."""
    policy = {"name": "p", "effect": effect, "resources": ["uri:/admin"], "actions": ["uri:read"],
              "subjects": {"users": ["alice"]}}
    if conditions:
        policy["conditions"] = conditions
    return {"policies": [policy]}


# FILL IN: test_loader_allow_with_restriction_is_skipped — parametrize over: context {"username": "alice"}, an extra
#   conditions key, scopes (a top-level key, not under conditions), environment {"day_of_week": ...} with an unsupported
#   value, an unknown environment key; assert PolicyLoader.load_from_dict returns [] — bounded by AC-1.
# FILL IN: test_loader_deny_with_restriction_is_kept — same matrix with effect "deny"; assert one policy, effect DENY,
#   _env_conditions unchanged (day_of_week stays day_of_week) — bounded by AC-2.
# FILL IN: test_loader_enforceable_restrictions_still_load — no conditions; is_manager True in context and in conditions;
#   is_business_hours; ALLOW day_of_week becomes dow, DENY keeps day_of_week — bounded by AC-1, AC-2, AC-5.
# FILL IN: test_loader_restriction_errors_are_logged — caplog at ERROR names the policy and the field — bounded by AC-4.
# FILL IN: test_loader_default_packs_all_load — load_from_directory(ROOT / "navigator_auth" / "abac" / "default_policies")
#   and compare the names with the policy names found in the YAML files — bounded by AC-6.
# FILL IN: test_loader_matches_storage_path — follow TestRoundTripConsistency in tests/test_yaml_storage_double_load.py — bounded by AC-6.
# FILL IN: test_preloaded_evaluator_denies_user_outside_context — write three YAML files (context username=alice, scopes,
#   day_of_week=[9]) to tmp_path, PolicyEvaluator().load_from_file each, and assert check_access for bob (build the
#   context like _ctx in tests/test_pdp_add_policy.py:32) is denied for each — bounded by AC-3.
```
**Why**: the matrix is the security contract; do not drop a row. `_doc` keeps the cases short.

### `CHANGELOG.md` (MODIFY)
```markdown
# occurrences: 1 (verified: grep -cF '# Unreleased' CHANGELOG.md)
# AFTER — insert below `# Unreleased` (verified: CHANGELOG.md:1), keeping one blank line before the next entry
- **Security fix — pre-loaded ALLOW policies with unenforceable restrictions were widened (FEAT-123).**
  FILL IN: one paragraph in the style of the FEAT-120 entry below it — `PolicyLoader.load_from_dict` (used by
  `PolicyLoader.load_from_file/load_from_directory` and `PolicyEvaluator.load_from_file/load_from_directory`) now skips an ALLOW
  carrying `conditions.context`, other `conditions` keys, `scopes` or an unsupported environment key, with an ERROR log naming
  the policy; a DENY loads without the restriction. State the behaviour change: such an ALLOW no longer grants anything.
```

### FILL IN checklist
- [ ] `tests/test_policy_loader_restrictions.py` — every stub above; bounded by AC-1…AC-6
- [ ] `CHANGELOG.md` — the paragraph; bounded by the spec's behaviour-change statement

---

## Acceptance Criteria

- [ ] A pre-loaded ALLOW restricted by `context`, an extra `conditions` key, `scopes` or an unsupported environment key is not loaded (AC-1).
- [ ] A DENY with the same restrictions is loaded and its environment is not rewritten (AC-2).
- [ ] `bob` is denied by a pre-loaded ALLOW restricted to `alice`, by `scopes` and by `day_of_week=[9]` (AC-3).
- [ ] Each affected policy produces an ERROR log naming it and the restriction (AC-4).
- [ ] A boolean `is_manager` in `conditions.context` or `conditions` still works (AC-5).
- [ ] Every policy in `navigator_auth/abac/default_policies/` still loads; loader and storage paths agree on policy names (AC-6).
- [ ] No linting errors: `ruff check navigator_auth/abac/policies/evaluator.py tests/test_policy_loader_restrictions.py` (if the repository configures ruff)

---

## Validation Commands

- `pytest tests/test_policy_loader_restrictions.py -q`
- `pytest tests/test_policy_server_example.py -q`
- `pytest tests/test_yaml_storage_double_load.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug fixgroup-4e1f3b339a07 --feature-id FEAT-123`).
2. Read the spec, then check every `Depends-on` task is `"done"` in `sdd/tasks/index/fixgroup-4e1f3b339a07.json`.
3. Verify the Codebase Contract before writing code; correct it first if something moved.
4. Implement from the blueprint, complete every `# FILL IN:` marker, and change no signature or path it fixes.
5. Run the Validation Commands, then commit only the files this task lists.
6. Close with `parrot sdd task close TASK-254 fixgroup-4e1f3b339a07 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-254
- Feature: fixgroup-4e1f3b339a07
- Implementation SHA: 8f59564c4bdcbd80bffe9b2a0516e597944c7fe4
- Closed at (UTC): 2026-12-17T00:37:36+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 63s · Tokens: n/a |
