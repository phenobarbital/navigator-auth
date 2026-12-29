# TASK-423: Adapter validation of ResourcePolicy conditions

**Feature**: FEAT-150 — Policy adapter fixes 2 — enforce ResourcePolicy conditions in the engine
**Spec**: `sdd/specs/policies-adapter-fixes-2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:3fb8638900a5`

---

## Context

Spec §3 Module 2. `PolicyAdapter._resource_policy_error` validates only the environment of a native
`ResourcePolicy`. Once the engine enforces context conditions (TASK-422, TASK-424), a condition whose
value the engine cannot compare must reject the policy instead of being dropped. Stored DENY policies
that `adapt()` keeps without their restrictions must be marked so the serializer keeps sending no
conditions for them (spec G5).

---

## Scope

**Ladder**: R7 · reuses the shape of `_environment_value_error` (`navigator_auth/abac/policies/adapter.py:505`) · est. 35 LOC

- Add `PolicyAdapter._condition_value_error`.
- Call it from `_resource_policy_error` for every `policy.conditions` item, after the environment checks.
- Add `self._context_conditions_enforced = True` to `ResourcePolicy.__init__`.
- In `PolicyAdapter.adapt`, set that marker to `False` on a stored DENY retained with a restriction error.
- Tests in `tests/test_policy_adapter_from_policy.py`.

**NOT in scope**: `evaluator.py` (TASK-424); `_stored_restriction_error` and the classic branch of `from_policy`
(stored and classic policies keep rejecting conditions); `ResourcePolicy.evaluate_conditions`.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/policies/adapter.py` | MODIFY | new validator, call site, DENY marker |
| `navigator_auth/abac/policies/resource_policy.py` | MODIFY | one private attribute |
| `tests/test_policy_adapter_from_policy.py` | MODIFY | three tests |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
import math  # stdlib; NOT yet imported in adapter.py (its imports: re, logging, typing — adapter.py:1-5)
from typing import Optional, List, Tuple, Any                              # verified: navigator_auth/abac/policies/adapter.py:5
from navigator_auth.abac.policies import FilePolicy, ObjectPolicy, Policy, PolicyEffect  # verified: tests/test_policy_adapter_from_policy.py:7
from navigator_auth.abac.policies.adapter import PolicyAdapter           # verified: tests/test_policy_adapter_from_policy.py:8
from navigator_auth.abac.policies.resource_policy import ResourcePolicy  # verified: tests/test_policy_adapter_from_policy.py:9
```

### Existing Signatures to Use
```python
# navigator_auth/abac/policies/adapter.py
class AdapterResult: policy, skipped, reason, warnings, additional_policies            # line 20
class PolicyAdapter:
    @staticmethod
    def adapt(policy_dict: dict) -> AdapterResult                                      # line 151
        # retained-DENY branch: logger.error("Stored DENY policy '%s' was loaded without its restriction ...") (195-199)
        # then `result.warnings.append(error)` (line 200), `return result` (201)
    @staticmethod
    def _environment_value_error(key: str, value: Any) -> Optional[str]                # line 505
    @staticmethod
    def _resource_policy_error(policy: ResourcePolicy) -> Optional[str]                # line 615
        # body: env = policy._env_conditions (628); `if not env: return None` (629-630); ... final `return None` (641)
    @staticmethod
    def from_policy(policy: AbstractPolicy) -> AdapterResult                           # line 644 — wraps the error as
        # AdapterResult(skipped=True, reason=f"Policy '{policy.name}': {error}") (line 671)

# navigator_auth/abac/policies/resource_policy.py
class ResourcePolicy(AbstractPolicy):
    def __init__(self, name, effect=PolicyEffect.ALLOW, ..., conditions: dict = None, environment: dict = None, ...)  # line 27
        self._env_conditions = environment or {}     # line 72
    self.conditions: dict   # always a dict (navigator_auth/abac/policies/abstract.py:92, 109-110)
```

### Does NOT Exist
- ~~`PolicyAdapter._condition_value_error`~~, ~~`ResourcePolicy._context_conditions_enforced`~~ — this task adds them
- ~~`PolicyAdapter.CONDITION_KEYS`~~ — there is no allow-list of condition keys; any non-empty `str` key is valid
- ~~`policy._conditions`~~ — the attribute is `policy.conditions`

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/abac/policies/adapter.py", "action": "MODIFY"},
    {"path": "navigator_auth/abac/policies/resource_policy.py", "action": "MODIFY"},
    {"path": "tests/test_policy_adapter_from_policy.py", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._resource_policy_error",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.adapt",
    "sym:navigator_auth/abac/policies/resource_policy.py#ResourcePolicy.__init__"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- `_resource_policy_error` has an early `if not env: return None` (adapter.py:629-630). The conditions check
  must run even when the environment is empty — restructure so the early return no longer skips it.
- `bool` is an `int`: test `isinstance(value, bool)` first where it matters (`is_manager` must be a real `bool`).
- Never mutate the policy; a valid policy is still returned as the same object by `from_policy`.

---

## Implementation Blueprint

### Steps (in order)
1. Add `import math` and `_condition_value_error` — *why*: TASK-424 imports this exact static method.
2. Restructure `_resource_policy_error` so conditions are checked after the environment — *why*: first error wins, environment first keeps existing reasons stable.
3. Add the marker to `ResourcePolicy.__init__` and set it `False` in `adapt()` — *why*: a stored DENY loaded "without its restriction" must not be narrowed by this feature.
4. Add the tests and run the validation commands.

### `navigator_auth/abac/policies/adapter.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'def _resource_policy_error(policy: ResourcePolicy) -> Optional\[str\]:' navigator_auth/abac/policies/adapter.py)
# BEFORE the `@staticmethod` of `def _resource_policy_error(policy: ResourcePolicy) -> Optional[str]:` (verified: adapter.py:615)
    @staticmethod
    def _condition_value_error(key: Any, value: Any) -> Optional[str]:
        """Return why a ResourcePolicy condition cannot be enforced by the engine, or None.

        Args:
            key: The condition key. Must be a non-empty string.
            value: The expected value. ``is_manager`` must be a bool; any other key takes a
                bool, int, finite float or str, or a non-empty list/tuple of those.

        Returns:
            None when the engine can compare the value, otherwise the rejection reason.
        """
        if not isinstance(key, str) or not key:
            return f"unsupported condition key: {key!r}"
        # FILL IN: apply the value rules of the docstring and return
        #          f"unsupported value for condition key {key!r}: {value!r}" on failure — bounded by spec §3 M2 rule 1
        return None

# INSIDE `_resource_policy_error` (verified: adapter.py:615): keep every environment check and reason as is,
# but replace the early `if not env: return None` so that this loop always runs before the final `return None`:
        for key, value in policy.conditions.items():
            error = PolicyAdapter._condition_value_error(key, value)
            if error:
                return error

# occurrences: 1 (verified: grep -c 'result.warnings.append(error)' navigator_auth/abac/policies/adapter.py)
# BEFORE `result.warnings.append(error)` in `adapt()` (verified: adapter.py:200)
        # Loaded without its conditions: the evaluator must not send them to the engine.
        result.policy._context_conditions_enforced = False  # pylint: disable=W0212
```
**Why**: reasons are asserted by tests and shown by `PDP.add_policy`'s `ValueError`; keep the two texts exact.
Update the docstring of `_resource_policy_error` to say it validates environment and conditions.

### `navigator_auth/abac/policies/resource_policy.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'self._env_conditions = environment or {}' navigator_auth/abac/policies/resource_policy.py)
# AFTER `self._env_conditions = environment or {}` (verified: resource_policy.py:72)
        # False: loaded without its conditions (a stored DENY); the engine then gets none.
        self._context_conditions_enforced: bool = True
```
**Why**: a default on the object lets TASK-424 read it without knowing how the policy was built.

### `tests/test_policy_adapter_from_policy.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'def test_from_policy_resource_policy_environment_rejected(environment):' tests/test_policy_adapter_from_policy.py)
# AFTER the body of `def test_from_policy_resource_policy_environment_rejected(environment):` (verified: line 208)
@pytest.mark.parametrize(
    "conditions",
    [{"mfa": True}, {"auth_method": ["otp", "passkey"]}, {"is_manager": True}, {"level": 2}],
)
def test_from_policy_resource_policy_conditions_valid(conditions):
    """Supported conditions pass through as the same, unmodified object."""
    # FILL IN: build ResourcePolicy(name="rp", resources=["tool:*"], conditions=conditions), deep-copy its
    #          conditions, assert not skipped, `result.policy is resource_policy`, conditions unchanged


@pytest.mark.parametrize("effect", [PolicyEffect.ALLOW, PolicyEffect.DENY])
@pytest.mark.parametrize(
    "conditions",
    [{"mfa": None}, {"x": {"a": 1}}, {"x": []}, {"x": [[1]]}, {"x": float("nan")}, {"is_manager": "yes"}, {"": True}, {5: True}],
)
def test_from_policy_resource_policy_conditions_rejected(effect, conditions):
    """A condition the engine cannot enforce rejects a native ResourcePolicy."""
    # FILL IN: assert skipped, reason contains "condition", policy is None, additional_policies == []


def test_stored_deny_keeps_no_conditions():
    """A stored DENY retained with unenforced conditions is marked for the serializer."""
    # FILL IN: PolicyAdapter.adapt({"policy_type": "resource", "name": "d", "effect": "DENY",
    #          "resources": ["tool:*"], "conditions": {"mfa": True}}) -> not skipped, warnings non-empty,
    #          result.policy._context_conditions_enforced is False; a fresh ResourcePolicy has it True
```
**Why**: both effects are parametrized because a DENY must be rejected too — dropping its condition would widen it silently.

### FILL IN checklist
- [ ] `_condition_value_error` value rules — bounded by spec §3 M2 rule 1 (`None`, dict, empty list, nested list, non-finite float rejected)
- [ ] `_resource_policy_error` restructure — environment reasons unchanged; conditions always checked
- [ ] three test bodies

---

## Acceptance Criteria

- [ ] `from_policy` rejects a native `ResourcePolicy` with an unsupported condition value or key, for ALLOW and DENY, naming the key (spec AC3)
- [ ] A `ResourcePolicy` with supported conditions is returned as the same, unmodified object (spec AC4)
- [ ] `adapt()` marks a retained stored DENY with `_context_conditions_enforced = False` (part of spec AC9)
- [ ] `tests/test_abac_mixin_bearer_mfa.py` still passes: `{"mfa": True}` stays registrable (spec AC10)
- [ ] Existing tests of both files pass unchanged

---

## Validation Commands

- `pytest tests/test_policy_adapter_from_policy.py -q`
- `pytest tests/test_pdp_add_policy.py -q`
- `pytest tests/test_abac_mixin_bearer_mfa.py -q`

---

## Test Specification

See the three test stubs in the Implementation Blueprint; they are the scaffold for this task.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug policies-adapter-fixes-2 --feature-id FEAT-150`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/policies-adapter-fixes-2.json`
4. **Verify the Codebase Contract** before writing any code; if something moved, update the contract first.
   Never reference an import, attribute or method that is not in the contract without verifying it exists
5. **Update status** in `sdd/tasks/index/policies-adapter-fixes-2.json` → `"in-progress"` and commit only that index file
6. **Implement** — start from the Implementation Blueprint blocks, complete every `FILL IN` marker, and never
   change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-423 policies-adapter-fixes-2 verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-423
- Feature: policies-adapter-fixes-2
- Implementation SHA: dbac9cacd06722e1cf34e91e35af46284d5057ad
- Closed at (UTC): 2026-12-29T00:21:50+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 393s · Tokens: n/a |
