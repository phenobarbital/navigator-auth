# TASK-424: Evaluator: serialize context conditions, send attributes, key the cache

**Feature**: FEAT-150 — Policy adapter fixes 2 — enforce ResourcePolicy conditions in the engine
**Spec**: `sdd/specs/policies-adapter-fixes-2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-422, TASK-423
**Assigned-to**: unassigned
**Discovered-from**: `issue:3fb8638900a5`

---

## Context

Spec §3 Module 3. This is the task that closes `issue:3fb8638900a5`: `PolicyEvaluator` must send each policy's
context conditions to the engine (TASK-422), send the request attributes they name, and make those
attributes part of the cache key. Without the cache part the second request of the same user would reuse
the first decision.

---

## Scope

**Ladder**: R7 · reuses the capability-flag check (`navigator_auth/abac/policies/evaluator.py:453`) and `PolicyAdapter._condition_value_error` (TASK-423) · est. 70 LOC

- Add module function `_context_conditions(policy)`.
- Track `PolicyIndex.condition_keys` in `__init__`, `add` and `copy`.
- Serialize `conditions.context` behind the `CONTEXT_CONDITIONS_V1` check.
- Add `PolicyEvaluator._condition_attributes(ctx)`; set `user_ctx["attributes"]` in `check_access` and `filter_resources`.
- Add keyword-only `attributes: tuple = ()` to `_make_cache_key` and pass it from `check_access`.
- Create `tests/test_context_conditions.py`; add the `CHANGELOG.md` entry.

**NOT in scope**: Rust (TASK-422); adapter (TASK-423); the wiki page (TASK-425);
`ResourcePolicy.evaluate_conditions`; `_stored_restriction_error`; the YAML loader.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | serialization, attributes, cache key, index keys |
| `tests/test_context_conditions.py` | CREATE | unit and integration tests |
| `CHANGELOG.md` | MODIFY | one entry in the topmost section |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
import math                                                              # stdlib; not yet imported in evaluator.py
from navigator_auth.abac.context import EvalContext, subject_is_authenticated   # verified: navigator_auth/abac/policies/evaluator.py:29
from navigator_auth.abac.policies import PolicyEffect                    # verified: navigator_auth/abac/policies/evaluator.py:31
from navigator_auth.abac.policies.resource_policy import ResourcePolicy  # verified: navigator_auth/abac/policies/evaluator.py:39
from navigator_auth.abac.policies.adapter import PolicyAdapter           # verified: navigator_auth/abac/policies/evaluator.py:40
import navigator_auth.rs_pep as rs_pep_module                            # verified: navigator_auth/abac/policies/evaluator.py:451 (lazy, inside the method)
# tests
from navigator_auth.abac.policies.evaluator import PolicyEvaluator       # verified: tests/test_unified_evaluation.py:14
from navigator_auth.abac.policies.resources import ResourceType          # verified: tests/test_unified_evaluation.py:16
from navigator_auth.abac.pdp import PDP                                  # verified: tests/test_abac_mixin_bearer_mfa.py:13
from navigator_auth.abac import pdp as pdp_module                        # verified: tests/test_abac_mixin_bearer_mfa.py:11
from tests.conftest import build_evaluator_from_dicts                    # verified: tests/test_abac_mixin_bearer_mfa.py:17
```

### Existing Signatures to Use
```python
# navigator_auth/abac/policies/evaluator.py
logger = logging.getLogger(__name__)                                                 # line 42
class PolicyIndex:
    def __init__(self)                                                               # line 125
    def add(self, policy: ResourcePolicy) -> None                                    # line 134
    def copy(self) -> "PolicyIndex"                                                  # line 186 (builds `clone`, copies each container)
    def all(self) -> List[ResourcePolicy]                                            # line 182
class PolicyEvaluator:
    self._index: PolicyIndex; self._policies_json: str                               # set in __init__ (line 381)
    def load_policies(self, policies) -> None                                        # line 388: staged = self._index.copy(); add; finalize;
                                                                                     #   _serialize_policies_from_index(staged); swap_index — all or nothing
    def _serialize_policies_from_index(self, index: PolicyIndex) -> str              # line 415
        # entry["conditions"] = {"environment": policy._env_conditions, "is_manager": bool(...)}   (lines 437-440)
        # credential flag check: getattr(rs_pep_module, "CREDENTIAL_SUBJECTS_V1", False) is not True (line 453)
        # `policies_data.append(entry)` (line 462)
    def _build_user_context(self, ctx: EvalContext) -> dict                          # line 482 (three return points — do not edit it)
    def _make_cache_key(self, user_id, user_groups, resource_type, resource_name, action, env_dict=None, org_id=1,
                        client_id=1, scope_key=frozenset(), client_uid=None, authenticated=True, *,
                        auth_mechanism=None, api_key_identity=None, roles=frozenset(), owner_id="") -> CacheKey  # line 543
        # returns a tuple whose last element is `owner_id,` (line 598)
    def check_access(self, ctx, resource_type, resource_name, action, env=None, owner_reports_to=None,
                     org_id=1, client_id=1) -> EvaluationResult                      # line 641
        # `user_ctx = self._build_user_context(ctx)` (line 672); cache key built at 694-710, last kwarg `owner_id=...` (709)
    def filter_resources(self, ctx, resource_type, resource_names, action, env=None, org_id=1, client_id=1) -> FilteredResources  # line 761
        # `user_ctx = self._build_user_context(ctx)` then `user_ctx["action"] = action` (lines 784-785)

# navigator_auth/abac/policies/adapter.py  (added by TASK-423)
PolicyAdapter._condition_value_error(key: Any, value: Any) -> Optional[str]   # static
# navigator_auth/abac/policies/resource_policy.py  (added by TASK-423)
ResourcePolicy._context_conditions_enforced: bool   # True by default; False on a stored DENY loaded without conditions

# navigator_auth/abac/context.py
class EvalContext(dict, MutableMapping)   # line 280; EvalContext(request, user, userinfo, session); attribute access reads
                                          # self.store (line 400); store["mfa"] = bool(userinfo.get("mfa", False)) (line 343)
# navigator_auth/abac/pdp.py
PDP.add_policy(policy) -> list[ResourcePolicy]   # line 171; wraps evaluator load errors as ValueError (206-211)
# tests/conftest.py
def build_evaluator_from_dicts(policy_dicts: list) -> PolicyEvaluator   # line 113
```

### Does NOT Exist
- ~~`PolicyEvaluator._condition_attributes`~~, ~~`PolicyIndex.condition_keys`~~, ~~`_context_conditions`~~ — this task adds them
- ~~a Python fallback evaluator~~ — `check_access` uses the Rust engine only and denies on engine errors
- ~~`from navigator_auth.rs_pep import CONTEXT_CONDITIONS_V1` at module level~~ — forbidden: on an older build it
  would break the module-level `try:` import (lines 20-25) and disable every policy
- ~~`ctx.attributes`~~ — `EvalContext` has no such mapping; read each key with `getattr(ctx, key, None)`
- ~~`tests/test_context_conditions.py`~~ — created here

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/abac/policies/evaluator.py", "action": "MODIFY"},
    {"path": "tests/test_context_conditions.py", "action": "CREATE"},
    {"path": "CHANGELOG.md", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex.__init__",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex.add",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyIndex.copy",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._serialize_policies_from_index",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator._make_cache_key",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.check_access"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- **Tests elsewhere pass `MagicMock()` as `ctx`** (`tests/test_pdp_add_policy.py:43-47`): `getattr(mock, "mfa", None)` is a
  `MagicMock`, not a scalar. `_condition_attributes` must keep only `bool`, `int`, finite `float` and `str` values
  and never raise.
- Cache key component: `tuple(sorted((k, type(v).__name__, v) for k, v in attrs.items()))` — the type name keeps
  `True` and `1` apart (they are equal and hash alike in Python, but the engine tells them apart).
- `condition_keys` lives on the index so it swaps atomically with the policies in `swap_index`.
- An unsupported value: ALLOW → `ValueError` (the load fails, evaluator unchanged); DENY → left out with one
  `logger.error` (the DENY only gets wider).
- `CHANGELOG.md`: add the entry to the topmost section (`# 1.2.1`, line 1) under its fixes heading. Do not
  change `navigator_auth/version.py`.

---

## Implementation Blueprint

### Steps (in order)
1. Confirm the rebuilt extension: `python -c "import navigator_auth.rs_pep as m; print(m.CONTEXT_CONDITIONS_V1)"` — *why*: every test here needs TASK-422's `.so`; if it prints an error, run the rebuild command from TASK-422 first.
2. Add `_context_conditions` and the `PolicyIndex.condition_keys` tracking — *why*: both the serializer and the attribute lookup derive from them.
3. Extend `_serialize_policies_from_index` — *why*: this is the wire contract with the engine.
4. Add `_condition_attributes`, wire it into `check_access` (before the cache key) and `filter_resources`, and extend `_make_cache_key` — *why*: a decision cached without the attributes reintroduces the bug.
5. Write the tests, then the CHANGELOG entry.

### `navigator_auth/abac/policies/evaluator.py` (MODIFY) — helper and index
```python
# occurrences: 1 (verified: grep -c '^logger = logging.getLogger(__name__)' navigator_auth/abac/policies/evaluator.py)
# AFTER the module-level helpers that follow `logger = logging.getLogger(__name__)` (verified: evaluator.py:42), before `class PolicyIndex`
def _context_conditions(policy: ResourcePolicy) -> dict:
    """Return the conditions the engine enforces for policy (never is_manager).

    Args:
        policy: An indexed policy. Never mutated.

    Returns:
        ``{key: expected}`` with tuples as lists; empty when the policy has none or
        was loaded without its conditions (``_context_conditions_enforced`` is False).

    Raises:
        ValueError: An ALLOW policy carries a condition value the engine cannot enforce.
    """
    if getattr(policy, "_context_conditions_enforced", True) is False:
        return {}
    enforced: dict = {}
    for key, value in policy.conditions.items():
        if key == "is_manager":
            continue
        # FILL IN: PolicyAdapter._condition_value_error(key, value) -> for ALLOW raise ValueError naming
        #          policy.name and the error; for DENY logger.error once and skip — bounded by spec §3 M3 rule 1
        enforced[key] = list(value) if isinstance(value, tuple) else value
    return enforced

# occurrences: 1 (verified: grep -c 'self._all_policies: List\[ResourcePolicy\] = \[\]' navigator_auth/abac/policies/evaluator.py)
# AFTER `self._all_policies: List[ResourcePolicy] = []` in `PolicyIndex.__init__` (verified: evaluator.py:132)
        # Attribute names read by the context conditions of the indexed policies.
        self.condition_keys: Set[str] = set()
# In `PolicyIndex.add` (verified: evaluator.py:134): add every non-"is_manager" str key of policy.conditions when
#   getattr(policy, "_context_conditions_enforced", True) is not False.
# In `PolicyIndex.copy` (verified: evaluator.py:186): `clone.condition_keys = set(self.condition_keys)` next to the other copies.
```
**Why**: `add` must not raise for a bad value (the serializer does, with the policy name); it only collects key names.

### `navigator_auth/abac/policies/evaluator.py` (MODIFY) — serializer
```python
# occurrences: 1 (verified: grep -c 'policies_data.append(entry)' navigator_auth/abac/policies/evaluator.py)
# BEFORE `policies_data.append(entry)` in `_serialize_policies_from_index` (verified: evaluator.py:462)
            context = _context_conditions(policy)
            if context:
                # Imported here: an older extension must still load policies without conditions.
                import navigator_auth.rs_pep as rs_pep_module

                if getattr(rs_pep_module, "CONTEXT_CONDITIONS_V1", False) is not True:
                    raise ValueError("Native context conditions are unavailable")
                entry["conditions"]["context"] = context
```
**Why**: an older engine ignores the unknown `context` field, which is exactly the fail-open being fixed; the flag makes that impossible.
Add `ValueError` to the method's `Raises:` docstring.

### `navigator_auth/abac/policies/evaluator.py` (MODIFY) — attributes and cache key
```python
# AFTER the body of `def _build_user_context(self, ctx: EvalContext) -> dict:` (verified: evaluator.py:482; occurrences: 1)
    def _condition_attributes(self, ctx: EvalContext) -> dict:
        """Return the scalar request attributes named by the index's context conditions.

        Args:
            ctx: The evaluation context. Each key is read with ``getattr(ctx, key, None)``.

        Returns:
            ``{key: value}`` for values that are a bool, int, finite float or str. Never raises.
        """
        attributes: dict = {}
        for key in self._index.condition_keys:
            # FILL IN: read the value defensively (any exception -> skip) and keep only supported scalars
            pass
        return attributes

# In `_make_cache_key` (verified: evaluator.py:543): add `attributes: tuple = (),` after `owner_id: str = "",`,
#   append `attributes,` after `owner_id,` in the returned tuple (verified: evaluator.py:598), and document it.
# In `check_access`, AFTER `user_ctx = self._build_user_context(ctx)` (verified: evaluator.py:672):
        attributes = self._condition_attributes(ctx)
        if attributes:
            user_ctx["attributes"] = attributes
#   and pass to self._make_cache_key(..., owner_id=..., attributes=tuple(sorted((k, type(v).__name__, v) for k, v in attributes.items())))
# In `filter_resources`, AFTER `user_ctx = self._build_user_context(ctx)` (verified: evaluator.py:784): the same three lines.
# `grep -c 'user_ctx = self._build_user_context(ctx)'` is 2 (check_access:672, filter_resources:784) — edit both, each inside its own method.
```
**Why**: `_build_user_context` has three return points; adding the attributes at the two call sites is one place each and cannot be skipped by an early return.

### `tests/test_context_conditions.py` (CREATE)
```python
"""Context conditions of a ResourcePolicy are enforced by the primary decision (FEAT-150)."""

from unittest.mock import MagicMock

import pytest
from aiohttp import web

from navigator_auth.abac import pdp as pdp_module
from navigator_auth.abac.context import EvalContext
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.evaluator import PolicyEvaluator
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.resources import ResourceType
from tests.conftest import build_evaluator_from_dicts


def _ctx(**userinfo) -> EvalContext:
    """Build a real EvalContext for user alice with extra userinfo fields (e.g. mfa=True)."""
    request = MagicMock(spec=web.Request)
    request.path = "/secure"
    request.method = "GET"
    info = {"username": "alice", "user_id": "alice", "groups": ["members"], **userinfo}
    return EvalContext(request, info, info, None)


def _policy(effect: PolicyEffect = PolicyEffect.ALLOW, **conditions) -> ResourcePolicy:
    """Build a URI policy for group members carrying the given conditions."""
    return ResourcePolicy(
        name=f"p_{effect.name.lower()}",
        effect=effect,
        resources=["uri:/secure**"],
        actions=["item:read"],
        subjects={"groups": ["members"]},
        conditions=conditions,
    )

# FILL IN: the tests listed in spec §4 for M3 and the integration table:
#   test_serialize_context_conditions, test_serialize_requires_capability_flag (monkeypatch.delattr on
#   navigator_auth.rs_pep "CONTEXT_CONDITIONS_V1"; assert ValueError and unchanged index),
#   test_serialize_unsupported_value, test_cache_key_separates_attributes (both call orders),
#   test_primary_decision_enforces_mfa (PDP(storage=MagicMock(), evaluator=build_evaluator_from_dicts([]));
#   parametrize pdp_module.ABAC_TENANT_SQL_FILTERING False/True with monkeypatch.setattr),
#   test_filter_resources_enforces_conditions, test_deny_condition_absent_attribute_applies
#   — bounded by spec AC5–AC9
```
**Why this shape**: a real `EvalContext` is required — it is what sets `mfa` from `userinfo` (`context.py:343`); a `MagicMock` context has no scalar attributes. If `EvalContext(...)` needs more of the request than the mock gives, copy the construction used in `tests/test_unified_evaluation.py:27-39`.

### `CHANGELOG.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^# 1.2.1' CHANGELOG.md) — add under the fixes heading of the topmost section (CHANGELOG.md:1) -->
- **Conditions of a registered `ResourcePolicy` are now enforced by the primary decision (FEAT-150).**
  FILL IN: two or three sentences — what was ignored before, the matching rule for absent attributes,
  that `from_policy` rejects unsupported condition values, and that the native extension must be rebuilt.
```
**Why**: this changes decisions for existing registered policies; operators need to see it.

### FILL IN checklist
- [ ] `_context_conditions` — ALLOW raises, DENY logs and skips; bounded by spec §3 M3 rule 1
- [ ] `PolicyIndex.add` / `copy` — key tracking
- [ ] `_condition_attributes` — scalar filter, never raises
- [ ] `_make_cache_key` + both call sites
- [ ] test bodies; CHANGELOG text

---

## Acceptance Criteria

- [ ] After `PDP.add_policy(ResourcePolicy(conditions={"mfa": True}))`, `check_access` denies `mfa=False` and allows `mfa=True`, in both tenant modes (spec AC5)
- [ ] `filter_resources` applies the same conditions (spec AC6)
- [ ] A cached decision is never reused for a different attribute value (spec AC7)
- [ ] Without the flag, loading a policy with context conditions raises and leaves the evaluator unchanged; other policies still load (spec AC8)
- [ ] A policy marked `_context_conditions_enforced = False` is serialized without `context` (spec AC9)
- [ ] `tests/test_abac_mixin_bearer_mfa.py` passes unchanged (spec AC10)

---

## Validation Commands

- `pytest tests/test_context_conditions.py -q`
- `pytest tests/test_pdp_add_policy.py -q`
- `pytest tests/test_abac_mixin_bearer_mfa.py -q`
- `pytest tests/test_unified_evaluation.py -q`
- `pytest tests/test_yaml_storage_double_load.py -q`

---

## Test Specification

See the `tests/test_context_conditions.py` block in the Implementation Blueprint.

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
9. **Close the task** with `parrot sdd task close TASK-424 policies-adapter-fixes-2 verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-424
- Feature: policies-adapter-fixes-2
- Implementation SHA: 44ce42a8008028ffa8ef8556e679fb41fff65d07
- Closed at (UTC): 2026-12-29T00:45:22+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol · Attempts: 2 (attempt 1 sonnet, held on a stale extension) · Duration: 136s · Tokens: n/a |
