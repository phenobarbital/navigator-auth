# TASK-238: Fail closed on unenforceable restrictions in PolicyAdapter.adapt

**Feature**: FEAT-121 — Stored policies fail closed on restrictions the engine cannot enforce
**Spec**: `sdd/specs/fixgroup-a23317ac9485.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:6f0fa4c6b36c`

---

## Context

Stored policies lose restrictions the Rust engine cannot evaluate, so an ALLOW grants more than it says. Implements
spec §3 Module 1. This is a security fix: the rules in the spec are binding.

---

## Scope

**Ladder**: R7 · reuses `PolicyAdapter._normalize_environment` (`adapter.py:384`), `_environment_value_error` (`adapter.py:417`) · est. 60 LOC

- Add `_stored_environment` and `_stored_restriction_error` to `PolicyAdapter`.
- Make `adapt` skip an ALLOW and keep a DENY when a restriction is not enforced; log both at ERROR.
- Make `adapt_batch` keep the derived policies of a skipped result.
- Remove the unread `python_conditions` code from `_adapt_classic`.
- Write the tests and the CHANGELOG entry.

**NOT in scope**: `yaml_storage.py` (TASK-239), `documentation/pdp.md` (TASK-240), `from_policy`, `PDP`, `PolicyLoader`, the Rust
engine, and the resource-validation loop of `_adapt_classic` (`issue:53754eb27523`, owned by another session).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/policies/adapter.py` | MODIFY | restriction check |
| `tests/test_policy_adapter_storage_restrictions.py` | CREATE | unit and PDP tests |
| `CHANGELOG.md` | MODIFY | "Unreleased" entry |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth.abac.pdp import PDP                            # tests/test_pdp_add_policy.py:10
from navigator_auth.abac.policies.adapter import PolicyAdapter      # tests/test_policy_adapter_from_policy.py:8
from navigator_auth.abac.policies.resources import ResourceType     # tests/test_pdp_add_policy.py:12
from navigator_auth.abac.storages.yaml_storage import YAMLStorage   # yaml_storage.py:21
# already imported in adapter.py: Mapping, Optional, List, Tuple, Any, PolicyEffect, ResourcePolicy; module logger at line 12
```

### Existing Signatures to Use
```python
# navigator_auth/abac/policies/adapter.py
AdapterResult(policy, warnings, additional_policies, skipped, reason)                          # lines 15-31
def adapt(policy_dict: dict) -> AdapterResult                                                   # line 106
def _normalize_environment(environment: Any) -> Tuple[Optional[dict], Optional[str]]            # line 384; None for empty input; rejects is_manager
def _environment_value_error(key: str, value: Any) -> Optional[str]                             # line 417; is_manager must be bool
def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]             # line 583
# navigator_auth/abac/policies/resource_policy.py:73
ResourcePolicy._env_conditions: dict
# navigator_auth/abac/pdp.py
async def _load_policies(self)                                                                  # startup load
async def reload_policies(self) -> int
async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator
```

### Does NOT Exist
- ~~`ResourcePolicy.environment` with the native environment~~ — use `_env_conditions`
- ~~a consumer of `python_conditions`~~ — nothing reads it, so it can be removed
- ~~a setting to turn this check off~~ — rejected by the user; do not add one

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/policies/adapter.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_policy_adapter_storage_restrictions.py",
      "action": "CREATE"
    },
    {
      "path": "CHANGELOG.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.adapt",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.adapt_batch",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._adapt_classic",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._normalize_environment",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._environment_value_error"
  ]
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Add the two helpers — *why*: `adapt` calls them.
2. Rewrite the body of `adapt` — *why*: it is the single path for every stored policy.
3. Remove the `python_conditions` code — *why*: its warning says the context "will be ignored", which is no longer true.
4. Update `adapt_batch` — *why*: it discards the derived DENY of a skipped ALLOW, which would open access.
5. Write the tests and the CHANGELOG entry.

### `navigator_auth/abac/policies/adapter.py` (MODIFY) — helpers
```python
# occurrences: 1 (verified: grep -cF 'def _resource_policy_error(policy: ResourcePolicy) -> Optional[str]:' navigator_auth/abac/policies/adapter.py)
# BEFORE — insert above the @staticmethod line of _resource_policy_error (verified: adapter.py:459-460)
    @staticmethod
    def _stored_environment(environment: Any) -> Tuple[Optional[dict], Optional[str]]:
        """Normalise a stored policy's environment for the evaluator.

        Args:
            environment: The stored environment (None or a mapping). Never mutated.

        Returns:
            ``(environment, None)`` with ``day_of_week`` renamed to ``dow`` and ``is_manager``
            kept, or ``(None, reason)`` when a key or value is not enforced.
        """
        if not isinstance(environment, Mapping) or "is_manager" not in environment:
            return PolicyAdapter._normalize_environment(environment)
        # PolicyEvaluator lifts environment.is_manager for every policy type, but
        # _normalize_environment rejects it: check it here so it is not lost.
        rest = dict(environment)
        is_manager = rest.pop("is_manager")
        error = PolicyAdapter._environment_value_error("is_manager", is_manager)
        if error:
            return None, error
        normalized, error = PolicyAdapter._normalize_environment(rest)
        if error:
            return None, error
        return {**(normalized or {}), "is_manager": is_manager}, None

    @staticmethod
    def _stored_restriction_error(policy_dict: dict) -> Tuple[Optional[dict], Optional[str]]:
        """Find the restrictions of a stored policy that the evaluator does not enforce.

        Args:
            policy_dict: The stored policy mapping. Never mutated.

        Returns:
            ``(normalized environment, None)`` when everything is enforced, otherwise
            ``(None, reason)`` naming every lost restriction. Never raises: an
            unexpected error is returned as the reason.
        """
        try:
            conditions = policy_dict.get("conditions")
            if policy_dict.get("policy_type", "policy") == "resource" and isinstance(conditions, Mapping):
                # The evaluator enforces a native policy's boolean is_manager.
                conditions = {
                    key: value
                    for key, value in conditions.items()
                    if key != "is_manager" or not isinstance(value, bool)
                }
            lost = [
                label
                for label, value in (
                    ("context", policy_dict.get("context")),
                    ("conditions", conditions),
                    ("scopes", policy_dict.get("scopes")),
                )
                if value
            ]
            reasons = []
            if lost:
                reasons.append(f"{', '.join(lost)} restrictions are not enforced by the policy evaluator")
            environment, error = PolicyAdapter._stored_environment(policy_dict.get("environment"))
            if error:
                reasons.append(error)
            if reasons:
                return None, "; ".join(reasons)
            return environment, None
        except Exception as exc:  # pylint: disable=W0703
            return None, f"cannot validate restrictions: {exc}"
```
**Why this shape**: never raising matters most for DENY. An exception here would reach `adapt`'s handler and drop the DENY.

### `navigator_auth/abac/policies/adapter.py` (MODIFY) — `adapt`
```python
# occurrences: 1 (verified: grep -cF 'policy_type = policy_dict.get("policy_type", "policy")' navigator_auth/abac/policies/adapter.py)
# REPLACE the body of adapt() after its docstring (verified: adapter.py:116-127)
        try:
            policy_type = policy_dict.get("policy_type", "policy")
            if policy_type == "resource":
                result = PolicyAdapter._adapt_resource(policy_dict)
            elif policy_type == "file":
                result = PolicyAdapter._adapt_file(policy_dict)
            elif policy_type == "object":
                result = PolicyAdapter._adapt_object(policy_dict)
            else:
                result = PolicyAdapter._adapt_classic(policy_dict)
        except Exception as e:
            return AdapterResult(skipped=True, reason=f"Unexpected error during adaptation: {e}")
        if result.skipped or result.policy is None:
            return result

        environment, error = PolicyAdapter._stored_restriction_error(policy_dict)
        is_allow = result.policy.effect == PolicyEffect.ALLOW
        if error is None:
            # Only an ALLOW takes the normalised environment: renaming an ignored
            # day_of_week on a DENY would narrow a DENY that applies at all times today.
            if is_allow and environment is not None:
                result.policy._env_conditions = environment  # pylint: disable=W0212
            return result
        if is_allow:
            logger.error("Stored ALLOW policy '%s' was not loaded: %s", result.policy.name, error)
            # Keep the derived "_negated" DENY: dropping it could open what another ALLOW grants.
            return AdapterResult(
                skipped=True,
                reason=error,
                warnings=result.warnings,
                additional_policies=result.additional_policies,
            )
        logger.error(
            "Stored DENY policy '%s' was loaded without its restriction, so it denies more than written: %s",
            result.policy.name,
            error,
        )
        result.warnings.append(error)
        return result
```
**Why**: the effect is read from the converted policy, so ALLOW/DENY parsing is not duplicated. Also extend the docstring's
`Returns` with the ALLOW and DENY behaviour. `from_policy` is unaffected: it passes no restrictions and a normalised environment.

### `navigator_auth/abac/policies/adapter.py` (MODIFY) — `_adapt_classic`
```python
# occurrences: 1 each (verified: grep -cF '# 5. Conditions (context attributes)' and '# Attach python conditions for later use')
# REPLACE lines 214-227 (from "# 5. Conditions (context attributes)" through the end of the logger.warning call) with:
        # 5. Conditions: none reach the engine; adapt() handles policies that carry them.
        conditions = {}
# DELETE lines 245-247 ("# Attach python conditions for later use" and the if block below it)
```
**Why**: this code also made a DENY with a non-mapping `context` raise and disappear.

### `navigator_auth/abac/policies/adapter.py` (MODIFY) — `adapt_batch`
```python
# occurrences: 1 (verified: grep -cF '            result = PolicyAdapter.adapt(d)' navigator_auth/abac/policies/adapter.py)
# REPLACE the loop body below that line (verified: adapter.py:597)
            if result.skipped:
                all_warnings.append(f"Skipped policy '{d.get('name')}': {result.reason}")
            if result.policy:
                all_policies.append(result.policy)
            # A skipped ALLOW still contributes its derived "_negated" DENY.
            all_policies.extend(result.additional_policies)
            for w in result.warnings:
                all_warnings.append(f"Policy '{d.get('name')}': {w}")
```
**Why**: the old `continue` dropped the derived DENY.

### `tests/test_policy_adapter_storage_restrictions.py` (CREATE)
```python
"""Stored policies fail closed on restrictions the engine cannot enforce (FEAT-121 M1)."""

import asyncio
import copy
import logging
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

import navigator_auth
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.abac.storages.yaml_storage import YAMLStorage

DEFAULT_PACKS = Path(navigator_auth.__file__).parent / "abac" / "default_policies"
TYPES = ["policy", "file", "object", "resource"]
RESTRICTIONS = [
    ("context", {"username": "alice"}),
    ("conditions", {"username": "alice"}),
    ("scopes", ["read"]),
    ("environment", {"weekday": 1}),
]


@pytest.fixture(scope="module", autouse=True)
def _restore_event_loop():
    """pytest-asyncio leaves no current loop; legacy tests call get_event_loop()."""
    yield
    asyncio.set_event_loop(asyncio.new_event_loop())


def _stored(policy_type: str = "policy", effect: str = "ALLOW", **extra) -> dict:
    """Build a stored policy dict that every policy type accepts."""
    return {
        "name": "stored",
        "policy_type": policy_type,
        "effect": effect,
        "resource": ["uri:/admin"],
        "resources": ["uri:/admin"],
        "objects": ["uri:/admin"],
        "actions": ["uri:read"],
        **extra,
    }


@pytest.mark.parametrize("policy_type", TYPES)
@pytest.mark.parametrize("field,value", RESTRICTIONS)
def test_stored_allow_with_restriction_is_skipped(policy_type, field, value):
    stored = _stored(policy_type, **{field: value})
    before = copy.deepcopy(stored)
    result = PolicyAdapter.adapt(stored)
    assert result.skipped and result.policy is None
    assert field in result.reason
    assert stored == before


# FILL IN: test_stored_deny_with_restriction_is_kept — same matrix with effect="DENY": loaded, _env_conditions equals the
#   stored environment (or {}), one warning naming the field. Also {"day_of_week": [1]} on a DENY: it loads with the
#   environment exactly as stored and no warning — bounded by G2
# FILL IN: test_negated_deny_survives_skipped_allow — resource=["uri:/a", "!uri:/b"] with a context; adapt_batch returns
#   exactly ["stored_negated"] — bounded by G2
# FILL IN: test_enforceable_restrictions_still_load — None and empty values for all four fields; environment is_manager=True and
#   is_business_hours=True for every type; conditions={"is_manager": True} for "resource"; ALLOW day_of_week becomes dow —
#   bounded by spec §3 M1 rules 1-2
# FILL IN: test_classic_conditions_is_manager_is_skipped — conditions={"is_manager": True} on "policy", "file", "object" — rule 1
# FILL IN: test_malformed_restrictions_never_raise — context=["x"], environment={1: 2, "z": 1}, environment={"is_manager": "yes"}:
#   ALLOW skipped, DENY kept — rule 4
# FILL IN: test_restriction_errors_are_logged — an ERROR record contains the policy name and the field, for ALLOW and DENY — G3
# FILL IN: test_default_packs_all_load — YAMLStorage._parse_file over DEFAULT_PACKS/*.yaml; assert the glob is not empty and no
#   result is skipped — AC 5
# FILL IN: test_pdp_denies_user_outside_stored_context — async, @pytest.mark.asyncio. Copy _ctx, _stub_audit_log and
#   pdp_with_storage from tests/test_pdp_add_policy.py:30-52, with storage.load_policies returning one ALLOW whose context is
#   {"username": "alice"}. "bob" is denied on /admin after _load_policies(), after reload_policies(), and in the evaluator from
#   _build_tenant_evaluator(5, 7). Add a control ALLOW without restrictions on /open that stays allowed — AC 3
```
**Why this shape**: the matrix proves no type or field was missed, and the PDP test proves the original report is fixed.

### `CHANGELOG.md` (MODIFY)
```markdown
# occurrences: 1 (verified: grep -cF '# Unreleased' CHANGELOG.md)
# AFTER — insert below the "# Unreleased" line and its blank line (verified: CHANGELOG.md:1)
- **Security — stored policies no longer widen when a restriction cannot be
  enforced (FEAT-121).** FILL IN: ALLOW policies from the DB or YAML with `context`, `conditions`, `scopes` or
  unsupported environment keys were loaded without them; they are now skipped with an ERROR log. DENY policies stay
  active without the restriction. **Some users may lose access after upgrading**: see `documentation/pdp.md` for the
  query that lists affected policies. Keep the wrapping of the neighbouring entries.
```
**Why**: losing access on upgrade is intended, so operators must be told before they upgrade.

### FILL IN checklist
- [ ] The eight tests listed in the test block
- [ ] CHANGELOG text

---

## Acceptance Criteria

- [ ] Spec §3 Module 1 rules 1-5 hold, each covered by a test.
- [ ] `bob` is denied on startup load, hot reload and tenant evaluator.
- [ ] No DENY that loaded before is dropped or narrowed.
- [ ] `tests/test_policy_adapter_from_policy.py` passes unchanged.

---

## Validation Commands

- `pytest tests/test_policy_adapter_storage_restrictions.py -q`
- `pytest tests/test_policy_adapter_from_policy.py -q`
- `pytest tests/test_pdp_add_policy.py -q`
- `pytest tests/test_tenant_scoping.py tests/test_unified_evaluation.py -q`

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


- Task: TASK-238
- Feature: fixgroup-a23317ac9485
- Implementation SHA: e1f37bab9df4a67040b71992045b57128fd54a88
- Closed at (UTC): 2026-12-17T00:10:35+00:00
- Fix commits: e1f37bab9df4a67040b71992045b57128fd54a88

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 329.6s · Tokens: n/a |
