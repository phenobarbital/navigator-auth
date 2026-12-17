---
# SDD flow type and base branch (FEAT-145).
type: feature
base_branch: dev
projects: [abac]
tags: [pbac, policy-loader, fail-closed, ledger-fix]
docs:
  policy: none
  pages: []
  api_modules: [navigator_auth.abac.policies.evaluator]
---

# Feature Specification: PolicyLoader fails closed on restrictions the engine cannot enforce

**Feature ID**: FEAT-123
**Date**: 2026-12-17
**Author**: Jesus Lara (spec scaffolded by Claude Code via /sdd-fix)
**Status**: approved
**Target version**: unreleased
**Parent**: FEAT-121 — stored policies fail closed on restrictions the engine cannot enforce (`sdd/specs/fixgroup-a23317ac9485.spec.md`), completed
**Ledger group**: `fixgroup:4e1f3b339a07` — `issue:a275768cdefb` (bug, critical)

---

## 1. Motivation & Business Requirements

### Problem Statement

FEAT-121 made `PolicyAdapter.adapt` skip a stored ALLOW whose restriction the Rust engine cannot evaluate. `PolicyLoader.load_from_dict`
(`navigator_auth/abac/policies/evaluator.py:183`), which backs `PolicyLoader.load_from_file`, `load_from_directory`,
`PolicyEvaluator.load_from_file` and `load_from_directory` (pre-loading an evaluator), builds `ResourcePolicy` objects directly and never
calls the adapter, so the same hole is open there. Reproduced on `dev` @ `85be1a7`: an ALLOW on `uri:/admin` allows user `bob` when it
is restricted by `conditions.context` `username=alice`, by `scopes`, or by `environment.day_of_week=[9]`.

| YAML field | Today in `load_from_dict` | Effect on an ALLOW |
|---|---|---|
| `conditions.context` | passed as `ResourcePolicy.conditions`; the engine reads only `is_manager` from it | **grant widened** |
| `conditions.<other key>` (not `context`/`environment`) | never read | **grant widened** |
| `scopes` | never read | **grant widened** |
| `conditions.environment` key the engine does not know (including `day_of_week`) | ignored by `rs_pep` | **time rule lost** |

### Goals
- **G1** — A pre-loaded ALLOW carrying a restriction the engine cannot enforce is not loaded.
- **G2** — Every DENY that loads today still loads, with the same effect or broader.
- **G3** — Every affected policy is named in an ERROR log together with the restriction that cannot be enforced.
- **G4** — The loader and the storage path (`YAMLStorage` + `PolicyAdapter`) decide the same way for the same file.

### Non-Goals (explicitly out of scope)
- Enforcing `context`, `conditions` or `scopes` in the Rust engine.
- An opt-out setting or a report-only mode (rejected for FEAT-121 by the user; the same decision applies).
- Invalid resource patterns on the loader path.
- `PolicyAdapter.adapt` and `YAMLStorage` — already covered by FEAT-121.

---

## Governing Decisions

decision audit not configured in this repository

---

## 2. Architectural Design

### Overview

`load_from_dict` keeps its per-policy loop and its `try/except`. For each policy it builds the same *stored mapping* the storage path hands the
adapter, asks the existing `PolicyAdapter._stored_restriction_error` (FEAT-121) whether something is unenforceable, and decides by effect:

- **No error** — the policy loads. An ALLOW takes the normalised environment (`day_of_week` becomes `dow`); a DENY keeps its environment
  exactly as written today, because normalising could narrow a DENY.
- **Error on an ALLOW** — the policy is not loaded; ERROR log naming the policy and the reasons.
- **Error on a DENY** — the policy loads as today without the unenforceable restriction; ERROR log.

The stored mapping is: `policy_type` `"resource"`; `context` = `conditions.context` without a boolean `is_manager`; `conditions` = the keys of
`conditions` other than `context`/`environment` (a boolean `is_manager` is exempt per the adapter rule); `scopes` = `scopes`; `environment` =
`conditions.environment`. A boolean `is_manager` found in `conditions.context` or `conditions.is_manager` is enforced by the engine through
`ResourcePolicy.conditions` today (`evaluator.py:323`) and must keep working: it is passed on, never treated as a lost restriction.

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `PolicyLoader.load_from_dict` | modifies | adds the check |
| `PolicyAdapter._stored_restriction_error` | uses | verified: `adapter.py`; staticmethod returning `(environment, reason)`, never raises |
| `PolicyLoader.load_from_file` / `load_from_directory`, `PolicyEvaluator.load_from_file` / `load_from_directory` | unchanged | inherit the behaviour |
| `PolicyAdapter`, `YAMLStorage`, `PDP` | unchanged | |

### Data Models
None.

### New Public Interfaces
None. One private static helper on `PolicyLoader`.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: loader check | R6 | `PolicyAdapter._stored_restriction_error` — verified: `git grep -n "_stored_restriction_error" navigator_auth` | G1–G4 | 1 helper + edits in one method | ~45 |
| M2: operator docs | R6 | `documentation/pdp.md:161` | G3 | one bullet | 0 |

Totals: 2 modules — reuse 1 · stdlib/platform 0 · dependency 0 · single change 1 · new 0 · deferred 0 · est. new LOC 45

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | no | rules fixed below | security-critical; the test matrix needs judgement |
| M2 | no | content fixed below | prose |

### Module 1: loader check
- **Path**: `navigator_auth/abac/policies/evaluator.py`, `tests/test_policy_loader_restrictions.py` (new), `CHANGELOG.md`
- **Depends on**: none
- **Rules**:
  1. The decision and the reasons come from `PolicyAdapter._stored_restriction_error`; the loader never re-implements the rules.
  2. ALLOW with an error → skipped, ERROR log with policy name and reason, not appended to the result.
  3. DENY with an error → loaded as today, `conditions` limited to the enforced `is_manager`, `environment` as written; ERROR log.
  4. No error → ALLOW gets the normalised environment returned by the helper; DENY keeps `conditions.environment` unchanged.
  5. A policy whose `conditions` is not a mapping keeps today's behaviour: the existing `except` logs and drops it. Do not widen or change that path.
  6. The input dict is never mutated.
  7. `PolicyAdapter` is imported where it does not create an import cycle (`adapter.py` imports nothing from `evaluator.py`; if a cycle appears, import inside the helper).
  8. `CHANGELOG.md` "Unreleased" gets an entry saying that a pre-loaded ALLOW with unenforceable restrictions is no longer loaded.
- **Interface Skeleton**:
  ```python
  # navigator_auth/abac/policies/evaluator.py (modifies)
  class PolicyLoader:
      @staticmethod
      def _stored_form(policy_data: dict) -> Tuple[dict, dict]:
          """Return (stored mapping for the adapter check, enforced ResourcePolicy conditions)."""
      @staticmethod
      def load_from_dict(data: dict) -> List[ResourcePolicy]:   # verified: evaluator.py:183
          """Load policies from a parsed YAML dict, skipping an ALLOW whose restrictions are not enforced."""
  ```

### Module 2: operator documentation
- **Path**: `documentation/pdp.md`
- **Depends on**: none
- **Content**: replace the bullet "Policies pre-loaded with `PolicyLoader` do not go through this check." (`pdp.md:161`) with a statement that
  `PolicyLoader` and `PolicyEvaluator.load_from_file`/`load_from_directory` now apply the same rule to YAML files: a pre-loaded ALLOW with
  `conditions.context`, other `conditions` keys, `scopes` or an unsupported environment key is skipped with an ERROR log, a DENY is kept
  without the restriction, and the fix is the same rewrite (`users`/`groups` subjects).

---

## 4. Test Specification

### Unit Tests
| Test | Module | Description |
|---|---|---|
| `test_loader_allow_with_restriction_is_skipped` | M1 | `context`, extra `conditions` key, `scopes`, unknown environment key → no policy returned |
| `test_loader_deny_with_restriction_is_kept` | M1 | same matrix with DENY → policy loaded, environment unchanged |
| `test_loader_enforceable_restrictions_still_load` | M1 | no restriction, `is_manager` (in `context` and in `conditions`), `is_business_hours` load; `day_of_week` becomes `dow` for ALLOW only |
| `test_loader_restriction_errors_are_logged` | M1 | ERROR record names the policy and the field |
| `test_loader_default_packs_all_load` | M1 | every policy in `navigator_auth/abac/default_policies/` loads |
| `test_loader_matches_storage_path` | M1 | same YAML through `PolicyLoader` and `YAMLStorage` + `PolicyAdapter.adapt_batch` yields the same policy names |

### Integration Tests
| Test | Description |
|---|---|
| `test_preloaded_evaluator_denies_user_outside_context` | `PolicyEvaluator.load_from_file` of an ALLOW with `context.username=alice`, `scopes` and `day_of_week=[9]` (one file each) denies `bob` for all three |

### Validation Contract

tests:
- tests/test_policy_loader_restrictions.py
- tests/test_policy_adapter_storage_restrictions.py
- tests/test_yaml_storage_restrictions.py
- tests/test_pdp_add_policy.py
- tests/test_policy_server_example.py
- tests/test_yaml_storage_double_load.py
- tests/test_unified_evaluation.py
markers: none

### Test Data / Fixtures
Follow `tests/test_unified_evaluation.py` for evaluating through `PolicyEvaluator`, and `tests/test_yaml_storage_double_load.py` for the
loader-versus-storage parity fixture (`policy_dir`).

---

## 5. Acceptance Criteria

- [ ] Every row of the §1 table results in a skipped ALLOW (or an enforced `dow` for `day_of_week`).
- [ ] No DENY that loads today is dropped; a DENY's environment is not rewritten.
- [ ] `bob` is denied by a pre-loaded ALLOW restricted to `alice`, by `scopes`, and by `day_of_week=[9]`.
- [ ] Each affected policy produces an ERROR log naming it and the restriction.
- [ ] A boolean `is_manager` in `conditions.context` or `conditions` still works.
- [ ] Every policy in `navigator_auth/abac/default_policies/` still loads, and the loader and storage paths agree on the policy names.
- [ ] All Validation Contract tests pass.
- [ ] `documentation/pdp.md` and `CHANGELOG.md` are updated.
- [ ] No public symbol, file or dependency beyond §3 and §6.

---

## 6. Codebase Contract

### Verified Imports
```python
from navigator_auth.abac.policies.adapter import PolicyAdapter                # tests/test_policy_adapter_from_policy.py:8
from navigator_auth.abac.policies.evaluator import PolicyEvaluator, PolicyLoader   # tests/test_yaml_storage_double_load.py:19
from navigator_auth.abac.policies import PolicyEffect                         # evaluator.py:31
from navigator_auth.abac.policies.resource_policy import ResourcePolicy       # evaluator.py:32
from navigator_auth.abac.storages.yaml_storage import YAMLStorage             # tests/test_yaml_storage_double_load.py
```

### Existing Class Signatures
```python
# navigator_auth/abac/policies/evaluator.py
logger = logging.getLogger(__name__)
class PolicyLoader:                                                            # line 170
    def load_from_file(path: Path) -> List[ResourcePolicy]: ...                # line 176
    def load_from_dict(data: dict) -> List[ResourcePolicy]: ...                # line 183; ResourcePolicy(...) at line 197
    def load_from_directory(directory: Path) -> List[ResourcePolicy]: ...      # line 220
class PolicyEvaluator:
    def load_from_file(self, path: Path) -> None: ...                          # uses PolicyLoader
    def load_from_directory(self, directory: Path) -> None: ...                # uses PolicyLoader
# evaluator.py:323 — serialises is_manager from policy.conditions or policy._env_conditions

# navigator_auth/abac/policies/adapter.py
class PolicyAdapter:
    @staticmethod
    def _stored_restriction_error(policy_dict: dict) -> Tuple[Optional[dict], Optional[str]]: ...   # FEAT-121; never raises
```

### Does NOT Exist (Anti-Hallucination)
- ~~`PolicyLoader._stored_form`~~ — created by M1
- ~~a `scopes` argument on `ResourcePolicy` used by the loader~~ — the loader never reads `scopes`
- ~~`ResourcePolicy.environment` holding the native environment~~ — use `_env_conditions`

### Edit Sites (Blueprint Anchors)

Verified against: `82ce89a`

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `from navigator_auth.abac.policies.resource_policy import ResourcePolicy` | `evaluator.py:32` | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `        default_effect = data.get('defaults', {}).get('effect', 'deny')` | `evaluator.py:186` | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `                policy = ResourcePolicy(` | `evaluator.py:197` | 1 |
| `documentation/pdp.md` | MODIFY | `- Policies pre-loaded with \`PolicyLoader\` do not go through this check.` | `pdp.md:161` | 1 |
| `CHANGELOG.md` | MODIFY | `# Unreleased` | `CHANGELOG.md:1` | 1 |
| `tests/test_policy_loader_restrictions.py` | CREATE | — | — | — |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- Mirror the `(value, error)` tuple of `_stored_restriction_error`; keep the helper `@staticmethod`.
- Keep the check inside the existing `try` so any unexpected error still lands in the existing `except` log.

### Known Risks / Gotchas
- **Users can lose access on upgrade.** Intended; changelog and docs must say so.
- `conditions.context` feeds `ResourcePolicy.conditions`, which the evaluator reads for `is_manager`: a boolean `is_manager` there is enforced
  today and must not be reported as lost (`evaluator.py:323`).
- A DENY's environment must not be normalised: a `day_of_week` ignored today would start to apply and narrow it.
- The PDP skips `_load_policies` when the evaluator was pre-loaded (`pdp.py:258`), so the loader is the only check for those policies.

### External Dependencies
None.

---

## 8. Open Questions

- [x] Rule for an ALLOW / DENY with an unenforceable restriction — *Resolved by the user for FEAT-121 (2026-12-17)* and proposed unchanged for the loader in `issue:a275768cdefb`.

---

## 9. Design Research Cross-Check

Status: skipped (no accepted exploration document; `reviewer` is `none` in `sdd/config.json`)

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

---

## 10. Documentation

- **Policy**: `none` (no `wiki/` page). Operator documentation is Module 2, in `documentation/pdp.md`.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-17 | Claude Code (/sdd-fix) | Initial version from `issue:a275768cdefb` |
