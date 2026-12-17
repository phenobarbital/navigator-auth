---
# SDD flow type and base branch (FEAT-145).
type: feature
base_branch: dev
projects: [abac]
tags: [pbac, policy-adapter, policy-storage, fail-closed, ledger-fix]
docs:
  policy: none
  pages: []
  api_modules: [navigator_auth.abac.policies.adapter]
---

# Feature Specification: Stored policies fail closed on restrictions the engine cannot enforce

**Feature ID**: FEAT-121
**Date**: 2026-12-17
**Author**: Jesus Lara (spec scaffolded by Claude Code via /sdd-fix)
**Status**: approved
**Target version**: unreleased
**Parent**: FEAT-109 — PBAC example policy issues (`sdd/specs/policy-issues.spec.md`), completed
**Ledger group**: `fixgroup:a23317ac9485` — `issue:6f0fa4c6b36c` (bug, critical)

---

## 1. Motivation & Business Requirements

### Problem Statement

Policies read from storage (`pgStorage`, `YAMLStorage`) reach the engine through `PolicyAdapter.adapt`.
Restrictions the Rust engine cannot evaluate are discarded there and the policy is loaded anyway, so an
ALLOW grants more than its author wrote. Verified on `dev` @ `b46497d`:

| Stored policy field | Today | Effect on an ALLOW |
|---|---|---|
| `context` (classic) | dropped, WARNING logged | **grant widened** — ALLOW `/admin` with `{"username": "alice"}` allows `bob` |
| `conditions` (classic) | dropped silently | **grant widened** |
| `scopes` (any type) | dropped silently | **grant widened** |
| `context`, `conditions` other than `is_manager` (`resource` type, the YAML default) | never sent to the engine | **grant widened** |
| environment key the engine does not know (including `day_of_week`) | ignored (`rs_pep/src/lib.rs`, `_ => continue`) | **time rule lost** |
| YAML `scopes`, or `conditions` keys other than `context`/`environment` | dropped by `YAMLStorage._parse_file`, before the adapter | **grant widened** |

FEAT-109 and FEAT-111 closed the same hole for programmatic policies (`PolicyAdapter.from_policy`) and left
the storage path out pending its own decision. That decision was taken by the user on 2026-12-17 (§8).

### Goals
- **G1** — A stored ALLOW carrying a restriction the engine cannot enforce is not loaded.
- **G2** — Every DENY enforced today stays enforced at least as broadly, including the `<name>_negated` DENY
  derived from an ALLOW that is now skipped.
- **G3** — Every such policy is named in an ERROR log together with the restriction that cannot be enforced.
- **G4** — Operators can find affected database policies before upgrading, and know how to rewrite them.

### Non-Goals (explicitly out of scope)
- Enforcing `context`, `conditions` or `scopes` in the Rust engine.
- Deferred: an opt-out setting or a report-only mode — rejected by the user (§8); a setting could leave the hole open.
- Deferred: `PolicyLoader.load_from_dict` (`evaluator.py:184`), used to pre-load an evaluator. It builds
  `ResourcePolicy` objects without the adapter and has the same gap; it needs its own ledger issue.
- Deferred: subject fields lost by `YAMLStorage` for classic types (`roles`, `exclude_*`) and by the
  `save_policy` round trip (top-level `groups`). A separate defect about subjects, not restrictions.
- Invalid resource patterns on the storage path — `issue:53754eb27523`, claimed by another session.

---

## Governing Decisions

decision audit not configured in this repository

---

## 2. Architectural Design

### Overview

The check lives in `PolicyAdapter.adapt`, the one function every stored policy goes through, so startup,
hot reload and per-tenant evaluators are all covered without touching `PDP`.

`adapt` first converts the dict exactly as today. It then asks `_stored_restriction_error` whether the dict
carries something the engine will not enforce:

- **No error** — the policy loads. For an ALLOW the normalised environment is stored on the policy, so
  `day_of_week` becomes `dow` and is enforced (a faithful translation, not a rejection).
- **Error on an ALLOW** — the result is `skipped=True` with no policy. Any derived `<name>_negated` DENY is kept
  in `additional_policies`, because dropping it could expose a resource another ALLOW grants.
- **Error on a DENY** — the policy loads exactly as today and the reason is added to `warnings`. Its environment is
  left untouched, aliases included: normalising it could narrow a DENY that applies at all times today.

Both error cases log at ERROR. `adapt_batch` stops discarding the derived policies of a skipped result.

`YAMLStorage._parse_file` hands the adapter the fields it used to drop (M2), so the same rule applies to them.

### Component Diagram
```
pgStorage.load_policies ─┐
                         ├─→ adapt_batch ─→ adapt ─→ _adapt_resource / _adapt_classic / _file / _object
YAMLStorage._parse_file ─┘                    └─→ _stored_restriction_error ─→ _stored_environment   [M1]
        [M2: scopes, extra conditions]                                            └─ _normalize_environment
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `PolicyAdapter.adapt` | modifies | adds the check after conversion |
| `PolicyAdapter.adapt_batch` | modifies | keeps derived DENYs of skipped policies |
| `PolicyAdapter._adapt_classic` | modifies | removes the unread `python_conditions` block and its outdated warning |
| `PolicyAdapter.from_policy` | unchanged | passes empty `context`, no `conditions`/`scopes` and a normalised environment, so the check never triggers |
| `PDP._load_policy_dicts`, `reload_policies`, `_build_tenant_evaluator` | unchanged | already log `adapt_batch` warnings |

### Data Models
None. `AdapterResult` is unchanged.

### New Public Interfaces
None. Two private static helpers on `PolicyAdapter`.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: storage check | R7 | `_normalize_environment` — verified: `adapter.py:384`; `_environment_value_error` — verified: `adapter.py:417`. Nothing covers stored dicts: Does NOT Exist `PolicyAdapter._stored_restriction_error` (query: `git grep -n "_stored_" navigator_auth/abac`, no matches) | G1, G2, G3 | 2 private helpers, edits in `adapt` and `adapt_batch` | ~60 |
| M2: YAML pass-through | R6 | `YAMLStorage._parse_file` — verified: `yaml_storage.py:138` | G1 | 2 edits in one method | ~10 |
| M3: operator docs | R6 | `documentation/pdp.md:66` | G4 | 1 section | 0 |

Totals: 3 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 2 · new 1 · deferred 3 · est. new LOC 70

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | no | rules fixed below | security-critical; test matrix needs judgement |
| M2 | no | rules fixed below | depends on M1 landing first |
| M3 | no | content fixed below | prose |

### Module 1: stored-restriction check
- **Path**: `navigator_auth/abac/policies/adapter.py`, `tests/test_policy_adapter_storage_restrictions.py` (new), `CHANGELOG.md`
- **Depends on**: none
- **Rules**:
  1. `context`, `conditions` and `scopes` are unenforceable when truthy. Exception: for `policy_type == "resource"`,
     a `conditions["is_manager"]` that is a `bool` is enforced and is ignored by the check. For classic types
     `conditions.is_manager` **is** unenforceable, because `_adapt_classic` does not forward it.
  2. Environment: `is_manager` is accepted for every type (the evaluator lifts it, `evaluator.py:323`) and must be a
     `bool`; the remaining keys go through `_normalize_environment`.
  3. All reasons are reported together, not just the first.
  4. The helper never raises. An unexpected error is returned as a reason, so an ALLOW is skipped and a DENY stays.
  5. The stored dict is never mutated.
- **Interface Skeleton**:
  ```python
  # navigator_auth/abac/policies/adapter.py (modifies)
  @staticmethod
  def _stored_environment(environment: Any) -> Tuple[Optional[dict], Optional[str]]:
      """Return (normalized environment, None) or (None, reason); is_manager is kept as is."""
  @staticmethod
  def _stored_restriction_error(policy_dict: dict) -> Tuple[Optional[dict], Optional[str]]:
      """Return (normalized environment, None), or (_, reason) when a restriction is not enforced. Never raises."""
  ```

### Module 2: YAML pass-through
- **Path**: `navigator_auth/abac/storages/yaml_storage.py`, `tests/test_yaml_storage_restrictions.py` (new)
- **Depends on**: Module 1 (its tests assert the adapter's decision)
- **Rules**: both branches of `_parse_file` emit `'scopes': policy_data.get('scopes', [])`. `conditions` keys other than
  `context`/`environment` are merged over the `conditions` value when there are any; with none, the output is the same
  as today. A `context` that is not a mapping must not make the parser drop the policy: wrap it as `{'context': value}`.
- **Interface Skeleton**: no new symbol; edits inside `YAMLStorage._parse_file(path: Path) -> list[dict]` (verified: `yaml_storage.py:105`).

### Module 3: operator documentation
- **Path**: `documentation/pdp.md`
- **Depends on**: none
- **Content**: which fields the engine enforces; what happens to ALLOW and DENY; the ERROR messages; a read-only SQL query
  listing candidate rows of `auth.policies`; how to rewrite them with `groups`/`subject`. State that the query lists
  candidates and the startup ERROR log is authoritative, and that `PolicyLoader` pre-loading does not run this check.

---

## 4. Test Specification

### Unit Tests
| Test | Module | Description |
|---|---|---|
| `test_stored_allow_with_restriction_is_skipped` | M1 | four policy types × `context`/`conditions`/`scopes`/unknown environment key → skipped, no policy, reason names the field |
| `test_stored_deny_with_restriction_is_kept` | M1 | same matrix with DENY → policy loaded, environment unchanged, warning present |
| `test_negated_deny_survives_skipped_allow` | M1 | `adapt_batch` returns only `<name>_negated` |
| `test_enforceable_restrictions_still_load` | M1 | empty/None fields, `is_manager`, `is_business_hours` load; `day_of_week` becomes `dow` for ALLOW |
| `test_malformed_restrictions_never_raise` | M1 | list `context`, mixed-type environment keys: ALLOW skipped, DENY kept |
| `test_restriction_errors_are_logged` | M1 | ERROR record names the policy and the field |
| `test_default_packs_all_load` | M1 | no policy in `navigator_auth/abac/default_policies/` is skipped |
| `test_yaml_scopes_and_extra_conditions_reach_adapter` | M2 | classic and native YAML; ALLOW skipped, DENY kept |
| `test_yaml_output_unchanged_without_extras` | M2 | `conditions` value identical to today |

### Integration Tests
| Test | Description |
|---|---|
| `test_pdp_denies_user_outside_stored_context` | stored ALLOW with `context.username=alice`; `bob` is denied after startup load, hot reload and in a tenant evaluator |

### Validation Contract

tests:
- tests/test_policy_adapter_storage_restrictions.py
- tests/test_yaml_storage_restrictions.py
- tests/test_policy_adapter_from_policy.py
- tests/test_pdp_add_policy.py
- tests/test_policy_server_example.py
- tests/test_yaml_storage_double_load.py
- tests/test_tenant_scoping.py
- tests/test_tenant_sql_filtering.py
- tests/test_unified_evaluation.py
markers: none

### Test Data / Fixtures
Follow `pdp_with_storage` and `_ctx` in `tests/test_pdp_add_policy.py`.

---

## 5. Acceptance Criteria

- [ ] Every row of the §1 table results in a skipped ALLOW (or an enforced `dow` for `day_of_week`).
- [ ] No DENY that loads today is dropped or narrowed, including `<name>_negated`.
- [ ] `bob` is denied by a stored ALLOW restricted to `alice` on all three load paths.
- [ ] Each affected policy produces an ERROR log naming it and the restriction.
- [ ] Every policy in `navigator_auth/abac/default_policies/` still loads.
- [ ] `from_policy` behaviour is unchanged; all Validation Contract tests pass.
- [ ] `documentation/pdp.md` has the upgrade query; `CHANGELOG.md` "Unreleased" states that some users may lose access.
- [ ] No public symbol, file or dependency beyond §3 and §6.

---

## 6. Codebase Contract

### Verified Imports
```python
from navigator_auth.abac.pdp import PDP                                      # tests/test_pdp_add_policy.py:10
from navigator_auth.abac.policies import PolicyEffect                         # policies/__init__.py:6
from navigator_auth.abac.policies.adapter import PolicyAdapter                # tests/test_policy_adapter_from_policy.py:8
from navigator_auth.abac.policies.evaluator import PolicyEvaluator
from navigator_auth.abac.policies.resources import ResourceType               # tests/test_pdp_add_policy.py:12
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
from collections.abc import Mapping                                           # adapter.py:3
```

### Existing Class Signatures
```python
# navigator_auth/abac/policies/adapter.py
logger = logging.getLogger(__name__)                                          # line 12
class AdapterResult: policy, warnings, additional_policies, skipped, reason   # lines 15-31
class PolicyAdapter:
    def adapt(policy_dict: dict) -> AdapterResult: ...                        # line 106
    def _adapt_classic(policy_dict: dict) -> AdapterResult: ...               # python_conditions block: lines 214-227, 245-247
    def _normalize_environment(environment: Any) -> Tuple[Optional[dict], Optional[str]]: ...  # line 384; rejects is_manager
    def _environment_value_error(key: str, value: Any) -> Optional[str]: ...  # line 417; knows is_manager
    def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]: ...   # line 583

# navigator_auth/abac/policies/resource_policy.py
class ResourcePolicy(AbstractPolicy):
    _env_conditions: dict   # line 73; what the evaluator serialises

# navigator_auth/abac/policies/evaluator.py:321-324 — sends only environment and is_manager as conditions
# navigator_auth/abac/storages/yaml_storage.py:105 — _parse_file; native branch 143-155, classic branch 157-170
# navigator_auth/abac/pdp.py:296, 371, 492 — the three adapt_batch call sites
```

### Does NOT Exist (Anti-Hallucination)
- ~~`PolicyAdapter._stored_restriction_error`~~, ~~`PolicyAdapter._stored_environment`~~ — created by M1
- ~~a Python post-filter for `python_conditions`~~ — nothing reads that attribute
- ~~DDL for `auth.policies` in this repository~~ — the Navigator platform provisions the table
- ~~`ResourcePolicy.environment` holding the native environment~~ — use `_env_conditions`

### Edit Sites (Blueprint Anchors)

Verified against: `11df6ea`

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `            policy_type = policy_dict.get("policy_type", "policy")` | `adapter.py:117` | 1 |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `        # 5. Conditions (context attributes)` | `adapter.py:214` | 1 |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `            # Attach python conditions for later use` | `adapter.py:245` | 1 |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `    def _resource_policy_error(policy: ResourcePolicy) -> Optional[str]:` | `adapter.py:460` | 1 |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `            result = PolicyAdapter.adapt(d)` | `adapter.py:597` | 1 |
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `                policies.append(policy_dict)` | `yaml_storage.py:171` | 1 |
| `documentation/pdp.md` | MODIFY | `## Unauthenticated requests and system paths` | `pdp.md:127` | 1 |
| `CHANGELOG.md` | MODIFY | `# Unreleased` | `CHANGELOG.md:1` | 1 |
| `tests/test_policy_adapter_storage_restrictions.py` | CREATE | — | — | — |
| `tests/test_yaml_storage_restrictions.py` | CREATE | — | — | — |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- Mirror the `(value, error)` tuple return of `_normalize_environment`.
- Keep the check in `adapt`, after conversion. `issue:53754eb27523` is likely to edit the resource loop of
  `_adapt_classic`; staying out of that loop avoids a conflict.

### Known Risks / Gotchas
- **Users can lose access on upgrade.** Intended; the changelog and docs must say so.
- A classic `environment.is_manager` is enforced today although `_normalize_environment` rejects it. Split it out
  first, or a working policy would be skipped.
- Environment keys of mixed types make `sorted()` raise inside `_normalize_environment`. Without rule 4 that
  error would reach `adapt`'s outer handler and drop a DENY.
- `YAMLStorage` copies `context` into both `context` and `conditions`, so a reason may name both fields.
- Periodic reload repeats the ERROR on every cycle. Accepted: the policy stays broken until it is rewritten.

### External Dependencies
None.

---

## 8. Open Questions

- [x] What happens to a stored ALLOW with an unenforceable restriction? — *Resolved by the user, 2026-12-17*: skip it right away, with an ERROR log; no opt-out setting and no report-only mode.
- [x] Which stored policies are covered? — *Resolved by the user, 2026-12-17*: all types (classic and native `resource`), checking context, conditions, scopes and unsupported environment keys.
- [x] What happens to a stored DENY with an unenforceable restriction? — *Proposed in the ledger issue the user approved*: keep it active without the restriction.

---

## 9. Design Research Cross-Check

Status: skipped (no accepted exploration document; `reviewer` is `none` in `sdd/config.json`)

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

---

## 10. Documentation

- **Policy**: `none` (no `wiki/` page). Operator documentation is Module 3, in `documentation/pdp.md`.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-17 | Claude Code (/sdd-fix) | Initial version from `issue:6f0fa4c6b36c` |
