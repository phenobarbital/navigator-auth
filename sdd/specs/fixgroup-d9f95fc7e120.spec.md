---
# SDD flow type and base branch (FEAT-145).
type: feature
base_branch: dev
projects: [abac]
tags: [pbac, policy-storage, yaml-storage, fail-closed, ledger-fix]
docs:
  policy: none
  pages: []
  api_modules: [navigator_auth.abac.storages.yaml_storage]
---

# Feature Specification: YAMLStorage keeps every field that narrows a policy

**Feature ID**: FEAT-124
**Date**: 2026-12-17
**Author**: Jesus Lara (spec scaffolded by Claude Code via /sdd-fix)
**Status**: approved
**Target version**: unreleased
**Parent**: FEAT-121 — stored policies fail closed (`sdd/specs/fixgroup-a23317ac9485.spec.md`), completed and merged (PR #660)
**Ledger group**: `fixgroup:d9f95fc7e120` — `issue:d26745501bcd` (bug, critical)

---

## 1. Motivation & Business Requirements

### Problem Statement

`YAMLStorage._parse_file` rebuilds each YAML entry from a fixed list of keys and drops the rest. Dropping a subject,
resource or tenant field widens an ALLOW: no subjects means everyone, no resources means everything, no tenant means
global. Reproduced on `dev` @ `26f63e3` through `PolicyAdapter.adapt`:

| YAML entry | Today |
|---|---|
| classic ALLOW, `subjects.roles: [boss]` | no subjects — **allows everyone** |
| classic ALLOW, `exclude_users: [bob]` / `exclude_groups` | exclusion lost — **allows bob** |
| native ALLOW, `exclude_users: bob` (a string) | becomes `{'b', 'o'}` — **allows bob** |
| `object` ALLOW with `objects` / `type` | no resources — **allows every resource** |
| any ALLOW with `org_id` / `client_id` | tenant becomes `(1, 1)` — **applies to every tenant** |
| `subjects.user: [bob]` (unknown field) | no subjects — **allows everyone** |
| DENY with `conditions:` or native `groups:` left blank | policy **dropped** |

`save_policy` writes the flat dict it receives (`resource`, `groups`, `subject`, `context`, `environment`), which the parser
does not read. A saved ALLOW on `/admin` for `admins` loads back as an ALLOW on everything for everyone. It also writes values
`safe_load` cannot read (an enum `effect`), leaving a file that is ignored on load.

### Goals
- **G1** — Every subject, resource, object and tenant field of a YAML entry reaches the engine.
- **G2** — A field that cannot be carried makes an ALLOW be skipped and leaves a DENY active (the FEAT-121 rule).
- **G3** — `save_policy` followed by `load_policies` gives the same authorization as adapting the original dict.
- **G4** — Entries using only the documented fields load exactly as today, including every shipped pack.

### Non-Goals (explicitly out of scope)
- `PolicyLoader` — `issue:a275768cdefb`.
- Strict reload and empty or malformed YAML envelopes — FEAT-122 and `issue:42cafebca3e7`.
- Deferred: unknown top-level keys of an entry. Rejecting them needs a full schema, which nothing requires yet.
- Deferred: an `object` policy with both `resources` and `objects`, where the adapter ignores `objects`. Database rows behave the same.
- Deferred: a policy name containing path separators in `save_policy`; the method has no caller in this repository.

---

## Governing Decisions

decision audit not configured in this repository

---

## 2. Architectural Design

### Overview

The parser accepts both shapes an entry can have: the YAML schema (`resources`, `subjects`, `conditions.context`,
`conditions.environment`) and the flat dict `PolicyAdapter` consumes. Reading both fixes files already written by
`save_policy` and needs no conversion on save.

- **Merge, never choose.** `resources` + `resource`, and each subject field + its flat key, are merged. A single string counts
  as one value.
- **Type.** An entry without `policy_type` that uses flat classic keys is classic (`objects` → `object`; `resource`, `groups` or
  `subject` → `policy`). Otherwise the default stays `resource`.
- **What cannot be carried** is added to the entry's `conditions`: an unknown subject field, a blank subject field when
  nobody else is included, or a flat `context`/`environment` that differs from the nested one. FEAT-121's check in `adapt` then
  skips an ALLOW and keeps a DENY, so no second rule is needed.
- **Adapter.** `_adapt_classic` reads the flat `roles`, `exclude_groups` and `exclude_users` the parser now emits.
- **Saving** serialises with `safe_dump` before opening the file, so a value that cannot be read back fails at save time.

A DENY becomes narrower only where its author wrote it: a classic DENY with `exclude_users: [bob]` stops denying bob.

### Component Diagram
```
save_policy ─→ YAML file ─→ _parse_file ─┬─ _infer_type
                                         └─ _union ─→ policy dict ─→ PolicyAdapter.adapt ─→ _adapt_classic (subjects)
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `YAMLStorage._parse_file` | modifies | signature unchanged; FEAT-122 plans to change it |
| `YAMLStorage.save_policy` | modifies | raises `yaml.YAMLError` for a value that cannot be read back |
| `PolicyAdapter._adapt_classic` | modifies | subjects only |
| `PolicyAdapter._stored_restriction_error` | uses | decides on uncarried fields |

### Data Models
None.

### New Public Interfaces
None.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: lossless YAML entries | R7 | `PolicyAdapter._stored_restriction_error` (`adapter.py`); `SubjectSpec.from_dict` — verified: `resources.py:137`. Nothing merges the two shapes: Does NOT Exist `YAMLStorage._union` (query: `git grep -n "_union\|_infer_type" navigator_auth/abac`) | G1-G4 | 2 private helpers, 1 constant, edits in 3 methods | ~75 |
| M2: docs | R6 | `documentation/pdp.md` "Restrictions on stored policies" | G2 | 1 subsection | 0 |

Totals: 2 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 1 · new 1 · deferred 3 · est. new LOC 75

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | no | patch fixed in the task | security-critical; tests need judgement |
| M2 | no | content fixed below | prose |

### Module 1: lossless YAML entries
- **Path**: `navigator_auth/abac/storages/yaml_storage.py`, `navigator_auth/abac/policies/adapter.py`, `tests/test_yaml_storage_lossless.py` (new), `CHANGELOG.md`
- **Depends on**: none
- **Interface Skeleton**:
  ```python
  # navigator_auth/abac/storages/yaml_storage.py (modifies)
  _SUBJECT_KEYS: dict  # SubjectSpec field -> flat key ('users' -> 'subject', the rest keep their name)
  @staticmethod
  def _union(*values) -> list:
      """Merge scalar or collection values into one list, in order, without duplicates."""
  @staticmethod
  def _infer_type(policy_data: dict) -> str:
      """Return the entry's policy type; flat classic keys mean a classic policy."""
  ```

### Module 2: docs
- **Path**: `documentation/pdp.md`
- **Depends on**: none
- **Content**: the subject, object and tenant fields YAML accepts; that an unknown or blank subject field skips an ALLOW; that a
  classic DENY now honours its exclusions.

---

## 4. Test Specification

### Unit Tests
| Test | Module | Description |
|---|---|---|
| `test_yaml_subject_fields_are_enforced` | M1 | classic and native × `roles`, `exclude_groups`, `exclude_users`, string values; decided by `PolicyEvaluator` |
| `test_yaml_object_policy_keeps_objects_and_type` | M1 | resources are `widget:w1` |
| `test_yaml_tenant_is_kept` | M1 | both branches |
| `test_yaml_uncarried_fields_fail_closed` | M1 | unknown subject, blank subject, conflicting environment/context → ALLOW skipped, DENY loaded |
| `test_yaml_blank_conditions_keep_the_deny` | M1 | DENY loads |
| `test_save_policy_round_trip` | M1 | parametrized over every dict shape |
| `test_save_policy_rejects_unreadable_values` | M1 | enum `effect` raises and leaves no file |

### Integration Tests
| Test | Description |
|---|---|
| `test_pdp_denies_excluded_user_from_yaml` | a PDP with a real `YAMLStorage` directory denies the excluded user after startup load and reload |

### Validation Contract

tests:
- tests/test_yaml_storage_lossless.py
- tests/test_yaml_storage_double_load.py
- tests/test_yaml_storage_restrictions.py
- tests/test_policy_adapter_storage_restrictions.py
- tests/test_policy_adapter_from_policy.py
- tests/test_mfa_policy_pack.py
- tests/test_tenant_scoping.py
- tests/test_unified_evaluation.py
- tests/unit/handlers/test_auth_crud_policy_pack.py
- tests/unit/handlers/test_auth_model_policy_pack.py
markers: none

### Test Data / Fixtures
Follow `_parse` in `tests/test_yaml_storage_restrictions.py`.

---

## 5. Acceptance Criteria

- [ ] Every row of the §1 table is fixed: the restriction is enforced, or the ALLOW is skipped; no DENY is dropped.
- [ ] The save/load round trip gives the same effect, resources, actions, subjects, environment and tenant.
- [ ] Every shipped pack adapts to the same policies as before.
- [ ] No ALLOW that is skipped or dropped today starts to apply to everyone.
- [ ] All Validation Contract tests pass.
- [ ] No public symbol, file or dependency beyond §3 and §6.

---

## 6. Codebase Contract

### Verified Imports
```python
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.evaluator import PolicyEvaluator
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
from navigator_auth.abac.pdp import PDP
```

### Existing Class Signatures
```python
# navigator_auth/abac/storages/yaml_storage.py
async def save_policy(self, policy: dict) -> None            # line 68
def _parse_file(path: Path) -> list[dict]                     # line 105, staticmethod
# navigator_auth/abac/policies/adapter.py
def _adapt_classic(policy_dict: dict) -> AdapterResult        # "# 4. Subjects" block
# navigator_auth/abac/policies/resources.py:128
class SubjectSpec: groups, users, roles, exclude_groups, exclude_users   # from_dict: line 137
```

### Does NOT Exist (Anti-Hallucination)
- ~~`YAMLStorage._union`~~, ~~`YAMLStorage._infer_type`~~ — created by M1
- ~~`roles` / `exclude_*` columns in `pgStorage`~~ — only YAML carries them
- ~~a caller of `save_policy` in this repository~~

### Edit Sites (Blueprint Anchors)

Verified against: `bc11a07`

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `    def _parse_file(path: Path) -> list[dict]:` | `yaml_storage.py:105` | 1 |
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `            yaml.dump(data, f, default_flow_style=False, sort_keys=False)` | `yaml_storage.py:87` | 1 |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `        subjects = SubjectSpec.from_dict(subjects_data)` | `adapter.py:257` | 1 |
| `documentation/pdp.md` | MODIFY | `### Before upgrading` | `pdp.md` | 1 |
| `CHANGELOG.md` | MODIFY | `# Unreleased` | `CHANGELOG.md:1` | 1 |
| `tests/test_yaml_storage_lossless.py` | CREATE | — | — | — |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- Never raise inside `_parse_file` for an odd field: the entry would be dropped, and dropping a DENY opens access.

### Known Risks / Gotchas
- **FEAT-122** plans to change `_parse_file` and `reload`. Whichever merges second rebases.
- `tests/test_policy_adapter_invalid_resources.py::test_adapt_batch_keeps_valid_policies` already fails on `dev` (FEAT-120 and
  FEAT-121 both report the same warning). It is not caused by this feature and is left out of the contract.
- Users relying on an ALLOW with an unknown subject field lose access. That access was never intended.

### External Dependencies
None.

---

## 8. Open Questions

- [x] What happens to fields that cannot be carried? — *Follows the user's FEAT-121 decision, 2026-12-17*: skip the ALLOW, keep the DENY.

---

## 9. Design Research Cross-Check

Status: skipped (no accepted exploration document; `reviewer` is `none` in `sdd/config.json`)

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

---

## 10. Documentation

- **Policy**: `none` (no `wiki/` page). Module 2 updates `documentation/pdp.md`.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-17 | Claude Code (/sdd-fix) | Initial version from `issue:d26745501bcd` |
