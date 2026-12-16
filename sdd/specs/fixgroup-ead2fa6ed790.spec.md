---
type: feature
base_branch: dev
projects: []
tags: [abac, policy-adapter, security, storage]
docs:
  policy: none
---

# Feature Specification: Reject stored ALLOW policies with invalid resource patterns

**Feature ID**: FEAT-120
**Date**: 2026-12-17
**Author**: Jesus Lara
**Status**: approved
**Target version**: 0.29.4

**Discovered-from**: `issue:53754eb27523` (critical bug, ledger group `fixgroup:ead2fa6ed790`, parent FEAT-109 closed)

---

## 1. Motivation & Business Requirements

### Problem Statement

Policies loaded from storage (DB rows and YAML files) go through `PolicyAdapter.adapt` /
`adapt_batch`. `_adapt_classic` drops a resource whose pattern does not compile, records a warning
and still returns the policy with `skipped=False`. The Rust engine treats an empty resource list as
"no resource restriction" (`navigator_auth/rs_pep/src/lib.rs`, `policy_covers_resource`), so:

- ALLOW `["urn:uri:/admin["]` becomes `resources=[]`: an unrestricted allow that grants
  `uri:/unrelated`.
- ALLOW `["urn:uri:/api/.*", "!urn:uri:/api/admin["]` loses its exclusion: no `<name>_negated` DENY
  is created and `/api/admin...` is granted.
- The same happens through `policy_type: file` and `policy_type: object`, which delegate to
  `_adapt_classic`.

The adapter output was reproduced on dev `b46497d`. FEAT-109 closed this for `PDP.add_policy` /
`PDP(policies=)` only (`PolicyAdapter.from_policy` validates first and `add_policy` raises
`ValueError`) and deliberately left the storage dict path unchanged. This spec closes the remaining path.

### Goals

- G1: A stored ALLOW policy with any invalid resource, positive or negated, alone or in a mixed list,
  is rejected as a whole: it never reaches the evaluator index, the Rust JSON or `PDP._policies`.
- G2: The rejection is reported with the policy name and the invalid pattern; other policies of the
  same batch still load.
- G3: The fix never drops a DENY policy that is enforced today: DENY policies keep their behaviour.

### Non-Goals (explicitly out of scope)

- `PDP.add_policy` / `from_policy`: already atomic (FEAT-109), must stay unchanged.
- `policy_type: resource` dicts and `PolicyLoader` YAML. They keep an invalid pattern as is; the
  engine never matches it, so an ALLOW grants nothing.
- Classic `context` restrictions ignored by the storage path: separate ledger issue
  `issue:e66a1bc4e159`.
- Explicitly empty or negated-only resource lists: existing unrestricted semantics are kept.
- Deferred: aborting the whole startup/reload on one invalid policy — would be justified only if
  operators ask for strict loading.
- Rust engine changes: none.

---

## Governing Decisions

decision audit not configured in this repository

---

## 2. Architectural Design

### Overview

`_adapt_classic` already collects one warning per invalid resource. After the resource loop, when the
effect is ALLOW and at least one resource was invalid, return `AdapterResult(skipped=True, reason=...)`
with no policy and no additional policies. `adapt_batch` already drops skipped results and emits
`Skipped policy '<name>': <reason>`, and all three PDP loaders already log those warnings, so no caller
changes.

A DENY policy with an invalid resource keeps today's result (valid patterns retained; if none is
valid, an unrestricted deny) plus its warning. Skipping it would silently remove a working
restriction, i.e. fail open.

### Component Diagram
```
DB / YAML dicts ──→ PolicyAdapter.adapt_batch ──→ adapt ──→ _adapt_classic
                          │                                   └─ ALLOW + invalid resource → skipped
                          └──→ PDP._load_policy_dicts / reload_policies / _build_tenant_evaluator
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `PolicyAdapter._adapt_classic` | modified | one early return |
| `PolicyAdapter.adapt_batch` | unchanged | already handles `skipped` |
| `PDP._load_policy_dicts`, `reload_policies`, `_build_tenant_evaluator` | unchanged | already log the batch warnings |

### Data Models

None.

### New Public Interfaces

None.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: reject invalid ALLOW resources | R6 | `AdapterResult.skipped` — verified: `navigator_auth/abac/policies/adapter.py:30`; `adapt_batch` skip handling — verified: `navigator_auth/abac/policies/adapter.py:598` | G1, G2, G3, AC 1-6 | one early return | ~10 |

Totals: 1 module — reuse 0 · stdlib/platform 0 · dependency 0 · single change 1 · new 0 · deferred 1 · est. new LOC 10

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | yes | early return, reason format and DENY behaviour fixed below | — |

### Module 1: Reject invalid ALLOW resources

- **Path**: `navigator_auth/abac/policies/adapter.py`
- **Responsibility**: never emit an ALLOW policy that lost a resource to validation.
- **Depends on**: none
- **Interface Skeleton**:
  ```python
  # navigator_auth/abac/policies/adapter.py  (modifies adapter.py:160)
  @staticmethod
  def _adapt_classic(policy_dict: dict) -> AdapterResult:
      """Convert classic Policy dict.

      An ALLOW policy with any invalid resource (``!`` ones included) is returned
      skipped, with no policies: dropping the pattern would widen the grant, and an
      empty resource list is unrestricted for the engine. A DENY policy keeps its
      valid resources and carries a warning, so no restriction is lost.
      """
  ```
  Reason format: `invalid resources in ALLOW policy: <warning>; <warning>` where each `<warning>` is the
  string `_validate_resource` returned. `warnings` is also set on the result.

---

## 4. Test Specification

### Unit Tests

| Test | Module | Description |
|---|---|---|
| `test_allow_with_invalid_resource_is_skipped` | M1 | positive, negated and mixed lists, for `policy`, `file` and `object` dicts: skipped, no policies, reason names the pattern |
| `test_deny_with_invalid_resource_keeps_restriction` | M1 | mixed DENY keeps valid patterns; all-invalid DENY still loads; both warn |
| `test_adapt_batch_keeps_valid_policies` | M1 | the invalid ALLOW is absent, the valid one loads, the warning names the skipped policy |

### Integration Tests

| Test | Description |
|---|---|
| `test_startup_load_rejects_invalid_allow` | `PDP._load_policies` with the real Rust engine: `/unrelated` denied, valid policy granted, rejected name absent from index, `_policies` and engine JSON |
| `test_reload_rejects_invalid_allow` | same after `reload_policies`, registered policies kept |
| `test_tenant_evaluator_rejects_invalid_allow` | same for `_build_tenant_evaluator` |

### Validation Contract

tests:
- tests/test_policy_adapter_invalid_resources.py
- tests/test_policy_adapter_from_policy.py
- tests/test_pdp_add_policy.py
- tests/test_yaml_storage_double_load.py
- tests/test_tenant_scoping.py
- tests/test_unified_evaluation.py
markers: none

### Test Data / Fixtures

Local fixtures in the new test file; no `conftest.py` change.

---

## 5. Acceptance Criteria

- [ ] AC1: `adapt()` on an ALLOW dict with any invalid resource (positive, negated or mixed) returns
      `skipped=True`, `policy=None`, `additional_policies=[]` and a reason containing the pattern,
      for `policy_type` `policy`, `file` and `object`.
- [ ] AC2: With the real Rust engine, a stored ALLOW on `urn:uri:/admin[` does not grant
      `uri:/unrelated` after startup load, after `reload_policies()` and in a tenant evaluator.
- [ ] AC3: The rejected policy appears in neither the evaluator index, `_policies_json` nor
      `PDP._policies`; valid policies in the same batch load and are enforced.
- [ ] AC4: `adapt_batch` returns a warning with the rejected policy's name and the invalid pattern.
- [ ] AC5: DENY dicts with invalid resources produce the same policies and warnings as before.
- [ ] AC6: `from_policy` / `add_policy` behaviour and their existing tests are unchanged.
- [ ] AC7: `CHANGELOG.md` "Unreleased" documents the fix and the behaviour change.
- [ ] All Validation Contract tests pass.
- [ ] No public symbol, file or dependency beyond §3 and §6 Edit Sites.

---

## 6. Codebase Contract

### Verified Imports
```python
from navigator_auth.abac.pdp import PDP  # verified: tests/test_pdp_add_policy.py:10
from navigator_auth.abac.policies import Policy, PolicyEffect  # verified: tests/test_pdp_add_policy.py:11
from navigator_auth.abac.policies.adapter import PolicyAdapter  # verified: tests/test_policy_adapter_from_policy.py:8
from navigator_auth.abac.policies.resources import ResourceType  # verified: tests/test_pdp_add_policy.py:12
```

### Existing Class Signatures
```python
# navigator_auth/abac/policies/adapter.py
@dataclass
class AdapterResult:  # line 16
    policy: Optional[ResourcePolicy] = None  # line 27
    warnings: List[str]  # line 28
    additional_policies: List[ResourcePolicy]  # line 29
    skipped: bool = False  # line 30
    reason: str = ""  # line 31

class PolicyAdapter:  # line 34
    @staticmethod
    def _validate_resource(resource: str) -> Optional[str]:  # line 91
    @staticmethod
    def adapt(policy_dict: dict) -> AdapterResult:  # line 106
    @staticmethod
    def _adapt_classic(policy_dict: dict) -> AdapterResult:  # line 160
    @staticmethod
    def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:  # line 583

# navigator_auth/abac/pdp.py
class PDP:
    async def _load_policies(self): ...
    def _load_policy_dicts(self, policies: list, source: str = "storage"): ...
    async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator: ...
    async def reload_policies(self) -> int: ...
```

### Integration Points
| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| early return in `_adapt_classic` | `adapt_batch` | `result.skipped` | `navigator_auth/abac/policies/adapter.py:598` |

### Does NOT Exist (Anti-Hallucination)
- ~~`PolicyAdapter.validate_batch`~~, ~~`AdapterResult.errors`~~ — use `skipped` / `reason` / `warnings`
- ~~a strict-load setting for ABAC storage~~ — not part of this spec
- ~~`PDP(policies=...)` without `storage`~~ — `storage` is a required argument

### Edit Sites (Blueprint Anchors)

Verified against: b46497d

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `        # 3. Actions` | `adapter.py:191` | 1 |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `        """Convert classic Policy dict."""` | `adapter.py:161` | 1 |
| `CHANGELOG.md` | MODIFY | `# Unreleased` | `CHANGELOG.md:1` | 1 |
| `tests/test_policy_adapter_invalid_resources.py` | CREATE | — | — | — |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- Report failure through `AdapterResult`, as `_adapt_resource` does; `adapt` never raises.
- Tests: `AuditLog` must be stubbed (`tests/test_pdp_add_policy.py`, `_stub_audit_log`).

### Known Risks / Gotchas
- **Behaviour change**: deployments with a malformed ALLOW in DB/YAML lose that grant. That is the
  fix; the log line names the policy and the pattern.
- **Exclusions of a rejected ALLOW go with it**: the `<name>_negated` DENY of its valid `!` resources
  is not created either, as for `add_policy`. If another ALLOW covers those paths, they are no longer
  blocked by this policy. Accepted: exclusions qualify the policy that declares them, and the log
  reports the rejection.
- A DENY whose resources are all invalid stays an unrestricted deny (fail closed, as today).

### External Dependencies

None.

---

## Worktree Strategy

- Isolation: one feature worktree.
- Module dependency graph: M1 only, no edges.
- Shared files: none. Exclusive resources: none. Cross-feature dependencies: none.

---

## Consequences

decision audit not configured in this repository

---

## 8. Open Questions

None.

---

## 9. Design Research Cross-Check

Status: skipped (no accepted exploration document; `reviewer` is `none` in `sdd/config.json`)

---

## 10. Documentation

- **Policy**: `none` (bug fix; `CHANGELOG.md` entry only, the repository has no `wiki/` pages)

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-17 | Jesus Lara | Initial draft from `issue:53754eb27523` |
