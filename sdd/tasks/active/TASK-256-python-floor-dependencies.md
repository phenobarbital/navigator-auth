# TASK-256: Python floor and dependencies

**Feature**: FEAT-125 — Auth Event Bus, Welcome Email and First-Access Invitation
**Spec**: `sdd/specs/auth-event-bus.spec.md`
**Status**: pending
**Priority**: high
**Estimated effort**: S
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Implement module M1 of the approved FEAT-125 spec. Exclusive manifest and uv.lock resolution for navigator-eventbus and aiosmtplib.

## Scope

**Ladder**: R6 · reuses manifest lines — verified: `pyproject.toml:15`, `:32`, `:55` · est. ~3 LOC

`requires-python = ">=3.11"`; drop the 3.10 classifier; declare
  `navigator-eventbus>=0.4.1` (no upper bound, §8 Q3) and `aiosmtplib>=5.0`. Both are already installed in the venv
  (0.4.1 and 5.1.3), the first through `navigator-api[brokers]` and the second through async-notify.

Execute only the declared paths. The other modules own their respective delivery, including recovery compatibility and integration wiring.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `pyproject.toml` | MODIFY | Module deliverable |
| `uv.lock` | MODIFY | Module deliverable |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Existing imports are verified against §6 and the current checkout; new feature imports must be available from the dependency tasks before implementation. Standard-library imports are part of the Python floor.

```python
import tomllib  # Python standard library (3.11)
# Manifest dependency declarations verified in pyproject.toml:55.
```

### Existing Signatures to Use

- Manifest-only task; no existing Python symbol is consumed.

### Does NOT Exist

- No declared navigator-eventbus or aiosmtplib dependency before this change.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "pyproject.toml",
      "action": "MODIFY"
    },
    {
      "path": "uv.lock",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

## Implementation Notes

Follow §7 of the spec, including no secret-bearing logs, the explicit error mapping, and existing async patterns where relevant. Exclusive manifest and uv.lock resolution for navigator-eventbus and aiosmtplib.

## Implementation Blueprint

### Steps (in order)

1. Verify current anchors and prerequisite artifacts — because the spec fixes the interface and shared writers may have shifted line numbers.
2. Implement declared production files in the order shown — because each block describes the local API and its caller wiring.
3. Complete the task tests — because the acceptance criteria must be observable at normal entry points.
4. Run the validation commands and verify the full scope — because downstream tasks consume the resulting contract.

### `pyproject.toml` (MODIFY)
```text
# Anchor `requires-python = ">=3.10.1"` (verified: pyproject.toml:15; occurrences: 1)
# Anchor `    "Programming Language :: Python :: 3.10",` (verified: pyproject.toml:32; occurrences: 1)
# Anchor `    "navigator-api>=0.5.0",` (verified: pyproject.toml:55; occurrences: 1)
# Replace the python floor and delete the Python 3.10 classifier.
requires-python = ">=3.11"
# Add to dependencies after navigator-api:
"navigator-eventbus>=0.4.1",
"aiosmtplib>=5.0",
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `uv.lock` (MODIFY)
```text
# Regenerate with `uv lock` using the amended manifest. Review resolver diff for the minimum Python and both declared dependencies.
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### FILL IN checklist

- [ ] `pyproject.toml` — Complete bounded edits and verify against the module skeleton (AC1).
- [ ] `uv.lock` — Complete bounded edits and verify against the module skeleton (AC1).

## Acceptance Criteria

- [ ] **AC1** — `pyproject.toml` has `requires-python = ">=3.11"`, no 3.10 classifier, and declares `navigator-eventbus>=0.4.1` (no upper bound) and `aiosmtplib>=5.0`; `uv.lock` is refreshed.
- [ ] Task-specific validation commands pass; existing behavior remains supported.

## Validation Commands

- `pytest tests/test_basic_auth.py -q`

## Test Specification

- `tests/test_basic_auth.py` — Existing regression/smoke coverage; preserve all assertions.

## Agent Instructions

1. Work in the feature worktree provisioned by sdd-start. Read the spec completely.
2. Confirm dependencies are done in `sdd/tasks/index/auth-event-bus.json` and re-verify the Codebase Contract and anchor counts.
3. Mark this task in progress through the SDD workflow. Implement the declared files and complete every FILL IN marker.
4. Run the Validation Commands and record test logs under artifacts/logs/. Stage only declared files and commit.
5. Finalize using `parrot sdd task finalize` with actual implementation HEAD and completion evidence.

## Completion Note

*(Agent fills in when done)*
