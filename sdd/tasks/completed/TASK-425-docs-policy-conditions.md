# TASK-425: Documentation — wiki/abac/policy-conditions.md

**Feature**: FEAT-150 — Policy adapter fixes 2 — enforce ResourcePolicy conditions in the engine
**Spec**: `sdd/specs/policies-adapter-fixes-2.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-424
**Assigned-to**: unassigned
**Discovered-from**: `issue:3fb8638900a5`

---

## Context

Spec §10. The feature changes how conditions of a `ResourcePolicy` are enforced; the wiki has no page for them.

---

## Scope

**Ladder**: R7 (part of M3) · reuses `sdd/templates/techwiki-page.md` · est. 0 LOC (documentation only)

- Create `wiki/abac/policy-conditions.md` from `sdd/templates/techwiki-page.md`.

**NOT in scope**: any source or test file; other wiki pages.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/abac/policy-conditions.md` | CREATE | context conditions of a ResourcePolicy |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth.abac.policies.resource_policy import ResourcePolicy  # verified: tests/test_policy_adapter_from_policy.py:9
from navigator_auth.abac.policies import PolicyEffect                    # verified: tests/test_policy_adapter_from_policy.py:7
```

### Existing Signatures to Use
```python
# navigator_auth/abac/policies/resource_policy.py:27
ResourcePolicy(name, effect=PolicyEffect.ALLOW, description=None, resources=None, actions=None, subjects=None,
               conditions: dict = None, environment: dict = None, priority=0, enforcing=False, org_id=1, client_id=1)
# navigator_auth/abac/pdp.py:171
PDP.add_policy(policy) -> list[ResourcePolicy]     # raises ValueError when the adapter rejects the policy
# navigator_auth/abac/policies/resource_policy.py:137  — named path (abac_policy = "<name>")
ResourcePolicy.evaluate_conditions(ctx, environ) -> bool   # skips an attribute absent from the context (lines 161-162)
# navigator_auth/abac/context.py:341-345 — EvalContext sets "auth_method" and "mfa" from userinfo
# existing pages for style: wiki/abac/credential-subjects.md, wiki/abac/audit-log-otel.md
```

### Does NOT Exist
- ~~conditions on stored (DB/YAML) ALLOW policies~~ — still not loaded; say so on the page
- ~~range / regex / negation operators for conditions~~ — only equality and list membership
- ~~a public `conditions` API on `PDP`~~ — conditions are a `ResourcePolicy` constructor argument only

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "wiki/abac/policy-conditions.md", "action": "CREATE"}
  ],
  "contract_symbols": []
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Read the final code of TASK-422/423/424 in the worktree — *why*: the page documents what was built, not the plan.
2. Write the page from the template — *why*: `parrot sdd techwiki check` validates its shape.

### `wiki/abac/policy-conditions.md` (CREATE)
```markdown
---
title: Policy conditions
summary: How conditions of a ResourcePolicy are matched against request attributes
---

# Policy conditions

## Purpose
FILL IN: what a context condition is; that both the primary decision (Rust engine) and the named path enforce it.

## Public API
- [`ResourcePolicy`](ref:navigator_auth.abac.policies.resource_policy) — `conditions=` argument
- [`PolicyAdapter`](ref:navigator_auth.abac.policies.adapter) — rejects unsupported condition values

## Configuration & Parameters
FILL IN: supported values (bool, int, finite float, str, or a non-empty list of those); `is_manager`;
the matching table of spec §2 item 4 (absent / equal / different × ALLOW / DENY); strict types (`True` is not `1`).

## Usage Examples
FILL IN: `pdp.add_policy(ResourcePolicy(name="needs_mfa", resources=["uri:/secure**"], actions=["item:read"],
subjects={"groups": ["members"]}, conditions={"mfa": True}))`

## Gotchas
FILL IN: the named path skips an absent attribute while the engine does not; stored policies do not support
conditions; the native extension must be rebuilt (`CONTEXT_CONDITIONS_V1`); attributes are read from the
evaluation context by name.

## Related
- [Credential subjects](credential-subjects.md) — the other per-request restriction of a policy
```
**Why this shape**: the section list is the template's; keep every heading.

### FILL IN checklist
- [ ] every section body, from the merged code

---

## Acceptance Criteria

- [ ] `wiki/abac/policy-conditions.md` exists and `parrot sdd techwiki check --spec sdd/specs/policies-adapter-fixes-2.spec.md --root .` passes
- [ ] The matching table on the page equals the engine's behaviour (TASK-422 tests)

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/policies-adapter-fixes-2.spec.md --root .`

---

## Test Specification

Documentation only; no new tests.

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
9. **Close the task** with `parrot sdd task close TASK-425 policies-adapter-fixes-2 verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-425
- Feature: policies-adapter-fixes-2
- Implementation SHA: 7df6902c3865feb04f54b55918cc1537740b46c6
- Closed at (UTC): 2026-12-29T00:48:46+00:00
- Fix commits: 7df6902c3865feb04f54b55918cc1537740b46c6

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| feedback | coder-feedback:82fa594b648b08ccc31e23eb |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: n/a · Tokens: n/a |
