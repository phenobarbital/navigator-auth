# TASK-302: Guard regression tests and mixin documentation

**Feature**: FEAT-132 — ABAC mixin follow-ups
**Spec**: `sdd/specs/abac-mixin-tech-debt.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-300
**Assigned-to**: unassigned
**Discovered-from**: `issue:7566c684f7c5`
**Discovered-from**: `issue:f578bdb22a1e`

---

## Context

Spec §3 Module 3. `4c1f1c1` made automatic mode deny unmapped verbs and `b78c2d0` hardened the guard, both before
this feature. Part of that behaviour has no test that runs the guard, and the documentation contradicts it.

---

## Scope

**Ladder**: R6 · reuses `_guard` (`navigator_auth/abac/mixin.py:179`) · est. 0 LOC (tests and docs only)

- Extend `TestUnmappedVerbs` and `TestGuardBehavior` with call-time tests.
- Correct the `super()` paragraph of `docs/abac_action_mixin.md` and remove the stray duplicate after "Related".

**NOT in scope**: production code. If a new test fails, the ledger issue is not resolved: stop and report it.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_abac_action_mixin.py` | MODIFY | Call-time guard tests |
| `docs/abac_action_mixin.md` | MODIFY | `super()` semantics, conditions gotcha |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
# all already imported in tests/test_abac_action_mixin.py: AsyncMock, pytest, web, make_mocked_request,
# decorators, ABACMixin, require_action, PolicyEffect, PolicyResponse
```

### Existing Signatures to Use
```python
# tests/test_abac_action_mixin.py
class _PDP:                       # line 28; after TASK-300 it exposes evaluate_resource (AsyncMock)
def _response(effect)             # helper building a PolicyResponse
class TestUnmappedVerbs:          # line 462
class TestGuardBehavior:          # line 498
def _action_for(cls, verb)        # line 561 — calls _method_action directly, so it never runs the guard
# navigator_auth/abac/mixin.py
def _guard(method, explicit=None, verb=None) -> Callable:   # line 179; memoizes (owner, action) on the request
```

### Does NOT Exist
- ~~`_PDP.is_allowed` after TASK-300~~ — assert on `pdp.evaluate_resource.await_args.kwargs["action"]`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_abac_action_mixin.py",
      "action": "MODIFY"
    },
    {
      "path": "docs/abac_action_mixin.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Each test calls the handler; checking `__abac_guarded__` alone is not enough.

---

## Implementation Blueprint

### Steps (in order)
1. Add the tests — *why*: they are the evidence for closing both ledger issues.
2. Correct the page — *why*: it describes the behaviour before `b78c2d0`.

### `tests/test_abac_action_mixin.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^class TestGuardBehavior:' tests/test_abac_action_mixin.py)
# BEFORE — add to TestUnmappedVerbs, above `class TestGuardBehavior:` (verified: tests/test_abac_action_mixin.py:498)
    @pytest.mark.asyncio
    async def test_connect_without_arguments_denied(self) -> None:
        """A zero-argument CONNECT handler is an HTTP handler and is denied."""
        # FILL IN: like test_trace_denied_at_runtime with `async def connect(self)` — bounded by AC6

    @pytest.mark.asyncio
    async def test_mapped_trace_is_evaluated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """An explicit mapping replaces the automatic denial."""
        # FILL IN: abac_actions = {"TRACE": "trace"}, _PDP allowing; the handler runs and the PDP was asked for
        # "item:trace" — bounded by AC6
```
```python
# occurrences: 1 (verified: grep -c '^def _action_for' tests/test_abac_action_mixin.py)
# REPLACE test_wraps_less_decorator_still_guarded with an async test that calls View(request).delete() and asserts
# the PDP was asked once for "item:delete"; then DELETE the unused helper _action_for (line 561).
# FILL IN: test body, patching decorators._abac_eval_context as test_super_call_checked_once does — bounded by AC6
```
**Why**: the current test resolves the verb with `_method_action`, so it passes even if the guard used `__name__`.

### `docs/abac_action_mixin.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -cF 'An override is a new handler and gets its own effective rule.' docs/abac_action_mixin.md; line 116) -->
<!-- REPLACE the paragraph starting at line 116, up to the code block, with: -->
An override is a new handler and gets its own effective rule. A granted check is
remembered for the request, the view class and the action, so when an override
calls `await super().delete()` and both resolve to the same action, the PDP is
asked once. A different action, for example from `@require_action` on the parent
handler, is a separate check. Inline checks are always evaluated:
<!-- DELETE the second sentence of the last paragraph of the file ("A successful decision is memoized ...") -->
<!-- FILL IN: in Gotchas, under "Named restrictions", state that `conditions` such as {"mfa": True} on a native
     ResourcePolicy are evaluated only through abac_policy, against the bearer token's assurance for bearer
     requests; the primary decision does not evaluate them — bounded by: TASK-301's tested behaviour -->
```
**Why**: the page states both behaviours today, and only one is true.

### FILL IN checklist
- [ ] two tests in `TestUnmappedVerbs`; AC6
- [ ] wraps-less test calls the guard; AC6
- [ ] conditions gotcha in the page

---

## Acceptance Criteria

- [ ] Unmapped verbs and the wraps-less handler are tested by calling them (AC6).
- [ ] The page describes `super()` once and correctly (AC7).
- [ ] No production file changes.
- [ ] The Validation Commands pass.

---

## Validation Commands

- `pytest tests/test_abac_action_mixin.py -q`

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug abac-mixin-tech-debt --feature-id FEAT-132`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/abac-mixin-tech-debt.json`
4. **Verify the Codebase Contract** before writing any code; if a line number moved, re-locate the anchor and update the contract first
5. **Update status** in `sdd/tasks/index/abac-mixin-tech-debt.json` → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** from the Implementation Blueprint; complete every `# FILL IN:` marker; never change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-302 abac-mixin-tech-debt verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-302
- Feature: abac-mixin-tech-debt
- Implementation SHA: 14a4b345e9f4b4b6de695ac150faa9b5189fef50
- Closed at (UTC): 2026-12-24T03:51:28+00:00
- Fix commits: 14a4b345e9f4b4b6de695ac150faa9b5189fef50

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 (feedback coder-feedback:662dee4f7f410c3c708dc53b) · Duration: 198.3s · Tokens: n/a |
