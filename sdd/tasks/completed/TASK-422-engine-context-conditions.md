# TASK-422: Engine context conditions (rs_pep)

**Feature**: FEAT-150 — Policy adapter fixes 2 — enforce ResourcePolicy conditions in the engine
**Spec**: `sdd/specs/policies-adapter-fixes-2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:3fb8638900a5`

---

## Context

Spec §3 Module 1. The Rust engine reads only `conditions.environment` and `conditions.is_manager`, so a
`ResourcePolicy` registered with `conditions={"mfa": True}` grants a subject without MFA
(`issue:3fb8638900a5`). This task teaches the engine to match **context conditions** against request
attributes and exposes a capability flag so Python can refuse an older build.

---

## Scope

**Ladder**: R7 · reuses `compare_json_nums` (`navigator_auth/rs_pep/src/lib.rs:299`), capability-flag pattern (`lib.rs:750`) · est. 60 LOC

- Add `ConditionSpec.context` and `UserContext.attributes` (both `#[serde(default)] HashMap<String, serde_json::Value>`).
- Parse the optional `attributes` dict in `parse_user_context`.
- Add `matches_context` and call it in `evaluate_resource` after `matches_hierarchy`.
- Expose `CONTEXT_CONDITIONS_V1 = true`.
- Update every existing `UserContext { .. }` literal so the crate compiles; add the two Rust tests.
- Rebuild the extension in the worktree (last step).

**NOT in scope**: any Python file (TASK-423, TASK-424); operators other than equality/membership.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | fields, parsing, predicate, flag, tests |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```rust
use pyo3::prelude::*;                      // verified: navigator_auth/rs_pep/src/lib.rs:7
use pyo3::types::{PyBool, PyDict};         // verified: navigator_auth/rs_pep/src/lib.rs:8
use std::collections::{HashMap, HashSet};  // verified: navigator_auth/rs_pep/src/lib.rs:12
```

### Existing Signatures to Use
```rust
// navigator_auth/rs_pep/src/lib.rs
struct PolicyDef { name, effect: String /* "allow" | "deny" */, ..., conditions: ConditionSpec, ... }   // line 27
struct ConditionSpec { environment: std::collections::HashMap<String, serde_json::Value>, is_manager: bool }  // line 83
struct UserContext { username, groups, roles, authenticated, auth_mechanism, api_key_user_id, api_key_device_id } // line 91
fn compare_json_nums(v1: &serde_json::Value, v2: &serde_json::Value) -> bool   // line 299 (bool never equals a number)
fn matches_hierarchy(policy: &PolicyDef, user: &UserContext, owner_reports_to: Option<&str>) -> bool  // line 355
fn evaluate_resource(policies, resource, action, user, env, regex_cache, owner_reports_to, default_effect, req_org, req_client) -> EvaluationResult  // line 380
fn parse_user_context(user_context: &Bound<'_, PyDict>) -> PyResult<UserContext>   // line 500; builds the struct at line 515
// the effect test used by evaluate_resource: policy.effect.to_lowercase() == "allow"  (line 417)
// UserContext literals to update: lines 515, 879, 930, 1052, 1101 (helper `subject`), 1217, 1228, 1243
//   (1168 and 1175 use `..subject(...)` / `..method_request(...)` and need no change)
// test helpers: wildcard_policy (1082), subject (1100), morning (1112), wire_policy (1159)
```

### Does NOT Exist
- ~~`ConditionSpec.context`~~, ~~`UserContext.attributes`~~, ~~`matches_context`~~, ~~`CONTEXT_CONDITIONS_V1`~~ — this task adds them
- ~~a `pythonize` / `depythonize` dependency~~ — not in `Cargo.toml`; convert the dict by hand
- ~~`maturin develop`~~ — forbidden in this repository (it rewrites the shared environment)

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/rs_pep/src/lib.rs", "action": "MODIFY"}
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Matching table (spec §2 item 4): absent attribute → an **allow** policy does not match, a **deny** policy's
  condition holds; present → must equal `expected`, or be contained in it when `expected` is an array.
  An empty array matches nothing.
- Parse `PyBool` **before** `i64`: a Python `bool` is an `int` and would otherwise arrive as `1`.
- `parse_user_context` never raises for a bad `attributes` value: it leaves it out (fail closed for allow).
- Rebuild command (documented in `pyproject.toml`, group `rs-pep`):
  `uv run --no-sync --with 'setuptools-rust>=1.10.2' python setup.py build_ext --inplace`

---

## Implementation Blueprint

### Steps (in order)
1. Add the two struct fields — *why*: serde defaults keep old policy JSON and old user contexts valid.
2. Add `attributes: HashMap::new()`/parsed map to every full `UserContext` literal listed in the contract — *why*: the crate does not compile otherwise.
3. Parse `attributes` in `parse_user_context` — *why*: both PyO3 entry points build the user through it, so `filter_resources_batch` gets the feature for free.
4. Add `matches_context` and its call — *why*: one predicate, applied where the other conditions are.
5. Add the flag, then the tests; run `cargo test`.
6. Rebuild the extension in the worktree and check `python -c "import navigator_auth.rs_pep as m; print(m.CONTEXT_CONDITIONS_V1)"` prints `True` — *why*: TASK-424's tests need the rebuilt `.so`.

### `navigator_auth/rs_pep/src/lib.rs` (MODIFY) — struct fields
```rust
// occurrences: 1 (verified: grep -c 'struct ConditionSpec {' navigator_auth/rs_pep/src/lib.rs)
// INSIDE `struct ConditionSpec {` (verified: lib.rs:83), after `is_manager: bool,`
    /// Request attributes a policy requires (key -> scalar or array of scalars).
    #[serde(default)]
    context: HashMap<String, serde_json::Value>,

// occurrences: 1 (verified: grep -c '^struct UserContext {' navigator_auth/rs_pep/src/lib.rs)
// INSIDE `struct UserContext {` (verified: lib.rs:91), after `api_key_device_id: Option<String>,` (lib.rs:109)
    /// Scalar request attributes named by context conditions. Absent means none.
    #[serde(default)]
    attributes: HashMap<String, serde_json::Value>,
```
**Why**: field names are the wire contract TASK-424 serializes to; do not rename them.

### `navigator_auth/rs_pep/src/lib.rs` (MODIFY) — predicate and call
```rust
// occurrences: 1 (verified: grep -c '^fn matches_hierarchy' navigator_auth/rs_pep/src/lib.rs)
// AFTER the body of `fn matches_hierarchy(...)` (verified: lib.rs:355)
/// Check context conditions. An absent attribute fails an allow policy and
/// holds for a deny policy; a present one must equal the expected value or
/// be in the expected array.
fn matches_context(policy: &PolicyDef, user: &UserContext) -> bool {
    let is_allow = policy.effect.to_lowercase() == "allow";
    for (key, expected) in &policy.conditions.context {
        // FILL IN: look up user.attributes.get(key) and apply the matching table — bounded by spec §2 item 4;
        //          compare with compare_json_nums; an empty expected array returns false
    }
    true
}

// occurrences: 1 (verified: grep -c 'if !matches_hierarchy(policy, user, owner_reports_to) {' navigator_auth/rs_pep/src/lib.rs)
// AFTER the `if !matches_hierarchy(policy, user, owner_reports_to) { continue; }` block (verified: lib.rs:413)
        if !matches_context(policy, user) {
            continue;
        }
```
**Why**: placing the call with the other condition checks keeps enforcing/priority handling untouched.

### `navigator_auth/rs_pep/src/lib.rs` (MODIFY) — parsing and flag
```rust
// occurrences: 1 (verified: grep -c '^fn parse_user_context' navigator_auth/rs_pep/src/lib.rs)
// INSIDE `fn parse_user_context` (verified: lib.rs:500), before `Ok(UserContext {` (lib.rs:515)
    let mut attributes: HashMap<String, serde_json::Value> = HashMap::new();
    // FILL IN: when user_context.get_item("attributes")? is a PyDict, copy each (String key, value):
    //          PyBool -> Value::Bool; else i64 -> Value::from; else finite f64 -> serde_json::Number::from_f64;
    //          else String -> Value::String; anything else is skipped — bounded by "never raises for attributes"
// and add `attributes,` as the last field of that `Ok(UserContext { .. })`

// occurrences: 1 (verified: grep -c 'm.add("CREDENTIAL_SUBJECTS_V1", true)?;' navigator_auth/rs_pep/src/lib.rs)
// AFTER `m.add("CREDENTIAL_SUBJECTS_V1", true)?;` (verified: lib.rs:750)
    // Lets the Python serializer refuse context conditions on an older build.
    m.add("CONTEXT_CONDITIONS_V1", true)?;
```
**Why**: the flag is the only thing that tells Python the engine will not ignore `conditions.context`.

### FILL IN checklist
- [ ] `matches_context` loop body — the matching table; bounded by spec §2 item 4
- [ ] `parse_user_context` attribute conversion — bool before int, skip unsupported; bounded by spec §3 M1 rule 2
- [ ] Rust test bodies below

---

## Acceptance Criteria

- [ ] `cargo test` for `rs_pep` passes, including `test_context_condition_contract` and `test_context_defaults_are_empty` (spec AC1)
- [ ] The rebuilt extension has `CONTEXT_CONDITIONS_V1 is True` (spec AC2)
- [ ] Existing Python tests of the engine still pass

---

## Validation Commands

- `cargo test --manifest-path navigator_auth/rs_pep/Cargo.toml`
- `pytest tests/test_default_effect_coercion.py -q`
- `pytest tests/test_unified_evaluation.py -q`

---

## Test Specification

```rust
// in the existing `#[cfg(test)] mod tests` of navigator_auth/rs_pep/src/lib.rs
/// Build a policy from the literal wire JSON of its `conditions.context` mapping.
fn context_policy(effect: &str, context: &str) -> PolicyDef {
    serde_json::from_str(&format!(
        r#"{{"name": "p", "effect": "{effect}", "resources": ["uri:*"], "actions": ["uri:read"],
             "subjects": {{"groups": ["*"]}}, "conditions": {{"context": {context}}}}}"#
    ))
    .unwrap()
}

#[test]
fn test_context_condition_contract() {
    // FILL IN: for allow and deny, assert matches_context for: attribute absent, equal, different,
    //          array membership, empty array, true vs 1, 1 vs 1.0 — bounded by spec §2 item 4
}

#[test]
fn test_context_defaults_are_empty() {
    // FILL IN: wire_policy("allow", r#"{"groups": ["*"]}"#) has an empty conditions.context and
    //          matches_context returns true for subject("alice", true)
}
```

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
9. **Close the task** with `parrot sdd task close TASK-422 policies-adapter-fixes-2 verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-422
- Feature: policies-adapter-fixes-2
- Implementation SHA: 611404aaf05876e80ab149579343d7a25e9dbcad
- Closed at (UTC): 2026-12-29T00:14:12+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | AC2 CONTEXT_CONDITIONS_V1 on rebuilt rs_pep :: command=uv run --no-sync --with 'setuptools-rust>=1.10.2' python setup.py build_ext --inplace :: prerequisite=setuptools-rust |
| seat_summary | Seat: gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol · Attempts: 1 · Duration: 272s · Tokens: n/a |
