# TASK-374: Enforce credential constraints in both Rust entry points

**Feature**: FEAT-118 - Credential constraints for ABAC resource policies
**Spec**: `sdd/specs/abac-auth-methods.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

§3 M3. Both PyO3 entry points currently construct UserContext inline. A shared parser prevents differences in evidence handling.

## Scope

**Ladder**: R7 · reuses Does NOT Exist D2, query `rg 'auth_methods|api_keys' navigator_auth/rs_pep/src` · est. 80 LOC

Extend private models, parse once per call, guard the shared predicate, update all literals, export the capability and run native tests.

**NOT in scope**: New crates, signature changes, Python serialization and cache logic.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | Share the verified subject predicate and advertise it |

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0524ef8`. Recheck line numbers after dependencies land.

### Verified Imports

Reuse `pyo3::prelude::*`, `serde::Deserialize` and `std::collections::{HashMap, HashSet}` (lib.rs:7–12). Extend `use pyo3::types::PyDict` with PyBool from the existing pyo3 dependency. `serde_json` is in navigator_auth/rs_pep/Cargo.toml. Tests use `use super::*` at lib.rs:666.

### Existing Signatures to Use

- `navigator_auth/rs_pep/src/lib.rs:54` · `SubjectSpec` — `struct SubjectSpec`
- `navigator_auth/rs_pep/src/lib.rs:76` · `UserContext` — `struct UserContext`
- `navigator_auth/rs_pep/src/lib.rs:195` · `matches_subject` — `fn matches_subject(policy: &PolicyDef, user: &UserContext) -> bool`
- `navigator_auth/rs_pep/src/lib.rs:437` · `filter_resources_batch` — `fn filter_resources_batch( py: Python<'_>, policies_json: &str, resources: Vec<String>, user_context: &Bound<'_, PyDict>, environment: &Bound<'_, PyDict>, default_effect: &str, ) -> PyResult<Py<PyAny>>`
- `navigator_auth/rs_pep/src/lib.rs:559` · `evaluate_single` — `fn evaluate_single( py: Python<'_>, policies_json: &str, resource: &str, action: &str, user_context: &Bound<'_, PyDict>, environment: &Bound<'_, PyDict>, owner_reports_to: Option<String>, default_effect: &str, ) -> PyResult<Py<PyAny>>`
- `navigator_auth/rs_pep/src/lib.rs:658` · `rs_pep` — `fn rs_pep(m: &Bound<'_, PyModule>) -> PyResult<()>`
- `navigator_auth/rs_pep/src/lib.rs:772` · `tests::test_evaluate_resource_basic` — `fn test_evaluate_resource_basic()`
- `navigator_auth/rs_pep/src/lib.rs:821` · `tests::test_evaluate_resource_with_regex` — `fn test_evaluate_resource_with_regex()`
- `navigator_auth/rs_pep/src/lib.rs:921` · `tests::test_evaluate_resource_tenant_isolation` — `fn test_evaluate_resource_tenant_isolation()`
- `navigator_auth/rs_pep/src/lib.rs:1001` · `tests::subject` — `fn subject(username: &str, authenticated: bool) -> UserContext`
- `navigator_auth/rs_pep/src/lib.rs:27` · `PolicyDef` — `struct PolicyDef`
- `navigator_auth/rs_pep/src/lib.rs:983` · `tests::wildcard_policy` — `fn wildcard_policy(name: &str, effect: &str) -> PolicyDef`

### Does NOT Exist

D2. No native credential fields, `parse_user_context`, `ApiKeySpec` or `CREDENTIAL_SUBJECTS_V1` exists. Plain integer extraction accepts a Python boolean.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/rs_pep/src/lib.rs",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/rs_pep/src/lib.rs#SubjectSpec",
    "sym:navigator_auth/rs_pep/src/lib.rs#UserContext",
    "sym:navigator_auth/rs_pep/src/lib.rs#matches_subject",
    "sym:navigator_auth/rs_pep/src/lib.rs#filter_resources_batch",
    "sym:navigator_auth/rs_pep/src/lib.rs#evaluate_single",
    "sym:navigator_auth/rs_pep/src/lib.rs#rs_pep",
    "sym:navigator_auth/rs_pep/src/lib.rs#tests::test_evaluate_resource_basic",
    "sym:navigator_auth/rs_pep/src/lib.rs#tests::test_evaluate_resource_with_regex",
    "sym:navigator_auth/rs_pep/src/lib.rs#tests::test_evaluate_resource_tenant_isolation",
    "sym:navigator_auth/rs_pep/src/lib.rs#tests::subject",
    "sym:navigator_auth/rs_pep/src/lib.rs#PolicyDef",
    "sym:navigator_auth/rs_pep/src/lib.rs#tests::wildcard_policy"
  ]
}
```

## Implementation Notes

Exclusive while rebuilding the shared rs_pep extension and generated native outputs. Rust tests consume literal wire fixtures independent of Python edits.

Use the estimates above for the whole module. Follow §2 for wire values and §7 for compatibility. Keep raw credentials out of examples, logs, errors and cache keys.

## Implementation Blueprint

### Steps (in order)

1. Extend the models and set the three new context fields to None in the literals at lines 789, 837, 956 and 1002 so legacy tests compile. Existing subject literals use Default.
2. Replace the two inline readers at lines 450 and 574. Preserve username, groups, roles and authenticated. Refuse `v.is_instance_of::<PyBool>()` before extracting i64. Clear both components on partial, malformed, non-string, empty or noncanonical device data to prevent owner-only matches with incomplete evidence.
3. Require actual authentication for constrained policies of either effect. After exclusions, require membership for supplied methods and a complete apikey match for supplied keys. Match one entry with the same owner and either absent or equal device. Preserve existing inclusion and legacy fallback behavior.
4. Expose the marker only with both entry points covered. Run `cargo test --manifest-path navigator_auth/rs_pep/Cargo.toml` and rebuild in place with `uv run --no-sync --with 'setuptools-rust>=1.10.2' python setup.py build_ext --inplace` per pyproject.toml:201–212 so Python can verify the new capability.

### `navigator_auth/rs_pep/src/lib.rs` (MODIFY)

```rust
// anchor `struct SubjectSpec {` (verified: navigator_auth/rs_pep/src/lib.rs:54, occurrences: 1 via grep -Fc)
// anchor `struct UserContext {` (verified: navigator_auth/rs_pep/src/lib.rs:76, occurrences: 1 via grep -Fc)
// anchor `fn matches_subject(policy: &PolicyDef, user: &UserContext) -> bool {` (verified: navigator_auth/rs_pep/src/lib.rs:195, occurrences: 1 via grep -Fc)
// anchor `fn filter_resources_batch(` (verified: navigator_auth/rs_pep/src/lib.rs:437, occurrences: 1 via grep -Fc)
// anchor `fn evaluate_single(` (verified: navigator_auth/rs_pep/src/lib.rs:559, occurrences: 1 via grep -Fc)
// anchor `fn rs_pep(m: &Bound<'_, PyModule>) -> PyResult<()> {` (verified: navigator_auth/rs_pep/src/lib.rs:658, occurrences: 1 via grep -Fc)
use pyo3::types::{PyBool, PyDict};

// BEFORE SubjectSpec and its derive
#[derive(Debug, Deserialize, Clone)]
struct ApiKeySpec {
    user_id: i64,
    #[serde(default)]
    device_id: Option<String>,
}
// APPEND to SubjectSpec
#[serde(default)]
auth_methods: Option<HashSet<String>>,
#[serde(default)]
api_keys: Option<Vec<ApiKeySpec>>,
// APPEND to UserContext
#[serde(default)]
auth_mechanism: Option<String>,
#[serde(default)]
api_key_user_id: Option<i64>,
#[serde(default)]
api_key_device_id: Option<String>,

/// Parse authenticated request evidence for either PyO3 entry point.
fn parse_user_context(user_context: &Bound<'_, PyDict>) -> PyResult<UserContext> {
    // FILL IN: AC5 move existing fields here and validate the optional pair as a unit
}
// REPLACE only the inline user literal inside each anchored PyO3 function
let user = parse_user_context(user_context)?;

// INSIDE matches_subject after both exclusions and before inclusions
// FILL IN: AC3–5 check authenticated, method and one entire alternative

// INSIDE rs_pep before Ok(())
m.add("CREDENTIAL_SUBJECTS_V1", true)?;

// INSIDE mod tests
#[test]
fn test_native_credential_contract() {
    // FILL IN: AC3–5 check allow and deny with complete, absent and empty selectors
}
```

**Why** — Option preserves the distinction between absent and empty arrays. Keep the two Python signatures and the existing action, environment and tenant extraction unchanged.

### FILL IN checklist

- [ ] AC5 — one parser and updated test literals, with strict boolean and partial-pair handling.
- [ ] AC3–5 — guard the common matcher before wildcard and prove absent versus empty arrays in native tests.

## Acceptance Criteria

- [ ] AC3–4 — crossed pairs fail, owner-only requires complete verified evidence, wildcard cannot bypass credentials, and legacy deny semantics remain.
- [ ] AC5 — both exports use the parser and the rebuilt module exposes a real True capability. Native tests run without skips.

## Validation Commands

- `cargo test -p rs_pep tests::`

## Test Specification

Deserialize omitted fields, empty arrays, method-only, owner-only and paired policies. Use owners 42/43 and UUIDs A/B with matching and crossed alternatives, anonymous users, wildcard and exclusion vetoes. Confirm all existing Rust fixtures still pass. PyO3 boundary assertions belong to the matrix suite.

## Agent Instructions

1. Use the FEAT-118 feature worktree provisioned by `parrot sdd worktree ensure --slug abac-auth-methods --feature-id FEAT-118`. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-auth-methods.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any shifted locations. Mark TASK-374 in progress with its start time and commit only the index.
3. Complete the blueprint within the declared files. Resolve every FILL IN item and preserve existing behavior outside the scope above.
4. Run the validation commands and check each criterion. Record evidence under `artifacts/logs/`. Stage only the declared changes and commit them.
5. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note, task move and index update. Commit the resulting SDD state.

## Completion Note


- Task: TASK-374
- Feature: abac-auth-methods
- Implementation SHA: f11efc15ddc104f1b22c6d9304cf82073e68fa1b
- Closed at (UTC): 2026-12-27T12:40:12+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | AC5 rebuilt module exposes CREDENTIAL_SUBJECTS_V1 :: command=uv run --no-sync --with 'setuptools-rust>=1.10.2' python setup.py build_ext --inplace :: prerequisite=setuptools-rust |
| recovery | Attempts 1 and 2 were rejected by engine validation faults (issue:d4c3a19cad50, issue:19e0dadbda5c); runner config 12b1da6 and validation command b654e7a approved by the user |
| reuse | R7: extended matches_subject, SubjectSpec and UserContext in place; no existing native credential predicate |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 3 · Duration: 265s · Tokens: n/a |
