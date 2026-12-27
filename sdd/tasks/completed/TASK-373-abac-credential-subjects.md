# TASK-373: Validate and match credential selectors in Python

**Feature**: FEAT-118 - Credential constraints for ABAC resource policies
**Spec**: `sdd/specs/abac-auth-methods.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

§2 and §3 M2. Each rule narrows the existing subject test. Multiple owner/device entries are alternatives, with the owner and device taken from one entry.

## Scope

**Ladder**: R7 · reuses Does NOT Exist D1, query `rg 'auth_methods|api_keys' navigator_auth/abac` · est. 105 LOC

Define the sanitized error and optional selectors, cover dict and direct construction, then forward strictly checked context attributes. Add `test_credential_selectors`.

**NOT in scope**: Wire serialization, YAML projection, precedence changes and native parity tests.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/policies/resources.py` | MODIFY | Own schema, normalization and predicate |
| `navigator_auth/abac/policies/resource_policy.py` | MODIFY | Forward verified values to the subject predicate |
| `tests/test_scope_abac.py` | MODIFY | Exercise direct and parsed selectors |

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0524ef8`. Recheck line numbers after dependencies land.

### Verified Imports

`from typing import Optional, Set` and `from dataclasses import dataclass, field` (resources.py:6–11), `from uuid import UUID` (stdlib). Reuse `from navigator_auth.abac.context import EvalContext, subject_is_authenticated` and `from navigator_auth.abac.policies.abstract import PolicyEffect` (resource_policy.py:2–3). Tests use `import pytest` (pyproject.toml:108) and `from navigator_auth.abac.policies.resources import SubjectSpec, CredentialSubjectError` (existing class plus M2 addition).

### Existing Signatures to Use

- `navigator_auth/abac/policies/resources.py:128` · `SubjectSpec` — `class SubjectSpec:`
- `navigator_auth/abac/policies/resources.py:137` · `SubjectSpec.from_dict` — `def from_dict(cls, data: dict) -> 'SubjectSpec':`
- `navigator_auth/abac/policies/resources.py:147` · `SubjectSpec.matches_user` — `def matches_user( self, username: str, user_groups: Set[str], user_roles: Set[str] = None, authenticated: bool = True, ) -> bool:`
- `navigator_auth/abac/policies/resource_policy.py:27` · `ResourcePolicy.__init__` — `def __init__( self, name: str, effect: PolicyEffect = PolicyEffect.ALLOW, description: str = None, resources: List[str] = None, actions: List[str] = None, subjects: Union[dict, SubjectSpec] = None, conditions: dict = None, environment: dict = None, priority: int = 0, enforcing: bool = False, org_id: int = 1, client_id: int = 1, **kwargs ):`
- `navigator_auth/abac/policies/resource_policy.py:109` · `ResourcePolicy.matches_subject` — `def matches_subject(self, ctx: EvalContext) -> bool:`
- `navigator_auth/abac/context.py:185` · `subject_is_authenticated` — `def subject_is_authenticated(ctx: Any) -> bool:`
- `navigator_auth/abac/context.py:334` · `EvalContext.__getattr__` — `def __getattr__(self, key):`
- `tests/test_scope_abac.py:239` · `TestCacheKeyRegression` — `class TestCacheKeyRegression:`

### Does NOT Exist

D1/D3. Python ABAC has neither selector nor CredentialSubjectError. The dict inherited by EvalContext does not read `store` via `get`.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/policies/resources.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/policies/resource_policy.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_scope_abac.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/policies/resources.py#SubjectSpec",
    "sym:navigator_auth/abac/policies/resources.py#SubjectSpec.from_dict",
    "sym:navigator_auth/abac/policies/resources.py#SubjectSpec.matches_user",
    "sym:navigator_auth/abac/policies/resource_policy.py#ResourcePolicy.__init__",
    "sym:navigator_auth/abac/policies/resource_policy.py#ResourcePolicy.matches_subject",
    "sym:navigator_auth/abac/context.py#subject_is_authenticated",
    "sym:navigator_auth/abac/context.py#EvalContext.__getattr__",
    "sym:tests/test_scope_abac.py#TestCacheKeyRegression"
  ]
}
```

## Implementation Notes

SubjectSpec and ResourcePolicy accept optional evidence supplied by attribute. Synthetic contexts exercise this without a request producer. First writer of tests/test_scope_abac.py.

Use the estimates above for the whole module. Follow §2 for wire values and §7 for compatibility. Keep raw credentials out of examples, logs, errors and cache keys.

## Implementation Blueprint

### Steps (in order)

1. Check for key presence before truth tests so explicit null and empty lists fail. Accept exact strings from the six-method vocabulary. Require nonempty lists of objects with only `user_id` and optional `device_id` for key selectors.
2. Require non-bool signed i64 owners and hyphenated UUID strings equal to their canonical form ignoring case only. Reject explicit null devices. Store lowercase values, deduplicate and use None only for omitted devices internally. Report constant sanitized errors without chaining value-bearing exceptions.
3. Validate direct sets and tuple entries too. Reject method lists excluding apikey when keys are supplied. Require authenticated evidence, all present constraints and any existing inclusion after exclusions. If constrained with no inclusion, succeed only after credential checks. Preserve the legacy empty-subject result.
4. Use attribute reads and type guards because inherited dict lookups and mocks cannot establish evidence. Test both constructors to prevent bypass.

### `navigator_auth/abac/policies/resources.py` (MODIFY)

```python
# anchor `class SubjectSpec:` (verified: navigator_auth/abac/policies/resources.py:128, occurrences: 1 via grep -Fc)
# anchor `    def matches_user(` (verified: navigator_auth/abac/policies/resources.py:147, occurrences: 1 via grep -Fc)
from uuid import UUID

# BEFORE the SubjectSpec dataclass decorator
class CredentialSubjectError(ValueError):
    """Report invalid credential policy configuration without echoing input."""

# APPEND fields inside SubjectSpec
auth_methods: Optional[Set[str]] = None
api_keys: Optional[Set[tuple[int, Optional[str]]]] = None

def __post_init__(self) -> None:
    """Validate direct inputs and normalize owner and device alternatives."""
    # FILL IN: AC2 strict nonempty sets, entries, methods and compatibility

@classmethod
def from_dict(cls, data: dict) -> 'SubjectSpec':
    """Parse present selectors before converting them to normalized sets."""
    # FILL IN: AC2 validate lists before conversion and retain all five existing fields

def matches_user(
    self, username: str, user_groups: Set[str], user_roles: Set[str] = None,
    authenticated: bool = True, *, auth_mechanism: Optional[str] = None,
    api_key_identity: Optional[tuple[int, str]] = None,
) -> bool:
    """Match exclusions, every credential constraint and the inclusion predicate."""
    # FILL IN: AC3–4 after exclusion vetoes, before any inclusion shortcut
```

**Why** — A missing selector differs from an empty one. Keep positional callers working and match entire entries to avoid combining different owners and devices.

### `navigator_auth/abac/policies/resource_policy.py` (MODIFY)

```python
# anchor `    def matches_subject(self, ctx: EvalContext) -> bool:` (verified: navigator_auth/abac/policies/resource_policy.py:109, occurrences: 1 via grep -Fc)
def matches_subject(self, ctx: EvalContext) -> bool:
    """Match the current subject with normalized request evidence."""
    info = getattr(ctx, "userinfo", None) or {}
    username = info.get("username", getattr(getattr(ctx, "user", None), "username", ""))
    groups = set(info.get("groups") or ())
    roles = set(info.get("roles") or ())
    verified = subject_is_authenticated(ctx)
    mech = getattr(ctx, "auth_mechanism", None)
    pair = getattr(ctx, "api_key_identity", None)
    # FILL IN: AC1/5 discard unverified or malformed attributes before the deny wildcard
    return self._subjects.matches_user(
        username, groups, roles, authenticated=self.effect == PolicyEffect.DENY or verified,
        auth_mechanism=mech, api_key_identity=pair,
    )
```

**Why** — Retain the surrounding fail-closed exception handling. A blanket deny covers anonymous users, but that wildcard convention cannot supply authenticated evidence. Align the username fallback with the evaluator for constrained subjects.

### `tests/test_scope_abac.py` (MODIFY)

```python
# anchor `class TestCacheKeyRegression:` (verified: tests/test_scope_abac.py:239, occurrences: 1 via grep -Fc)
# INSERT at module level BEFORE the regression class
import pytest
from navigator_auth.abac.policies.resources import CredentialSubjectError, SubjectSpec

@pytest.mark.parametrize("method", ["apikey", "bearer", "cookie", "django", "partner", "token"])
def test_credential_selectors(method: str) -> None:
    """Check normalized selectors, invalid inputs and safe diagnostics."""
    # FILL IN: AC2–4 valid and invalid construction matrix in Test Specification
```

**Why** — Keep these checks independent of extension version and preserve the existing cache regression class.

### FILL IN checklist

- [ ] AC2 — normalize both construction paths without silently treating falsey input as absent.
- [ ] AC3–5 — verify complete incoming pairs even for owner-only rules, reject malformed or non-apikey evidence and preserve existing wildcard semantics.
- [ ] AC2 — complete the parameterized input and sanitization assertions.

## Acceptance Criteria

- [ ] AC2 — omission uses None. Duplicates collapse and invalid inputs raise CredentialSubjectError without input text.
- [ ] AC3–4 — crossed pairs fail, owner-only alternatives cover all devices of one owner, exclusions win and role/user/group restrictions still apply.
- [ ] AC1/5 — absent attributes and mock values fail safely and nullable collections work.

## Validation Commands

- `pytest tests/test_scope_abac.py::test_credential_selectors -q`

## Test Specification

Exercise both i64 endpoints and overflow, bool, strings, empty lists/sets, nulls, unknown keys, wildcards, noncanonical UUIDs, surrounding whitespace, duplicates, device without owner and mixed methods. Include a sentinel invalid value and assert its absence from errors. Check direct matcher calls with unauthenticated subjects.

## Agent Instructions

1. Use the FEAT-118 feature worktree provisioned by `parrot sdd worktree ensure --slug abac-auth-methods --feature-id FEAT-118`. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-auth-methods.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any shifted locations. Mark TASK-373 in progress with its start time and commit only the index.
3. Complete the blueprint within the declared files. Resolve every FILL IN item and preserve existing behavior outside the scope above.
4. Run the validation commands and check each criterion. Record evidence under `artifacts/logs/`. Stage only the declared changes and commit them.
5. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note, task move and index update. Commit the resulting SDD state.

## Completion Note


- Task: TASK-373
- Feature: abac-auth-methods
- Implementation SHA: ec8cfacab34b06a2501be1f1894a2a980b1407aa
- Closed at (UTC): 2026-12-27T12:51:10+00:00
- Fix commits: 244747439b445e1d84bea05c835d44b91fb76986

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| review_feedback | coder-feedback:a83a636d5e14e0d38c5c99d1 - non-dict userinfo stopped matching deny rules; fixed in 2447474 with a regression test |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 494s · Tokens: n/a |
