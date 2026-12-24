---
type: feature
base_branch: dev
projects: [abac]
tags: [authorization, abac, tech-debt, testing]
docs:
  policy: none
---

# Feature Specification: ABAC mixin follow-ups (shared PDP decision, assurance and guard tests)

**Feature ID**: FEAT-132
**Date**: 2026-12-24
**Author**: Jesus Lara
**Status**: approved
**Target version**: next minor release

---

## 1. Motivation & Business Requirements

### Problem Statement

Four ledger issues discovered from FEAT-119 touch `navigator_auth/abac/mixin.py`:

| Issue | Severity | State on `eb9540c` |
|---|---|---|
| `issue:7566c684f7c5` unmapped verbs unguarded in automatic mode | major | Code fixed by `4c1f1c1` (deny sentinel). TRACE is tested; a zero-argument `connect` handler and the mapped override are not. |
| `issue:588cbbfab8ad` SQL-filtered branch duplicates `PDP.is_allowed` | minor | Open. `_evaluate` calls `_get_tenant_evaluator`, `_evaluator`, `_debug_authorization` of the PDP. |
| `issue:6de6ce1d9060` no real-policy mfa mismatch test | minor | Open. `test_bearer_context` uses a PDP double. |
| `issue:f578bdb22a1e` guard: `super()` double check, re-guard, verb from `__name__` | low | Code fixed by `b78c2d0`. The wraps-less test resolves the verb itself and never runs the guard, and `docs/abac_action_mixin.md` still says `super()` is a second check. |

### Goals

1. One decision path in `PDP` serves `is_allowed` and the mixin, in both tenant modes, without the mixin reading private PDP members.
2. A test with a real PDP and a real policy requiring `mfa` shows denial under a mismatching bearer token.
3. Regression tests run the guard for unmapped verbs and wraps-less handlers, and the documentation matches the code.

### Non-Goals (explicitly out of scope)

- Changing any authorization result of `PDP.is_allowed`, `PDP.authorize` or `ABACMixin`.
- Deferred: moving `PDP.authorize` onto the shared method — it raises and logs differently; revisit if a third copy of the decision appears.
- Making `conditions` enforceable in the primary PDP decision. `PDP.add_policy` accepts a native `ResourcePolicy(conditions={"mfa": True})` whose condition the Rust engine ignores; that is a separate defect, not covered here.

## Governing Decisions

Decision audit is not configured in this repository.

## 2. Architectural Design

### Overview

Extract the tail of `PDP.is_allowed` (evaluator selection, `check_access`, `PolicyResponse`, debug line, audit)
into a public `PDP.evaluate_resource`. It returns the response **and** the evaluator that decided, because the
mixin's `abac_policy` restriction must use the same evaluator as the primary decision (FEAT-119 §7, gotcha 1).

The mixin needs a stricter tenant rule than `is_allowed`: when the tenant lookup of a non-global tenant falls back
to the shared evaluator, it must deny. That rule becomes the `require_tenant_evaluator` flag, off by default, so
`is_allowed` keeps its current fallback.

### Component Diagram

```text
PDP.is_allowed(...)  ──┐
                       ├─→ PDP.evaluate_resource(...) ─→ PolicyEvaluator.check_access
ABACMixin._evaluate ───┘        └─→ (PolicyResponse, PolicyEvaluator)
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `PDP.is_allowed` | delegates | Keeps context building and resource parsing. |
| `navigator_auth.abac.mixin._evaluate` | calls | One call replaces both branches. |

### New Public Interfaces

`PDP.evaluate_resource`, see Module 1.

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1 | R7 | `PDP.is_allowed` verified: `navigator_auth/abac/pdp.py:807`, `PDP._get_tenant_evaluator` verified: `navigator_auth/abac/pdp.py:345`. Does NOT Exist `PDP.evaluate_resource`, query: `grep -rn "evaluate_resource" navigator_auth tests` | G1, AC1–AC4 | One method, extracted from existing code | ~40 |
| M2 | R7 | `PDP.add_policy` verified: `navigator_auth/abac/pdp.py:166`, `bearer_context_from_claims` verified: `navigator_auth/abac/context.py:86`. Does NOT Exist `tests/test_abac_mixin_bearer_mfa.py`, query: `ls tests` | G2, AC5 | Tests only | ~0 |
| M3 | R6 | `_guard` verified: `navigator_auth/abac/mixin.py:179` | G3, AC6–AC7 | Tests and one documentation paragraph | ~0 |

Totals: 3 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 1 · new 2 · deferred 1 · est. new LOC 40

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | no | Signature and tenant rule fixed below | Security-sensitive; test doubles change with it. |
| M2 | no | Policy shape and expected results fixed below | Test bodies need judgement. |
| M3 | no | Cases fixed below | Test bodies need judgement. |

### Module 1: Shared PDP decision

- **Path**: `navigator_auth/abac/pdp.py`, `navigator_auth/abac/mixin.py`, `tests/test_pdp_evaluate_resource.py`
- **Responsibility**: Own evaluator selection, decision, debug line and audit for one explicit resource and action.
- **Depends on**: none
- **Interface Skeleton**:

```python
# navigator_auth/abac/pdp.py  (modifies PDP, verified: navigator_auth/abac/pdp.py:91)
async def evaluate_resource(
    self,
    request: web.Request,
    ctx: EvalContext,
    resource_type: Union[ResourceType, str],
    resource_name: str,
    action: str,
    *,
    user: Any = None,
    owner_reports_to: Optional[str] = None,
    require_tenant_evaluator: bool = False,
) -> Tuple[PolicyResponse, PolicyEvaluator]:
    """Return the decision and the evaluator that took it; audit the decision.

    Raises web.HTTPForbidden (built by AccessDenied) when require_tenant_evaluator is set
    and a non-global tenant fell back to the shared evaluator.
    """
```

### Module 2: Bearer assurance against a real policy

- **Path**: `tests/test_abac_mixin_bearer_mfa.py`
- **Responsibility**: Show, with a real `PDP` and evaluator, that a policy requiring `mfa` denies a token without it.
- **Depends on**: none (uses only behaviour that exists on the base commit)
- **Interface Skeleton**: no production symbols.

A stored ALLOW policy with `conditions`/`context` is not loaded at all (`PolicyAdapter.adapt`), so it cannot show a
mismatch. The supported route is a native `ResourcePolicy(conditions={"mfa": True})` registered with
`PDP.add_policy` and named by `abac_policy`: the named restriction evaluates conditions in Python against
`EvalContext.mfa`, which comes from the bearer token and not from the session.

### Module 3: Guard regression tests and documentation

- **Path**: `tests/test_abac_action_mixin.py`, `docs/abac_action_mixin.md`
- **Responsibility**: Cover the guard behaviour fixed by `4c1f1c1` and `b78c2d0` at call time and correct the page.
- **Depends on**: Module 1 (both modify `tests/test_abac_action_mixin.py`)
- **Interface Skeleton**: no production symbols.

## 4. Test Specification

### Unit Tests

| Test | Module | Description |
|---|---|---|
| `test_is_allowed_delegates` | M1 | `is_allowed` returns the response of `evaluate_resource` and audits once. |
| `test_returns_deciding_evaluator` | M1 | Shared evaluator with filtering off; tenant evaluator with filtering on. |
| `test_tenant_fallback` | M1 | Failed tenant build: default falls back to the shared evaluator, `require_tenant_evaluator=True` raises `web.HTTPForbidden`; global tenant never raises. |
| `test_mfa_policy_follows_token` | M2 | Token with mfa allowed; token without mfa, token of another user, and bearer without context denied, although the session says `mfa=True`. Both call orders, both tenant modes. |

### Integration Tests

| Test | Description |
|---|---|
| `TestUnmappedVerbs`, `TestGuardBehavior` (extended) | Zero-argument `connect` denied, mapped `TRACE` allowed, wraps-less `delete` asks for `item:delete`. |

### Validation Contract

tests:
- tests/test_abac_action_mixin.py
- tests/test_abac_mixin_bearer_mfa.py
- tests/test_pdp_evaluate_resource.py
- tests/test_policy_allows.py
- tests/test_check_access.py
- tests/test_tenant_sql_filtering.py
markers: none

### Test Data / Fixtures

`tests.conftest.build_evaluator_from_dicts` (verified: tests/conftest.py:113). Patch `socket.gethostbyname` and
`navigator_auth.abac.pdp.ABAC_TENANT_SQL_FILTERING` with `monkeypatch`, as `tests/test_abac_action_mixin.py` does.

## 5. Acceptance Criteria

- [ ] AC1 `PDP.is_allowed` and `ABACMixin` decide through `PDP.evaluate_resource`.
- [ ] AC2 `navigator_auth/abac/mixin.py` contains none of `_get_tenant_evaluator`, `_debug_authorization`, `pdp._evaluator`, `ABAC_TENANT_SQL_FILTERING`.
- [ ] AC3 The named `abac_policy` check uses the evaluator that took the primary decision.
- [ ] AC4 A non-global tenant whose evaluator cannot be built is denied by the mixin; `is_allowed` keeps its fallback.
- [ ] AC5 With a real PDP and policy, a bearer token without `mfa` gets 403 where one with `mfa` is allowed, in both tenant modes and call orders.
- [ ] AC6 Unmapped verbs (TRACE, zero-argument CONNECT) return 403 in automatic mode, and the guard of a wraps-less handler asks the PDP for the action of its verb.
- [ ] AC7 `docs/abac_action_mixin.md` states once, and correctly, that a `super()` call resolving to the same action is not evaluated again.
- [ ] AC8 The Validation Contract passes.
- [ ] AC9 No public symbol, file or dependency beyond §3, §6 and §7.

## 6. Codebase Contract

### Verified Imports

```python
from navigator_auth.abac.pdp import PDP                                   # verified: navigator_auth/abac/pdp.py:91
from navigator_auth.abac.errors import AccessDenied                       # verified: navigator_auth/abac/pdp.py:29
from navigator_auth.abac.context import EvalContext, bearer_context_from_claims  # verified: tests/test_abac_action_mixin.py
from navigator_auth.abac.policies import PolicyEffect, PolicyResponse     # verified: tests/test_abac_action_mixin.py:15
from navigator_auth.abac.policies.resource_policy import ResourcePolicy   # verified: navigator_auth/abac/pdp.py:26
from navigator_auth.abac.policies.resources import ResourceType           # verified: navigator_auth/abac/pdp.py:27
from navigator_auth.conf import AUTH_BEARER_CONTEXT_KEY, AUTH_MECHANISM_BEARER, AUTH_MECHANISM_KEY  # verified: tests/test_abac_action_mixin.py
from tests.conftest import build_evaluator_from_dicts                     # verified: tests/conftest.py:113
```

### Existing Class Signatures

```python
# navigator_auth/abac/pdp.py
async def _get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:      # line 345; returns self._evaluator on build errors
def add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]:                       # line 166
def _debug_authorization(self, request, user, action, resource, result):                   # line 712
async def auditlog(self, answer, user):                                                     # line 748
async def is_allowed(self, request, session=None, user=None, org_id=None, client_id=None, **kwargs):  # line 807
# navigator_auth/abac/mixin.py
async def _evaluate(request, action, owner) -> tuple[bool, str, PolicyResponse | None]:     # line 74
def _guard(method, explicit=None, verb=None) -> Callable:                                   # line 179
```

### Integration Points

| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| `PDP.evaluate_resource` | `PolicyEvaluator.check_access` | method call | `navigator_auth/abac/policies/evaluator.py:520` |
| `_evaluate` | `PDP.evaluate_resource` | method call | `navigator_auth/abac/mixin.py:97` |

### Does NOT Exist (Anti-Hallucination)

- ~~`PDP.evaluate_resource`~~ — created by M1 (query: `grep -rn "evaluate_resource" navigator_auth tests`, empty).
- ~~`tests/test_abac_mixin_bearer_mfa.py`~~, ~~`tests/test_pdp_evaluate_resource.py`~~ — created here (query: `ls tests`).
- ~~An `mfa` condition in the Rust engine~~ — only `environment` and `is_manager` are serialized to it.

### Edit Sites (Blueprint Anchors)

Verified against `eb9540c`.

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/abac/pdp.py` | MODIFY | `    async def is_allowed(` | `navigator_auth/abac/pdp.py:807` | 1 |
| `navigator_auth/abac/mixin.py` | MODIFY | `        if pdp_module.ABAC_TENANT_SQL_FILTERING:` | `navigator_auth/abac/mixin.py:97` | 1 |
| `tests/test_abac_action_mixin.py` | MODIFY | `        self.is_allowed = AsyncMock(return_value=response)` | `tests/test_abac_action_mixin.py:32` | 1 |
| `docs/abac_action_mixin.md` | MODIFY | `An override is a new handler and gets its own effective rule. If an override` | `docs/abac_action_mixin.md:116` | 1 |
| `tests/test_pdp_evaluate_resource.py` | CREATE | — | — | — |
| `tests/test_abac_mixin_bearer_mfa.py` | CREATE | — | — | — |

## 7. Implementation Notes & Constraints

### Patterns to Follow

- `evaluate_resource` reads the module global `ABAC_TENANT_SQL_FILTERING` at call time; tests patch it on the `pdp` module.
- Google-style docstrings and strict type hints.

### Known Risks / Gotchas

- **Audit identity**: `is_allowed` audits the `user` it resolved, not `ctx.user`. They differ for bearer requests, so it passes `user=user`; the mixin passes nothing and `ctx.user` is used, as its SQL branch does today.
- **`AccessDenied` is a function**, not a class (`navigator_auth/abac/errors.py:83`): it returns a `web.HTTPForbidden`. Write `raise AccessDenied(...)`, but catch or assert `web.HTTPForbidden`.
- **Fail closed**: the mixin's `except Exception` turns the `web.HTTPForbidden` of a missing tenant evaluator into 403.
- **Test double**: `_PDP` in `tests/test_abac_action_mixin.py` only has `is_allowed`; it must offer `evaluate_resource` instead. Do not add a fallback to `is_allowed` in the mixin for the double.

### External Dependencies

None added.

### Worktree Strategy

One feature worktree. M1 and M2 have no edge between them. M3 follows M1: both modify `tests/test_abac_action_mixin.py`.
No exclusive resources and no cross-feature dependencies.

## Consequences

Decision audit is not configured in this repository.

## 8. Open Questions

None.

## 9. Design Research Cross-Check

Status: skipped (no accepted exploration document; `reviewer` is `none` in `sdd/config.json`).

## 10. Documentation

- **Policy**: `none` — no wiki page; Module 3 corrects the existing `docs/abac_action_mixin.md`.

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-24 | Jesus Lara | Initial version from fixgroup:5316a96b1e30 |
