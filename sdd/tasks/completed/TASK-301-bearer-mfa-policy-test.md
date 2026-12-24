# TASK-301: Show an mfa policy denied under a mismatching bearer token

**Feature**: FEAT-132 — ABAC mixin follow-ups
**Spec**: `sdd/specs/abac-mixin-tech-debt.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:6de6ce1d9060`

---

## Context

Spec §3 Module 2. FEAT-119 AC5 says a bearer assurance mismatch never grants access, but
`tests/test_abac_action_mixin.py::test_bearer_context` replaces the PDP with a mock.

---

## Scope

**Ladder**: R7 · reuses `PDP.add_policy` (`navigator_auth/abac/pdp.py:166`), `bearer_context_from_claims` (`navigator_auth/abac/context.py:86`) · est. 0 LOC (tests only)

- Create one test module with a real `PDP`, a real evaluator and a real policy requiring `mfa`.

**NOT in scope**: production code; policies whose `conditions` are only seen by the primary decision (the engine ignores them — separate defect).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_abac_mixin_bearer_mfa.py` | CREATE | Bearer assurance against a real policy |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth import decorators                                      # verified: tests/test_abac_action_mixin.py:12
from navigator_auth.abac import ABACMixin                                  # verified: tests/test_abac_action_mixin.py:13
from navigator_auth.abac import pdp as pdp_module                          # verified: tests/test_abac_action_mixin.py
from navigator_auth.abac.context import EvalContext, bearer_context_from_claims  # verified: navigator_auth/abac/context.py:86
from navigator_auth.abac.pdp import PDP                                    # verified: navigator_auth/abac/pdp.py:91
from navigator_auth.abac.policies import PolicyEffect                      # verified: tests/test_abac_action_mixin.py:15
from navigator_auth.abac.policies.resource_policy import ResourcePolicy    # verified: navigator_auth/abac/pdp.py:26
from navigator_auth.conf import AUTH_BEARER_CONTEXT_KEY, AUTH_MECHANISM_BEARER, AUTH_MECHANISM_KEY  # verified: tests/test_abac_action_mixin.py
from tests.conftest import build_evaluator_from_dicts                      # verified: tests/conftest.py:113
```

### Existing Signatures to Use
```python
def add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]:      # navigator_auth/abac/pdp.py:166
def evaluate_conditions(self, ctx, environ) -> bool:                       # navigator_auth/abac/policies/resource_policy.py:119, reads ctx.mfa
# EvalContext(request, user, userinfo, session): drops the session's mfa/amr/auth_method for bearer requests and
# takes them from request[AUTH_BEARER_CONTEXT_KEY], unless the token's user_id differs from the session's.
```

### Does NOT Exist
- ~~A stored (dict/YAML/DB) ALLOW policy with `conditions` or `context`~~ — `PolicyAdapter.adapt` skips it, so every caller is denied and the test would prove nothing.
- ~~`mfa` enforcement in the primary decision~~ — only the `abac_policy` restriction evaluates `conditions`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_abac_mixin_bearer_mfa.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- The session userinfo must say `mfa=True` in every case: the point is that the token decides.
- Use one PDP for both calls of a case, so a cached primary decision would be noticed.
- Use a new request per call: the guard memoizes a granted check on the request.

---

## Implementation Blueprint

### Steps (in order)
1. Write the module below and complete the cases — *why*: the expected results were confirmed on `eb9540c`.

### `tests/test_abac_mixin_bearer_mfa.py` (CREATE)
```python
"""A policy requiring mfa follows the bearer token, not the session (FEAT-119 AC5)."""

from unittest.mock import MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth import decorators
from navigator_auth.abac import ABACMixin
from navigator_auth.abac import pdp as pdp_module
from navigator_auth.abac.context import EvalContext, bearer_context_from_claims
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.conf import AUTH_BEARER_CONTEXT_KEY, AUTH_MECHANISM_BEARER, AUTH_MECHANISM_KEY
from tests.conftest import build_evaluator_from_dicts

SESSION_USER = {"user_id": "alice", "username": "alice", "groups": ["members"], "mfa": True}


class SecureView(ABACMixin, web.View):
    """View whose named policy requires a second factor."""

    abac_namespace = "item"
    abac_enforce = True
    abac_policy = "needs_mfa"

    async def get(self) -> web.Response:
        """Return a marker response."""
        return web.Response(text="ok")


def _pdp() -> PDP:
    """Build a real PDP holding one policy that requires mfa."""
    pdp = PDP(storage=MagicMock(), evaluator=build_evaluator_from_dicts([]))
    pdp.add_policy(
        ResourcePolicy(
            name="needs_mfa",
            effect=PolicyEffect.ALLOW,
            resources=["uri:/secure**"],
            actions=["item:read"],
            subjects={"groups": ["members"]},
            conditions={"mfa": True},
        )
    )
    return pdp


async def _status(pdp: PDP, claims: dict | None) -> int:
    """Call the view with a bearer token carrying claims and return the HTTP status."""
    request = make_mocked_request("GET", "/secure", app=web.Application())
    request.app["abac"] = pdp
    request["authenticated"] = True
    request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_BEARER
    if claims is not None:
        request[AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims(claims)
    try:
        response = await SecureView(request).get()
    except web.HTTPException as error:
        return error.status
    return response.status


# FILL IN: an autouse fixture that patches decorators._abac_eval_context with an async function returning
# EvalContext(request, SESSION_USER, SESSION_USER, {decorators.AUTH_SESSION_OBJECT: SESSION_USER}) and
# socket.gethostbyname with a lambda returning "127.0.0.1".
# FILL IN: test_mfa_policy_follows_token, parametrized over pdp_module.ABAC_TENANT_SQL_FILTERING (False, True) and
# call order. Expected: {"user_id": "alice", "mfa": True} -> 200; {"user_id": "alice", "mfa": False} -> 403;
# {"user_id": "bob", "mfa": True} -> 403; claims None -> 403 — bounded by AC5.
```
**Why this shape**: `abac_policy` is the only route that evaluates `conditions`; the same policy also provides the
primary grant, so a 403 can only come from the assurance check.

### FILL IN checklist
- [ ] fixture patching the context builder
- [ ] `test_mfa_policy_follows_token` — four results, both modes, both orders; AC5

---

## Acceptance Criteria

- [ ] The PDP and evaluator are real; only the context builder and host lookup are patched.
- [ ] The token with `mfa` gets 200 and the three mismatching cases get 403 (AC5).
- [ ] The Validation Commands pass.

---

## Validation Commands

- `pytest tests/test_abac_mixin_bearer_mfa.py -q`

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
9. **Close the task** with `parrot sdd task close TASK-301 abac-mixin-tech-debt verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-301
- Feature: abac-mixin-tech-debt
- Implementation SHA: 1fc28f34d124280e41add4be2bd39d15af9bfe0d
- Closed at (UTC): 2026-12-24T03:42:14+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: mistral · Backend: nova · Model: mistral.devstral-2-123b · Attempts: 1 · Duration: 144.5s · Tokens: 1262930 in / 5176 out |
