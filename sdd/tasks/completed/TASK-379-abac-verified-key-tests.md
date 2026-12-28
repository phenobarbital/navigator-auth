# TASK-379: Test middleware evidence and revocation through PDP and Guardian

**Feature**: FEAT-118 - Credential constraints for ABAC resource policies
**Spec**: `sdd/specs/abac-auth-methods.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-372, TASK-378
**Assigned-to**: unassigned

## Context

§4 test_validated_key_context. A valid pair alone cannot substitute for middleware authentication. A cached grant must never outlive authorization on the next request.

## Scope

**Ladder**: R2 · reuses verified: navigator_auth/backends/api.py:204, navigator_auth/backends/api.py:259, navigator_auth/abac/context.py:277 and navigator_auth/abac/guardian.py:176 · est. 45 LOC

Extend the existing FEAT-138 suite with end-to-end single and batch checks, refusal assertions and inconsistent or fabricated evidence.

**NOT in scope**: Edits to middleware, decorators, test infrastructure, storage or session policy.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_apikey_authorization.py` | MODIFY | Exercise actual middleware ordering with fake storage |

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0524ef8`. Recheck line numbers after dependencies land.

### Verified Imports

Reuse `import pytest`, `from aiohttp import web`, `from unittest.mock import AsyncMock, MagicMock, patch` and `from navigator_auth.decorators import allow_apikeys, apikey_required` (decorators.py:667,720). Use `from navigator_auth import AuthHandler` as at line 564, `from navigator_auth.conf import AUTH_API_KEY_IDENTITY_KEY` and `from navigator_auth.abac.context import EvalContext, snapshot_request_credentials` from TASK-372. Use `from navigator_auth.abac.guardian import Guardian`, `from navigator_auth.abac.pdp import PDP`, `from navigator_auth.abac.policies.resource_policy import ResourcePolicy`, `from navigator_auth.abac.policies.resources import ResourceType`.

### Existing Signatures to Use

- `tests/test_apikey_authorization.py:30` · `make_key` — `def make_key(user_id: int = 7, device_id: str = DEVICE) -> str:`
- `tests/test_apikey_authorization.py:36` · `api_key_row` — `def api_key_row() -> dict:`
- `tests/test_apikey_authorization.py:62` · `make_backend` — `def make_backend(user: dict | None = None) -> APIKeyAuth:`
- `tests/test_apikey_authorization.py:88` · `make_request` — `def make_request(row, *, handler, headers=None, path="/resource", remote="127.0.0.1") -> web.Request:`
- `tests/test_apikey_authorization.py:123` · `marked_handler` — `def marked_handler() -> AsyncMock:`
- `tests/test_apikey_authorization.py:116` · `plain_handler` — `def plain_handler() -> AsyncMock:`
- `tests/test_apikey_authorization.py:55` · `no_session` — `def no_session(monkeypatch) -> AsyncMock:`
- `tests/test_apikey_authorization.py:556` · `apikey_app` — `async def apikey_app():`
- `navigator_auth/backends/api.py:204` · `APIKeyAuth.authorize` — `async def authorize(self, request: web.Request) -> Optional[dict]:`
- `navigator_auth/backends/api.py:307` · `APIKeyAuth.auth_middleware` — `async def auth_middleware( self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]], ) -> web.StreamResponse:`
- `navigator_auth/backends/api.py:351` · `APIKeyAuth._apikey_request` — `async def _apikey_request( self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]], token: str, ) -> web.StreamResponse:`
- `navigator_auth/auth.py:2165` · `AuthHandler.auth_middleware` — `async def auth_middleware( self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]], ) -> web.StreamResponse:`
- `navigator_auth/decorators.py:667` · `allow_apikeys` — `def allow_apikeys(handler: F = None) -> F:`
- `navigator_auth/decorators.py:720` · `apikey_required` — `def apikey_required(content_type: str = "application/json") -> Callable:`
- `navigator_auth/decorators.py:694` · `_authorize_apikey` — `async def _authorize_apikey(request: web.Request, content_type: str) -> None:`
- `navigator_auth/abac/context.py:224` · `EvalContext.__init__` — `def __init__( self, request: web.Request, user: Any, userinfo: Any, session: Any, *args, org_id: Any = None, client_id: Any = None, **kwargs, ):`
- `navigator_auth/abac/guardian.py:34` · `Guardian.get_user` — `async def get_user(self, request: web.Request) -> tuple:`
- `navigator_auth/abac/guardian.py:176` · `Guardian.filter_resources` — `async def filter_resources( self, resources: List[str], request: web.Request, resource_type: ResourceType = ResourceType.TOOL, action: str = "tool:execute", ) -> "FilteredResources":`
- `navigator_auth/abac/pdp.py:650` · `PDP.authorize` — `async def authorize( self, request: web.Request, session: SessionData = None, user: Any = None, effect: PolicyEffect = PolicyEffect.ALLOW, ):`
- `navigator_auth/abac/pdp.py:170` · `PDP.add_policy` — `def add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]:`
- `navigator_auth/abac/policies/resource_policy.py:27` · `ResourcePolicy.__init__` — `def __init__( self, name: str, effect: PolicyEffect = PolicyEffect.ALLOW, description: str = None, resources: List[str] = None, actions: List[str] = None, subjects: Union[dict, SubjectSpec] = None, conditions: dict = None, environment: dict = None, priority: int = 0, enforcing: bool = False, org_id: int = 1, client_id: int = 1, **kwargs ):`
- `navigator_auth/abac/policies/resources.py:15` · `ResourceType` — `class ResourceType(Enum):`
- `navigator_auth/abac/policies/evaluator.py:527` · `PolicyEvaluator.check_access` — `def check_access( self, ctx: EvalContext, resource_type: ResourceType, resource_name: str, action: str, env: Environment = None, owner_reports_to: str = None, org_id: int = 1, client_id: int = 1, ) -> EvaluationResult:`

### Does NOT Exist

D3. The identity key and snapshot are dependency outputs. A key request opens no session. The decorator supplies no authenticated mechanism on its own.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_apikey_authorization.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:tests/test_apikey_authorization.py#make_key",
    "sym:tests/test_apikey_authorization.py#api_key_row",
    "sym:tests/test_apikey_authorization.py#make_backend",
    "sym:tests/test_apikey_authorization.py#make_request",
    "sym:tests/test_apikey_authorization.py#marked_handler",
    "sym:tests/test_apikey_authorization.py#plain_handler",
    "sym:tests/test_apikey_authorization.py#no_session",
    "sym:tests/test_apikey_authorization.py#apikey_app",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.authorize",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.auth_middleware",
    "sym:navigator_auth/backends/api.py#APIKeyAuth._apikey_request",
    "sym:navigator_auth/auth.py#AuthHandler.auth_middleware",
    "sym:navigator_auth/decorators.py#allow_apikeys",
    "sym:navigator_auth/decorators.py#apikey_required",
    "sym:navigator_auth/decorators.py#_authorize_apikey",
    "sym:navigator_auth/abac/context.py#EvalContext.__init__",
    "sym:navigator_auth/abac/guardian.py#Guardian.get_user",
    "sym:navigator_auth/abac/guardian.py#Guardian.filter_resources",
    "sym:navigator_auth/abac/pdp.py#PDP.authorize",
    "sym:navigator_auth/abac/pdp.py#PDP.add_policy",
    "sym:navigator_auth/abac/policies/resource_policy.py#ResourcePolicy.__init__",
    "sym:navigator_auth/abac/policies/resources.py#ResourceType",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.check_access"
  ]
}
```

## Implementation Notes

TASK-372 provides AUTH_API_KEY_IDENTITY_KEY and snapshot_request_credentials. TASK-378 supplies credential-aware decisions for the warm grant and batch assertions.

Use the estimates above for the whole module. Follow §2 for wire values and §7 for compatibility. Keep raw credentials out of examples, logs, errors and cache keys.

## Implementation Blueprint

### Steps (in order)

1. Use a local AuthHandler chain modeled on `apikey_app` and a stub audit log to keep the test offline. Call the key middleware before AuthHandler on an opted-in route with both headers to establish the winning mechanism.
2. Pass request userdata as session data and the resolved user to PDP.authorize. Exercise Guardian.filter_resources for the same URI and `uri:read` with session lookup returning None. Assert verified pair, unchanged login assurance and equal decisions.
3. Warm a grant then revoke the row for a fresh request. Assert refusal before evaluator lookup because cached decisions cannot substitute for backend validation. Probe every negative case on its own request.

### `tests/test_apikey_authorization.py` (MODIFY)

```python
# anchor `def make_key(user_id: int = 7, device_id: str = DEVICE) -> str:` (verified: tests/test_apikey_authorization.py:30, occurrences: 1 via grep -Fc)
# ADD imports, then append tests at module level using make_key
from navigator_auth.abac.context import EvalContext, snapshot_request_credentials
from navigator_auth.abac.guardian import Guardian
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.conf import AUTH_API_KEY_IDENTITY_KEY

@pytest.mark.asyncio
async def test_validated_key_context(
    api_key_row: dict, no_session: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Trace verified evidence to both evaluators and refuse the next revoked request."""
    backend = make_backend()
    handler = marked_handler()
    request = make_request(
        dict(api_key_row), handler=handler,
        headers={"X-API-KEY": make_key(), "Authorization": "Bearer other"},
    )
    # FILL IN: AC1/5 chain real middleware and inspect the served request
    # FILL IN: AC3 exercise refusal, revocation and forged evidence cases
    no_session.assert_not_awaited()
```

**Why** — The request factory supplies a fake DB and a route marker. Inspect the sanitized request received by the handler. Use fresh rows because authorization removes the stored comparison value.

### FILL IN checklist

- [ ] AC1/5 — verify both middleware and Guardian paths, including userinfo consistency.
- [ ] AC3 — assert absence of new metadata on refusal and no second evaluation after revocation.

## Acceptance Criteria

- [ ] AC1 — only the winning backend supplies the method. Decorator-only userdata, usage metadata and fabricated fields cannot satisfy a credential rule.
- [ ] AC3/5 — refusal cases never publish a pair. A valid request reaches both real decision paths and revocation blocks a warm hit.

## Validation Commands

- `pytest tests/test_apikey_authorization.py -q`

## Test Specification

Check `navigator_auth.rs_pep.CREDENTIAL_SUBJECTS_V1 is True` in this worktree before running parity checks. Require the compiled cases to run without skips. Cover missing key, invalid decode, unknown or revoked row, stored mismatch, expired key, missing/disabled owner, lookup failure and non-opted-in route. Check both owner sources with numeric strings, absent IDs, bool, mismatch and invalid types. Include alternate backend, query key and decorator-only paths. Use synthetic values and never log tokens.

## Agent Instructions

1. Use the FEAT-118 feature worktree provisioned by `parrot sdd worktree ensure --slug abac-auth-methods --feature-id FEAT-118`. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-auth-methods.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any shifted locations. Mark TASK-379 in progress with its start time and commit only the index.
3. Complete the blueprint within the declared files. Resolve every FILL IN item and preserve existing behavior outside the scope above.
4. Run the validation commands and check each criterion. Record evidence under `artifacts/logs/`. Stage only the declared changes and commit them.
5. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note, task move and index update. Commit the resulting SDD state.

## Completion Note


- Task: TASK-379
- Feature: abac-auth-methods
- Implementation SHA: 4776b8c21b773dd3de3f23af9663284689ef8a27
- Closed at (UTC): 2026-12-27T13:25:52+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 465s · Tokens: n/a |
