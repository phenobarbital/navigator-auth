# TASK-372: Capture verified request credentials for single and batch checks

**Feature**: FEAT-118 - Credential constraints for ABAC resource policies
**Spec**: `sdd/specs/abac-auth-methods.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

§3 M1 and §8. An API key authorizes one opted-in request. Login assurance, usage attribution and authorization evidence have different lifetimes.

## Scope

**Ladder**: R2 · reuses verified: navigator_auth/backends/api.py:204, navigator_auth/backends/api.py:259, navigator_auth/abac/context.py:277 and navigator_auth/abac/guardian.py:176 · est. 45 LOC

Publish the row-backed identity only at the success boundary. Snapshot authenticated evidence in both context builders. Keep the existing middleware order and independent login fields.

**NOT in scope**: Session creation, login, decorator logic, AuthHandler edits, policy evaluation and integration test changes.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/conf.py` | MODIFY | Declare request key |
| `navigator_auth/backends/api.py` | MODIFY | Publish the successful row |
| `navigator_auth/abac/context.py` | MODIFY | Normalize and snapshot both attributes |
| `navigator_auth/abac/guardian.py` | MODIFY | Carry evidence into batch context |

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0524ef8`. Recheck line numbers after dependencies land.

### Verified Imports

Use `from aiohttp import web` and `from typing import Any, Optional` (context.py:1–4, api.py:12–15), `from collections.abc import Mapping` (context.py:2), `from uuid import UUID` (stdlib, api.py:13) and `from typing import List` plus `from .policies.resources import ResourceType` (guardian.py:1–12). Extend `from ..conf import (...)` in api.py:22 and the existing `.context` import in guardian.py:10 with the new M1 names. Use `from ..conf import AUTH_API_KEY_IDENTITY_KEY` in the backend, `from .context import EvalContext, effective_userinfo, snapshot_request_credentials` in Guardian and a local import from `navigator_auth.conf` for the eight constants in the context block below (lines 115–125 plus the new key).

### Existing Signatures to Use

- `navigator_auth/conf.py:125` · `AUTH_BEARER_CONTEXT_KEY` — `AUTH_BEARER_CONTEXT_KEY = "auth_bearer_context"`
- `navigator_auth/conf.py:115` · `AUTH_MECHANISM_KEY` — `AUTH_MECHANISM_KEY = "auth_mechanism"`
- `navigator_auth/conf.py:118` · `AUTH_MECHANISM_APIKEY` — `AUTH_MECHANISM_APIKEY = "apikey"`
- `navigator_auth/conf.py:117` · `AUTH_MECHANISM_BEARER` — `AUTH_MECHANISM_BEARER = "bearer"`
- `navigator_auth/conf.py:116` · `AUTH_MECHANISM_COOKIE` — `AUTH_MECHANISM_COOKIE = "cookie"`
- `navigator_auth/conf.py:121` · `AUTH_MECHANISM_DJANGO` — `AUTH_MECHANISM_DJANGO = "django"`
- `navigator_auth/conf.py:119` · `AUTH_MECHANISM_PARTNER` — `AUTH_MECHANISM_PARTNER = "partner"`
- `navigator_auth/conf.py:120` · `AUTH_MECHANISM_TOKEN` — `AUTH_MECHANISM_TOKEN = "token"`
- `navigator_auth/backends/api.py:204` · `APIKeyAuth.authorize` — `async def authorize(self, request: web.Request) -> Optional[dict]:`
- `navigator_auth/backends/api.py:189` · `APIKeyAuth._load_key_row` — `async def _load_key_row(self, request: web.Request, payload: dict, any_state: bool = False) -> Optional[dict]:`
- `navigator_auth/backends/api.py:351` · `APIKeyAuth._apikey_request` — `async def _apikey_request( self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]], token: str, ) -> web.StreamResponse:`
- `navigator_auth/backends/abstract.py:549` · `BaseAuthBackend._set_user_request` — `def _set_user_request(self, request: web.Request, user: Identity, mechanism: Optional[str] = None):`
- `navigator_auth/abac/context.py:224` · `EvalContext.__init__` — `def __init__( self, request: web.Request, user: Any, userinfo: Any, session: Any, *args, org_id: Any = None, client_id: Any = None, **kwargs, ):`
- `navigator_auth/abac/context.py:133` · `effective_userinfo` — `def effective_userinfo(request: Any, userinfo: Any) -> Any:`
- `navigator_auth/abac/guardian.py:34` · `Guardian.get_user` — `async def get_user(self, request: web.Request) -> tuple:`
- `navigator_auth/abac/guardian.py:176` · `Guardian.filter_resources` — `async def filter_resources( self, resources: List[str], request: web.Request, resource_type: ResourceType = ResourceType.TOOL, action: str = "tool:execute", ) -> "FilteredResources":`
- `navigator_auth/auth.py:2186` · `AuthHandler._auth_middleware` — `async def _auth_middleware( self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]], ) -> web.StreamResponse:`
- `navigator_auth/decorators.py:694` · `_authorize_apikey` — `async def _authorize_apikey(request: web.Request, content_type: str) -> None:`

### Does NOT Exist

D3. Neither `AUTH_API_KEY_IDENTITY_KEY` nor `snapshot_request_credentials` exists. The decorator sets userdata only. `_apikey_row` can exist before validation.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/api.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/context.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/guardian.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/conf.py#AUTH_BEARER_CONTEXT_KEY",
    "sym:navigator_auth/conf.py#AUTH_MECHANISM_KEY",
    "sym:navigator_auth/conf.py#AUTH_MECHANISM_APIKEY",
    "sym:navigator_auth/conf.py#AUTH_MECHANISM_BEARER",
    "sym:navigator_auth/conf.py#AUTH_MECHANISM_COOKIE",
    "sym:navigator_auth/conf.py#AUTH_MECHANISM_DJANGO",
    "sym:navigator_auth/conf.py#AUTH_MECHANISM_PARTNER",
    "sym:navigator_auth/conf.py#AUTH_MECHANISM_TOKEN",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.authorize",
    "sym:navigator_auth/backends/api.py#APIKeyAuth._load_key_row",
    "sym:navigator_auth/backends/api.py#APIKeyAuth._apikey_request",
    "sym:navigator_auth/backends/abstract.py#BaseAuthBackend._set_user_request",
    "sym:navigator_auth/abac/context.py#EvalContext.__init__",
    "sym:navigator_auth/abac/context.py#effective_userinfo",
    "sym:navigator_auth/abac/guardian.py#Guardian.get_user",
    "sym:navigator_auth/abac/guardian.py#Guardian.filter_resources",
    "sym:navigator_auth/auth.py#AuthHandler._auth_middleware",
    "sym:navigator_auth/decorators.py#_authorize_apikey"
  ]
}
```

## Implementation Notes

APIKeyAuth.authorize and the two context builders use the existing middleware handoff. No selector or extension change is needed.

Use the estimates above for the whole module. Follow §2 for wire values and §7 for compatibility. Keep raw credentials out of examples, logs, errors and cache keys.

## Implementation Blueprint

### Steps (in order)

1. Publish only from `row` in `authorize` because decrypted claims and usage data can precede a refusal.
2. Require `request.get("authenticated", False) is True`. Return `(None, None)` otherwise or for an unknown method. Accept only the six configured strings so login metadata cannot stand in for the winning backend.
3. Keep the verified method but drop a malformed pair. Require apikey, an exact two-tuple, non-bool i64 and canonical 36-character UUID text. Compare its lowercase form to `str(UUID(value))` without trimming. Check mapping userinfo and user attributes separately because either may reveal an owner mismatch.
4. Populate both stores before columns are copied so both paths expose identical attributes. Leave the unrelated Guardian bypass without evidence.

### `navigator_auth/conf.py` (MODIFY)

```python
# anchor `AUTH_BEARER_CONTEXT_KEY = "auth_bearer_context"` (verified: navigator_auth/conf.py:125, occurrences: 1 via grep -Fc)
# AFTER the bearer context constant
AUTH_API_KEY_IDENTITY_KEY = "api_key_identity"
```

**Why** — Keep evidence request-local and distinct from login state.

### `navigator_auth/backends/api.py` (MODIFY)

```python
# anchor `    async def authorize(self, request: web.Request) -> Optional[dict]:` (verified: navigator_auth/backends/api.py:204, occurrences: 1 via grep -Fc)
# anchor `        userdata["auth_method"] = "apikey"` (verified: navigator_auth/backends/api.py:259, occurrences: 1 via grep -Fc)
# ADD to the existing config import
from ..conf import AUTH_API_KEY_IDENTITY_KEY

# INSIDE authorize, AFTER the auth_method assignment and BEFORE return userdata
request[AUTH_API_KEY_IDENTITY_KEY] = (int(row["user_id"]), str(row["device_id"]).lower())
```

**Why** — Only this point follows live-row comparison, expiry and active-owner checks. Preserve all earlier exits.

### `navigator_auth/abac/context.py` (MODIFY)

```python
# anchor `        # FEAT-101 (Q5): first-class login-method keys for policies.` (verified: navigator_auth/abac/context.py:277, occurrences: 1 via grep -Fc)
# anchor `        self.update(*args, **kwargs)` (verified: navigator_auth/abac/context.py:290, occurrences: 1 via grep -Fc)
from uuid import UUID

# BEFORE EvalContext
def snapshot_request_credentials(
    request: Any, user: Any, userinfo: Any
) -> tuple[Optional[str], Optional[tuple[int, str]]]:
    """Read verified request evidence and check every available owner."""
    from navigator_auth.conf import (
        AUTH_API_KEY_IDENTITY_KEY, AUTH_MECHANISM_KEY, AUTH_MECHANISM_APIKEY,
        AUTH_MECHANISM_COOKIE, AUTH_MECHANISM_BEARER, AUTH_MECHANISM_DJANGO,
        AUTH_MECHANISM_PARTNER, AUTH_MECHANISM_TOKEN,
    )
    # FILL IN: AC1 strict marker and six exact method strings
    # FILL IN: AC3 API-key-only pair, UUID and owner checks per M1

# INSIDE EvalContext.__init__, AFTER update and BEFORE _columns
self.store["auth_mechanism"], self.store["api_key_identity"] = (
    snapshot_request_credentials(request, user, userinfo)
)
```

**Why** — Write after caller overrides. Keep the FEAT-101 login and MFA block intact, including effective bearer assurance.

### `navigator_auth/abac/guardian.py` (MODIFY)

```python
# anchor `    async def filter_resources(` (verified: navigator_auth/abac/guardian.py:176, occurrences: 1 via grep -Fc)
from .context import EvalContext, effective_userinfo, snapshot_request_credentials

# INSIDE filter_resources, AFTER ctx.store["session"] and BEFORE ctx._columns
ctx.store["auth_mechanism"], ctx.store["api_key_identity"] = (
    snapshot_request_credentials(request, user, userinfo)
)
```

**Why** — This batch path constructs EvalContext with __new__. Use the effective userinfo and the same request as the individual check.

### FILL IN checklist

- [ ] AC1 — handle invalid markers and non-string or unhashable methods safely.
- [ ] AC3 — allow absent owner IDs. Compare all supplied IDs as integers, accepting numeric strings and rejecting booleans, floats, conversion errors and disagreements.

## Acceptance Criteria

- [ ] AC1 — only the verified request method is available. Login `auth_method` and `mfa` are unchanged.
- [ ] AC3 — absent, revoked, expired, disabled or mismatched keys publish no pair. A pair alone proves no method.
- [ ] AC5 — both stores carry the same normalized tuple or None, with no new session or credential logging.

## Validation Commands

- `pytest tests/test_apikey_authorization.py -q`

## Test Specification

Also run `pytest tests/test_guardian_filter_resources.py -q` for the affected legacy paths. Record both results.

Run the existing request and Guardian suites. Trace no-key and refusal exits, a successful key plus bearer, and decorator-only userdata through the two stores. The dedicated middleware test exercises these with constrained policies.

## Agent Instructions

1. Use the FEAT-118 feature worktree provisioned by `parrot sdd worktree ensure --slug abac-auth-methods --feature-id FEAT-118`. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-auth-methods.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any shifted locations. Mark TASK-372 in progress with its start time and commit only the index.
3. Complete the blueprint within the declared files. Resolve every FILL IN item and preserve existing behavior outside the scope above.
4. Run the validation commands and check each criterion. Record evidence under `artifacts/logs/`. Stage only the declared changes and commit them.
5. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note, task move and index update. Commit the resulting SDD state.

## Completion Note


- Task: TASK-372
- Feature: abac-auth-methods
- Implementation SHA: 489d8d0ddc174557110923c86684fef84735c204
- Closed at (UTC): 2026-12-27T12:51:02+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| coverage | Middleware and PDP behaviour tests are delivered by TASK-379 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 321s · Tokens: n/a |
