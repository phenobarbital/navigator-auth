# TASK-258: Auth lifecycle event emission

**Feature**: FEAT-125 — Auth Event Bus, Welcome Email and First-Access Invitation
**Spec**: `sdd/specs/auth-event-bus.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M
**Depends-on**: TASK-257
**Assigned-to**: unassigned

---

## Context

Implement module M3 of the approved FEAT-125 spec. Consumes AuthEvents, user_fields, publish and the event classes from TASK-257.

## Scope

**Ladder**: R6 · reuses `remember` — verified: `backends/abstract.py:312`; `create_external_user` — `backends/external.py:1501`; oauth2 logins — `backends/oauth2/backend.py:1969`, `:2176`; `UserRoleHandler.post` — `handlers/users/role.py:97`; ModelView hooks — `navigator/views/model.py:654`, `:967`, `:988`; `acting_user` — `handlers/guards.py:115`; `_guard_write_keys` — `handlers/guard_hooks.py:26`; `AuthHandler` — `auth.py:146`, `:239`, `:728` · est. ~90 LOC

- `AuthHandler` creates `self.events = AuthEvents()`, sets `app["auth_events"]`, applies
    `AUTH_EVENT_SUBSCRIBERS` in `setup()` and drains first thing in `on_cleanup`.
  - The five events are published at the sites listed in §2.

Execute only the declared paths. The other modules own their respective delivery, including recovery compatibility and integration wiring.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | Module deliverable |
| `navigator_auth/conf.py` | MODIFY | Module deliverable |
| `navigator_auth/backends/abstract.py` | MODIFY | Module deliverable |
| `navigator_auth/backends/external.py` | MODIFY | Module deliverable |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Module deliverable |
| `navigator_auth/handlers/users/user.py` | MODIFY | Module deliverable |
| `navigator_auth/handlers/users/role.py` | MODIFY | Module deliverable |
| `tests/unit/handlers/test_user_manager_events.py` | CREATE | Task regression coverage |
| `tests/unit/handlers/test_user_role_handler.py` | MODIFY | Task regression coverage |
| `tests/unit/backends/test_login_events.py` | CREATE | Task regression coverage |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Existing imports are verified against §6 and the current checkout; new feature imports must be available from the dependency tasks before implementation. Standard-library imports are part of the Python floor.

```python
from typing import Any, Optional
import orjson
from navigator_session import AUTH_SESSION_OBJECT
from navigator_auth.events import AuthEvents, publish, UserCreated, ExternalUserCreated, UserLoggedIn, UserUpdated, ProfileUpdated
from navigator_auth.events.types import user_fields
from navigator_auth.events.dispatcher import new_trace
from navigator_auth.conf import AUTH_EVENT_SUBSCRIBERS
import pytest
```

### Existing Signatures to Use

- `navigator_auth/auth.py:95 — class AuthHandler:`
- `navigator_auth/auth.py:695 — def setup(self, app: web.Application) -> web.Application:`
- `navigator_auth/auth.py:239 — async def on_cleanup(self, app):`
- `navigator_auth/backends/abstract.py:295 — async def remember(self, request: web.Request, identity: str, userdata: dict, user: Identity):`
- `navigator_auth/backends/external.py:1476 — async def create_external_user(self, userdata: dict) -> Callable:`
- `navigator_auth/backends/oauth2/backend.py:1964 — def _second_factor_issuer(self, request: web.Request, response: web.Response):`
- `navigator_auth/backends/oauth2/backend.py:2124 — async def auth_login(self, request: web.Request):`
- `navigator_auth/handlers/users/user.py:12 — class UserManager(OwnerOrSuperuserGuard, GuardedModelViewHooks, ModelHandler):`
- `navigator_auth/handlers/users/role.py:69 — async def post(self):`
- `navigator_auth/handlers/guards.py:115 — async def acting_user(self) -> tuple[int, bool]:`
- `navigator_auth/handlers/guard_hooks.py:18 — class GuardedModelViewHooks:`

- `.venv/lib/python3.11/site-packages/navigator/views/model.py:654` — `async def _patch_response(self, result, status: int = 202) -> web.Response`.
- `navigator/views/model.py:967,988` — `async def _post_response(self, result: BaseModel, status: int = 200, fields: list = None) -> web.Response` and `async def _put_response(self, result: BaseModel, status: int = 200, fields: list = None) -> web.Response`.
- `navigator_auth/handlers/guard_hooks.py:26` — `_guard_write_keys: Optional[frozenset[str]] = None`; populated from client columns at :57.
- `navigator_auth/conf.py:8,11–12` — orjson, config and navconfig logging already imported; add `from typing import Optional` if using annotation.
- `navigator_auth/backends/oauth2/backend.py:1969–1980` — the 2FA issuer receives `fresh`; use that row after the successful session guard. At :2176–2186 use `user` after the successful creation branch.

### Does NOT Exist

- No AuthHandler.events or AUTH_EVENT_SUBSCRIBERS before this task; User.created_by is commented out; no LoginFailed event.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/abstract.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/external.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/users/user.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/users/role.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_user_manager_events.py",
      "action": "CREATE"
    },
    {
      "path": "tests/unit/handlers/test_user_role_handler.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/backends/test_login_events.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler",
    "sym:navigator_auth/auth.py#AuthHandler.setup",
    "sym:navigator_auth/auth.py#AuthHandler.on_cleanup",
    "sym:navigator_auth/backends/abstract.py#BaseAuthBackend.remember",
    "sym:navigator_auth/backends/external.py#ExternalAuth.create_external_user",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._second_factor_issuer",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.auth_login",
    "sym:navigator_auth/handlers/users/user.py#UserManager",
    "sym:navigator_auth/handlers/users/role.py#UserRoleHandler.post",
    "sym:navigator_auth/handlers/guards.py#OwnerOrSuperuserGuard.acting_user",
    "sym:navigator_auth/handlers/guard_hooks.py#GuardedModelViewHooks"
  ]
}
```

## Implementation Notes

Follow §7 of the spec, including no secret-bearing logs, the explicit error mapping, and existing async patterns where relevant. Consumes AuthEvents, user_fields, publish and the event classes from TASK-257.

## Implementation Blueprint

### Steps (in order)

1. Verify current anchors and prerequisite artifacts — because the spec fixes the interface and shared writers may have shifted line numbers.
2. Implement declared production files in the order shown — because each block describes the local API and its caller wiring.
3. Complete the task tests — because the acceptance criteria must be observable at normal entry points.
4. Run the validation commands and verify the full scope — because downstream tasks consume the resulting contract.

### `navigator_auth/auth.py` (MODIFY)
```python
# Anchor `        self._parser = TemplateParser(directory=BASE_DIR.joinpath("templates"))` (verified: navigator_auth/auth.py:146; occurrences: 1)
# Anchor `    async def on_cleanup(self, app):` (verified: navigator_auth/auth.py:239; occurrences: 1)
# Anchor `        self.app[self.name] = self` (verified: navigator_auth/auth.py:728; occurrences: 1)
# __init__ after parser initialization:
self.events = AuthEvents()
# on_cleanup before any backend cleanup:
await self.events.drain()
# setup after app[self.name] assignment:
self.app["auth_events"] = self.events
self.events.configure(AUTH_EVENT_SUBSCRIBERS)
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/conf.py` (MODIFY)
```python
# Anchor `AUTH_SUCCESSFUL_CALLBACKS = ()` (verified: navigator_auth/conf.py:194; occurrences: 1)
# After AUTH_SUCCESSFUL_CALLBACKS:
AUTH_EVENT_SUBSCRIBERS: Optional[dict] = None
# FILL IN: parse config.get("AUTH_EVENT_SUBSCRIBERS") with the verified orjson pattern at USER_MAPPING; log invalid JSON and keep None (AC6).
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/backends/abstract.py` (MODIFY)
```python
# Anchor `                return session` (verified: navigator_auth/backends/abstract.py:312; occurrences: 1)
# Immediately before return session:
fields = user_fields(userdata.get(AUTH_SESSION_OBJECT, userdata))
if fields:
    publish(self._app, UserLoggedIn(trace_context=new_trace(), backend=type(self).__name__, auth_method=userdata.get("auth_method"), **fields))
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/backends/external.py` (MODIFY)
```python
# Anchor `                    user = await user.insert()` (verified: navigator_auth/backends/external.py:1501; occurrences: 1)
# Immediately after successful user.insert():
fields = user_fields(user)
if fields:
    publish(self._app, ExternalUserCreated(trace_context=new_trace(), provider=self._service_name, **fields))
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)
```python
# Anchor `                session = await self._create_user_session(` (verified: navigator_auth/backends/oauth2/backend.py:1969; occurrences: 2)
# Context: try: | session = await self._create_user_session( | request, fresh, response=response, extra={**extra, "auth_method": "oauth2"} | )
# Context: try: | session = await self._create_user_session(request, user, response=response) | if not session: | raise web.HTTPBadRequest(reason="Auth: unable to create the User session.")
# Anchor `                session = await self._create_user_session(request, user, response=response)` (verified: navigator_auth/backends/oauth2/backend.py:2176; occurrences: 1)
def _publish_login(self, user: Any) -> None:
    """Publish the login event for a successfully created browser session."""
    fields = user_fields(user)
    if fields:
        publish(self._app, UserLoggedIn(trace_context=new_trace(), backend="Oauth2Provider", auth_method="oauth2", **fields))
# In _second_factor_issuer._issue, after the `if not session` guard and before return response:
self._publish_login(fresh)
# In auth_login, after the session creation try/except succeeds:
self._publish_login(user)
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/handlers/users/user.py` (MODIFY)
```python
# BEFORE `    async def _set_created_by(self, value, column, **kwargs):`
# (verified: navigator_auth/handlers/users/user.py:67; occurrences: 1)
# Add imports from events, events.types and events.dispatcher per Verified Imports.
async def _put_response(self, result, status: int = 200, fields: list = None):
    """Emit one creation event per successful insert, preserving the response."""
    if status == 201:
        actor_id, _ = await self.acting_user()
        # FILL IN: normalize single/bulk result, build allow-listed snapshot and publish UserCreated with actor_id (AC8).
    return await super()._put_response(result, status=status, fields=fields)

async def _post_response(self, result, status: int = 200, fields: list = None):
    """Emit creation or update after a successful POST."""
    if status == 201:
        # FILL IN: same creation path as PUT; no event for failed writes (AC8).
    elif status == 202:
        await self._publish_update(result)
    return await super()._post_response(result, status=status, fields=fields)

async def _patch_response(self, result, status: int = 202):
    """Emit an update after a successful PATCH."""
    if status == 202:
        await self._publish_update(result)
    return await super()._patch_response(result, status=status)

async def _publish_update(self, result) -> None:
    """Publish the owner profile or administrative update event."""
    actor_id, _ = await self.acting_user()
    changed_fields = tuple(sorted(self._guard_write_keys or ()))
    # FILL IN: normalize result rows; use user_fields; compare actor and row IDs; publish ProfileUpdated or UserUpdated with actor_id and changed_fields (AC9).
# Ensure event construction failures cannot alter the response after a successful write (AC12).
```
**Why** — The navigator response hooks distinguish successful insert and update statuses and already handle HTTP serialization. Preserve the parent calls and derive changed columns from the guard rather than model defaults.

### `navigator_auth/handlers/users/role.py` (MODIFY)
```python
# Anchor `        await self.audit_decision(_ACTION, True, target_id, f"actor={actor_id} target={target_id} {changes}")` (verified: navigator_auth/handlers/users/role.py:97; occurrences: 1)
# After the committed audit success line, before return response:
publish(self.request.app, UserUpdated(trace_context=new_trace(), user_id=target_id, changed_fields=tuple(payload), actor_user_id=actor_id))
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `tests/unit/handlers/test_user_manager_events.py` (CREATE)
```python
import pytest

@pytest.mark.asyncio
async def test_create_bulk_success():
    """Create bulk success."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC5, AC6, AC8, AC9, AC10, AC11, AC12.

@pytest.mark.asyncio
async def test_update_actor_and_fields():
    """Update actor and fields."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC5, AC6, AC8, AC9, AC10, AC11, AC12.

@pytest.mark.asyncio
async def test_failed_write_no_event():
    """Failed write no event."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC5, AC6, AC8, AC9, AC10, AC11, AC12.

# Coverage: AC8, AC9: PUT 201 → one `UserCreated` per row (bulk), owner PATCH → `ProfileUpdated` with the client keys, superuser PATCH/POST-update on another row → `UserUpdated` with `actor_user_id`, failed write → no event, the HTTP response is unchanged
```
**Why** — Establish the interface and constraints for this declared deliverable. Assert the task-specific behavior and preserve existing regressions.

### `tests/unit/handlers/test_user_role_handler.py` (MODIFY)
```python
# Anchor `async def test_rows_are_locked_in_id_order():` (verified: tests/unit/handlers/test_user_role_handler.py:63; occurrences: 1)
# FILL IN: extend existing tests using established fixtures. AC9: a committed role change publishes `UserUpdated` with `changed_fields` = payload columns; a refused change publishes nothing
# Preserve existing cases; extend exact expected lists/sets where the new entry changes them.
# Coverage: AC9: a committed role change publishes `UserUpdated` with `changed_fields` = payload columns; a refused change publishes nothing
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Assert the task-specific behavior and preserve existing regressions.

### `tests/unit/backends/test_login_events.py` (CREATE)
```python
import pytest

@pytest.mark.asyncio
async def test_remember_and_anonymous():
    """Remember and anonymous."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC5, AC6, AC8, AC9, AC10, AC11, AC12.

@pytest.mark.asyncio
async def test_external_insert_success_failure():
    """External insert success failure."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC5, AC6, AC8, AC9, AC10, AC11, AC12.

@pytest.mark.asyncio
async def test_oauth2_login_sites():
    """Oauth2 login sites."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC5, AC6, AC8, AC9, AC10, AC11, AC12.

# Coverage: AC10, AC11: `remember()` publishes `UserLoggedIn` (backend, auth_method), NoAuth publishes nothing, a raising subscriber leaves `remember()`'s return value unchanged; `create_external_user` success/failure; oauth2 `_publish_login` is called from both login sites and not from `_token_session_claims`
```
**Why** — Establish the interface and constraints for this declared deliverable. Assert the task-specific behavior and preserve existing regressions.

### FILL IN checklist

- [ ] `navigator_auth/auth.py` — Complete bounded edits and verify against the module skeleton (AC5, AC6, AC8, AC9, AC10, AC11, AC12).
- [ ] `navigator_auth/conf.py` — Complete bounded edits and verify against the module skeleton (AC5, AC6, AC8, AC9, AC10, AC11, AC12).
- [ ] `navigator_auth/backends/abstract.py` — Complete bounded edits and verify against the module skeleton (AC5, AC6, AC8, AC9, AC10, AC11, AC12).
- [ ] `navigator_auth/backends/external.py` — Complete bounded edits and verify against the module skeleton (AC5, AC6, AC8, AC9, AC10, AC11, AC12).
- [ ] `navigator_auth/backends/oauth2/backend.py` — Complete bounded edits and verify against the module skeleton (AC5, AC6, AC8, AC9, AC10, AC11, AC12).
- [ ] `navigator_auth/handlers/users/user.py` — Complete bounded edits and verify against the module skeleton (AC5, AC6, AC8, AC9, AC10, AC11, AC12).
- [ ] `navigator_auth/handlers/users/role.py` — Complete bounded edits and verify against the module skeleton (AC5, AC6, AC8, AC9, AC10, AC11, AC12).
- [ ] `tests/unit/handlers/test_user_manager_events.py` — Complete the test observations and fixtures (AC5, AC6, AC8, AC9, AC10, AC11, AC12).
- [ ] `tests/unit/handlers/test_user_role_handler.py` — Complete the test observations and fixtures (AC5, AC6, AC8, AC9, AC10, AC11, AC12).
- [ ] `tests/unit/backends/test_login_events.py` — Complete the test observations and fixtures (AC5, AC6, AC8, AC9, AC10, AC11, AC12).

## Acceptance Criteria

- [ ] **AC5** — On application cleanup, pending event tasks are awaited for at most the drain timeout and the rest are cancelled.
- [ ] **AC6** — `AUTH_EVENT_SUBSCRIBERS` wires handlers by `module:function` path through `wire_events`. An invalid value is logged and the application still starts.
- [ ] **AC8** — A user created through `PUT`/`POST /api/v1/users` publishes exactly one `UserCreated` per created row, with `created_by` = the acting user. A failed write publishes nothing.
- [ ] **AC9** — An owner editing their own row publishes `ProfileUpdated`; any other edit of a user row and every committed role change publish `UserUpdated`, both with `changed_fields` and `actor_user_id`.
- [ ] **AC10** — A successful `create_external_user` publishes `ExternalUserCreated` with `provider` = the backend's service name; a failed one publishes nothing.
- [ ] **AC11** — Every login that creates a session (all `remember()` callers, oauth2 browser login with and without 2FA) publishes one `UserLoggedIn`; anonymous `NoAuth` sessions, per-request API-key/Troc authentication and the oauth2 token endpoint publish none.
- [ ] **AC12** — With no subscriber configured, login and user creation behave exactly as before; their existing tests pass unchanged.
- [ ] Task-specific validation commands pass; existing behavior remains supported.

## Validation Commands

- `pytest tests/unit/handlers/test_user_manager_events.py -q`
- `pytest tests/unit/handlers/test_user_role_handler.py -q`
- `pytest tests/unit/backends/test_login_events.py -q`
- `pytest tests/unit/handlers/test_user_manager_write_envelope.py -q`
- `pytest tests/unit/handlers/test_guard_model_view_hooks.py -q`

## Test Specification

- `tests/unit/handlers/test_user_manager_events.py` — AC8, AC9: PUT 201 → one `UserCreated` per row (bulk), owner PATCH → `ProfileUpdated` with the client keys, superuser PATCH/POST-update on another row → `UserUpdated` with `actor_user_id`, failed write → no event, the HTTP response is unchanged
- `tests/unit/handlers/test_user_role_handler.py` — AC9: a committed role change publishes `UserUpdated` with `changed_fields` = payload columns; a refused change publishes nothing
- `tests/unit/backends/test_login_events.py` — AC10, AC11: `remember()` publishes `UserLoggedIn` (backend, auth_method), NoAuth publishes nothing, a raising subscriber leaves `remember()`'s return value unchanged; `create_external_user` success/failure; oauth2 `_publish_login` is called from both login sites and not from `_token_session_claims`
- `tests/unit/handlers/test_user_manager_write_envelope.py` — Existing regression/smoke coverage; preserve all assertions.
- `tests/unit/handlers/test_guard_model_view_hooks.py` — Existing regression/smoke coverage; preserve all assertions.

## Agent Instructions

1. Work in the feature worktree provisioned by sdd-start. Read the spec completely.
2. Confirm dependencies are done in `sdd/tasks/index/auth-event-bus.json` and re-verify the Codebase Contract and anchor counts.
3. Mark this task in progress through the SDD workflow. Implement the declared files and complete every FILL IN marker.
4. Run the Validation Commands and record test logs under artifacts/logs/. Stage only declared files and commit.
5. Finalize using `parrot sdd task finalize` with actual implementation HEAD and completion evidence.

## Completion Note

**Done with issues (verification: partial).** Merged by the engine; lint commit `4471df5`.

- Event publishing at every listed site, `AUTH_EVENT_SUBSCRIBERS`, drain on cleanup; source diff reviewed, no fixes.
- Contract targets without `tests/test_basic_auth.py`: 83 passed, 4 skipped (PostgreSQL).
- Merge-tier validation RED: database errors in `test_basic_auth` plus the leaked-`ClientSession` warning
  failing an unrelated test (see TASK-257). Live login flows are unverified; re-run on a host with PostgreSQL.
- Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 387s
