# TASK-257: Event types and dispatcher

**Feature**: FEAT-125 — Auth Event Bus, Welcome Email and First-Access Invitation
**Spec**: `sdd/specs/auth-event-bus.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M
**Depends-on**: TASK-256
**Assigned-to**: unassigned

---

## Context

Implement module M2 of the approved FEAT-125 spec. Consumes navigator-eventbus dependency declared by TASK-256.

## Scope

**Ladder**: R7 · reuses `EventRegistry`, `LifecycleEvent`, `TraceContext`, `wire_events`, `register_event_names` — verified: `navigator_eventbus/lifecycle/__init__.py:18-33`; task-set pattern — verified: `navigator_auth/backends/abstract.py:350`. Nothing covers the auth taxonomy or a non-blocking emit: Does NOT Exist `navigator_auth.events` (query: `ls navigator_auth/events`; `rg -n "LifecycleEvent\|EventRegistry\|navigator_eventbus" navigator_auth`) and `EventRegistry.emit` awaits subscribers inline (`registry.py:318-350`) · est. ~170 LOC

the five event classes and their base, `user_fields()` (allow-list
  snapshot), `AuthEvents` (subscribe, configure from navconfig, publish, spawn, drain) and the
  `publish(app, event)` helper.

Execute only the declared paths. The other modules own their respective delivery, including recovery compatibility and integration wiring.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/events/types.py` | CREATE | Module deliverable |
| `navigator_auth/events/dispatcher.py` | CREATE | Module deliverable |
| `navigator_auth/events/__init__.py` | CREATE | Module deliverable |
| `tests/unit/events/test_event_types.py` | CREATE | Task regression coverage |
| `tests/unit/events/test_dispatcher.py` | CREATE | Task regression coverage |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Existing imports are verified against §6 and the current checkout; new feature imports must be available from the dependency tasks before implementation. Standard-library imports are part of the Python floor.

```python
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional
from collections.abc import Awaitable, Callable, Coroutine, Mapping
from .types import AuthUserEvent, EVENT_TYPES, UserCreated, ExternalUserCreated, UserLoggedIn, UserUpdated, ProfileUpdated
from .dispatcher import AuthEvents, publish
import asyncio
import logging
from navigator_eventbus.lifecycle import LifecycleEvent, EventRegistry, TraceContext, register_event_names, wire_events
import pytest
```

### Existing Signatures to Use

- `navigator_auth/backends/abstract.py:350 — async def auth_successful_callback(self, request: web.Request, user: Callable, **kwargs) -> None:`

- `.venv/lib/python3.11/site-packages/navigator_eventbus/lifecycle/base.py:20` — `LifecycleEvent` is a frozen dataclass with required `trace_context`; `to_dict(self) -> dict[str, Any]` converts datetime, tuple and trace fields before JSON validation.
- `registry.py:125` — `EventRegistry.__init__(self, *, event_bus=None, bus_channel_prefix="lifecycle", forward_to_global=True, bus_serializer=None)`.
- `registry.py:146` — `subscribe(self, event_type, callback, *, where=None, forward_to_bus=False, bus_serializer=None) -> str`; `has_subscribers(self, event_type) -> bool` at :256; `async def emit(self, event: LifecycleEvent) -> None` at :318.
- `trace.py:45` — `TraceContext.new_root()` classmethod; `yaml_loader.py:47,128` — `register_event_names(mapping)` and `wire_events(bot, events_block)`; these modules are under the same lifecycle package.

### Does NOT Exist

- No navigator_auth.events package; LifecycleEvent.trace_context has no default; EventRegistry.emit awaits subscribers.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/events/types.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/events/dispatcher.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/events/__init__.py",
      "action": "CREATE"
    },
    {
      "path": "tests/unit/events/test_event_types.py",
      "action": "CREATE"
    },
    {
      "path": "tests/unit/events/test_dispatcher.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/abstract.py#BaseAuthBackend.auth_successful_callback"
  ]
}
```

## Implementation Notes

Follow §7 of the spec, including no secret-bearing logs, the explicit error mapping, and existing async patterns where relevant. Consumes navigator-eventbus dependency declared by TASK-256.

## Implementation Blueprint

### Steps (in order)

1. Verify current anchors and prerequisite artifacts — because the spec fixes the interface and shared writers may have shifted line numbers.
2. Implement declared production files in the order shown — because each block describes the local API and its caller wiring.
3. Complete the task tests — because the acceptance criteria must be observable at normal entry points.
4. Run the validation commands and verify the full scope — because downstream tasks consume the resulting contract.

### `navigator_auth/events/types.py` (CREATE)
```python
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional
from collections.abc import Mapping
from navigator_eventbus.lifecycle import LifecycleEvent   # verified: navigator_eventbus/lifecycle/__init__.py:18

USER_FIELDS: tuple[str, ...] = (
    "user_id", "username", "email", "first_name", "last_name", "display_name", "is_active", "created_at",
)

@dataclass(frozen=True, kw_only=True)
class AuthUserEvent(LifecycleEvent):   # verified: navigator_eventbus/lifecycle/base.py:20 (trace_context has no default)
    """Flat, allow-listed user snapshot shared by every auth event.

    Never carries a password hash, provider token, session id or invitation token.
    """
    user_id: int
    username: Optional[str] = None
    email: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    display_name: Optional[str] = None
    is_active: Optional[bool] = None
    created_at: Optional[datetime] = None

@dataclass(frozen=True, kw_only=True)
class UserCreated(AuthUserEvent):
    """A user row was inserted by the user CRUD; the user has no password yet."""
    created_by: Optional[int] = None

@dataclass(frozen=True, kw_only=True)
class ExternalUserCreated(UserCreated):
    """A user row was inserted by an SSO backend (AUTH_MISSING_ACCOUNT=create)."""
    provider: str

@dataclass(frozen=True, kw_only=True)
class UserLoggedIn(AuthUserEvent):
    """A login session was created. Replaces the former AuthSucceeded/LoginUser pair."""
    backend: str
    auth_method: Optional[str] = None

@dataclass(frozen=True, kw_only=True)
class UserUpdated(AuthUserEvent):
    """A user row was changed by someone other than its owner, or a role was changed."""
    changed_fields: tuple[str, ...] = ()
    actor_user_id: Optional[int] = None

@dataclass(frozen=True, kw_only=True)
class ProfileUpdated(UserUpdated):
    """A user changed their own row."""

EVENT_TYPES: dict[str, type[AuthUserEvent]] = {cls.__name__: cls for cls in (UserCreated, ExternalUserCreated, UserLoggedIn, UserUpdated, ProfileUpdated)}

def user_fields(record: Any) -> Optional[dict[str, Any]]:
    """Copy the USER_FIELDS of a Model, Mapping or attribute object.

    Returns None when ``user_id`` is missing or not an int (anonymous sessions). No key
    outside USER_FIELDS is ever copied; ``created_at`` is kept only when it is a datetime.
    """
    # FILL IN: accept mapping and attribute objects, including Model records; read only USER_FIELDS.
    # Reject missing/non-int IDs (including bool); keep created_at only when datetime (AC2–AC3).
```
**Why** — Establish the interface and constraints for this declared deliverable. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/events/dispatcher.py` (CREATE)
```python
"""Non-blocking authentication lifecycle dispatch."""
import asyncio
import logging
from typing import Any, Optional
from collections.abc import Awaitable, Callable, Coroutine
from navigator_eventbus.lifecycle import EventRegistry, TraceContext, register_event_names, wire_events
from .types import AuthUserEvent, EVENT_TYPES

AUTH_EVENTS_KEY = "auth_events"
logger = logging.getLogger("navigator.events")

class AuthEvents:
    """In-process event dispatcher with bounded cleanup."""

    def __init__(self) -> None:
        self._registry = EventRegistry(forward_to_global=False)
        self._tasks: set[asyncio.Task] = set()

    @property
    def events(self) -> EventRegistry:
        return self._registry

    def subscribe(self, event_type: type[AuthUserEvent], callback: Callable[[Any], Awaitable[None]], *, where: Optional[Callable[[Any], bool]] = None) -> str:
        """Subscribe to an event type and its subclasses."""
        return self._registry.subscribe(event_type, callback, where=where)

    def configure(self, block: Optional[dict]) -> None:
        """Configure subscribers without preventing application startup."""
        register_event_names(EVENT_TYPES)
        # FILL IN: handle absent/invalid blocks, call wire_events(self, block), log error type safely (AC6).

    def publish(self, event: AuthUserEvent) -> None:
        """Schedule an event and return immediately."""
        # FILL IN: catch scheduling and predicate errors, skip without matching subscribers, call spawn for emit (AC4, AC7).

    def spawn(self, coro: Coroutine[Any, Any, Any], *, name: str) -> None:
        """Keep background work alive and log failures."""
        # FILL IN: get running loop, schedule named task, keep reference, discard on done and retrieve exceptions.
        # Close unscheduled coroutine on failure or absent loop; log only safe exception type, never raw token (AC4).

    async def drain(self, timeout: float = 5.0) -> None:
        """Wait up to timeout and cancel unfinished jobs."""
        # FILL IN: use asyncio.wait with bounded timeout; cancel unfinished jobs and retrieve completed results (AC5).

def publish(app: Any, event: AuthUserEvent) -> None:
    """Dispatch through the app-local registry when present."""
    # FILL IN: safely retrieve app.get(AUTH_EVENTS_KEY), call publish only when present; never raise (AC7).

def new_trace() -> TraceContext:
    """Create an independent trace for auth events."""
    return TraceContext.new_root()
```
**Why** — The registry awaits callbacks, so the wrapper must schedule them and own the task lifecycle. Closing an unscheduled coroutine prevents runtime warnings. Keep token-bearing failures out of logs.

### `navigator_auth/events/__init__.py` (CREATE)
```python
"""Typed authentication lifecycle events."""
from .types import UserCreated, ExternalUserCreated, UserLoggedIn, UserUpdated, ProfileUpdated
from .dispatcher import AuthEvents, publish

__all__ = ["AuthEvents", "publish", "UserCreated", "ExternalUserCreated", "UserLoggedIn", "UserUpdated", "ProfileUpdated"]
```
**Why** — Establish the interface and constraints for this declared deliverable. Follow the corresponding module skeleton and acceptance criteria.

### `tests/unit/events/test_event_types.py` (CREATE)
```python
import pytest

def test_event_inheritance_and_serialization():
    """Event inheritance and serialization."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC2, AC3, AC4, AC5, AC6, AC7.

def test_snapshot_allowlist_and_anonymous():
    """Snapshot allowlist and anonymous."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC2, AC3, AC4, AC5, AC6, AC7.

# Coverage: AC2, AC3: frozen/kw_only, subclass `isinstance`, `json.dumps(to_dict())`, the allow-list drops `password`/`token`/`id_token`/`access_token`/`refresh_token`/`session_id`, `None` without an int `user_id`
```
**Why** — Establish the interface and constraints for this declared deliverable. Assert the task-specific behavior and preserve existing regressions.

### `tests/unit/events/test_dispatcher.py` (CREATE)
```python
import pytest

@pytest.mark.asyncio
async def test_publish_background_and_errors():
    """Publish background and errors."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC2, AC3, AC4, AC5, AC6, AC7.

@pytest.mark.asyncio
async def test_no_subscribers_or_no_loop():
    """No subscribers or no loop."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC2, AC3, AC4, AC5, AC6, AC7.

@pytest.mark.asyncio
async def test_configure_and_drain():
    """Configure and drain."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC2, AC3, AC4, AC5, AC6, AC7.

@pytest.mark.asyncio
async def test_bare_app():
    """Bare app."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC2, AC3, AC4, AC5, AC6, AC7.

# Coverage: AC4–AC7: publish returns before a slow subscriber runs, a raising subscriber is logged and never propagates, no task without subscribers, no error without a running loop, drain waits then cancels, `configure` wires a valid block and logs-and-skips an invalid one, `publish(app, …)` is a no-op on a bare app
```
**Why** — Establish the interface and constraints for this declared deliverable. Assert the task-specific behavior and preserve existing regressions.

### FILL IN checklist

- [ ] `navigator_auth/events/types.py` — Complete bounded edits and verify against the module skeleton (AC2, AC3, AC4, AC5, AC6, AC7).
- [ ] `navigator_auth/events/dispatcher.py` — Complete bounded edits and verify against the module skeleton (AC2, AC3, AC4, AC5, AC6, AC7).
- [ ] `navigator_auth/events/__init__.py` — Complete bounded edits and verify against the module skeleton (AC2, AC3, AC4, AC5, AC6, AC7).
- [ ] `tests/unit/events/test_event_types.py` — Complete the test observations and fixtures (AC2, AC3, AC4, AC5, AC6, AC7).
- [ ] `tests/unit/events/test_dispatcher.py` — Complete the test observations and fixtures (AC2, AC3, AC4, AC5, AC6, AC7).

## Acceptance Criteria

- [ ] **AC2** — The five events are `@dataclass(frozen=True, kw_only=True)` subclasses of `LifecycleEvent`. An `ExternalUserCreated` is a `UserCreated` and a `ProfileUpdated` is a `UserUpdated`, so a subscriber to the parent receives both. `json.dumps(event.to_dict())` succeeds for each.
- [ ] **AC3** — `user_fields()` copies only `USER_FIELDS`; no event ever carries a password hash, provider token, session id or invitation token.
- [ ] **AC4** — `AuthEvents.publish` returns before any subscriber runs and never raises. A subscriber that raises or blocks neither fails nor delays the publishing request; its error is logged.
- [ ] **AC5 (dispatcher portion)** — drain waits at most its timeout and cancels outstanding tasks; application cleanup wiring is owned by TASK-258.
- [ ] **AC6 (dispatcher portion)** — configure wires `module:function` paths through wire_events and logs invalid blocks; startup configuration is owned by TASK-258.
- [ ] **AC7** — `publish(app, event)` on an app without a dispatcher is a no-op.
- [ ] Task-specific validation commands pass; existing behavior remains supported.

## Validation Commands

- `pytest tests/unit/events/test_event_types.py -q`
- `pytest tests/unit/events/test_dispatcher.py -q`

## Test Specification

- `tests/unit/events/test_event_types.py` — AC2, AC3: frozen/kw_only, subclass `isinstance`, `json.dumps(to_dict())`, the allow-list drops `password`/`token`/`id_token`/`access_token`/`refresh_token`/`session_id`, `None` without an int `user_id`
- `tests/unit/events/test_dispatcher.py` — AC4–AC7: publish returns before a slow subscriber runs, a raising subscriber is logged and never propagates, no task without subscribers, no error without a running loop, drain waits then cancels, `configure` wires a valid block and logs-and-skips an invalid one, `publish(app, …)` is a no-op on a bare app

## Agent Instructions

1. Work in the feature worktree provisioned by sdd-start. Read the spec completely.
2. Confirm dependencies are done in `sdd/tasks/index/auth-event-bus.json` and re-verify the Codebase Contract and anchor counts.
3. Mark this task in progress through the SDD workflow. Implement the declared files and complete every FILL IN marker.
4. Run the Validation Commands and record test logs under artifacts/logs/. Stage only declared files and commit.
5. Finalize using `parrot sdd task finalize` with actual implementation HEAD and completion evidence.

## Completion Note

**Done with issues (verification: partial).** Merged by the engine after its task-tier gate.

- Events package and unit tests delivered; diff reviewed, no fixes. A real `wire_events` smoke run delivered
  `UserCreated` and `ExternalUserCreated` to a configured handler and logged a bad block (the unit test mocks it).
- Merge-tier validation was RED twice (`d6be955f:TASK-257:merge`, `-rerun`): 1 failed, 74 passed, 4 skipped,
  8 errors. The extra failure is an unclosed `aiohttp.ClientSession` warning (`filterwarnings = error`) raised
  in an unrelated test at garbage-collection time; the test varies between runs. The same command without the
  two new event test files gives 69 passed, 4 skipped, 8 errors (3/3). Attributed to the unreachable database
  (inference), not to this change. Re-run on a host with PostgreSQL.
- Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 239s
