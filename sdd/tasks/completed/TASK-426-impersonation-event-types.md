# TASK-426: Impersonation event types

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 2 (G6). The record functions (TASK-429), the bus forwarder (TASK-430) and the audit listener
(TASK-435) all publish or subscribe to these three frozen events. `UserImpersonated` stays in place: TASK-437 removes it
when its last publisher is gone.

---

## Scope

**Ladder**: R7 · reuses `AuthUserEvent` (navigator_auth/events/types.py:23) · est. ~30 LOC

- Add `ImpersonationEvent`, `ImpersonationStarted` and `ImpersonationEnded` to `navigator_auth/events/types.py`.
- Register the three in `EVENT_TYPES` and export them from `navigator_auth/events/__init__.py`.
- Add `test_event_fields` to `tests/unit/events/test_event_types.py`.

**NOT in scope**: publishing the events, removing `UserImpersonated`, `attach_bus`, the audit listener.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/events/types.py` | MODIFY | three dataclasses and their `EVENT_TYPES` entries |
| `navigator_auth/events/__init__.py` | MODIFY | export the three classes |
| `tests/unit/events/test_event_types.py` | MODIFY | `test_event_fields` |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from navigator_auth.events.types import AuthUserEvent, EVENT_TYPES, user_fields   # verified: navigator_auth/events/types.py:23, :82, :95
from navigator_auth.events.dispatcher import AuthEvents, new_trace               # verified: navigator_auth/events/dispatcher.py:21, :130
from navigator_eventbus.lifecycle import TraceContext                            # verified: tests/unit/events/test_event_types.py:9
# already imported at the top of navigator_auth/events/types.py: dataclass, datetime, Optional, Any, Mapping
```

### Existing Signatures to Use
```python
# navigator_auth/events/types.py:23
@dataclass(frozen=True, kw_only=True)
class AuthUserEvent(LifecycleEvent):
    user_id: int                       # required, keyword only
    username: Optional[str] = None     # ... email, first_name, last_name, display_name, is_active, created_at: all optional

# navigator_auth/events/types.py:75 — stays untouched in this task
class UserImpersonated(AuthUserEvent):
    actor_user_id: int
    duration: int

# navigator_auth/events/types.py:82
EVENT_TYPES: dict[str, type[AuthUserEvent]] = {cls.__name__: cls for cls in (...)}

# every event needs trace_context=...; event.to_dict() returns a JSON-serializable dict (tests/unit/events/test_event_types.py:45)
```

### Does NOT Exist
- ~~`ImpersonationStarted.duration`~~ — the started event carries `expires_at`, not a duration
- ~~a `session_id` / `token` field on any event~~ — must not be added: the `impersonation_id` is not a session id (spec §6)
- ~~`ImpersonationExpired`~~ — there is no event on natural expiry (spec Non-Goals)
- ~~`navigator_auth.events.impersonation`~~ — no new module; the classes live in `types.py`

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/events/types.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/events/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/events/test_event_types.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/events/types.py#AuthUserEvent",
    "sym:navigator_auth/events/types.py#UserImpersonated"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- The three classes are `frozen=True, kw_only=True` like every other event: the new required fields follow optional base fields, which only works keyword-only.
- Field names and types are fixed by spec §3 Module 2. `ended_by` is the only optional field.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Add the three classes above `EVENT_TYPES` — *why*: `EVENT_TYPES` is built from the class objects at import time, so they must exist first.
2. Add the three names to the `EVENT_TYPES` tuple — *why*: `AuthEvents.configure` registers event names from it, so configured subscribers can name them.
3. Export them from `navigator_auth/events/__init__.py` — *why*: applications import events from the package, as `wiki/events/auth-events.md` shows.
4. Write `test_event_fields` and run the Validation Commands.

### `navigator_auth/events/types.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'EVENT_TYPES: dict[str, type[AuthUserEvent]] = {' navigator_auth/events/types.py)
# BEFORE — insert above `EVENT_TYPES: dict[str, type[AuthUserEvent]] = {` (verified: navigator_auth/events/types.py:82)
@dataclass(frozen=True, kw_only=True)
class ImpersonationEvent(AuthUserEvent):
    """Base of the impersonation events; subscribe to it to receive both. The user fields are the target's."""

    impersonation_id: str
    kind: str
    actor_user_id: int


@dataclass(frozen=True, kw_only=True)
class ImpersonationStarted(ImpersonationEvent):
    """An impersonation became usable. There is no event when it expires: use ``expires_at``."""

    expires_at: datetime


@dataclass(frozen=True, kw_only=True)
class ImpersonationEnded(ImpersonationEvent):
    """A started impersonation was ended before its expiry."""

    end_reason: str
    ended_by: Optional[int] = None


# occurrences: 1 (verified: grep -cF 'UserImpersonated,' navigator_auth/events/types.py)
# AFTER — insert below `UserImpersonated,` (verified: navigator_auth/events/types.py:90)
        ImpersonationEvent,
        ImpersonationStarted,
        ImpersonationEnded,
```
**Why**: Spec §3 Module 2 fixes names, bases and fields. Keep two blank lines between top-level classes. Do not touch `UserImpersonated`.

### `navigator_auth/events/__init__.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'from .types import (' navigator_auth/events/__init__.py)
# AFTER — insert below `from .types import (` (verified: navigator_auth/events/__init__.py:4)
    ImpersonationEnded,
    ImpersonationEvent,
    ImpersonationStarted,

# occurrences: 1 (verified: grep -cF '"ProfileUpdated",' navigator_auth/events/__init__.py)
# AFTER — insert below `"ProfileUpdated",` (verified: navigator_auth/events/__init__.py:19)
    "ImpersonationEvent",
    "ImpersonationStarted",
    "ImpersonationEnded",
```
**Why**: The import list is alphabetical; `__all__` lists events in declaration order.

### `tests/unit/events/test_event_types.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'def test_snapshot_allowlist_and_anonymous() -> None:' tests/unit/events/test_event_types.py)
# BEFORE — insert above `def test_snapshot_allowlist_and_anonymous() -> None:` (verified: tests/unit/events/test_event_types.py:55); extend the existing `from navigator_auth.events.types import (` list with the three classes and EVENT_TYPES
@pytest.mark.asyncio
async def test_event_fields() -> None:
    """Both subclasses are frozen, serializable, registered, and reach a listener of the base type."""
    trace = TraceContext.new_root()
    expires_at = datetime.now(timezone.utc)
    started = ImpersonationStarted(
        trace_context=trace, user_id=42, impersonation_id="2b715c9a-7fea-4631-8b47-c00599fc985a",
        kind="jwt", actor_user_id=17, expires_at=expires_at,
    )
    ended = ImpersonationEnded(
        trace_context=trace, user_id=42, impersonation_id=started.impersonation_id,
        kind="jwt", actor_user_id=17, end_reason="deleted", ended_by=17,
    )
    # FILL IN: assert isinstance of ImpersonationEvent, json.dumps(event.to_dict()) works, FrozenInstanceError on
    #   assignment, EVENT_TYPES has the three names, and to_dict() has no key named token, session_id or jti
    #   — bounded by spec §4 test_event_fields
    # FILL IN: subscribe one callback to ImpersonationEvent on a fresh AuthEvents(), publish both events,
    #   await dispatcher.drain(), assert the callback received exactly [started, ended]
    #   — bounded by AuthEvents.subscribe "an event type and its subclasses" (dispatcher.py:34)
```
**Why**: The file already imports `json`, `FrozenInstanceError`, `datetime`, `timezone`, `pytest` and `TraceContext`; add `AuthEvents` from `navigator_auth.events.dispatcher`.

### FILL IN checklist
- [ ] `test_event_types.py::test_event_fields` — assertions on type, serialization, immutability, registration and base-type delivery; bounded by spec §4 `test_event_fields`

---

## Acceptance Criteria

- [ ] `from navigator_auth.events import ImpersonationEvent, ImpersonationStarted, ImpersonationEnded` works
- [ ] `EVENT_TYPES` holds the three new names and still holds `UserImpersonated`
- [ ] `ImpersonationStarted` requires `expires_at`; `ImpersonationEnded` requires `end_reason` and defaults `ended_by` to `None`
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/unit/events/test_event_types.py -q`
- `pytest tests/unit/events/test_dispatcher.py -q`

---

## Test Specification

See the `tests/unit/events/test_event_types.py` block of the blueprint: one test, `test_event_fields`. The existing tests of the file must keep passing unchanged.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug short-lived-tokens --feature-id FEAT-149`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/short-lived-tokens.json`
4. **Verify the Codebase Contract** before writing any code; if something moved, update the contract first.
   Never reference an import, attribute or method that is not in the contract without verifying it exists
5. **Update status** in `sdd/tasks/index/short-lived-tokens.json` → `"in-progress"` and commit only that index file
6. **Implement** — start from the Implementation Blueprint blocks, complete every `FILL IN` marker, and never
   change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands, one file at a time
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-426 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-426
- Feature: short-lived-tokens
- Implementation SHA: 094636874ebad7c4fbf6e4b99592f16574680a47
- Closed at (UTC): 2026-12-29T01:01:23+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 91s · Tokens: n/a |
