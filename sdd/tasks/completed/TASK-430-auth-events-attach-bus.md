# TASK-430: AuthEvents.attach_bus forwards impersonation events

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-426
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 3 (G6). An application that owns a `navigator_eventbus` `EventBus` calls
`auth.events.attach_bus(bus)` once; from then on both impersonation events reach the bus as `auth.ImpersonationStarted`
and `auth.ImpersonationEnded` with a small fixed payload. Nothing else is forwarded.

---

## Scope

**Ladder**: R2 · reuses `AuthEvents.subscribe` (navigator_auth/events/dispatcher.py:34) · est. ~25 LOC

- `AuthEvents.attach_bus(bus)` plus one private listener and one private payload builder.
- Tests `test_attach_bus` and `test_attach_bus_failure` in `tests/unit/events/test_dispatcher.py`.

**NOT in scope**: calling `attach_bus` from `AuthHandler` (the application does it); bus lifecycle or transport; forwarding any other event.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/events/dispatcher.py` | MODIFY | `attach_bus`, `_forward`, `_bus_payload` |
| `tests/unit/events/test_dispatcher.py` | MODIFY | two tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from navigator_auth.events.types import ImpersonationEnded, ImpersonationEvent, ImpersonationStarted   # created by TASK-426
from navigator_eventbus.evb import EventBus      # type annotation only, under TYPE_CHECKING (spec §6)
from datetime import timezone
from unittest.mock import AsyncMock              # verified: tests/test_session_invalidation.py:9
# already imported in dispatcher.py (lines 3-15): asyncio, logging, Awaitable, Callable, Coroutine, Any, Optional,
#   EventRegistry, TraceContext, register_event_names, wire_events, EVENT_TYPES, AuthUserEvent
```

### Existing Signatures to Use
```python
# navigator_auth/events/dispatcher.py
class AuthEvents:                                              # line 21
    def __init__(self) -> None:                                # line 24; sets self._registry and self._tasks
    def subscribe(self, event_type, callback, *, where=None) -> str:   # line 34 — "an event type and its subclasses"
    def configure(self, block: Optional[dict]) -> None:        # line 44
    def publish(self, event: AuthUserEvent) -> None:           # schedules registry.emit(event) as a background task
    async def drain(self, timeout: float = 5.0) -> None:       # bounds shutdown
logger = logging.getLogger("navigator.events")                 # line 18

# navigator_eventbus/evb.py (installed 0.4.1; signature read with inspect)
async def emit(self, event_type: str, payload: Dict[str, Any], **kwargs) -> int
```

### Does NOT Exist
- ~~`self._registry.attach_bus(bus)` as the implementation~~ — the registry method exists but must NOT be used: its forwarding is per subscription and would enable other configured events or duplicate notifications
- ~~forwarding `event.to_dict()`~~ — forbidden; the payload is an explicit allow-list
- ~~`AuthEvents.detach_bus`~~ — not in the spec; reattachment replaces the destination
- ~~a second subscription on reattach~~ — subscribe once

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/events/dispatcher.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/events/test_dispatcher.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/events/dispatcher.py#AuthEvents",
    "sym:navigator_auth/events/dispatcher.py#AuthEvents.subscribe",
    "sym:navigator_auth/events/dispatcher.py#AuthEvents.publish"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Payload keys, exactly: `impersonation_id`, `kind`, `actor_user_id`, `user_id`, plus `expires_at` (UTC ISO 8601) for a start or `end_reason` and `ended_by` for an end.
- Match the event by exact type (`type(event) is ...`); an unknown subclass is skipped.
- A failing `bus.emit` is logged by exception type only and never reaches the publisher.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Add the two attributes in `__init__` — *why*: the listener reads the current bus at emit time, so reattaching only swaps a reference.
2. Add `attach_bus`, `_forward` and `_bus_payload` above `configure` — *why*: the spec anchors the method at `configure` (dispatcher.py:44).
3. Write the tests; run the Validation Commands.

### `navigator_auth/events/dispatcher.py` (MODIFY)
```python
# imports: add `from datetime import timezone` and `from typing import TYPE_CHECKING`; extend the `.types` import
# occurrences: 1 (verified: grep -cF 'from .types import EVENT_TYPES, AuthUserEvent' navigator_auth/events/dispatcher.py)
# REPLACE `from .types import EVENT_TYPES, AuthUserEvent` (verified: navigator_auth/events/dispatcher.py:15)
from .types import EVENT_TYPES, AuthUserEvent, ImpersonationEnded, ImpersonationEvent, ImpersonationStarted

if TYPE_CHECKING:
    from navigator_eventbus.evb import EventBus

# occurrences: 1 (verified: grep -cF 'self._tasks: set[asyncio.Task[Any]] = set()' navigator_auth/events/dispatcher.py)
# AFTER — insert below `self._tasks: set[asyncio.Task[Any]] = set()` (verified: navigator_auth/events/dispatcher.py:27)
        self._bus: Any = None
        self._bus_subscription: Optional[str] = None

# occurrences: 1 (verified: grep -cF 'def configure(self, block: Optional[dict]) -> None:' navigator_auth/events/dispatcher.py)
# BEFORE — insert above `def configure(self, block: Optional[dict]) -> None:` (verified: navigator_auth/events/dispatcher.py:44)
    def attach_bus(self, bus: "EventBus") -> None:
        """Forward impersonation events to ``bus`` as ``auth.<EventClass>``.

        Subscribe once to ImpersonationEvent through AuthEvents.subscribe. The listener awaits
        the current bus.emit inside the existing background dispatch. Reattachment replaces the
        destination. Support attachment before or after startup. Catch failures by type only.
        Never attach this bus to the shared registry. Its forwarding is per subscription and
        could enable other configured events or duplicate the same notification.
        """
        self._bus = bus
        if self._bus_subscription is None:
            self._bus_subscription = self.subscribe(ImpersonationEvent, self._forward)

    async def _forward(self, event: ImpersonationEvent) -> None:
        """Emit one allow-listed payload to the attached bus; never raise."""
        bus = self._bus
        try:
            payload = self._bus_payload(event)
            if bus is None or payload is None:
                return
            await bus.emit(f"auth.{type(event).__name__}", payload)
        except Exception as exc:  # pylint: disable=W0703
            logger.error("Auth event bus forward skipped after %s", type(exc).__name__)

    @staticmethod
    def _bus_payload(event: ImpersonationEvent) -> Optional[dict]:
        """Return the bus payload of a known impersonation event, or None for any other type."""
        base = {
            "impersonation_id": event.impersonation_id,
            "kind": event.kind,
            "actor_user_id": event.actor_user_id,
            "user_id": event.user_id,
        }
        if type(event) is ImpersonationStarted:
            return {**base, "expires_at": event.expires_at.astimezone(timezone.utc).isoformat()}
        if type(event) is ImpersonationEnded:
            return {**base, "end_reason": event.end_reason, "ended_by": event.ended_by}
        return None
```
**Why**: The docstring of `attach_bus` is the spec skeleton, verbatim. Subscribing through `AuthEvents.subscribe` keeps delivery inside the existing background task, so `drain` bounds it at shutdown.

### `tests/unit/events/test_dispatcher.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def test_bare_app(caplog: pytest.LogCaptureFixture) -> None:' tests/unit/events/test_dispatcher.py)
# BEFORE — insert above the `@pytest.mark.asyncio` line that decorates `test_bare_app` (verified: tests/unit/events/test_dispatcher.py:131)
# new imports: from datetime import datetime, timedelta, timezone; from unittest.mock import AsyncMock;
#   ImpersonationEnded, ImpersonationStarted and UserCreated from navigator_auth.events.types
def _impersonation(cls, **extra):
    return cls(
        trace_context=dispatcher_module.new_trace(), user_id=42, username="private-name", email="p@example.test",
        impersonation_id="2b715c9a-7fea-4631-8b47-c00599fc985a", kind="jwt", actor_user_id=17, **extra,
    )


@pytest.mark.asyncio
async def test_attach_bus() -> None:
    """Both events reach the bus once with the allow-listed payload; nothing else is forwarded."""
    dispatcher, first, second = AuthEvents(), AsyncMock(), AsyncMock()
    dispatcher.attach_bus(first)
    dispatcher.attach_bus(second)  # reattachment replaces the destination
    expires_at = datetime(2030, 1, 1, 12, 0, tzinfo=timezone(timedelta(hours=2)))
    dispatcher.publish(_impersonation(ImpersonationStarted, expires_at=expires_at))
    dispatcher.publish(_impersonation(ImpersonationEnded, end_reason="deleted", ended_by=17))
    dispatcher.publish(event())  # UserCreated: never forwarded
    await dispatcher.drain()
    first.emit.assert_not_awaited()
    assert [call.args[0] for call in second.emit.await_args_list] == [
        "auth.ImpersonationStarted", "auth.ImpersonationEnded"]
    # FILL IN: assert the two payloads equal exactly the allow-listed dicts (expires_at ==
    #   "2030-01-01T10:00:00+00:00"; no username, email, trace or timestamp key) — bounded by spec §3 M3
    # FILL IN: a subclass of ImpersonationStarted defined in the test is not forwarded — "Skip unknown subclasses"


@pytest.mark.asyncio
async def test_attach_bus_failure(caplog: pytest.LogCaptureFixture) -> None:
    """A failing bus is logged by type and does not stop another subscriber or the publisher."""
    dispatcher, bus, seen = AuthEvents(), AsyncMock(), []
    bus.emit.side_effect = RuntimeError("secret-token-value")
    # FILL IN: subscribe an async callback appending to seen for ImpersonationEnded, attach the bus, publish one
    #   ended event, drain; assert seen has the event, "RuntimeError" is logged and "secret-token-value" is not
```
**Why**: The two tests are the ones named in spec §4 (`test_attach_bus`, `test_attach_bus_failure`).

### FILL IN checklist
- [ ] `test_attach_bus` — exact payload equality and the unknown-subclass case; bounded by spec §3 M3 allow-list
- [ ] `test_attach_bus_failure` — body; bounded by "Catch failures by type only"

---

## Acceptance Criteria

- [ ] Each published impersonation event calls `bus.emit("auth.<EventClass>", payload)` exactly once with the allow-listed payload (AC11)
- [ ] Reattaching replaces the bus without a second subscription; attaching works before and after other subscriptions exist
- [ ] A bus failure is logged by exception type and affects neither the request nor other subscribers
- [ ] No other event type reaches the bus
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/unit/events/test_dispatcher.py -q`
- `pytest tests/unit/events/test_event_types.py -q`

---

## Test Specification

See the `tests/unit/events/test_dispatcher.py` block: `test_attach_bus` and `test_attach_bus_failure`. Existing tests of the file stay unchanged.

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
9. **Close the task** with `parrot sdd task close TASK-430 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-430
- Feature: short-lived-tokens
- Implementation SHA: 480b5de25c63451c6e4bab7231d7894ace926bd9
- Closed at (UTC): 2026-12-29T02:11:02+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 96s · Tokens: n/a |
