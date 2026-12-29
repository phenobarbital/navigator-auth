# TASK-435: Audit listener for impersonation events

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-426, TASK-434
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 8 (G6, AC10). When `ENABLE_AUDIT_LOG` is on, each `ImpersonationStarted` and `ImpersonationEnded` event
is also written to the AuditLog with the acting administrator as the audited user. The table row stays the authority:
a failed audit write is logged and changes nothing else.

---

## Scope

**Ladder**: R2 · reuses `AuditLog.log` (navigator_auth/abac/audit.py:626) through the lookup of `_audit_entra_resource` (navigator_auth/auth.py:2400) · est. ~25 LOC

- `AuthHandler._audit_impersonation(event)`.
- Subscription in `setup()` when `ENABLE_AUDIT_LOG` is on.
- `auth_startup` resolves the AuditLog when auditing is on, also when login auditing is off.
- Test `test_audit_listener` in `tests/test_impersonation_tokens.py`.

**NOT in scope**: the events themselves, `attach_bus`, any new `AuditLog` method.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | listener, subscription, AuditLog resolution |
| `tests/test_impersonation_tokens.py` | MODIFY | `test_audit_listener` |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from .events import AuthEvents, UserCreated                         # verified: navigator_auth/auth.py:133 — add ImpersonationEvent, ImpersonationStarted to this line (created by TASK-426)
from .abac.audit import AuditLog, login_outcomes                    # verified: navigator_auth/auth.py:141 (already imported)
from .abac.policies import PolicyEffect                             # verified: navigator_auth/auth.py:2403 (imported inside _audit_entra_resource; do the same)
from .abac.policies.abstract import PolicyResponse                  # verified: navigator_auth/auth.py:2404
from types import SimpleNamespace                                   # stdlib; add at the top of auth.py if absent
# conf names already imported in auth.py: ENABLE_AUDIT_LOG (line 97), AUTH_EVENT_SUBSCRIBERS (line 83)
```

### Existing Signatures to Use
```python
# navigator_auth/abac/audit.py:626
async def log(self, answer: Any, status: str, user: Any, *, tenant=None, context=None) -> None:   # reads user.username and user.id

# navigator_auth/auth.py
async def auth_startup(self, app):        # line 284: `if login_failures or login_successes:` then resolves self._auditlog / self._owns_auditlog (lines 285-289)
def setup(self, app):                     # line 1735: `self.events.configure(AUTH_EVENT_SUBSCRIBERS)`; line 1761 subscribes UserCreated the same way
async def _audit_entra_resource(self, request, outcome, status) -> None:   # line 2400 — the pattern: PolicyResponse(effect=PolicyEffect.ALLOW, response=..., rule=..., actions=[...])
# AuthHandler.events is the AuthEvents dispatcher; self.app is the aiohttp application (set in setup)
```

### Does NOT Exist
- ~~`AuditLog.log_impersonation`~~ — use `AuditLog.log`
- ~~a real username, e-mail or user snapshot in the audit entry~~ — pass `SimpleNamespace(id=actor, username=str(actor))`
- ~~a second `AuditLog()` instance~~ — share the existing lookup, ownership (`_owns_auditlog`) and shutdown
- ~~an audit write that can fail the request~~ — the listener runs in the background dispatch and catches everything

---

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
      "path": "tests/test_impersonation_tokens.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.auth_startup",
    "sym:navigator_auth/auth.py#AuthHandler.setup",
    "sym:navigator_auth/auth.py#AuthHandler._audit_entra_resource",
    "sym:navigator_auth/abac/audit.py#AuditLog.log"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Rules: `auth.impersonation.started` and `auth.impersonation.ended`; status `"ALLOW"`.
- Message fields: record id, kind, actor, target, and for an end the reason and `ended_by`. Nothing else.
- When `ENABLE_AUDIT_LOG` is off there is no subscription and no AuditLog is created for this purpose.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Add `_audit_impersonation` next to `_audit_entra_resource` — *why*: both write one secret-free decision record and share the AuditLog lookup.
2. Subscribe in `setup()` after `configure` — *why*: the dispatcher exists there and `UserCreated` is subscribed the same way.
3. Widen the condition in `auth_startup` — *why*: with login auditing off `self._auditlog` would otherwise stay unset and every write would fail.
4. Write the test; run the Validation Commands.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def _audit_entra_resource(self, request: web.Request, outcome: str, status: int) -> None:' navigator_auth/auth.py)
# BEFORE — insert above `async def _audit_entra_resource(self, request: web.Request, outcome: str, status: int) -> None:` (verified: navigator_auth/auth.py:2400)
    async def _audit_impersonation(self, event: ImpersonationEvent) -> None:
        """Use PolicyResponse with ALLOW and rule auth.impersonation.started or auth.impersonation.ended.

        Pass SimpleNamespace(id=event.actor_user_id, username=str(event.actor_user_id)) so
        AuditLog persists the actor id without a real username. Include record id, kind,
        actor, target and applicable end reason and ended_by. Never include user snapshots.
        Share the existing AuditLog lookup, ownership and shutdown logic, even when login
        auditing is disabled. Catch and log failures by type without affecting the request.
        """
        try:
            from .abac.policies import PolicyEffect
            from .abac.policies.abstract import PolicyResponse

            started = isinstance(event, ImpersonationStarted)
            fields = {
                "impersonation_id": event.impersonation_id,
                "kind": event.kind,
                "actor": event.actor_user_id,
                "target": event.user_id,
            }
            if not started:
                fields.update(end_reason=event.end_reason, ended_by=event.ended_by)
            rule = "auth.impersonation.started" if started else "auth.impersonation.ended"
            answer = PolicyResponse(
                effect=PolicyEffect.ALLOW,
                response=rule + " " + " ".join(f"{key}={value}" for key, value in fields.items()),
                rule=rule,
                actions=["auth:impersonate"],
            )
            pdp = self.app.get("abac") or getattr(self.app.get("security"), "pdp", None)
            auditlog = getattr(pdp, "_auditlog", None) or self._auditlog
            actor = SimpleNamespace(id=event.actor_user_id, username=str(event.actor_user_id))
            await auditlog.log(answer, "ALLOW", actor)
        except Exception as error:  # pylint: disable=W0703  # audit must never break a request
            self.logger.warning("Impersonation audit failed: %s", type(error).__name__)

# occurrences: 1 (verified: grep -cF 'self.events.configure(AUTH_EVENT_SUBSCRIBERS)' navigator_auth/auth.py)
# AFTER — insert below `self.events.configure(AUTH_EVENT_SUBSCRIBERS)` (verified: navigator_auth/auth.py:1735)
        if ENABLE_AUDIT_LOG:
            self.events.subscribe(ImpersonationEvent, self._audit_impersonation)

# occurrences: 1 (verified: grep -cF 'if login_failures or login_successes:' navigator_auth/auth.py)
# REPLACE `if login_failures or login_successes:` (verified: navigator_auth/auth.py:284)
        if login_failures or login_successes or ENABLE_AUDIT_LOG:
```
**Why**: The docstring is the spec skeleton. Every field value is an id, a fixed word or a UUID, so the message needs no escaping. The `auth_startup` block below the changed condition (lines 285-289) stays as it is: it already prefers the ABAC AuditLog and records ownership for shutdown.

### `tests/test_impersonation_tokens.py` (MODIFY)
```python
# occurrences: 1 (verify after TASK-434: grep -cF 'async def test_jwt_request_is_ephemeral(monkeypatch):' tests/test_impersonation_tokens.py)
# AFTER — append at the end of the file. New imports: from types import SimpleNamespace;
#   from navigator_auth.events.dispatcher import new_trace;
#   from navigator_auth.events.types import ImpersonationEnded, ImpersonationStarted
@pytest.mark.asyncio
async def test_audit_listener(monkeypatch, caplog):
    """Both events are written with the actor id as the audited user; a failing AuditLog is only logged."""
    auditlog = SimpleNamespace(log=AsyncMock())
    auth = _auth(monkeypatch, app={}, _auditlog=auditlog)
    common = {"trace_context": new_trace(), "user_id": 42, "username": "private-name",
              "impersonation_id": "2b715c9a-7fea-4631-8b47-c00599fc985a", "kind": "jwt", "actor_user_id": 17}
    await auth._audit_impersonation(ImpersonationStarted(expires_at=_deadline(900), **common))
    await auth._audit_impersonation(ImpersonationEnded(end_reason="deleted", ended_by=17, **common))
    (started, status, user), (ended, _, _) = (call.args for call in auditlog.log.await_args_list)
    assert (started.rule, ended.rule) == ("auth.impersonation.started", "auth.impersonation.ended")
    assert (status, user.id, user.username) == ("ALLOW", 17, "17")
    # FILL IN: assert both responses contain the record id, "actor=17", "target=42" and, for the end,
    #   "end_reason=deleted ended_by=17"; neither contains "private-name" — bounded by spec §3 M8
    # FILL IN: auditlog.log raising RuntimeError("private-detail") is swallowed; caplog has "RuntimeError" and not
    #   "private-detail"
    # FILL IN: setup wiring — with auth_module.ENABLE_AUDIT_LOG patched False, an AuthEvents() used as auth.events
    #   has no subscriber for ImpersonationStarted after the subscription code runs; with True it has one
    #   (assert through events._registry.has_subscribers) — bounded by "when ENABLE_AUDIT_LOG is on"
```
**Why**: `_auth` (TASK-434) builds the handler without wiring; `_deadline` (TASK-429) returns an aware datetime.

### FILL IN checklist
- [ ] `test_audit_listener` — message assertions, failure swallowing, subscription wiring

---

## Acceptance Criteria

- [ ] With `ENABLE_AUDIT_LOG` on, each impersonation event produces one `AuditLog.log` call whose user id is the actor (AC10, audit half)
- [ ] With login auditing off but `ENABLE_AUDIT_LOG` on, `auth_startup` still provides an AuditLog
- [ ] A failing AuditLog never reaches the request or other subscribers; nothing private is logged
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_impersonation_tokens.py -q`
- `pytest tests/unit/events/test_dispatcher.py -q`

---

## Test Specification

See the `tests/test_impersonation_tokens.py` block: one test, `test_audit_listener` (spec §4).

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
9. **Close the task** with `parrot sdd task close TASK-435 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-435
- Feature: short-lived-tokens
- Implementation SHA: dfd1b4f4c62015473dbf551f8c2f44be4927f55e
- Closed at (UTC): 2026-12-29T02:11:03+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 235s · Tokens: n/a |
