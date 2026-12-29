# TASK-416: Revoke impersonation sessions of a target or an actor

**Feature**: FEAT-146 — TrocToken impersonation
**Spec**: `sdd/specs/troctoken-impersonation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4 (G7). An impersonation session has its own identity, so `_revoke_session` (which follows `user:{username}`) cannot find it,
and no row names the actor as owner.

---

## Scope

**Ladder**: R7 · reuses `SessionRevoker._revoke_session` (`navigator_auth/handlers/recovery/revoke.py:150`) · est. 35 LOC

- Add `SessionRevoker.revoke_impersonations` and call it from `_revoke_session` and `purge_user_sessions`.
- Add tests to `tests/test_session_invalidation.py`.

**NOT in scope**: registering the session ids (TASK-417).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | New method, two calls |
| `tests/test_session_invalidation.py` | MODIFY | Tests |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
import redis.asyncio as aioredis          # revoke.py
from navigator_auth.handlers.recovery.revoke import SessionRevoker   # tests/test_session_invalidation.py
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/recovery/revoke.py
def _user_id_of(user): ...                                   # module function
def _pool_for(self, request) -> aioredis.ConnectionPool: ... # session Redis pool, decode_responses=True
async def _revoke_session(self, user, failures=None, request=None) -> int: ...            # :150
async def purge_user_sessions(self, request, user_ids, failures: list[str]) -> dict: ...  # :247, counts[uid]["session"]
@staticmethod
def _record_delete_failure(failures: list[str], exc: Exception) -> None: ...              # needs a list, not None
```

### Does NOT Exist
- ~~`auth:impersonation:{user_id}` in current code~~ — introduced by this feature
- ~~a `revoke` method on the session storage~~ — sessions are deleted by key

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/recovery/revoke.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_session_invalidation.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._revoke_session",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker.purge_user_sessions"
  ]
}
```

---

## Implementation Notes

- Redis layout (contract with TASK-417): set `auth:impersonation:{user_id}` holds session ids, written for the target and for the actor; each session is `session:{sid}` with index `user:impersonation:{sid}`.
- Call it before the username check in `_revoke_session`: a user without username still has to lose these sessions.
- Existing tests use Redis doubles. If one lacks `smembers`, extend that double only when it is in `tests/test_session_invalidation.py`; otherwise report it.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN`. Never change a signature or path fixed here.

### Steps (in order)
1. Add the prefix constant and the method — *why*: one place deletes both keys of a session.
2. Call it from the two revocation entry points — *why*: password reset uses the first, administrative invalidation the second.
3. Write the tests against the live session Redis.

### `navigator_auth/handlers/recovery/revoke.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'REFRESH_EPOCH_TTL = 7776000' navigator_auth/handlers/recovery/revoke.py)
# AFTER — insert below that line (:42)

# Session ids opened by impersonation, per target and per actor. Mirrored in backends/troc.py, which writes them.
_IMPERSONATION_PREFIX = "auth:impersonation:"

# occurrences: 1 (verified: grep -c 'async def _revoke_session(self, user' navigator_auth/handlers/recovery/revoke.py)
# BEFORE — insert above `async def _revoke_session` (:150)
    async def revoke_impersonations(self, request, user_id: int, failures: Optional[list[str]] = None) -> int:
        """Delete the impersonation sessions a user opened or is the target of.

        Never raises. The set is deleted last, so a failed run can be repeated.

        Args:
            request: Current request; its session storage selects the database.
            user_id: Local user id, as target or as actor.
            failures: Receives ``"session_delete"`` when a step fails.

        Returns:
            The number of sessions deleted.
        """
        revoked = 0
        key = f"{_IMPERSONATION_PREFIX}{user_id}"
        try:
            async with aioredis.Redis(connection_pool=self._pool_for(request)) as redis:
                for sid in await redis.smembers(key):
                    if await redis.delete(f"session:{sid}"):
                        revoked += 1
                    await redis.delete(f"user:impersonation:{sid}")
                await redis.delete(key)
        except Exception as exc:  # pylint: disable=W0703
            self._record_delete_failure(failures if failures is not None else [], exc)
        return revoked

# occurrences: 1 (verified: grep -c '        username = _username_of(user)' navigator_auth/handlers/recovery/revoke.py)
# FILL IN: at the top of _revoke_session, when _user_id_of(user) is not None, start `revoked` with the result of
# revoke_impersonations instead of 0, and return it in the no-username branch — bounded by AC-1

# occurrences: 1 (verified: grep -c '        targets = set(counts)' navigator_auth/handlers/recovery/revoke.py)
# AFTER — insert below it in purge_user_sessions (:272)
        for uid in targets:
            counts[uid]["session"] += await self.revoke_impersonations(request, uid, failures)
```
**Why**: running before the SCAN avoids counting one session twice. Update the module docstring's list of parts.

### FILL IN checklist
- [ ] `_revoke_session` wiring — bounded by AC-1
- [ ] tests

---

## Acceptance Criteria

- [ ] AC-1: `revoke_user` and `purge_user_sessions` delete the sessions listed for a target and for an actor
- [ ] AC-2: the target's own session and other users' sessions are untouched by `revoke_impersonations`
- [ ] AC-3: a Redis failure is reported in `failures` (strict mode raises) and keeps the set for a retry
- [ ] AC-4: counts are unchanged for users without impersonations
- [ ] `ruff check` passes on the changed Python files; no file outside the table is changed

---

## Validation Commands

- `pytest tests/test_session_invalidation.py -q`
- `pytest tests/test_refresh_epoch.py -q`
- `pytest tests/test_password_recovery.py -q`

---

## Test Specification

- `test_revocation_kills_impersonation` — by target and by actor, through both entry points; seed the keys on the `live` fixture's session Redis and remove them afterwards
- `test_revoke_impersonations_failure_is_reported`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every dependency is `done` in `sdd/tasks/index/troctoken-impersonation.json`.
2. Re-verify the Codebase Contract and re-run every anchor count before editing.
3. Implement from the blueprint and complete every FILL IN marker.
4. Run the Validation Commands, one file at a time and with a shell `timeout` (`pytest-timeout` is not installed).
5. Commit only the files this task lists. Close with `parrot sdd task close TASK-416 troctoken-impersonation verified`.

---

## Completion Note


- Task: TASK-416
- Feature: troctoken-impersonation
- Implementation SHA: e2497ce88d9e43e0b77b1cfc06a6a53d1d934392
- Closed at (UTC): 2026-12-28T20:40:47+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 2 · Duration: 653s · Tokens: n/a |
