# TASK-431: SessionRevoker and credential transitions end impersonation records

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-429
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 7, revoker half (G5). `SessionRevoker.revoke_impersonations` today only deletes Redis sessions. It now
ends the matching records first, and gains a second selector: one impersonation id, used by logout and the DELETE
endpoint. User-wide revocation (`revoke_user`, `purge_user_sessions`) keeps its positional calls and its deletion
counts, and can run on a connection borrowed from a `security_transition`.

---

## Scope

**Ladder**: R2 (M7, part 1 of 2) · reuses `SessionRevoker.revoke_impersonations` (navigator_auth/handlers/recovery/revoke.py:153) · est. ~70 of ~80 LOC

- New keyword-only parameters on `revoke_impersonations` (spec signature); records are ended before Redis cleanup.
- Id-targeted Redis cleanup for a started ticket: owner sets, bounded `SSCAN`, raw replies, `_decode_row`, match, `_delete_session_row`, `SREM` of cleaned sids only.
- Optional `conn`, `ended_by`, `pending_ends` on `revoke_user` and `_revoke_session`; the acting user of an authenticated request is the default `ended_by`.
- Failure names: `impersonation_records` (database) and `session_delete` (Redis).
- Tests in `tests/test_session_invalidation.py`; a fake `authdb` for the strict doubles of `tests/test_password_recovery.py`.

**NOT in scope**: `end_token`, logout (TASK-438); `handlers/session_invalidation.py` (unchanged: it keeps calling `revoke_user(request, target, strict=True)`).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | record ending, id selector, threaded keyword arguments |
| `tests/test_session_invalidation.py` | MODIFY | record and id-selector tests |
| `tests/test_password_recovery.py` | MODIFY | strict doubles get an `authdb` |
| `navigator_auth/handlers/users/session.py` | MODIFY | password reset call site |
| `navigator_auth/handlers/recovery/handler.py` | MODIFY | recovery completion call site |
| `navigator_auth/invitations/handler.py` | MODIFY | invitation completion call site |
| `tests/test_mfa_review_fixes_transitions.py` | MODIFY | `_Revoker` double and assertions |
| `tests/test_invitations.py` | MODIFY | `_Revoker` double and assertions |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from navigator_auth.security_state import impersonation as records    # created by TASK-428/429 — import INSIDE the methods (it imports the backends)
#   records.get_impersonation(app, impersonation_id) -> Impersonation | None        (SecurityStateError)
#   records.end_impersonations(conn, *, reason, ended_by, impersonation_id=None, user_id=None) -> list[Impersonation]
#   records.publish_ended(app, rows) -> None
#   records.Impersonation  (id: UUID, kind, actor_user_id, target_user_id, started_at, ended_at, live, ...)
from typing import TYPE_CHECKING                                       # for the `Impersonation` annotation only
# already imported in revoke.py (lines 22-34): json, logging, time, AsyncIterator, Callable, Collection, Any, Optional,
#   aioredis, web, SESSION_KEY, NEVER_DECODE, AUTH_SESSION_OBJECT, _IMPERSONATION_PREFIX
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/recovery/revoke.py
async def revoke_user(self, request, user, *, strict: bool = False) -> int:                              # line 77
def _session_storage(request) -> Any:                                                                    # static; storage has ._redis and ._decoder
def _pool_for(self, request) -> aioredis.ConnectionPool:                                                 # line 117
async def revoke_impersonations(self, request, user_id: int, failures: Optional[list[str]] = None) -> int:   # line 153
async def _revoke_session(self, user, failures: Optional[list[str]] = None, request=None) -> int:        # line 179; calls revoke_impersonations at line 183
async def purge_user_sessions(self, request, user_ids, failures) -> dict[int, dict[str, int]]:           # line 279; calls revoke_impersonations at line 306
async def _delete_session_row(self, redis, key: bytes, row: dict, failures: list[str]) -> int:           # line 353; deletes session:{sid} and user:{identity} when it still points to sid
def _record_delete_failure(failures: list[str], exc: Exception) -> None:                                 # static, line 373; appends "session_delete" once
def _decode_row(raw: bytes, decoder: Callable[[str], Any]) -> dict:                                      # static, line 383; {} when unreadable
# raw replies: await redis.execute_command("SSCAN", key, cursor, "COUNT", n, **{NEVER_DECODE: True})  (pattern: _scan_rows, line 343)

# what a ticket session row holds (navigator_auth/backends/troc.py:322-328; "impersonation_id" is added by TASK-437):
#   row[SESSION_KEY] == f"impersonation:{sid}",  row["impersonation_id"] == "<canonical uuid>",  key b"session:<sid>"
# an authenticated request: request.user (user_id attribute) and request["authenticated"] is True (navigator_auth/auth.py:2573-2575)
```

### Does NOT Exist
- ~~a module-level import of `navigator_auth.security_state.impersonation` in `revoke.py`~~ — it would import the backends; import inside the methods
- ~~`revoke_user` to end one record~~ — never; the id selector exists for that
- ~~a `KEYS` or full `SCAN` for one record~~ — use the two owner sets
- ~~database updates counted in the return value~~ — the count is deleted sessions, as today
- ~~widening an id selection to the whole user when the lookup or a decode fails~~ — forbidden
- ~~`session_invalidation.py` passing `ended_by`~~ — it does not; the revoker resolves the acting user from the authenticated request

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
    },
    {
      "path": "tests/test_password_recovery.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/users/session.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/recovery/handler.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/invitations/handler.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_mfa_review_fixes_transitions.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_invitations.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker.revoke_user",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker.revoke_impersonations",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._revoke_session",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker.purge_user_sessions",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._delete_session_row",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._decode_row",
    "sym:navigator_auth/mfa/events.py#security_transition"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Exactly one selector; a borrowed `conn` requires `pending_ends`. Invalid arguments raise `ValueError` before any write.
- `request is None` keeps the legacy Redis-only behaviour. A request whose application has no `authdb` is a failure (`impersonation_records`), never a silent skip.
- With a borrowed `conn`: do not acquire another connection, do not publish; append the changed rows to `pending_ends`. Otherwise use one pooled connection, then `publish_ended` at once, whatever Redis does next.
- `revoke_impersonations` itself still never raises for a store failure: it reports through `failures`. A failed database step makes strict `revoke_user` raise `RevocationError` even when Redis is empty.
- Id selector: resolve the row with `get_impersonation` on every call, also on a retry after the row is terminal, so that failed Redis cleanup can be repeated.
- User-wide Redis cleanup (the existing loop) stays as it is.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Change the three signatures — *why*: the spec fixes them; every new parameter is keyword-only and optional, so existing positional calls keep working.
2. End records first, then clean Redis — *why*: once the row is ended every validator refuses the credential, even if Redis cleanup fails.
3. Add the id-targeted cleanup — *why*: logout and DELETE must remove one ticket session without touching the other sessions of the same users.
4. Thread `conn`, `ended_by`, `pending_ends` through `revoke_user` → `_revoke_session` → `revoke_impersonations`; `purge_user_sessions` passes the acting user — *why*: transitions must end rows in their own transaction.
5. Update the tests; run the Validation Commands.

### `navigator_auth/handlers/recovery/revoke.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def revoke_impersonations(self, request, user_id: int, failures: Optional[list[str]] = None) -> int:' navigator_auth/handlers/recovery/revoke.py)
# REPLACE `async def revoke_impersonations(self, request, user_id: int, failures: Optional[list[str]] = None) -> int:` (verified: navigator_auth/handlers/recovery/revoke.py:153) — signature and docstring; keep the existing Redis loop as the user-wide branch
    async def revoke_impersonations(
        self, request, user_id: int | None = None, failures: list[str] | None = None, *,
        impersonation_id: str | None = None, reason: str = "revoked", ended_by: int | None = None,
        conn: Any = None, pending_ends: "list[Impersonation] | None" = None,
    ) -> int:
        """Require exactly one selector. Reject invalid arguments before any write.

        End matching rows before Redis cleanup. A borrowed connection requires pending_ends.
        Never silently skip a missing authdb in an application. Report database failures as
        impersonation_records and Redis failures as session_delete. Continue independent
        user-wide revocations. Never widen an id selection on lookup or decode failure.

        Returns:
            The number of sessions deleted, as today.
        """
        if (user_id is None) == (impersonation_id is None):
            raise ValueError("exactly one of user_id and impersonation_id is required")
        if conn is not None and pending_ends is None:
            raise ValueError("a borrowed connection requires pending_ends")
        sink = failures if failures is not None else []
        record = None
        if request is not None:  # a standalone call without a request stays Redis-only
            from navigator_auth.security_state import impersonation as records  # late: imports the backends

            try:
                app = request.app
                if impersonation_id is not None:
                    record = await records.get_impersonation(app, impersonation_id)
                    if record is None:
                        return 0
                selector = {"impersonation_id": impersonation_id, "user_id": user_id}
                if conn is not None:
                    pending_ends.extend(
                        await records.end_impersonations(conn, reason=reason, ended_by=ended_by, **selector))
                else:
                    async with await app["authdb"].acquire() as own:
                        rows = await records.end_impersonations(own, reason=reason, ended_by=ended_by, **selector)
                    records.publish_ended(app, rows)
            except Exception as exc:  # pylint: disable=W0703
                if "impersonation_records" not in sink:
                    sink.append("impersonation_records")
                logger.warning("SessionRevoker: failed to end impersonation records: %s", type(exc).__name__)
                if impersonation_id is not None and record is None:
                    return 0  # an unresolved id is never widened
        if impersonation_id is not None:
            if record is None or record.kind != "troctoken" or record.started_at is None:
                return 0  # a JWT or an unredeemed ticket has no session
            return await self._drop_ticket_sessions(request, record, sink)
        # FILL IN: keep the existing user-wide Redis loop (current lines 166-177) unchanged below

    async def _drop_ticket_sessions(self, request, record: "Impersonation", failures: list[str]) -> int:
        """Delete the sessions of one started ticket, found through its two owner sets. Never raise."""
        # FILL IN: for owner in (record.actor_user_id, record.target_user_id): SSCAN the set
        #   f"{_IMPERSONATION_PREFIX}{owner}" in pages of 100 with NEVER_DECODE; for each sid GET b"session:"+sid raw
        #   — bounded by "bounded batches using raw replies"
        # FILL IN: row = self._decode_row(raw, storage decoder or json.loads); it matches only when
        #   row.get("impersonation_id") == str(record.id) and row.get(SESSION_KEY) == f"impersonation:{sid}";
        #   an undecodable row is not a match and is not pruned
        # FILL IN: on a match call self._delete_session_row(redis, key, row, failures), count it, then SREM that sid
        #   from BOTH owner sets; when the session key is already gone, delete user:impersonation:{sid} only if it
        #   still holds that sid, then SREM — bounded by "Remove only successfully cleaned sids"
        # FILL IN: any exception -> self._record_delete_failure(failures, exc); return the count so far

# REPLACE the signatures (bodies: pass the three values down, nothing else changes)
#   occurrences: 1 each (verified with grep -cF on the two current signature lines, revoke.py:77 and :179)
    async def revoke_user(
        self, request, user, *, strict: bool = False, conn: Any = None,
        ended_by: Any = _FROM_REQUEST, pending_ends: "list[Impersonation] | None" = None,
    ) -> int:
    async def _revoke_session(
        self, user, failures: Optional[list[str]] = None, request=None, *, conn: Any = None,
        ended_by: int | None = None, pending_ends: "list[Impersonation] | None" = None,
    ) -> int:
# module level, below `_SCAN_PAGE = 1000`:   _FROM_REQUEST = object()
# FILL IN: SessionRevoker._acting_user(request) -> int | None — the user_id of request.user when
#   request["authenticated"] is True, else None; never the revocation target — bounded by spec §3 M7 last bullet.
#   revoke_user resolves ended_by with it when the caller passed _FROM_REQUEST; purge_user_sessions (line 306) passes
#   ended_by=self._acting_user(request). Add `if TYPE_CHECKING: from navigator_auth.security_state.impersonation import Impersonation`
```
**Why**: Ending the rows is one statement, so a pooled connection commits it at once and `publish_ended` may follow immediately. The user-wide branch keeps deleting the whole set, as today; only the id branch prunes member by member, because other impersonations of the same users must survive.

### `tests/test_session_invalidation.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def test_revoke_impersonations_failure_is_reported(live, monkeypatch):' tests/test_session_invalidation.py)
# AFTER — append at the end of the file, below `test_revoke_impersonations_failure_is_reported` (verified: tests/test_session_invalidation.py:974)
# The two existing tests above call revoke_user(None, ...) / revoke_impersonations(None, user_id, failures):
# they must pass UNCHANGED (legacy Redis-only path).
@pytest.mark.asyncio
async def test_revoke_impersonations_selectors():
    """No selector, both selectors, and a borrowed connection without a list are refused before any write."""
    revoker = SessionRevoker(None)
    for kwargs in ({}, {"user_id": 1, "impersonation_id": "x"}, {"user_id": 1, "conn": object()}):
        with pytest.raises(ValueError):
            await revoker.revoke_impersonations(SimpleNamespace(app={}), **kwargs)


@pytest.mark.asyncio
async def test_missing_authdb_is_a_failure():
    """An application without authdb reports impersonation_records; strict revocation raises."""
    # FILL IN: revoke_impersonations(SimpleNamespace(app={}), 7, failures) -> failures has "impersonation_records";
    #   revoke_user(..., strict=True) with _mark_refresh_epoch/_revoke_jtis mocked raises RevocationError matching it


@pytest.mark.asyncio
async def test_revocation_ends_records(live):
    """User-wide revocation ends open and started rows of the user as actor and as target, once."""
    # FILL IN: open rows with open_impersonation(live.server.app, ...) for the two feat127 users, start one;
    #   revoke_user(request, target_user) -> both rows ended with reason "revoked"; a second call changes nothing
    #   and returns the same kind of count; the return value never counts database rows — bounded by spec §3 M7
    # FILL IN: with conn=<one acquired connection> and pending_ends=[] the rows are appended and
    #   impersonation.publish (monkeypatched) is not called; without conn it is called once per started row


@pytest.mark.asyncio
async def test_revoke_one_impersonation(live):
    """The id selector removes one ticket session and leaves the other sessions of both users."""
    # FILL IN: seed two session rows (json with SESSION_KEY "impersonation:<sid>" and "impersonation_id") in both
    #   owner sets, one per record id, plus an undecodable member; revoke by the first id -> 1 deleted, its sid
    #   removed from both sets, the second session, the undecodable member and the ordinary login sessions intact
    # FILL IN: an unknown id returns 0 with no failure; a Redis failure reports "session_delete", keeps the set,
    #   and a retry (row already ended) completes the cleanup
```
**Why**: `live` (line 606) is the file's running application with PostgreSQL and Redis; it skips when they are missing. Remove every row and key a test adds.

### `tests/test_password_recovery.py` (MODIFY)
```python
# The strict revoker doubles build an application without "authdb". With this task that is a reported failure,
# so every app mapping passed to revoke_user(..., strict=True) that is expected to SUCCEED needs a fake pool.
# Sites (verified with grep -n 'SimpleNamespace(app={"auth"' tests/test_password_recovery.py): lines 660, 703, 965, 983, 727
# Add one module-level helper next to the other helpers and use it at those sites:
def _records_db():
    """An authdb whose connection ends no impersonation row (``fetchval`` answers an empty JSON array)."""
    conn = SimpleNamespace(fetchval=AsyncMock(return_value=[]))

    class _Acquire:
        async def __aenter__(self):
            return conn

        async def __aexit__(self, *exc):
            return False

    async def acquire():
        return _Acquire()

    return SimpleNamespace(acquire=acquire)
# e.g.  SimpleNamespace(app={"auth": fake_auth, "authdb": _records_db()})
# FILL IN: test_strict_raises_without_required_backend (line 1043) keeps its three requests and its
#   match="jti_backend_missing"; add an assertion that SimpleNamespace(app={}) also reports "impersonation_records"
```
**Why**: `AsyncMock` and `SimpleNamespace` are already imported by this file. Do not weaken any existing assertion: only the application mappings change.

### FILL IN checklist
- [ ] `revoke_impersonations` — keep the user-wide Redis loop below the new prologue
- [ ] `_drop_ticket_sessions` — four stubs: scan, match, delete-and-prune, failure reporting; bounded by spec §3 M7 second bullet
- [ ] `_acting_user` and the `_FROM_REQUEST` default; `purge_user_sessions` passes the acting user; bounded by spec §3 M7 last bullet
- [ ] `test_session_invalidation.py` — `test_missing_authdb_is_a_failure`, `test_revocation_ends_records`, `test_revoke_one_impersonation`
- [ ] `test_password_recovery.py` — use `_records_db()` at the listed sites; extra assertion in `test_strict_raises_without_required_backend`

---

## Part 2: credential transitions (merged from TASK-432)

Both parts are one delivery: without Part 2 the revoker acquires a second connection inside the recovery
transition and `test_recovery_single_connection` fails.

### Context

Spec §3 Module 7, caller half (G5, AC13). Password reset, recovery completion and invitation completion already run
inside `security_transition`, which yields one connection in one transaction. They now hand that connection to the
revoker, so the impersonation rows end with the credential change or not at all, and publish `ImpersonationEnded`
only after the transaction committed.

### Scope

**Ladder**: R2 (M7, part 2 of 2) · reuses `security_transition` (navigator_auth/mfa/events.py:36) · est. ~10 of ~80 LOC

- Three call sites pass `conn=conn`, `ended_by=<verified id>` and `pending_ends=<list>`; each publishes after the `async with` block.
- Revoker doubles in three test files accept the new keywords; one test per caller asserts them.

**NOT in scope**: `handlers/session_invalidation.py` (not in the spec Edit Sites: the revoker resolves its acting user); the issue and end endpoints.

### Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

#### Verified Imports
```python
from navigator_auth.security_state.impersonation import publish_ended     # created by TASK-429: publish_ended(app, rows) -> None
from navigator_auth.mfa.events import TransitionAborted, security_transition   # verified: navigator_auth/handlers/recovery/handler.py:52, navigator_auth/invitations/handler.py:31
from navigator_auth.handlers.recovery.revoke import RevocationError, SessionRevoker   # verified: navigator_auth/handlers/recovery/handler.py:48
```

#### Existing Signatures to Use
```python
# navigator_auth/mfa/events.py:36 — yields ONE connection in ONE transaction; the body's exception rolls it back
async def security_transition(app, user_id, event, *, actor_user_id=None, revoke_devices=True, detail=None, request_id=None)

# after Part 1 (navigator_auth/handlers/recovery/revoke.py)
async def revoke_user(self, request, user, *, strict=False, conn=None, ended_by=_FROM_REQUEST, pending_ends=None) -> int

# the three call sites
#   navigator_auth/handlers/users/session.py:354     inside `async with security_transition(request.app, user.user_id, "password_reset", actor_user_id=userinfo.get("user_id")) as conn:`
#   navigator_auth/handlers/recovery/handler.py:358  inside the "recovery_completion" transition; `user_id` is the verified account
#   navigator_auth/invitations/handler.py:153   inside `security_transition(self.request.app, user_id, "invitation_completion", actor_user_id=user_id)`

# test doubles to adapt
#   tests/test_mfa_review_fixes_transitions.py:254   _Revoker.revoke_user(self, request, user, *, strict: bool = False)
#   tests/test_invitations.py:161                     _Revoker.revoke_user(self, request, user, *, strict: bool = False)
#   tests/test_password_recovery.py:1820              async def failing(self, request, user, *, strict=False)
```

#### Does NOT Exist
- ~~a second `app["authdb"].acquire()` inside a transition~~ — forbidden: `single_connection_authdb` tests prove the transition uses one connection
- ~~publishing inside the `async with` block~~ — a later statement can still roll the transaction back
- ~~`ended_by=user.user_id` for a superuser password reset~~ — the acting administrator ends the rows: `userinfo.get("user_id")`
- ~~a background task that keeps the connection~~ — never

### Implementation Notes

#### Key Constraints
- `ended_by`: password reset → the administrator from the session (`userinfo.get("user_id")`); recovery completion and invitation completion → the verified account (`user_id`).
- The list is created before the `async with` and published after it. On rollback (any exception) it is simply dropped.
- Redis deletions cannot be rolled back; that asymmetry is accepted by the spec.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

### Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

#### Steps (in order)
1. Add `pending: list = []` before each transition and pass the three keywords — *why*: the revoker then ends rows on the transition connection and returns them unpublished.
2. Call `publish_ended(app, pending)` right after each `async with` block, on the success path only — *why*: an event is a fact about a committed row.
3. Make the three doubles accept the keywords and record them; add the assertions; run the Validation Commands.

#### `navigator_auth/handlers/users/session.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'await revoker.revoke_user(request, user, strict=True)' navigator_auth/handlers/users/session.py)
# REPLACE `await revoker.revoke_user(request, user, strict=True)` (verified: navigator_auth/handlers/users/session.py:354)
                await revoker.revoke_user(
                    request, user, strict=True, conn=conn, ended_by=userinfo.get("user_id"), pending_ends=pending
                )
            publish_ended(request.app, pending)  # after the commit: this line is OUTSIDE the `async with` block

# occurrences: 1 (verified: grep -cF 'revoker = PasswordRecoveryHandler.session_revoker()' navigator_auth/handlers/users/session.py)
# BEFORE — insert above `revoker = PasswordRecoveryHandler.session_revoker()` (verified: navigator_auth/handlers/users/session.py:319)
            pending: list = []
# import at the top of the file, with the other `...security_state` imports:
from ...security_state.impersonation import publish_ended
```
**Why**: `publish_ended` sits at the indentation of the `async with` statement, before `if link_mode:` (session.py:355).

#### `navigator_auth/handlers/recovery/handler.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'revoked = await revoker.revoke_user(self.request, user, strict=True)' navigator_auth/handlers/recovery/handler.py)
# REPLACE `revoked = await revoker.revoke_user(self.request, user, strict=True)` (verified: navigator_auth/handlers/recovery/handler.py:358)
                revoked = await revoker.revoke_user(
                    self.request, user, strict=True, conn=conn, ended_by=int(user_id), pending_ends=pending
                )
# FILL IN: create `pending: list = []` before the `try:` that wraps this transition, and call
#   `publish_ended(self.request.app, pending)` after the whole try/except, next to the "After commit" cleanup
#   (verified: handler.py:369 `# After commit: Redis cleanup is best effort`) — bounded by "publish only after
#   successful context exit"
# import: from navigator_auth.security_state.impersonation import publish_ended
```
**Why**: Every `except` branch of that `try` returns, so code after it runs only when the transaction committed.

#### `navigator_auth/invitations/handler.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'await revoker.revoke_user(self.request, user, strict=True)' navigator_auth/invitations/handler.py)
# REPLACE `await revoker.revoke_user(self.request, user, strict=True)` (verified: navigator_auth/invitations/handler.py:153)
                await revoker.revoke_user(
                    self.request, user, strict=True, conn=conn, ended_by=user_id, pending_ends=pending
                )
# FILL IN: `pending: list = []` next to `revoker = PasswordRecoveryHandler.session_revoker()` (verified: handler.py:128);
#   `publish_ended(self.request.app, pending)` after the try/except, directly above the final redirect
#   (verified: handler.py:160 `raise web.HTTPSeeOther(...)`)
# import: from navigator_auth.security_state.impersonation import publish_ended
```
**Why**: Both `except TransitionAborted` branches return a page, so the line above the redirect is reached only after a commit.

#### `tests/test_mfa_review_fixes_transitions.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def revoke_user(self, request, user, *, strict: bool = False) -> int:' tests/test_mfa_review_fixes_transitions.py)
# REPLACE `async def revoke_user(self, request, user, *, strict: bool = False) -> int:` (verified: tests/test_mfa_review_fixes_transitions.py:254)
    async def revoke_user(self, request, user, *, strict: bool = False, **kwargs) -> int:
        """Record the request and either succeed or raise the configured error."""
        self.calls.append((user, strict))
        self.kwargs = kwargs
# FILL IN: in the existing password-reset success test of this file assert, after the call, that
#   revoker.kwargs["conn"] is the transition connection, kwargs["ended_by"] is the acting superuser id and
#   kwargs["pending_ends"] == [] — bounded by AC13. Keep `self.calls` entries unchanged: other tests compare them.
```
**Why**: `self.calls` keeps its `(user, strict)` shape because existing assertions compare it.

#### `tests/test_invitations.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def revoke_user(self, request, user, *, strict: bool = False) -> int:' tests/test_invitations.py)
# REPLACE `async def revoke_user(self, request, user, *, strict: bool = False) -> int:` (verified: tests/test_invitations.py:161)
    async def revoke_user(self, request, user, *, strict: bool = False, **kwargs) -> int:
        self.kwargs = kwargs
# FILL IN: in the existing successful-completion test assert kwargs["ended_by"] == the invited user_id, that
#   kwargs["conn"] is not None and kwargs["pending_ends"] == [] — bounded by AC13
# FILL IN: one new test: monkeypatch the handler module's publish_ended; make the double append a marker to
#   kwargs["pending_ends"]; a successful completion publishes [marker] once, a completion whose double raises
#   RevocationError publishes nothing
```
**Why**: The invitation double is the cheapest place to prove "published after commit, dropped on rollback".

#### `tests/test_password_recovery.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def failing(self, request, user, *, strict=False):' tests/test_password_recovery.py)
# REPLACE `async def failing(self, request, user, *, strict=False):` (verified: tests/test_password_recovery.py:1820)
        async def failing(self, request, user, *, strict=False, **kwargs):
# and two lines below it (verified: tests/test_password_recovery.py:1823) forward the keywords:
            return await original(self, request, user, strict=strict, **kwargs)
```
**Why**: The recovery handler now passes keywords this monkeypatched method must accept and forward.

#### FILL IN checklist
- [ ] `recovery/handler.py` — placement of `pending` and `publish_ended`; bounded by "publish only after successful context exit"
- [ ] `invitations/handler.py` — placement of `pending` and `publish_ended`
- [ ] `test_mfa_review_fixes_transitions.py` — keyword assertions in the password-reset success test
- [ ] `test_invitations.py` — keyword assertions and the publish-after-commit test

### Known baseline failures and test fixes

- `tests/test_mfa_review_fixes_transitions.py` has 9 password-flow tests that already fail on `dev`
  (`ValueError: web.Request was not found in arguments`). Do not fix them and do not weaken them. Put the
  password-reset keyword assertions in a test that runs; if none can, say so in your delivery notes.
- In `test_revoke_one_impersonation` do not compare `sismember(...)` with `is True` / `is False`: it returns
  an int. Assert its truth value (`assert not await ...`).

---

## Acceptance Criteria

- [ ] Existing positional calls `revoke_impersonations(request, user_id, failures)` and `revoke_user(request, user, strict=...)` keep working and keep their return values
- [ ] User-wide revocation ends every unended, unexpired row of the user as actor and as target, including unredeemed tickets (AC8, revoker half)
- [ ] The id selector deletes only the matching ticket session, prunes only cleaned sids, and is repeatable after a failure
- [ ] A database failure is reported as `impersonation_records` and makes strict revocation raise; `request=None` stays Redis-only
- [ ] With a borrowed connection nothing is published and no second connection is acquired
- [ ] Each of the three transitions passes its own connection, a verified `ended_by` and a list to `revoke_user` (AC13)
- [ ] `publish_ended` runs once after a committed transition and not at all after a rollback
- [ ] No transition acquires a second connection: the existing single-connection tests pass unchanged
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_session_invalidation.py -q`
- `pytest tests/test_password_recovery.py -q`
- `pytest tests/test_mfa_review_fixes_transitions.py -q`
- `pytest tests/test_invitations.py -q`

---

## Test Specification

See the two test blocks. `tests/test_session_invalidation.py::test_revocation_kills_impersonation` and `::test_revoke_impersonations_failure_is_reported` must pass unchanged.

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
9. **Close the task** with `parrot sdd task close TASK-431 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-431
- Feature: short-lived-tokens
- Implementation SHA: e4c8c0db284b3c7d8d5b17f27b8cbb8a8234bff7
- Closed at (UTC): 2026-12-29T01:44:51+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna then gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol · Attempts: 4 · Duration: 1208s · Tokens: n/a |
