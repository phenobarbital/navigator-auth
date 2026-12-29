# TASK-429: Impersonation rule, start and end transitions

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-426, TASK-427, TASK-428
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1, last part (G2, G3, G5). This task adds the three behaviours every caller depends on: the stored rule
"who may impersonate whom", the conditional start, and the guarded end. Both transitions are single
`UPDATE … WHERE … RETURNING` statements, so a losing request changes nothing and a concurrent ending always wins.
Events follow committed changes only.

---

## Scope

**Ladder**: R7 (M1, part 3 of 3) · reuses `_member_sql` (TASK-427) and `publish` (navigator_auth/events/dispatcher.py:120) · est. ~65 of ~180 LOC

- `impersonation_allowed(app, actor_id, target_id, target_info)` — one query for the stored rule, plus the mapped-target veto of `_check_superuser`.
- `start_impersonation(app, record, *, deadline, user)` — conditional start, publishes `ImpersonationStarted`.
- `end_impersonations(conn, *, reason, ended_by, impersonation_id=None, user_id=None)` — on the caller's connection, never publishes or commits.
- `publish_ended(app, rows)` — the one shared publisher the transaction owner calls after its commit (spec §3 M1: "one shared publisher in this module").
- Tests: `test_rule_matrix`, `test_record_states`, `test_end_requires_one_selector`, `test_events_follow_the_record`.

**NOT in scope**: callers (handlers, backend, revoker, middleware); Redis cleanup; `is_stored_superuser` removal.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/security_state/impersonation.py` | MODIFY | rule, start, end, publisher |
| `tests/test_impersonation_tokens.py` | MODIFY | rule and transition tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from navigator_auth import conf                                                   # read conf.AUTH_IMPERSONATION_GROUPS at call time (created by TASK-427)
from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE                  # verified: navigator_auth/security_state/active.py:9
from navigator_auth.events.dispatcher import new_trace, publish                   # verified: navigator_auth/events/dispatcher.py:130, :120
from navigator_auth.events.types import ImpersonationEnded, ImpersonationStarted, user_fields   # first two created by TASK-426; user_fields: types.py:95
from navigator_auth.exceptions import IdentityStoreUnavailable                    # verified: navigator_auth/exceptions.py:58
from navigator_auth.security_state.active import _SUPERUSER, _member_sql          # created by TASK-427
from navigator_auth.decorators import _check_superuser                            # verified: navigator_auth/decorators.py:339 — import it INSIDE the function
from navigator_auth.security_state.impersonation import _TABLE, _ROW, _fetch, _record, Impersonation   # created by TASK-428
from tests.fixtures.mfa import mfa_db, mfa_user_factory  # noqa: F401             # verified: tests/fixtures/mfa.py:61, :120
```

### Existing Signatures to Use
```python
# navigator_auth/events/dispatcher.py:120
def publish(app: Any, event: AuthUserEvent) -> None:      # schedules and returns; a no-op without app["auth_events"] or subscribers
def new_trace() -> TraceContext:                          # line 130

# navigator_auth/events/types.py:95
def user_fields(record: Any) -> Optional[dict[str, Any]]: # allow-listed snapshot; None when user_id is missing or not an int

# navigator_auth/decorators.py:339
def _check_superuser(userinfo: dict, user: object = None) -> bool:   # reads userinfo["superuser"|"is_superuser"|"groups"]

# navigator_auth/security_state/active.py (TASK-427)
def _member_sql(user: str, groups: str) -> str:           # SQL predicate; placeholders such as "$1", "$3"

# tests/fixtures/mfa.py:120
async def mfa_user_factory(mfa_db):   # _make(*, superuser=False, email="default", active=True, password=...) -> dict with "user_id"
# groups for the live matrix: tables {AUTH_DB_SCHEMA}.{AUTH_GROUPS_TABLE} (group_id, group_name, is_active) and {AUTH_DB_SCHEMA}.user_groups (user_id, group_id)
#   — read their NOT NULL columns in the database before inserting; delete what the test inserted
```

### Does NOT Exist
- ~~`end_impersonations(app, ...)`~~ — its first argument is a connection; the caller owns the transaction
- ~~publishing inside `end_impersonations`~~ — forbidden: a rolled-back transaction must emit nothing
- ~~an `ImpersonationEnded` for an unstarted row, a rollback or natural expiry~~ — never published
- ~~`restart_impersonation` / extending `expires_at` on retry~~ — a row starts once; the clock is never reset
- ~~session claims (`session["superuser"]`, `groups`) deciding the actor~~ — the actor rule reads stored rows only; the mapping is used solely as an extra veto on the target
- ~~`AuthEvents.publish_after_commit`~~ — does not exist; ordering is the caller's job

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/security_state/impersonation.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_impersonation_tokens.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/security_state/impersonation.py#Impersonation",
    "sym:navigator_auth/security_state/impersonation.py#open_impersonation",
    "sym:navigator_auth/security_state/impersonation.py#get_impersonation"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Rule (spec §2, Q1 decided): an active stored actor in one of `AUTH_IMPERSONATION_GROUPS` may act for a distinct active stored target that is in none of the issuer groups and is not a superuser (stored flag, stored group, or the mapped `_check_superuser` veto).
- A missing boolean result or a store failure raises `IdentityStoreUnavailable`, also for the target half. A missing user is a denial, not an error.
- `start_impersonation` matches id, kind, actor and target in the same conditional UPDATE and returns `None` on refusal. It never ends a row.
- JWT start keeps the earlier of the stored deadline and the signed `exp`; ticket start replaces the redemption deadline with the session deadline.
- `end_impersonations` returns only changed rows, including cancelled unstarted tickets; an empty list is success.
- `ended_by`: the administrator for DELETE and administrative revocation, the actor for an impersonation logout, the verified account for self-service recovery, `None` for system cleanup. Never the impersonated target for a logout.
- The SQL constants below were run against PostgreSQL while writing this task. Do not reword them.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Add the imports and SQL constants — *why*: the rule reuses the membership predicate twice in one statement, so actor and target are judged by one snapshot.
2. Add `impersonation_allowed` — *why*: issuance, redemption and every request call the same function, so the rule cannot drift between them.
3. Add `start_impersonation`, `end_impersonations` and the two publishers — *why*: `RETURNING` tells whether this call changed the row, which is the only trigger for an event.
4. Write the tests; run the Validation Commands.

### `navigator_auth/security_state/impersonation.py` (MODIFY)
```python
# occurrences: 1 (file created by TASK-428 — verify: grep -cF 'from .store import SecurityStateError' navigator_auth/security_state/impersonation.py)
# AFTER — insert below `from .store import SecurityStateError`; also add `Mapping`: `from collections.abc import Mapping`
from .. import conf
from ..conf import AUTH_USERS_TABLE
from ..events.dispatcher import new_trace, publish
from ..events.types import ImpersonationEnded, ImpersonationStarted, user_fields
from ..exceptions import IdentityStoreUnavailable
from .active import _SUPERUSER, _member_sql

# occurrences: 1 (verify: grep -cF '_GET = f"SELECT {_ROW} FROM {_TABLE} AS r WHERE r.id = $1"' navigator_auth/security_state/impersonation.py)
# AFTER — insert below the `_GET = ...` constant
_END_REASONS = ("logout", "deleted", "revoked", "issue_failed", "login_failed")
_USERS = f"{AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE}"
#: $1 actor, $2 target, $3 issuer groups, $4 groups a target may not belong to.
_RULE = (
    f"SELECT $1::bigint <> $2::bigint AND {_member_sql('$1', '$3')} "
    f"AND EXISTS(SELECT 1 FROM {_USERS} t WHERE t.user_id = $2 AND t.is_active IS NOT FALSE) "
    f"AND NOT {_member_sql('$2', '$4')}"
)
_START = f"""WITH t AS MATERIALIZED (SELECT clock_timestamp() AS at)
UPDATE {_TABLE} AS r
   SET started_at = greatest(t.at, r.created_at),
       expires_at = CASE WHEN r.kind = 'jwt' THEN least(r.expires_at, $5::timestamptz) ELSE $5::timestamptz END
  FROM t
 WHERE r.id = $1 AND r.kind = $2 AND r.actor_user_id = $3 AND r.target_user_id = $4
   AND r.started_at IS NULL AND r.ended_at IS NULL AND r.expires_at > t.at AND $5::timestamptz > t.at
RETURNING {_ROW}"""
_END = f"""WITH t AS MATERIALIZED (SELECT clock_timestamp() AS at), changed AS (
    UPDATE {_TABLE} AS r
       SET ended_at = greatest(t.at, r.started_at, r.created_at), end_reason = $1, ended_by = $2
      FROM t
     WHERE (r.id = $3::uuid OR r.actor_user_id = $4::bigint OR r.target_user_id = $4::bigint)
       AND r.ended_at IS NULL AND r.expires_at > t.at
    RETURNING {_ROW} AS doc)
SELECT coalesce(jsonb_agg(doc), '[]'::jsonb) FROM changed"""


# AFTER — append below `get_impersonation` (end of file)
async def impersonation_allowed(app: Any, actor_id: int, target_id: int, target_info: Mapping[str, Any]) -> bool:
    """Apply the stored rule and mapped target veto. Raise IdentityStoreUnavailable on error."""
    from ..decorators import _check_superuser  # late: decorators imports the backends

    issuers = sorted(conf.AUTH_IMPERSONATION_GROUPS)
    protected = sorted({*issuers, _SUPERUSER})
    try:
        async with await app["authdb"].acquire() as conn:
            allowed = await conn.fetchval(_RULE, int(actor_id), int(target_id), issuers, protected)
    except Exception as err:  # pylint: disable=W0703
        logger.error(f"Impersonation rule failed: actor={actor_id} target={target_id}: {type(err).__name__}")
        raise IdentityStoreUnavailable() from err
    if not isinstance(allowed, bool):
        raise IdentityStoreUnavailable()
    return allowed and not _check_superuser(dict(target_info))
```
**Why**: `_RULE` was run against the development database: superuser → ordinary user true; ordinary → superuser, self, and unknown target false. Reading `conf.AUTH_IMPERSONATION_GROUPS` through the module makes a changed setting take effect (AC2) and lets tests patch it. With an empty issuer set `$3` is an empty array and nobody is allowed.

### `navigator_auth/security_state/impersonation.py` (MODIFY)
```python
# AFTER — append below `impersonation_allowed`
async def start_impersonation(
    app: Any, record: Impersonation, *, deadline: datetime, user: Mapping[str, Any]
) -> Impersonation | None:
    """Start once with an absolute expiry. Return the changed row or None on refusal.

    Raises:
        SecurityStateError: The store failed.
        ValueError: The deadline is not timezone-aware.
    """
    if deadline.tzinfo is None:
        raise ValueError("deadline must be timezone-aware")
    value = await _fetch(app, _START, record.id, record.kind, record.actor_user_id, record.target_user_id, deadline)
    if value is None:
        return None
    started = _record(value)
    try:
        fields = {**(user_fields(user) or {}), "user_id": started.target_user_id}
        publish(
            app,
            ImpersonationStarted(  # pylint: disable=E1123
                trace_context=new_trace(), impersonation_id=str(started.id), kind=started.kind,
                actor_user_id=started.actor_user_id, expires_at=started.expires_at, **fields,
            ),
        )
    except Exception as err:  # pylint: disable=W0703
        logger.warning(f"Impersonation start event skipped: id={started.id}: {type(err).__name__}")
    return started


async def end_impersonations(
    conn: Any, *, reason: str, ended_by: int | None, impersonation_id: str | None = None, user_id: int | None = None
) -> list[Impersonation]:
    """Update only unended, unexpired rows on the caller's connection. Never publish or commit here.

    Raises:
        SecurityStateError: The database failed.
        ValueError: None or both selectors were given, or the reason or id is not valid.
    """
    if (impersonation_id is None) == (user_id is None):
        raise ValueError("exactly one of impersonation_id and user_id is required")
    if reason not in _END_REASONS:
        raise ValueError("unknown end reason")
    record_id = None if impersonation_id is None else UUID(impersonation_id)
    try:
        rows = await conn.fetchval(_END, reason, ended_by, record_id, None if user_id is None else int(user_id))
        if rows is None:
            raise ValueError("no result")
        rows = json.loads(rows) if isinstance(rows, str) else rows
    except Exception as err:  # pylint: disable=W0703
        raise SecurityStateError(f"impersonation end failed: {type(err).__name__}") from err
    return [_record(row) for row in rows]


def publish_ended(app: Any, rows: list[Impersonation]) -> None:
    """Publish ImpersonationEnded for each started row of ``rows``. Call it only after the commit."""
    for row in rows:
        if row.started_at is None:
            continue  # a cancelled, unredeemed ticket: no event
        try:
            publish(
                app,
                ImpersonationEnded(  # pylint: disable=E1123
                    trace_context=new_trace(), user_id=row.target_user_id, impersonation_id=str(row.id),
                    kind=row.kind, actor_user_id=row.actor_user_id, end_reason=row.end_reason, ended_by=row.ended_by,
                ),
            )
        except Exception as err:  # pylint: disable=W0703
            logger.warning(f"Impersonation end event skipped: id={row.id}: {type(err).__name__}")
```
**Why**: `start_impersonation` commits by itself (pooled connection, no transaction), so it may publish at once. `end_impersonations` runs inside the caller's transaction, so publication is split into `publish_ended`: the owner calls it after a successful commit and drops the rows on rollback. The ended snapshot carries only `user_id` (spec §2 event table).

### `tests/test_impersonation_tokens.py` (MODIFY)
```python
# occurrences: 1 (verify after TASK-428: grep -cF 'async def test_record_migration(store):' tests/test_impersonation_tokens.py)
# AFTER — append at the end of the file. New imports at the top: datetime, timedelta, timezone; MagicMock;
#   from tests.fixtures.mfa import mfa_user_factory  # noqa: F401
def _deadline(seconds: int) -> datetime:
    return datetime.now(timezone.utc) + timedelta(seconds=seconds)


@pytest.mark.asyncio
@pytest.mark.parametrize("selectors", [{}, {"impersonation_id": str(uuid.uuid4()), "user_id": 7}])
async def test_end_requires_one_selector(selectors):
    """Absent or conflicting selectors raise before any statement runs."""
    conn = _Conn([])
    with pytest.raises(ValueError):
        await impersonation.end_impersonations(conn, reason="revoked", ended_by=None, **selectors)
    conn.fetchval.assert_not_awaited()
    # FILL IN: same for reason="other" with one valid selector — bounded by the end_reason CHECK of the table


@pytest.mark.asyncio
async def test_record_states(store):
    """opened -> live -> ended are exclusive; a start binds id, kind, actor and target; nothing happens twice."""
    record = await impersonation.open_impersonation(store, kind="jwt", actor_id=_ACTOR, target_id=_TARGET, ttl=900)
    wrong = record.model_copy(update={"actor_user_id": _ACTOR + 1})
    assert await impersonation.start_impersonation(store, wrong, deadline=_deadline(600), user={}) is None
    started = await impersonation.start_impersonation(store, record, deadline=_deadline(4000), user={})
    assert started.live and started.expires_at == record.expires_at  # a JWT keeps the earlier deadline
    assert await impersonation.start_impersonation(store, record, deadline=_deadline(600), user={}) is None
    # FILL IN: end by id on one connection (async with await store["authdb"].acquire() as conn), assert one changed
    #   row with end_reason/ended_by set and live False; a second end returns []; get_impersonation shows the first
    #   reason and attribution unchanged — bounded by "immutable reason and attribution" (spec §2)
    # FILL IN: a ticket row started with deadline +3600 gets expires_at later than its opening deadline;
    #   a start with a past deadline, and a start of an ended row, return None
    # FILL IN: end by user_id returns the open rows of that user as actor AND as target, started or not


@pytest.mark.asyncio
async def test_rule_matrix(store, mfa_user_factory, monkeypatch):  # noqa: F811
    """The stored rule and the mapped veto, with default, custom and empty issuer lists."""
    actor = await mfa_user_factory(superuser=True)
    target = await mfa_user_factory()
    allowed = impersonation.impersonation_allowed
    assert await allowed(store, actor["user_id"], target["user_id"], {}) is True
    assert await allowed(store, actor["user_id"], target["user_id"], {"superuser": True}) is False  # mapped veto
    assert await allowed(store, actor["user_id"], actor["user_id"], {}) is False                    # self
    assert await allowed(store, target["user_id"], actor["user_id"], {}) is False                   # no grant, elevated target
    assert await allowed(store, actor["user_id"], 2_000_000_999, {}) is False                       # missing target
    monkeypatch.setattr(conf, "AUTH_IMPERSONATION_GROUPS", frozenset())
    assert await allowed(store, actor["user_id"], target["user_id"], {}) is False                   # empty list grants nobody
    # FILL IN: inactive actor and inactive target (mfa_user_factory(active=False)) are denied
    # FILL IN: a custom issuer group: insert a group and a membership row, patch the setting to {that group};
    #   its member is allowed, a superuser outside it is NOT an issuer but is still a protected target,
    #   a member of an inactive group is denied, another member of the issuer group is a protected target (Q1)
    # FILL IN: with _app(None) and _app(error=RuntimeError()) the call raises IdentityStoreUnavailable


@pytest.mark.asyncio
async def test_events_follow_the_record(store, monkeypatch):
    """One event per committed transition; none for a refused start, an unstarted row or an unchanged row."""
    sent = MagicMock()
    monkeypatch.setattr(impersonation, "publish", sent)
    # FILL IN: open + start -> exactly one ImpersonationStarted whose user_id is the target, impersonation_id is
    #   str(record.id) and expires_at is the returned row's; a refused second start sends nothing
    # FILL IN: publish_ended(store, rows) sends one ImpersonationEnded per started row and nothing for a cancelled
    #   unstarted ticket or an empty list; its snapshot has no username or email — bounded by AC10
```
**Why**: `_ACTOR`/`_TARGET` are synthetic ids for record-only tests; the rule matrix needs real user rows, so it uses `mfa_user_factory`, which removes them afterwards.

### FILL IN checklist
- [ ] `test_end_requires_one_selector` — unknown reason; bounded by the table CHECK
- [ ] `test_record_states` — end by id, ticket deadline, refused starts, end by user; bounded by spec §2 state table and §4 `test_record_states`
- [ ] `test_rule_matrix` — inactive users, custom/inactive groups, Q1 protected issuer members, fail-closed errors; bounded by spec §4 `test_rule_matrix` and AC3
- [ ] `test_events_follow_the_record` — started and ended publication counts and fields; bounded by AC10

---

## Acceptance Criteria

- [ ] `impersonation_allowed` denies self, missing or inactive users, superuser targets (flag, group or mapping) and members of an issuer group; it raises `IdentityStoreUnavailable` when the answer is unavailable (AC3, rule half)
- [ ] A row starts at most once and only with matching id, kind, actor and target; a JWT deadline is never extended
- [ ] `end_impersonations` changes each row at most once and keeps the first reason and attribution
- [ ] Exactly one `ImpersonationStarted` per committed start; `publish_ended` emits only for started rows (AC10, record half)
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_impersonation_tokens.py -q`

---

## Test Specification

See the `tests/test_impersonation_tokens.py` block: four tests, three of them against the live database (`store`), one with the `_Conn` double.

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
9. **Close the task** with `parrot sdd task close TASK-429 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-429
- Feature: short-lived-tokens
- Implementation SHA: 6e98a593555ba74c3bd3fadeec51061990617a13
- Closed at (UTC): 2026-12-29T01:15:04+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol · Attempts: 2 · Duration: 418s · Tokens: n/a |
