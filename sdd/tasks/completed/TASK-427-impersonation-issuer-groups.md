# TASK-427: Issuer groups setting and stored membership

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1, first half (G2). Who may issue an impersonation is a configurable group list, read from the stored
user rows, never from session claims. This task adds the setting, the dedicated issuer constant, the membership predicate
every later check reuses, and puts the issuer groups under the existing protected-group guard.

---

## Scope

**Ladder**: R7 (M1, part 1 of 3) · reuses the flag-and-group SQL of `is_stored_superuser` (navigator_auth/security_state/active.py:19) · est. ~45 of ~180 LOC

- `AUTH_IMPERSONATION_GROUPS` (frozenset) and `IMPERSONATION_ISSUER` (constant) in `navigator_auth/conf.py`; refuse an ordinary issuer equal to the dedicated one.
- `is_stored_member(app, user_id, groups)` and the private predicate `_member_sql` in `security_state/active.py`; `is_stored_superuser` delegates to it.
- `protected_groups()` also returns every issuer group.
- Create `tests/test_impersonation_tokens.py` with the setting and membership tests; update `tests/unit/handlers/test_protected_groups.py` for the union.

**NOT in scope**: the table, the record functions, `impersonation_allowed` (TASK-428/429); removing `is_stored_superuser` (TASK-437); any handler.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/conf.py` | MODIFY | setting, constant, issuer collision check |
| `navigator_auth/security_state/active.py` | MODIFY | `_member_sql`, `is_stored_member`; `is_stored_superuser` delegates |
| `navigator_auth/handlers/guards.py` | MODIFY | `protected_groups()` union |
| `tests/unit/handlers/test_protected_groups.py` | MODIFY | union tests |
| `tests/test_impersonation_tokens.py` | CREATE | setting and membership tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from navigator_auth import conf                                                   # verified: tests/test_troctoken_impersonation.py:25
from navigator_auth.exceptions import ConfigError, IdentityStoreUnavailable       # verified: navigator_auth/conf.py:16, navigator_auth/exceptions.py:58
from navigator_auth.security_state import active                                  # module: navigator_auth/security_state/active.py
from navigator_auth.handlers import guards                                        # verified: tests/unit/handlers/test_protected_groups.py:9
from navigator_auth.handlers.guards import protected_groups                       # verified: tests/unit/handlers/test_protected_groups.py:10
# already imported in active.py (lines 3-10): time, Any, logging, user_is_active,
#   AUTH_ACTIVE_CHECK_TTL, AUTH_DB_SCHEMA, AUTH_GROUPS_TABLE, AUTH_USERS_TABLE, IdentityStoreUnavailable, UserNotFound
# new stdlib import for active.py: from collections.abc import Collection
```

### Existing Signatures to Use
```python
# navigator_auth/conf.py:440
AUTH_TOKEN_ISSUER = config.get("AUTH_TOKEN_ISSUER", fallback="urn:Navigator")
# navigator_auth/conf.py:968 — the parsing pattern to copy (a list there; the new setting is a frozenset)
AUTH_PROTECTED_GROUPS = [e.strip() for e in config.get("AUTH_PROTECTED_GROUPS", fallback="superuser,security_admin").split(",") if e.strip()]
# config.get(name, fallback=...) returns "" for a variable set to the empty string and the fallback only when it is absent
#   (verified by running it: AUTH_IMPERSONATION_GROUPS= -> '', unset -> fallback)

# navigator_auth/security_state/active.py:30
async def is_stored_superuser(app: Any, user_id: int) -> bool:    # raises IdentityStoreUnavailable; callers: handlers/users/session.py:162, backends/troc.py:314
# pool shape used there:  async with await app["authdb"].acquire() as conn:  ...  await conn.fetchval(sql, *args)
logger = logging.getLogger("navigator_auth.security_state")       # active.py:16

# navigator_auth/handlers/guards.py:35
def protected_groups() -> frozenset[str]:
    return frozenset(AUTH_PROTECTED_GROUPS) | {SUPERUSER_GROUP}
```

### Does NOT Exist
- ~~`AUTH_IMPERSONATION_GROUPS`~~, ~~`IMPERSONATION_ISSUER`~~ — created by this task
- ~~`conf._csv` usable at conf.py:449~~ — `_csv` is defined later in the file (line 461) and has no default; parse inline
- ~~`AUTH_IMPERSONATION_ISSUER` setting~~ — the issuer is a constant, not configurable
- ~~`is_stored_member` reading session data or `AUTH_USER_MAPPING`~~ — it reads the stored rows only
- ~~`SUPERUSER_GROUP` importable in `active.py`~~ — it lives in `navigator_auth/decorators.py:336`, which imports the backends; use a local literal

---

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
      "path": "navigator_auth/security_state/active.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/guards.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_protected_groups.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_impersonation_tokens.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/security_state/active.py#is_stored_superuser",
    "sym:navigator_auth/handlers/guards.py#protected_groups"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Only an absent setting selects the default; `AUTH_IMPERSONATION_GROUPS=` (empty) is an empty set and grants nobody.
- The issuer groups are added to `protected_groups()`. The reverse is forbidden: `AUTH_PROTECTED_GROUPS` never grants issuance.
- `is_stored_member` returns a real `bool` or raises `IdentityStoreUnavailable`; a missing user is `False`, a missing query result is an error.
- The stored `is_superuser` flag counts as membership only of the group named `superuser`.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Add the setting, the constant and the collision check to `conf.py` — *why*: every later task imports them from one place.
2. Replace `_STORED_SUPERUSER` with `_member_sql` and add `is_stored_member` — *why*: one predicate, bound with a text array, serves the actor check, the target check and the combined rule of TASK-429.
3. Make `is_stored_superuser` delegate — *why*: its two callers stay working until TASK-436 and TASK-437 replace them.
4. Extend `protected_groups()` — *why*: group grant, rename and self-add guards must cover custom issuer groups (AC3).
5. Create the test file and update the protected-group tests; run the Validation Commands.

### `navigator_auth/conf.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'AUTH_SESSION_REVOKE_MAX_USERS = config.getint("AUTH_SESSION_REVOKE_MAX_USERS", fallback=100)' navigator_auth/conf.py)
# AFTER — insert below `AUTH_SESSION_REVOKE_MAX_USERS = config.getint("AUTH_SESSION_REVOKE_MAX_USERS", fallback=100)` (verified: navigator_auth/conf.py:449)
# Groups whose members may issue and end impersonations (comma-separated). Only an absent
# setting selects the default; an empty value grants nobody.
AUTH_IMPERSONATION_GROUPS: frozenset[str] = frozenset(
    e.strip()
    for e in config.get("AUTH_IMPERSONATION_GROUPS", fallback="superuser,security_admin").split(",")
    if e.strip()
)
#: Issuer of the dedicated impersonation JWT. A constant, not a setting.
IMPERSONATION_ISSUER = "urn:Navigator:impersonation"
if AUTH_TOKEN_ISSUER == IMPERSONATION_ISSUER:
    raise ConfigError("Invalid AUTH_TOKEN_ISSUER")
```
**Why**: `ConfigError` is already imported at conf.py:16 and the file raises it by setting name only (conf.py:487). The collision check makes "wrong issuer" a reliable way to tell the two JWT profiles apart.

### `navigator_auth/security_state/active.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF '_STORED_SUPERUSER = f"""' navigator_auth/security_state/active.py)
# REPLACE `_STORED_SUPERUSER = f"""` (verified: navigator_auth/security_state/active.py:19) — the whole constant, through its closing `"""`
_SUPERUSER = "superuser"


def _member_sql(user: str, groups: str) -> str:
    """Return the SQL predicate "the stored user is active and belongs to one of the active groups".

    ``user`` and ``groups`` are placeholders written by this package ("$1", "$2"), never input.
    The stored superuser flag counts only when the group list names ``superuser``.
    """
    return f"""EXISTS(
    SELECT 1 FROM {AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE} u
     WHERE u.user_id = {user} AND u.is_active IS NOT FALSE AND (
        (u.is_superuser AND '{_SUPERUSER}' = ANY({groups}::text[]))
        OR EXISTS(
            SELECT 1 FROM {AUTH_DB_SCHEMA}.user_groups ug
              JOIN {AUTH_DB_SCHEMA}.{AUTH_GROUPS_TABLE} g ON g.group_id = ug.group_id
             WHERE ug.user_id = u.user_id AND g.group_name = ANY({groups}::text[]) AND g.is_active IS NOT FALSE)))"""


async def is_stored_member(app: Any, user_id: int, groups: Collection[str]) -> bool:
    """Tell whether the stored user belongs to one of the active groups.

    Require an existing active user. Count the stored flag only for the superuser group.

    Raises:
        IdentityStoreUnavailable: The store could not be read (fail closed).
    """
    try:
        async with await app["authdb"].acquire() as conn:
            found = await conn.fetchval(f"SELECT {_member_sql('$1', '$2')}", int(user_id), sorted(set(groups)))
    except Exception as err:  # pylint: disable=W0703
        logger.error(f"Membership check failed for user_id={user_id}: {type(err).__name__}")
        raise IdentityStoreUnavailable() from err
    if not isinstance(found, bool):
        raise IdentityStoreUnavailable()
    return found

# REPLACE the body of `is_stored_superuser` (its try/except, active.py:43-48) with one line; keep signature and docstring:
    return await is_stored_member(app, user_id, (_SUPERUSER,))
```
**Why**: This SQL was run against the development database while writing the task: superuser+default groups → true, superuser with `[security_admin]` only → false, empty list → false, unknown user → false. `IS NOT FALSE` matches `user_is_active` (navigator_auth/backends/abstract.py:46), which treats a missing flag as active. Do not rename `_member_sql`: TASK-429 imports it.

### `navigator_auth/handlers/guards.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'from ..conf import AUTH_PROTECTED_GROUPS, AUTH_SESSION_OBJECT' navigator_auth/handlers/guards.py)
# REPLACE `from ..conf import AUTH_PROTECTED_GROUPS, AUTH_SESSION_OBJECT` (verified: navigator_auth/handlers/guards.py:24)
from ..conf import AUTH_IMPERSONATION_GROUPS, AUTH_PROTECTED_GROUPS, AUTH_SESSION_OBJECT

# occurrences: 1 (verified: grep -cF 'return frozenset(AUTH_PROTECTED_GROUPS) | {SUPERUSER_GROUP}' navigator_auth/handlers/guards.py)
# REPLACE `return frozenset(AUTH_PROTECTED_GROUPS) | {SUPERUSER_GROUP}` (verified: navigator_auth/handlers/guards.py:37)
    return frozenset(AUTH_PROTECTED_GROUPS) | frozenset(AUTH_IMPERSONATION_GROUPS) | {SUPERUSER_GROUP}
```
**Why**: The name is imported, as `AUTH_PROTECTED_GROUPS` is, so tests patch `guards.AUTH_IMPERSONATION_GROUPS`.

### `tests/unit/handlers/test_protected_groups.py` (MODIFY)
```python
# In class TestProtectedSet (verified: tests/unit/handlers/test_protected_groups.py:38): the two existing tests that patch AUTH_PROTECTED_GROUPS
# (lines 40 and 44) must also patch the new name, or the default issuer groups leak into their expected sets:
        monkeypatch.setattr(guards, "AUTH_IMPERSONATION_GROUPS", frozenset())

    # add to the same class:
    def test_issuer_groups_are_protected(self, monkeypatch):
        monkeypatch.setattr(guards, "AUTH_PROTECTED_GROUPS", [])
        monkeypatch.setattr(guards, "AUTH_IMPERSONATION_GROUPS", frozenset({"support"}))
        assert protected_groups() == {"support", "superuser"}
```
**Why**: Spec §6: "Update `tests/unit/handlers/test_protected_groups.py` for the effective union". Keep every existing grant, rename and self-add assertion.

### `tests/test_impersonation_tokens.py` (CREATE)
```python
"""Audited, short-lived impersonation (FEAT-149): setting, record, rule, JWT profile and listeners."""

from unittest.mock import AsyncMock

import pytest

from navigator_auth import conf
from navigator_auth.exceptions import IdentityStoreUnavailable
from navigator_auth.security_state import active

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")


class _Conn:
    """A connection whose ``fetchval`` answers a fixed value or raises."""

    def __init__(self, result=None, error=None):
        self.fetchval = AsyncMock(return_value=result, side_effect=error)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _app(result=None, error=None) -> dict:
    """An application mapping whose ``authdb`` pool has the ``async with await pool.acquire()`` shape."""
    conn = _Conn(result, error)
    pool = type("Pool", (), {"acquire": AsyncMock(return_value=conn)})()
    return {"authdb": pool, "conn": conn}


def test_issuer_groups_setting():
    """The setting is a frozenset of clean names and the issuer is not the ordinary one."""
    assert isinstance(conf.AUTH_IMPERSONATION_GROUPS, frozenset)
    assert conf.IMPERSONATION_ISSUER == "urn:Navigator:impersonation"
    assert conf.IMPERSONATION_ISSUER != conf.AUTH_TOKEN_ISSUER
    # FILL IN: assert no name is blank or has surrounding spaces — bounded by "Trim, remove blanks and deduplicate"


@pytest.mark.asyncio
@pytest.mark.parametrize("result, error", [(None, None), (1, None), (None, RuntimeError("private-detail"))])
async def test_stored_member_fails_closed(result, error, caplog):
    """A missing or non-boolean result and a store failure raise; nothing private is logged."""
    with pytest.raises(IdentityStoreUnavailable):
        await active.is_stored_member(_app(result, error), 7, {"superuser"})
    assert "private-detail" not in caplog.text


@pytest.mark.asyncio
async def test_stored_member_binds_the_groups():
    """The group list is bound as one array parameter, sorted and deduplicated; the id is an int."""
    app = _app(True)
    assert await active.is_stored_member(app, "7", ["b", "a", "b"]) is True
    sql, user_id, groups = app["conn"].fetchval.await_args.args
    assert (user_id, groups) == (7, ["a", "b"]) and "$2::text[]" in sql
    # FILL IN: assert is_stored_superuser(app, 7) binds ["superuser"] — bounded by "delegating to this predicate"
```
**Why this shape**: This file is the home of the isolated FEAT-149 tests (spec §4 "Test Data / Fixtures"); TASK-428, 429, 434, 435 and 440 append to it. Keep `_Conn` and `_app`: they reuse them.

### FILL IN checklist
- [ ] `test_impersonation_tokens.py::test_issuer_groups_setting` — clean-name assertion; bounded by spec §3 M1 "Trim, remove blanks and deduplicate"
- [ ] `test_impersonation_tokens.py::test_stored_member_binds_the_groups` — the `is_stored_superuser` delegation assertion

---

## Acceptance Criteria

- [ ] `conf.AUTH_IMPERSONATION_GROUPS` defaults to `{"superuser", "security_admin"}`; an empty setting is an empty frozenset
- [ ] Importing `navigator_auth.conf` with `AUTH_TOKEN_ISSUER=urn:Navigator:impersonation` raises `ConfigError("Invalid AUTH_TOKEN_ISSUER")`
- [ ] `is_stored_member` returns `bool` or raises `IdentityStoreUnavailable`; `is_stored_superuser` still works for its two callers
- [ ] `protected_groups()` contains every issuer group (AC3, first half)
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_impersonation_tokens.py -q`
- `pytest tests/unit/handlers/test_protected_groups.py -q`
- `pytest tests/unit/handlers/test_group_handlers_access.py -q`
- `pytest tests/test_troctoken_jti.py -q`

---

## Test Specification

See the two test blocks of the blueprint. `tests/unit/handlers/test_group_handlers_access.py` and `tests/test_troctoken_jti.py` are run unchanged: they prove the protected-group guard and the `is_stored_superuser` callers still work.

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
9. **Close the task** with `parrot sdd task close TASK-427 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-427
- Feature: short-lived-tokens
- Implementation SHA: 5f516fa6a3503abd21439a264470115814897120
- Closed at (UTC): 2026-12-29T01:01:18+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol · Attempts: 1 · Duration: 210s · Tokens: n/a |
