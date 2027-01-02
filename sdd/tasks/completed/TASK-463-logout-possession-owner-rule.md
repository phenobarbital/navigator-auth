# TASK-463: Logout — refresh token by possession and one owner rule

**Feature**: FEAT-154 — Auth middleware and logout fixes from the ledger
**Spec**: `sdd/specs/navigator-auth-auth-tech-debt.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-462
**Assigned-to**: unassigned

**Discovered-from**: `issue:02a14cd6583f`
**Discovered-from**: `issue:c0cf503f1f51`
**Discovered-from**: `issue:235edcc9b742`

---

## Context

Spec §3 Module 2, Goals 2 and 3.

- `issue:02a14cd6583f`: `POST /api/v1/logout` with an expired or invalid bearer, no cookie and a body
  `refresh_token` answers 202 and leaves the token exchangeable. Owner decision (2027-01-01): possession of
  the refresh token is proof; delete it when no owner can be established.
- `issue:c0cf503f1f51`: the cookie-logout owner fallback reads only the top-level `user_id` with no type
  check, while `SessionRevoker._row_owner` also reads the nested auth object and validates. Share one walk.
  Remove the silent `except Exception: pass` and the redundant `isinstance` guard.
- `issue:235edcc9b742` (the `auth.py` part only): the `_session_redis_client` docstring gives a wrong reason
  for its local import — `auth.py` already imports `redis.exceptions`. The test part is TASK-465.

---

## Scope

**Ladder**: R6 · reuses `SessionRevoker._row_owner` (`navigator_auth/handlers/recovery/revoke.py:399`) and `_drop_refresh_bindings` (`navigator_auth/auth.py:639`) · est. 30 LOC

- `revoke.py`: module-level `row_owner_id(row)`; `_row_owner` uses the same candidate walk, behaviour
  unchanged.
- `auth.py`: `api_logout` owner fallback through `row_owner_id`; `_drop_refresh_bindings` gains keyword-only
  `by_possession`; `api_logout` uses it only when `owner is None` in the no-`jti` branch; docstrings.
- Tests in `tests/test_basic_auth.py`; changelog entry.

**NOT in scope**: decoding an expired bearer to find the owner; the refresh exchange; the bearer (`jti`)
branch of `api_logout`; renaming or removing existing tests (TASK-465); the wiki page (TASK-466).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | `row_owner_id` and shared walk |
| `navigator_auth/auth.py` | MODIFY | `api_logout`, `_drop_refresh_bindings`, `_session_redis_client` docstring |
| `tests/test_basic_auth.py` | MODIFY | new logout tests, appended at the end |
| `CHANGELOG.md` | MODIFY | one entry under the top `## Fixes` |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from .handlers.recovery.revoke import REFRESH_EPOCH_PREFIX   # navigator_auth/auth.py:124 — extend with row_owner_id
from navigator_auth.conf import AUTH_SESSION_OBJECT          # navigator_auth/handlers/recovery/revoke.py:33
from collections.abc import AsyncIterator, Callable, Collection  # revoke.py:25 — add Iterator here
from typing import Any, Optional                             # revoke.py:26
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/recovery/revoke.py
class SessionRevoker:
    @staticmethod
    def _row_owner(row: dict, user_ids: Collection[int]) -> Optional[int]:   # L399
        # candidates: row.get("user_id"), then row[AUTH_SESSION_OBJECT]["user_id"] when that is a dict;
        # bool skipped; int kept; decimal str -> int; returns the FIRST candidate that is in user_ids

# navigator_auth/auth.py
class AuthHandler:
    async def api_logout(self, request: web.Request) -> web.Response: ...                    # L433
    #   no-jti branch: owner from get_session_user(session), then the fallback block under the comment
    #   "# Recover ownership from the stored session row when user decoding fails";
    #   `if owner is not None:` -> await self._drop_refresh_bindings(request, {"user_id": owner}) (L485),
    #   a failure there raises web.HTTPServiceUnavailable(reason="Logout temporarily unavailable")
    def _session_redis_client(self) -> Any: ...                                               # L622
    async def _drop_refresh_bindings(self, request: web.Request, claims: dict) -> None: ...   # L639
    #   body key: "auth:refresh_binding:" + sha256(refresh_token).hexdigest(); appended to `keys` only when
    #   the stored binding's user_id equals claims["user_id"]

# tests/test_basic_auth.py
async def live_app(): ...                                    # L87
async def _login(live_app) -> dict: ...                      # L342 (token, refresh_token, session_id, user_id)
async def _session_redis(live_app): ...                      # L353
async def _refresh(live_app, refresh_token, **kwargs): ...   # L504
async def _cookie_login(live_app, monkeypatch) -> tuple[dict, dict]: ...   # L628
def _binding_key(refresh_token: str) -> str: ...             # L636
async def _corrupt_session_user(live_app, sid: str) -> None: ...   # L1367
```

### Does NOT Exist
- ~~`row_owner_id`~~ — you create it in `revoke.py`
- ~~`_drop_refresh_bindings(..., by_possession=...)`~~ — you add the parameter
- ~~a separate key scheme for non-Basic refresh records~~ — every refresh record lives under
  `auth:refresh_binding:<sha256>` (`auth.py:811`, `:1101`, `:1548`)
- ~~`pytest --timeout`~~ — not installed

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/handlers/recovery/revoke.py", "action": "MODIFY"},
    {"path": "navigator_auth/auth.py", "action": "MODIFY"},
    {"path": "tests/test_basic_auth.py", "action": "MODIFY"},
    {"path": "CHANGELOG.md", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.api_logout",
    "sym:navigator_auth/auth.py#AuthHandler._drop_refresh_bindings",
    "sym:navigator_auth/auth.py#AuthHandler._session_redis_client",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._row_owner"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Security path. `by_possession=True` is passed in exactly one place: the no-`jti` branch of `api_logout`
  when `owner is None`. A caller with a session or a valid bearer keeps the owner match — because
  otherwise a logged-in caller could delete another user's token by sending it.
- `_row_owner` must return the same value as today for every input (the first valid candidate that is in
  `user_ids`, not merely the first valid candidate).
- Log exception types only; never the token or the body.
- `tests/test_basic_auth.py` needs the live Redis/Postgres the other tests of the file use.

### References in Codebase
- `tests/test_basic_auth.py:641-690` — the existing cookie-logout tests to model the new ones on
- `tests/test_session_invalidation.py` — covers `SessionRevoker`; must stay green

---

## Implementation Blueprint

### Steps (in order)
1. `revoke.py`: add `_row_owner_ids` and `row_owner_id`, make `_row_owner` use the generator — *why*: one
   owner rule for both callers.
2. `auth.py`: import `row_owner_id`; replace the fallback block; add `by_possession`; call it when no owner
   — *why*: Goals 2 and 3.
3. `auth.py`: fix the two docstrings.
4. Tests, then changelog.

### `navigator_auth/handlers/recovery/revoke.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'def _row_owner(row: dict, user_ids: Collection\[int\])' navigator_auth/handlers/recovery/revoke.py)
# Add at module level (above `class SessionRevoker`), and import Iterator from collections.abc:
def _row_owner_ids(row: Any) -> Iterator[int]:
    """Yield every valid owner id a stored row carries, top-level first.

    Both the top-level ``user_id`` and the one inside the auth session object
    count; integers and decimal strings are accepted, booleans are not.
    """
    if not isinstance(row, dict):
        return
    candidates = [row.get("user_id")]
    auth_session = row.get(AUTH_SESSION_OBJECT)
    if isinstance(auth_session, dict):
        candidates.append(auth_session.get("user_id"))
    for value in candidates:
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            yield value
        elif isinstance(value, str) and value.isdecimal():
            yield int(value)


def row_owner_id(row: Any) -> Optional[int]:
    """Return the owner id of a stored session or binding row, or None."""
    return next(_row_owner_ids(row), None)

# Then replace the BODY of SessionRevoker._row_owner (keep signature and docstring) with:
        return next((uid for uid in _row_owner_ids(row) if uid in user_ids), None)
```
**Why this shape**: a generator keeps `_row_owner`'s "first candidate that is targeted" rule exactly, while
`row_owner_id` gives `api_logout` the first valid one.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'from .handlers.recovery.revoke import REFRESH_EPOCH_PREFIX' navigator_auth/auth.py)
from .handlers.recovery.revoke import REFRESH_EPOCH_PREFIX, row_owner_id

# occurrences: 1 (verified: grep -c '# Recover ownership from the stored session row when user decoding fails' navigator_auth/auth.py)
# REPLACE the `if owner is None:` block that holds that comment with:
                if owner is None:
                    # Recover ownership from the stored session row when user decoding fails
                    try:
                        owner = row_owner_id(session.session_data())
                    except Exception as err:  # pylint: disable=W0703
                        self.logger.warning(f"Logout: session row could not be read: {type(err).__name__}")

# occurrences: 1 (verified: grep -c '# Drop before forgetting: the session is what proves ownership on a retry.' navigator_auth/auth.py)
# REPLACE the `if owner is not None:` block under that comment with one call that covers both cases:
            try:
                if owner is not None:
                    await self._drop_refresh_bindings(request, {"user_id": owner})
                else:
                    # No owner can be established: presenting the refresh token is the proof (FEAT-154).
                    await self._drop_refresh_bindings(request, {}, by_possession=True)
            except Exception as err:
                self.logger.error(f"Logout: refresh binding could not be deleted: {type(err).__name__}")
                raise web.HTTPServiceUnavailable(reason="Logout temporarily unavailable") from err

# occurrences: 1 (verified: grep -c 'async def _drop_refresh_bindings(self, request: web.Request, claims: dict) -> None:' navigator_auth/auth.py)
    async def _drop_refresh_bindings(
        self, request: web.Request, claims: dict, *, by_possession: bool = False
    ) -> None:

# occurrences: 1 (verified: grep -c "# The route is public: only the owner's refresh token may be deleted." navigator_auth/auth.py)
# REPLACE the condition under that comment:
            # The route is public: only the owner's refresh token may be deleted, unless the caller has
            # no identity at all and proves the right by presenting the token itself.
            owner = claims.get("user_id")
            owned = isinstance(binding, dict) and owner is not None and str(binding.get("user_id")) == str(owner)
            if (by_possession and raw) or owned:
                if body_key not in keys:
                    keys.append(body_key)
```
**Why**: FILL IN: `_drop_refresh_bindings` raises `RuntimeError` when the session storage has no Redis pool
(`_session_redis_client`). Before this change a headless logout on such a deployment answered 202; decide
whether the possession call must be skipped when `getattr(self._session.storage, "_redis", None) is None`
so that it still answers 202 — bounded by: a deployment without Redis has no refresh bindings to delete, and
AC3. Also update: the `api_logout` docstring (add the possession rule), the `_drop_refresh_bindings`
docstring (`by_possession` argument), and the `_session_redis_client` docstring — FILL IN: either state the
true reason for the local import or move `import redis.asyncio as aioredis` to module level if the module
already requires the `redis` package at import time (`grep -n "^import redis\|^from redis" navigator_auth/auth.py`).

### `tests/test_basic_auth.py` (MODIFY)
```python
# Append at the end of the file. occurrences: n/a (append)
async def test_headless_logout_deletes_refresh_token_by_possession(live_app: TestClient):
    """No usable bearer and no cookie: the body refresh token is deleted (possession is proof)."""
    # FILL IN: for each of: an expired bearer, a garbage bearer, no Authorization header —
    # _login, POST /api/v1/logout json={"refresh_token": ...} without cookies (clear the jar first),
    # assert 202, binding key gone, _refresh -> 401 — AC3
    # Build the expired bearer with the app's own encoder and an `exp` in the past; do not sleep.


async def test_logged_in_logout_still_ignores_foreign_refresh_token(live_app: TestClient, monkeypatch):
    """A caller with a session cannot delete another user's binding by sending its token."""
    # FILL IN: model on test_cookie_logout_ignores_foreign_refresh_token (L657); also the bearer case — AC4


async def test_cookie_logout_recovers_owner_from_nested_auth_object(live_app: TestClient, monkeypatch):
    """A session row that names its owner only inside the auth object still loses its binding."""
    # FILL IN: _cookie_login, rewrite the stored row so that top-level user_id is absent and
    # row[AUTH_SESSION_OBJECT]["user_id"] holds it, corrupt the user, logout, binding gone — AC5


def test_row_owner_id_rules():
    """int and decimal string accepted, top-level first, bool and garbage refused."""
    # FILL IN: plain asserts on row_owner_id; and SessionRevoker._row_owner still returns the nested id
    # when only the nested one is targeted — AC5
```

### `CHANGELOG.md` (MODIFY)
```markdown
<!-- under the first `## Fixes` (CHANGELOG.md:3), after the TASK-462 bullet -->
- **Logout with only a refresh token now revokes it (FEAT-154).** `POST /api/v1/logout` with an expired,
  invalid or missing bearer, no session cookie and `refresh_token` in the body used to answer `202` and
  leave the token exchangeable. The token is now deleted: presenting it is the proof of ownership. A caller
  that is identified (bearer or cookie) can still delete only its own refresh token.
```

### FILL IN checklist
- [ ] `api_logout` — behaviour without a Redis pool on the possession path; AC3
- [ ] three docstrings
- [ ] four tests; AC3, AC4, AC5

---

## Acceptance Criteria

- [ ] Headless logout (expired, invalid or absent bearer; no cookie) deletes the body refresh token; the
  refresh exchange then answers 401 (AC3)
- [ ] A caller with a session or a valid bearer cannot delete another user's binding (AC4)
- [ ] `api_logout` and `SessionRevoker._row_owner` share one owner walk; no silent `pass` in the owner
  fallback (AC5)
- [ ] `CHANGELOG.md` has the entry

---

## Validation Commands

- `pytest tests/test_basic_auth.py -q`
- `pytest tests/test_session_invalidation.py -q`
- `pytest tests/test_refresh_epoch.py -q`

---

## Test Specification

See the blueprint block for `tests/test_basic_auth.py`.

---

## Agent Instructions

1. Work in the feature worktree; TASK-462 must be `done`.
2. Verify the Codebase Contract before writing code.
3. Set the task `in-progress` in `sdd/tasks/index/navigator-auth-auth-tech-debt.json`.
4. Implement from the blueprint, run the Validation Commands, commit only the listed files.
5. Close with `parrot sdd task close TASK-463 navigator-auth-auth-tech-debt verified` and fill in the
   Completion Note.

---

## Completion Note


- Task: TASK-463
- Feature: navigator-auth-auth-tech-debt
- Implementation SHA: 4555e533fe6fe7d6fcf5f836da2f41d45f7a00eb
- Closed at (UTC): 2027-01-01T22:51:00+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| deviations | a valid bearer without jti names the owner from its claims; possession delete is skipped without a Redis pool |
| reuse | R6: SessionRevoker owner walk extracted into row_owner_id; _drop_refresh_bindings gained by_possession |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 270s · Tokens: 99611 total |
| validation | merge tier: 535 passed, 2 skipped, exit 0 |
