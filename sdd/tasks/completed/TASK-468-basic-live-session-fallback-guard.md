# TASK-468: Reject fallback rows lacking login_generation in BasicAuth._live_session

**Feature**: FEAT-155 — BasicAuth ended-session enforcement in middleware and credential check
**Spec**: `sdd/specs/backends-basic-fixes-2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-467
**Assigned-to**: unassigned
**Discovered-from**: `issue:cc3170124a33`

---

## Context

Spec §3 Module 2 (G3). `BasicAuth._live_session` (`navigator_auth/backends/basic.py:757-780`) currently compares only
`SESSION_KEY` and `SESSION_ID`. Multi-device Basic logins share a single `session_id` (each login updates `session["login_generation"]`),
so exact `login_generation` equality would wrongly reject a first device after a second device logs in. However, if a stored
row at `session:{sid}` lacks `login_generation` altogether (for example a synthesized/fallback row), a Basic token carrying
`login_generation` must be refused.

---

## Scope

**Ladder**: R6 · reuses `BasicAuth._live_session` (`navigator_auth/backends/basic.py:757`), `get_session` (`navigator_auth/backends/basic.py:13`) · est. 5 LOC

- In `BasicAuth._live_session`, keep `SESSION_KEY` and `SESSION_ID` matching and additionally require `claims.get("login_generation") is None or bool(session.get("login_generation"))`.
- Update `_live_session` docstring to note multi-device preservation and fallback-row rejection.
- Add integration tests in `tests/test_basic_auth.py` covering fallback-row rejection and multi-device Basic login acceptance.

**NOT in scope**: `AuthHandler._auth_middleware` (TASK-467); `wiki/users/session-invalidation.md` (TASK-469); exact `login_generation` equality comparison (explicitly out of scope in spec §1 Non-Goals).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/basic.py` | MODIFY | Require `bool(session.get("login_generation"))` when `claims` carries `login_generation` in `_live_session` |
| `tests/test_basic_auth.py` | MODIFY | Add tests for fallback-row rejection and multi-device Basic logins on `check_credentials` |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_session import AUTH_SESSION_OBJECT, SESSION_ID, SESSION_KEY, SessionData, get_session  # verified: navigator_auth/backends/basic.py:13
```

### Existing Signatures to Use
```python
# navigator_auth/backends/basic.py
class BasicAuth(BaseAuthBackend):
    async def _live_session(self, request: web.Request, claims: dict) -> Optional[SessionData]  # line 757
# tests/test_basic_auth.py
async def _login(live_app) -> dict
async def _session_redis(live_app) -> aioredis.Redis
async def _check_credentials(live_app: TestClient, token: str)
```

### Does NOT Exist
- ~~`BasicAuth.Unauthorized(..., code=...)`~~ — backend `Unauthorized` does not accept `code`
- ~~exact `login_generation` equality check in `_live_session`~~ — explicitly excluded to preserve multi-device logins

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/basic.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_basic_auth.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/basic.py#BasicAuth._live_session"
  ]
}
```

---

## Implementation Notes

- Non-password tokens created via `BasicAuth.open_session` (passkey, token-exchange) do not carry `login_generation`; when `claims.get("login_generation") is None`, the guard short-circuits `True` and keeps existing behavior.
- Multi-device Basic logins overwrite `session["login_generation"]` with a fresh non-empty UUID hex string on the same `session_id`; checking `bool(session.get("login_generation"))` keeps Device 1 working after Device 2 signs in.

---

## Implementation Blueprint

### Steps (in order)
1. Re-verify anchor line in `navigator_auth/backends/basic.py` — *why*: confirm line 779 before editing.
2. Update `_live_session` docstring and `same` predicate — *why*: reject fallback rows without `login_generation` while keeping multi-device logins valid.
3. Append integration tests to `tests/test_basic_auth.py` — *why*: verify both rejection of fallback rows and acceptance of multi-device logins.

### `navigator_auth/backends/basic.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'same = session.get(SESSION_KEY) == claims.get(SESSION_KEY) and session.session_id == claims.get(SESSION_ID)' navigator_auth/backends/basic.py)
# REPLACE lines 757-780 of BasicAuth._live_session with:
    async def _live_session(self, request: web.Request, claims: dict) -> Optional[SessionData]:
        """Return the stored session a token names, or None when it ended or is not that token's.

        Preserves multi-device logins sharing a ``session_id`` while rejecting
        fallback rows that carry no ``login_generation`` when ``claims`` has one.

        Args:
            request: The credential check request.
            claims: The verified claims of its bearer token.

        Raises:
            web.HTTPServiceUnavailable: The session storage is not available.
        """
        try:
            session = await get_session(request, claims, new=False)
            auth = request.app.get("auth")
            if not session and getattr(auth.session.storage, "_redis", None) is not None:
                # The storage swallows read errors: tell an outage from an ended session.
                await auth._session_redis_client().exists(f"session:{claims.get(SESSION_ID)}")
        except (RuntimeError, RedisError) as err:
            self.logger.error(f"BasicAuth: session storage unavailable: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
        if not session:
            return None
        # The request may already hold another session, e.g. the one of a cookie.
        same = (
            session.get(SESSION_KEY) == claims.get(SESSION_KEY)
            and session.session_id == claims.get(SESSION_ID)
            and (claims.get("login_generation") is None or bool(session.get("login_generation")))
        )
        return session if same else None
```
**Why this shape**: Keeps multi-device Basic logins working while guaranteeing that any fallback or non-login session row without `login_generation` cannot satisfy a Basic login token.

### `tests/test_basic_auth.py` (MODIFY)
```python
# APPEND at the end of tests/test_basic_auth.py (after TASK-467's tests):
async def test_check_credentials_rejects_fallback_row_without_login_generation(live_app: TestClient):
    """A stored row matching identity and sid but lacking login_generation is rejected for a Basic token."""
    login = await _login(live_app)
    redis = await _session_redis(live_app)
    storage = live_app.server.app["auth"].session.storage
    key = f"session:{login[SESSION_ID]}"
    row = storage._decoder(await redis.get(key))
    row.pop("login_generation", None)
    await redis.set(key, storage._encoder(row), ex=60)

    assert (await _check_credentials(live_app, login["token"])).status == 401
    await redis.delete(key)


async def test_check_credentials_keeps_multi_device_basic_logins(live_app: TestClient):
    """A second Basic login on the shared session_id does not invalidate the first device on check_credentials."""
    first = await _login(live_app)
    second = await _login(live_app)
    assert first[SESSION_ID] == second[SESSION_ID]
    assert first["login_generation"] != second["login_generation"]

    assert (await _check_credentials(live_app, first["token"])).status == 200
    assert (await _check_credentials(live_app, second["token"])).status == 200
```

### FILL IN checklist
- None. The design is complete.

---

## Acceptance Criteria

- [ ] AC5: `GET /auth/basic/check_credentials` returns `401` when the stored row at `session:{sid}` lacks `login_generation` and the bearer token carries `login_generation`
- [ ] AC6: `GET /auth/basic/check_credentials` returns `200` for both devices after a second Basic login rotates `login_generation` on the shared `session_id`
- [ ] All Validation Commands pass without regression
- [ ] `ruff check` and `ruff format --diff` are clean on changed lines; no file outside the table is modified

---

## Validation Commands

- `pytest tests/test_basic_auth.py -q`
- `pytest tests/test_troctoken_impersonation.py -q`

---

## Agent Instructions

1. Work in the feature worktree (`feat-FEAT-155-backends-basic-fixes-2`), never on `dev`. Check that `TASK-467` is `done` in `sdd/tasks/index/backends-basic-fixes-2.json`.
2. Re-verify the Codebase Contract and anchor counts before editing.
3. Implement from the blueprint; run the Validation Commands one file at a time with a shell `timeout`.
4. Commit only the files this task lists, then close with `parrot sdd task close TASK-468 backends-basic-fixes-2 verified`.

---

## Completion Note

Implemented directly by the worker (commit `fe92a20a`), outside the sdd-coder engine, with the owner's explicit approval.

- Reuse Assessment | fallback-row rejection | `b5468209` | sole caller `BasicAuth.check_credentials`.
- Decision | R6 | `_live_session` predicate, one clause added at the existing site.
- **Host verification pending**: `tests/test_basic_auth.py` and `tests/test_troctoken_impersonation.py`, including the two new
  `test_check_credentials_*` tests; prerequisite: PostgreSQL (with Redis).
- **Lint**: no errors; formatting of `basic.py` skipped (`out_of_scope`), Ruff not configured.
- Close | nothing omitted | new tests not run | mixed password then passkey/token-exchange login, `issue:9ee62bdec35b`.
- **Host verification (supersedes "pending" above)**: run by the owner outside the sandbox, with live services, on the feature
  worktree after the review fix: `test_basic_auth` 204 passed 1 skipped, `test_auth_middleware_exempt_userdata` 2 passed,
  `test_mfa_review_fixes_oauth2` 17 passed, `test_troctoken_impersonation` 69 passed, `test_session_invalidation` 34 passed.
