# TASK-267: Rotate bound credentials and reject scalar-only refresh records

**Feature**: FEAT-126 - BasicAuth token renewal and sliding sessions
**Spec**: `sdd/specs/refresh-token-session-extension-basicauth.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-265, TASK-266
**Assigned-to**: unassigned

## Context

Implement the existing refresh exchange against live storage and preserve response compatibility for headless and cookie clients. TASK-265 provides RedisStorage.renew_session. TASK-266 provides the generation/binding format and shares auth.py and test_basic_auth.py.

## Scope

**Ladder**: R7 · M2 BasicAuth issuance and renewal · reuses existing login, ephemeral issuer and JTI index (§6) · binding, migration and HTTP integration · goals 1–3 · est. 135 non-test LOC across M2.

Implement the existing refresh exchange against live storage and preserve response compatibility for headless and cookie clients.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | In api_refresh_token validate JSON object/nonempty string (400) |
| `tests/test_basic_auth.py` | MODIFY | Use real HTTP middleware and Redis to test JSON errors, successful headless rotation after access expiry, replay/concurrent contenders, logout/reset, relogin with reused SID, disabled account, mismatched cookie, scalar-only rejection with and without a live Basic cookie, including with separate Redis pools. |

## Codebase Contract

### Verified Imports

- `from .libs.expiry import expiry_fields` — navigator_auth/auth.py:42

### Existing Signatures to Use

navigator_auth/auth.py:427 (AuthHandler.api_refresh_token)

```python
    async def api_refresh_token(self, request: web.Request) -> web.Response:
```

navigator_auth/auth.py:545 (AuthHandler.finalize_login)

```python
    async def finalize_login(self, request: web.Request, userdata: Any) -> web.Response:
```


navigator_session/storages/redis.py (installed navigator-session 1.2.0, `RedisStorage`, reached from auth.py as `self._session.storage`)

```python
    async def renew_session(self, session_id, identity, *, deadline, prepare) -> bool:
```

**REQUIRED**: rotate through `renew_session`. Do NOT open your own WATCH/MULTI transaction in auth.py, and do not
write the `session:` or `user:` keys yourself. Behaviour, verified against b5241c3:

- It watches `session:{sid}` and `user:{identity}`, checks the row is live and the index maps to the SID, then calls
  `await prepare(pipeline, snapshot)` before MULTI. `snapshot` is a copy of the stored session dict.
- Inside `prepare`, `await pipeline.watch(binding_key)`, read and verify the binding and generation, and return a
  synchronous function `queue(pipeline)` that queues the auth writes. Return `None` to abort.
- `deadline` is absolute epoch seconds, capped at now + storage `max_age`. It sets `renewal_expires_at` and both TTLs.
- It returns `False` on rejection, lost session or 3 conflicts. It re-runs `prepare` on each retry. Storage errors
  propagate (map to 503). It never creates a missing session.

The binding written by TASK-266 is at `auth:refresh_binding:<digest>` in the session Redis pool (see
`AuthHandler.finalize_login`). `finalize_login` still writes the legacy scalar for Basic logins; replace that.

### Does NOT Exist

The legacy scalar cannot identify an issuing SID or generation.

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
      "path": "tests/test_basic_auth.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.api_refresh_token",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login"
  ]
}
```

## Implementation Blueprint

### Steps (in order)

1. In api_refresh_token validate JSON object/nonempty string (400). Resolve active user and trusted binding, then watch it in prepare, verify live SID/user/generation and rotate only once with session TTLs. Cap token lifetimes, preserve claims and persist JTI revocation metadata before exposing the new token. For a scalar-only credential return 401 and require fresh login, including when a live Basic cookie is supplied. Never use the scalar as a user ID, issue credentials or change session state on this path. Preserve tagged non-Basic exchange, and ensure the authentication middleware cannot recreate the session for this path. Return 401 for invalid proof, 403 for disabled/CSRF, 503 for required storage failure.
2. Use real HTTP middleware and Redis to test JSON errors, successful headless rotation after access expiry, replay/concurrent contenders, logout/reset, relogin with reused SID, disabled account, mismatched cookie, scalar-only rejection with and without a live Basic cookie, including with separate Redis pools.

### `navigator_auth/auth.py` (MODIFY)

Verified anchor at navigator_auth/auth.py:427. Occurrences: 1.

```text
async def api_refresh_token(self, request: web.Request) -> web.Response:
```

In api_refresh_token validate JSON object/nonempty string (400). Resolve active user and trusted binding, then watch it in prepare, verify live SID/user/generation and rotate only once with session TTLs. Cap token lifetimes, preserve claims and persist JTI revocation metadata before exposing the new token. For a scalar-only credential return 401 and require fresh login, including when a live Basic cookie is supplied. Never use the scalar as a user ID, issue credentials or change session state on this path. Preserve tagged non-Basic exchange, and ensure the authentication middleware cannot recreate the session for this path. Return 401 for invalid proof, 403 for disabled/CSRF, 503 for required storage failure.

### `tests/test_basic_auth.py` (MODIFY)

Verified anchor at tests/test_basic_auth.py:71. Occurrences: 1.

```text
async def live_app():
```

Use real HTTP middleware and Redis to test JSON errors, successful headless rotation after access expiry, replay/concurrent contenders, logout/reset, relogin with reused SID, disabled account, mismatched cookie, scalar-only rejection with and without a live Basic cookie, including with separate Redis pools.

### FILL IN checklist

- [ ] Exactly one contender receives the successor. Failed attempts cannot extend TTL or set a different browser session cookie.
- [ ] Return token, refresh_token, expires_in, expires_at and token_type. Verify a fresh request after the original expiry reads the same user and vault.

## Acceptance Criteria

- [ ] Exactly one contender receives the successor. Failed attempts cannot extend TTL or set a different browser session cookie.
- [ ] Return token, refresh_token, expires_in, expires_at and token_type. Verify a fresh request after the original expiry reads the same user and vault.

## Validation Commands

- `pytest tests/test_basic_auth.py`

## Test Specification

Exactly one contender receives the successor. Failed attempts cannot extend TTL or set a different browser session cookie. Return token, refresh_token, expires_in, expires_at and token_type. Verify a fresh request after the original expiry reads the same user and vault.

## Agent Instructions

Record the exact command, repository revision and result in completion evidence.

## Completion Note


- Task: TASK-267
- Feature: refresh-token-session-extension-basicauth
- Implementation SHA: 7667d3f1874207db6833cf82ada0228921be0e29
- Closed at (UTC): 2026-12-23T21:30:05+00:00
- Fix commits: cb35b6a59f45eadbd0bd06c205f06b1e7a09f474, 7667d3f1874207db6833cf82ada0228921be0e29

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 2 |
| review_notes | Feedback coder-feedback:35c71f473268989e53c6cba6. 46 tests passed (merge tier). The delivery did not have a password-reset test; TASK-268 touches the same test file. |
| seat_summary | Seat: kimi-k3 · Backend: nova · Model: us.moonshotai.kimi-k3 · Attempts: 1 · Duration: 230s · Tokens: 3390690 in / 15881 out |
