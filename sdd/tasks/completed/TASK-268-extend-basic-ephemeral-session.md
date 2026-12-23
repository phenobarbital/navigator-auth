# TASK-268: Extend a live Basic session on ephemeral token creation

**Feature**: FEAT-126 - BasicAuth token renewal and sliding sessions
**Spec**: `sdd/specs/refresh-token-session-extension-basicauth.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-267
**Assigned-to**: unassigned

## Context

Wire the existing authenticated route to the storage renewal predicate while retaining the existing ephemeral JWT contract. TASK-267 supplies verified generation checks and modifies both auth.py and test_basic_auth.py used here.

## Scope

**Ladder**: R7 · M2 BasicAuth issuance and renewal · reuses existing login, ephemeral issuer and JTI index (§6) · binding, migration and HTTP integration · goals 1–3 · est. 135 non-test LOC across M2.

Wire the existing authenticated route to the storage renewal predicate while retaining the existing ephemeral JWT contract.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | At api_create_token verify independently authenticated live Basic session and active account |
| `tests/test_basic_auth.py` | MODIFY | Extend live_app tests with cookie+CSRF and bearer clients |

## Codebase Contract

### Verified Imports

- `from aiohttp import hdrs, web` — navigator_auth/auth.py:19

### Existing Signatures to Use

navigator_auth/auth.py:481 (AuthHandler.api_create_token)

```python
    async def api_create_token(self, request: web.Request) -> web.Response:
```


Verified after TASK-267 (7667d3f) — reuse these, do not duplicate them:

- `await self._session.storage.renew_session(sid, identity, deadline=..., prepare=...)` (navigator-session 1.2.0).
  REQUIRED for renewal: no own WATCH/MULTI. `prepare(pipe, snapshot)` returns a sync `queue(pipe)` (may queue
  nothing) or `None` to abort; it re-runs on retry; its exceptions propagate (map to 503). `deadline` is epoch
  seconds; `identity` is the username. `False` means rejected (401).
- `AuthHandler._refresh_user(user_id)` — active user, raising 401 / 403 / 503.
- `AuthHandler._record_refresh_jti(token, user_id, exp)` — fails closed. A renewed token must be recorded
  before it is returned; a required write that fails answers 503.
- The verified login generation is `snapshot["login_generation"]`, compared with the authenticated bearer's claim.
  Claims to carry over are `BasicAuth._JWT_EXTRA_KEYS` taken from the snapshot; never add one.

Tests: the `live_app` app has session cookies OFF (`secure_cookies=False`). Cookie tests must
`monkeypatch.setattr(storage, "_use_cookies", True)` and pass the cookie (`_session_cookie`), and must assert the
cookie itself. Also cover: a password reset (`SessionRevoker`) revokes a renewed access token.

### Does NOT Exist

The existing ephemeral issuer does not renew storage or rotate the outstanding credential.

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
    "sym:navigator_auth/auth.py#AuthHandler.api_create_token"
  ]
}
```

## Implementation Blueprint

### Steps (in order)

1. At api_create_token verify independently authenticated live Basic session and active account. Use the same guarded renewal before returning a JWT. Reject recreated, expired, disabled or sessionless Basic proof. Preserve CSRF for cookie auth, binding generation, JTI revocability, configured cookie attributes, and TTL caps. Keep the outstanding refresh credential usable until its own expiry. Retain the ephemeral issuer with its 1800-second upper bound and existing behavior for supported non-Basic callers.
2. Extend live_app tests with cookie+CSRF and bearer clients. Age the session so an independent protected request crosses the original deadline. Compare same SID/user/vault, both key TTLs, cookie and unchanged outstanding refresh. Include non-Basic, missing CSRF, expired/deleted and Redis failure cases.

### `navigator_auth/auth.py` (MODIFY)

Verified anchor at navigator_auth/auth.py:427. Occurrences: 1.

```text
async def api_refresh_token(self, request: web.Request) -> web.Response:
```

At api_create_token verify independently authenticated live Basic session and active account. Use the same guarded renewal before returning a JWT. Reject recreated, expired, disabled or sessionless Basic proof. Preserve CSRF for cookie auth, binding generation, JTI revocability, configured cookie attributes, and TTL caps. Keep the outstanding refresh credential usable until its own expiry. Retain the ephemeral issuer with its 1800-second upper bound and existing behavior for supported non-Basic callers.

### `tests/test_basic_auth.py` (MODIFY)

Verified anchor at tests/test_basic_auth.py:71. Occurrences: 1.

```text
async def live_app():
```

Extend live_app tests with cookie+CSRF and bearer clients. Age the session so an independent protected request crosses the original deadline. Compare same SID/user/vault, both key TTLs, cookie and unchanged outstanding refresh. Include non-Basic, missing CSRF, expired/deleted and Redis failure cases.

### FILL IN checklist

- [ ] Return only token, expires_in, expires_at and token_type. Issued access expires within both policy limits.
- [ ] Cookie-only renew respects CSRF and same-SID cookie expiry. A refresh-token-only client does not acquire a browser login cookie.

## Acceptance Criteria

- [ ] Return only token, expires_in, expires_at and token_type. Issued access expires within both policy limits.
- [ ] Cookie-only renew respects CSRF and same-SID cookie expiry. A refresh-token-only client does not acquire a browser login cookie.

## Validation Commands

- `pytest tests/test_basic_auth.py`

## Test Specification

Return only token, expires_in, expires_at and token_type. Issued access expires within both policy limits. Cookie-only renew respects CSRF and same-SID cookie expiry. A refresh-token-only client does not acquire a browser login cookie.

## Agent Instructions

Record the exact command, repository revision and result in completion evidence.

## Completion Note


- Task: TASK-268
- Feature: refresh-token-session-extension-basicauth
- Implementation SHA: 43ef5430b121fe533158446be6c12100b634e3a5
- Closed at (UTC): 2026-12-23T21:45:29+00:00
- Fix commits: 43ef5430b121fe533158446be6c12100b634e3a5

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| review_notes | No source defect found; added a revival regression test. 56 tests passed (merge tier). |
| seat_summary | Seat: ergo · Backend: nova · Model: us.amazon.ergo-1.0 · Attempts: 1 · Duration: 836s · Tokens: 7306546 in / 227048 out |
