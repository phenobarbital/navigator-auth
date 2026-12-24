# TASK-279: Logout revokes the calling token, not the shared session

**Feature**: FEAT-127 — Invalidate user sessions
**Spec**: `sdd/specs/invalidate-user-sessions.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-271, TASK-273, TASK-277
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 6 (goal G7). `GET /api/v1/logout` only deletes the Redis session. That session is shared by every token of the user, so one device's logout ends the others, and the bearer itself keeps working and rebuilds the session. With a bearer, logout must revoke that token's `jti` until the token expires and delete the refresh token issued with it, leaving the session alone.

---

## Scope

**Ladder**: R7 · reuses `AccessTokenStorage.revoke` (`navigator_auth/backends/oauth2/code_backend.py:383`) and `api_logout` (`navigator_auth/auth.py:364`) · est. ~90 LOC

- Add the optional `ttl` argument to `AccessTokenStorage.revoke`.
- Write the reverse index `auth:refresh_by_jti:{jti}` → binding digest at the three sites that write a refresh binding.
- Rewrite `api_logout` and register the route for `POST` too.
- Write the tests listed below.
- Add the logout section to the wiki page that TASK-277 creates — *why here*: this task was added after the worker had started TASK-277, so the page is written without it.

**NOT in scope**: giving each login its own session (deferred `per-login-sessions`); OAuth2 refresh chains (`/oauth2/revoke` owns them); logging out at the external identity provider; `handlers/users/session.py` `logout` and the backends' `logout` methods; `purge_user_sessions` (TASK-272), which needs no change.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/code_backend.py` | MODIFY | `revoke(jti, ttl=None)` |
| `navigator_auth/auth.py` | MODIFY | reverse index at three sites, `api_logout`, two helpers, `POST` route |
| `tests/test_jti_revocation_failures.py` | MODIFY | logout and `revoke(ttl)` tests |
| `wiki/users/session-invalidation.md` | MODIFY | what the user's own logout revokes |

---

## Codebase Contract (Anti-Hallucination)

Verified against `17ec685` (`dev`). TASK-271 and TASK-273 edit `auth.py` first: line numbers will have moved, the anchor text is what counts.

### Verified Imports
```python
# already imported in navigator_auth/auth.py — add nothing at module level
import hashlib, json, time                      # :14, :15, :17
from typing import Any, Optional                # :19
from aiohttp import web                         # :26
import redis.asyncio as aioredis                # local import inside functions, as at :467 and :982
# already imported in navigator_auth/backends/oauth2/code_backend.py
from typing import Optional                     # :19
```

### Existing Signatures to Use
```python
# navigator_auth/backends/idp/__init__.py
async def get_payload(self, request) -> Optional[str]      # :323; raises AuthException on a malformed or non-Bearer header
def decode_token(self, code: str, issuer=None, audience=None) -> tuple   # :456; returns (tenant, claims); raises AuthException subclasses; 30 s leeway
IdentityProvider.access_token_storage                      # created by TASK-271; an AccessTokenStorage
# navigator_auth/backends/oauth2/code_backend.py:352  AccessTokenStorage
async def revoke(self, jti: str) -> bool                   # :383; no record found -> ttl 3600
async def is_revoked(self, jti: str) -> bool               # :397
self.revoked_prefix = "oauth2:jti:revoked:"                # :360
# navigator_auth/auth.py
async def api_logout(self, request: web.Request) -> web.Response                     # :364
async def api_refresh_token(self, request: web.Request) -> web.Response              # :437; bound exchange, inner `def queue(pipe)` at :544
async def _unbound_refresh_exchange(self, conn, binding_key, binding) -> web.Response  # :667
async def finalize_login(self, request: web.Request, userdata: Any) -> web.Response  # :883; `digest` and `conn` are local there
async def _token_is_revoked(self, payload: dict) -> bool   # :1507; after TASK-271 also reads self._idp.access_token_storage
self._session.storage.forgot(request, response)            # navigator-session; deletes the session and clears the cookie
getattr(self._session.storage, "_redis", None)             # session Redis connection pool, as at :463 and :979
# Refresh binding: key auth:refresh_binding:{sha256(refresh_token)}, JSON {"v", "kind", "user_id" (str), ...} in the session Redis.
# Login response: the access token is userdata["token"] (backends/basic.py:350, backends/external.py:1250).
```

### Does NOT Exist
- ~~`auth:refresh_by_jti:*`~~ — this task creates it. No other link from an access token to its refresh binding exists.
- ~~A `ttl` argument on `AccessTokenStorage.revoke`~~ — this task adds it.
- ~~`request["userdata"]` on the logout route~~ — `/api/v1/logout` is in `EXCLUDE_DEFAULTS` (`conf.py:73`); the middleware fills it only when a session exists. Decode the bearer in the handler.
- ~~A stored record for SSO tokens before TASK-271~~, and for any token issued before deployment — never call `revoke` without `ttl` here.
- ~~`self._redis` on `AuthHandler`~~ — the pool belongs to `self._session.storage`.
- ~~`err.message` on a plain `Exception`~~ — the current handler uses it and would raise `AttributeError`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/code_backend.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_jti_revocation_failures.py",
      "action": "MODIFY"
    },
    {
      "path": "wiki/users/session-invalidation.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.revoke",
    "sym:navigator_auth/auth.py#AuthHandler.api_logout",
    "sym:navigator_auth/auth.py#AuthHandler.api_refresh_token",
    "sym:navigator_auth/auth.py#AuthHandler._unbound_refresh_exchange",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login"
  ]
}
```

---

## Implementation Notes

- The marker must outlive the token: `exp - now + 60`, because decoding accepts a token up to 30 s after `exp`.
- A missing, expired, malformed or wrongly signed bearer is not an error on this route: fall back to the cookie path.
- A `refresh_token` sent in the body is deleted only when its binding's `user_id` equals the bearer's `user_id` (compare as strings). The route is public: without this check anyone could delete another user's refresh token.
- The session Redis may return `bytes` or `str`; handle both when reading the index value.
- Never log the token, the `jti`, a digest or the exception text; log the exception type.
- A cookie-only `POST` goes through the CSRF middleware like any other cookie `POST`; `GET` behaves as before.

---

## Implementation Blueprint

### Steps (in order)
1. Add `ttl` to `revoke` — *why*: logout must not depend on a stored record.
2. Add `_refresh_index` and write the index at the three binding sites — *why*: logout receives only the access token and the binding is keyed by the refresh token's hash.
3. Rewrite `api_logout`, add `_drop_refresh_bindings`, register `POST`.
4. Write the tests.
5. Extend the wiki page, then run the documentation check.

### `navigator_auth/backends/oauth2/code_backend.py` (MODIFY)
```python
# occurrences: 1 — REPLACE `    async def revoke(self, jti: str) -> bool:` (:383) and its body up to, not including,
# `        revoked_key = f"{self.revoked_prefix}{jti}"` with:
    async def revoke(self, jti: str, ttl: Optional[int] = None) -> bool:
        """Mark a jti revoked.

        Args:
            jti: The token identifier.
            ttl: Marker lifetime in seconds. When given it is used as is (minimum 1) and
                no stored record is needed. When None, the current behaviour is kept.

        Returns:
            True once the marker is written.
        """
        if ttl is not None:
            ttl = max(int(ttl), 1)
        else:
            # Keep the revoked marker alive for as long as the JWT can still be valid.
            rec = await self.get(jti)
            if rec:
                remaining = rec.expires_at - _now()
                ttl = max(int(remaining.total_seconds()), 300)
            else:
                ttl = 3600  # Fallback TTL.
```
**Why**: every existing caller passes one argument and keeps its behaviour.

### `navigator_auth/auth.py` (MODIFY)
```python
# (a) occurrences: 1 — BEFORE, insert above `    def get_auth_backend(self, request: web.Request):` (:375)
    def _refresh_index(self, token: Optional[str]) -> Optional[tuple[str, int]]:
        """Return the reverse-index key and lifetime for an access token.

        The key is auth:refresh_by_jti:{jti}; its value is the digest of the refresh
        binding issued with the token. Returns None for a token without jti.
        """
        if not token:
            return None
        try:
            _, claims = self._idp.decode_token(code=token)
        except Exception:  # pylint: disable=W0703
            return None
        jti = claims.get("jti") if claims else None
        if not jti:
            return None
        return f"auth:refresh_by_jti:{jti}", max(int(claims.get("exp", 0) - time.time()), 1)

# (b) bound exchange. occurrences: 1 — AFTER, insert below
# `pipe.setex(f"auth:refresh_binding:{new_digest}", 7776000, new_binding)` (:547), same indentation
                index = self._refresh_index(issued["token"])
                if index:
                    pipe.setex(index[0], index[1], new_digest)

# (c) unbound exchange. occurrences: 1 — AFTER, insert below
# `pipe.setex(f"auth:refresh_binding:{new_digest}", 7776000, json.dumps(binding))` (:690), same indentation
                index = self._refresh_index(token)
                if index:
                    pipe.setex(index[0], index[1], new_digest)

# (d) login. occurrences: 1 — AFTER, insert below
# `await conn.setex(binding_key, 7776000, json.dumps(binding))` (:986), same indentation (inside the try)
                index = self._refresh_index(userdata.get("token") if isinstance(userdata, dict) else None)
                if index:
                    await conn.setex(index[0], index[1], digest)

# (e) occurrences: 1 — AFTER, insert below
# `router.add_route("GET", "/api/v1/logout", self.api_logout, name="api_logout")` (:1172)
        router.add_route("POST", "/api/v1/logout", self.api_logout, name="api_logout_post")
```
**Why**: (b) and (c) queue the write in the transaction that stores the binding, so both exist or neither. (d) sits in the existing `try`, so a failure follows the rule of the binding it accompanies: 503 for a Basic login, logged otherwise.

```python
# (f) occurrences: 1 — REPLACE the whole method `async def api_logout(self, request: web.Request) -> web.Response:`
# (:364-373, up to the blank line before `def get_auth_backend`) with these two methods:
    async def api_logout(self, request: web.Request) -> web.Response:
        """Log out the caller.

        With a valid bearer JWT that carries a jti: revoke that jti until the token
        expires, delete the refresh binding issued with it, and leave the session and
        every other token of the user untouched. Otherwise (cookie only, or a token
        without jti): forget the session, as before.

        Raises:
            web.HTTPServiceUnavailable: the revocation marker or a binding delete failed.
        """
        response = web.json_response({"message": "Logout successful", "state": 202}, status=202)
        claims = None
        try:
            token = await self._idp.get_payload(request)
            if token:
                _, claims = self._idp.decode_token(code=token)
        except Exception:  # pylint: disable=W0703
            claims = None  # not a usable bearer: this route never answers 401 for it
        jti = claims.get("jti") if claims else None
        if not jti:
            try:
                await self._session.storage.forgot(request, response)
            except Exception as err:
                self.logger.error(f"Logout: session could not be forgotten: {type(err).__name__}")
                raise web.HTTPUnauthorized(reason="Logout Error") from err
            return response
        try:
            ttl = int(claims.get("exp", 0) - time.time()) + 60
            await self._idp.access_token_storage.revoke(jti, ttl=ttl)
            await self._drop_refresh_bindings(request, claims)
        except Exception as err:
            self.logger.error(f"Logout: token could not be revoked: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Logout temporarily unavailable") from err
        return response

    async def _drop_refresh_bindings(self, request: web.Request, claims: dict) -> None:
        """Delete the refresh binding issued with a token, and one sent in the body.

        Args:
            request: The logout request; a POST may carry {"refresh_token": "..."}.
            claims: The decoded bearer; needs jti and user_id.

        Raises:
            RuntimeError: the session storage has no Redis pool.
        """
        pool = getattr(self._session.storage, "_redis", None)
        if pool is None:
            raise RuntimeError("session storage has no Redis connection pool")
        import redis.asyncio as aioredis

        conn = aioredis.Redis(connection_pool=pool)
        index_key = f"auth:refresh_by_jti:{claims['jti']}"
        keys = [index_key]
        # FILL IN: read index_key; when it holds a digest (bytes or str), append
        #   f"auth:refresh_binding:{digest}" to keys — bounded by AC-2
        # FILL IN: when request.method == "POST" and request.can_read_body, read the JSON body without
        #   failing on bad JSON; for a non-empty str "refresh_token", compute its sha256 hex digest, GET
        #   that binding, json.loads it, and append its key only when
        #   str(binding.get("user_id")) == str(claims.get("user_id")) — bounded by AC-3 and AC-4
        await conn.delete(*keys)
```
**Why**: the response object is built first because `forgot` writes the cookie deletion into it. The cookie branch keeps its 401 on failure but no longer prints or reads `err.message`. Revocation runs before the binding delete: if the delete fails the caller gets 503 and retries, and the token is already dead.

### `tests/test_jti_revocation_failures.py` (MODIFY)
```python
# Append. Reuse `_auth()` (:16) to build the handler, then set on it:
#   auth._idp.access_token_storage = SimpleNamespace(revoke=AsyncMock(return_value=True))
#   auth._session = SimpleNamespace(storage=SimpleNamespace(forgot=AsyncMock(), _redis=object()))
# and patch "redis.asyncio.Redis" to return a fake whose get/delete are AsyncMock over a dict.
# For revoke(ttl): build AccessTokenStorage.__new__(AccessTokenStorage), set prefix, revoked_prefix and
# redis=SimpleNamespace(get=AsyncMock(return_value=None), set=AsyncMock()).
# FILL IN: bodies — bounded by the Test Specification table
```
**Why**: the file already builds `AuthHandler` without a server, which is enough for a handler that only touches the provider and two stores.

### `wiki/users/session-invalidation.md` (MODIFY)
```markdown
<!-- occurrences: 1 — BEFORE, insert above the heading line `## Related` (created by TASK-277; if the heading
     is missing, re-read the page and append the section at the end of `## Gotchas` instead) -->
## Logout
The user's own logout (`/api/v1/logout`) is narrower than the invalidation call: with a bearer it revokes only that token and its refresh token, and the session and the user's other tokens stay alive; with only a cookie it deletes the session. A token issued before the upgrade has no link to its refresh token, so the client must send `refresh_token` in a `POST` body to end it.

FILL IN: one `curl` example with a bearer and a `POST` body, using `example.com` and invented values —
bounded by the merged code.
```
**Why**: operators must not read the invalidation call and the logout as the same thing; one ends everything of a user, the other one token. Add `- [`AuthHandler.api_logout`](ref:navigator_auth.auth)` under `## Public API` only if the documentation check accepts the reference.

### FILL IN checklist
- [ ] index lookup in `_drop_refresh_bindings` — bounded by AC-2
- [ ] body `refresh_token` handling with the owner check — bounded by AC-3 and AC-4
- [ ] test bodies — bounded by the Test Specification
- [ ] wiki example — bounded by the merged code

---

## Acceptance Criteria

- [ ] AC-1: logout with a valid bearer calls `revoke(jti, ttl=…)` with `exp - now + 60` (±2 s) and does not call `forgot`.
- [ ] AC-2: the binding named by `auth:refresh_by_jti:{jti}` and the index key are deleted.
- [ ] AC-3: a `POST` body `refresh_token` whose binding belongs to the bearer's user is deleted.
- [ ] AC-4: a body `refresh_token` of another user, an unknown one, or invalid JSON deletes nothing extra and still answers 202.
- [ ] AC-5: no bearer, or an expired or invalid one, takes the cookie path: `forgot` is called, the answer is 202, never 401.
- [ ] AC-6: a failing `revoke` or Redis call answers 503 and the log holds no token, `jti` or digest.
- [ ] AC-7: `revoke(jti, ttl=120)` writes the marker with `ex=120` without reading a record; `revoke(jti)` behaves as before.
- [ ] AC-9: `wiki/users/session-invalidation.md` has a Logout section stating what is and is not revoked, and the documentation check passes.
- [ ] AC-8: login, bound exchange and unbound exchange each write the reverse index with the access token's remaining lifetime.

---

## Validation Commands

- `pytest tests/test_jti_revocation_failures.py -q`
- `pytest tests/test_basic_auth.py -q`
- `parrot sdd techwiki check --spec sdd/specs/invalidate-user-sessions.spec.md --root .`

---

## Test Specification

| Test | Checks |
|---|---|
| `test_revoke_with_ttl_needs_no_record` | AC-7, both call forms |
| `test_logout_revokes_only_current_token` | AC-1: `revoke` awaited with the jti and ttl; `forgot` not awaited |
| `test_logout_kills_refresh_token` | AC-2, AC-3, AC-4: parametrized over index hit, body of same user, body of another user, bad JSON |
| `test_logout_cookie_only_forgets_session` | AC-5: parametrized over no header and `decode_token` raising |
| `test_logout_storage_failure_is_503` | AC-6, with `caplog` |
| `test_refresh_index_key_and_ttl` | AC-8 at helper level: `_refresh_index` returns the key and ttl; None without jti or when decoding fails |

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug invalidate-user-sessions --feature-id FEAT-127`), never on `dev`.
2. Read the spec and check that every `Depends-on` task is `"done"` in `sdd/tasks/index/invalidate-user-sessions.json`.
3. Re-verify the Codebase Contract before writing code; line numbers in a file an earlier task edited will have moved, the anchor text is what counts.
4. Set the task `"in-progress"` in the index, implement from the blueprint, complete every `# FILL IN:` marker.
5. Run the Validation Commands one file at a time and without `--timeout` (the plugin is not installed; the full suite hangs in one process). A short `AUTH_SECRET_KEY` in `env/.env` causes known failures: compare failing test ids with the base before blaming this change.
6. Stage only the files listed here (never `git add .`), commit, then `parrot sdd task close <TASK-ID> invalidate-user-sessions verified` and fill in the Completion Note.

---

## Completion Note

**Completed by**: Claude (host session, after the FEAT-127 worker finished TASK-271..278)
**Date**: 2026-12-24
**Notes**: Implemented in commit 5ac1a57. `pytest tests/test_jti_revocation_failures.py` 50 passed (20 new cases); `tests/test_basic_auth.py` 50 passed; also ran `tests/test_session_invalidation.py` (32), `tests/test_password_recovery.py` (74) and `tests/test_oauth2_grants_revoke.py` (33), all passing. `parrot sdd techwiki check` answers "Docs: required — ok". AC-8 is checked at helper level only (`_refresh_index`), as the Test Specification asks; the three write sites are exercised indirectly by the login tests in `tests/test_basic_auth.py`.

**Review (codex, commit 5ac1a57)**: CONFIRM — bearer logout now expires the caller's session cookie (`forgot_cookie`), the shared session stays. CONFIRM — the reverse index lives 60 s past `exp`, like the revocation marker. CONFIRM — at login the index is written before the binding, so a failed index write stores no binding (a transaction was tried first and dropped: `tests/test_basic_auth.py::test_binding_storage_failure_yields_no_credential` simulates the failure on `setex`). ESCALATE — a cookie-only `POST /api/v1/logout` is not CSRF-checked: the route is in `EXCLUDE_DEFAULTS`, so the request is never marked authenticated and the CSRF middleware skips it. The existing `GET` has the same exposure (forced logout only); the spec's "applies to cookie-only POSTs" is not true for this route. ESCALATE — `IdentityProvider.decode_token` logs the whole payload at DEBUG (`backends/idp/__init__.py`), on every route; out of this task's files.

**Deviations from spec**: `_refresh_index` sits after `_drop_refresh_bindings` instead of directly above `get_auth_backend` (same position in practice). The login site reads the token with the `dict`/attribute pattern already used there for `refresh_token`.
