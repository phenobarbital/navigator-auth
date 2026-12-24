# TASK-271: Index every user JWT at issuance and fail closed

**Feature**: FEAT-127 — Invalidate user sessions
**Spec**: `sdd/specs/invalidate-user-sessions.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1 (goal G2). The middleware rejects a revoked `jti`, but only BasicAuth records the `jti`s it issues, and it swallows a failed write. A token that is not indexed cannot be found and revoked later, so every issuing site must record it or refuse to hand it out.

---

## Scope

**Ladder**: R7 · reuses `AccessTokenStorage` (`navigator_auth/backends/oauth2/code_backend.py:352`) · est. ~60 LOC

- Add `IdentityProvider.access_token_storage` and `IdentityProvider.index_token()`.
- Call it after `create_token` in `BasicAuth.open_session`, `external.py`, `troc.py`, the non-Basic path of `api_create_token`, and the unbound refresh exchange when there is no BasicAuth backend.
- Let the resulting 503 reach the client through every `except Exception` on those paths.
- Make `_token_is_revoked` also consult the provider's storage.
- Write the tests listed below.

**NOT in scope**: the revoker (TASK-272), device tokens (TASK-273), OAuth2 access tokens (voided by the credential generation), `noauth.py` and `token.py` (identities with no local user id). SSO callbacks that redirect to the login-failed page on any error keep doing so: no token is issued, which is what the criterion requires.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/idp/__init__.py` | MODIFY | storage attribute, cleanup hook, `index_token` |
| `navigator_auth/backends/basic.py` | MODIFY | `open_session` uses `index_token`; `authenticate` re-raises 503 |
| `navigator_auth/backends/external.py` | MODIFY | index the SSO token |
| `navigator_auth/backends/troc.py` | MODIFY | index the TROC token; re-raise 503 |
| `navigator_auth/auth.py` | MODIFY | token/create, unbound refresh, login 503 passthrough, `_token_is_revoked` |
| `tests/test_basic_open_session.py` | MODIFY | indexing and failure tests |
| `tests/test_jti_revocation_failures.py` | MODIFY | provider-storage lookup and issuing-site tests |
| `tests/unit/identity/test_external_token_capture.py` | MODIFY | stub the new awaited call on the mocked provider |

---

## Codebase Contract (Anti-Hallucination)

Verified against `41ab8d9` (`dev`).

### Verified Imports
```python
from aiohttp import web                                             # idp/__init__.py:10, basic.py:10, troc.py:9, external.py:20
from ..oauth2.code_backend import AccessTokenStorage                # from idp/: INSIDE a function only (import cycle)
from ..oauth2.models import OauthAccessTokenRecord                  # from idp/: INSIDE a function only (import cycle)
```

### Existing Signatures to Use
```python
# navigator_auth/backends/idp/__init__.py  (already imports time, datetime, web, Any)
class IdentityProvider:                                             # :53
    def __init__(self): ...                                         # :66
    def setup(self, app: web.Application): ...                      # :82, called from AuthHandler.setup before startup
    def create_token(self, data=None, issuer=None, expiration=None, audience=None) -> tuple: ...  # synchronous; (jwt, refresh, exp, scheme)
    def decode_token(self, code, issuer=None, audience=None): ...   # :456 -> (tenant, payload)
# navigator_auth/backends/oauth2/code_backend.py
class AccessTokenStorage:                                           # :352
    redis; async def save(self, record) -> bool; async def revoke(self, jti) -> bool; async def is_revoked(self, jti) -> bool
# navigator_auth/backends/oauth2/models.py:326
class OauthAccessTokenRecord(BaseModel): jti: UUID; user_id: Optional[int]; client_id: str; expires_at: datetime  # naive
# navigator_auth/backends/basic.py
async def _index_user_jti(self, user_id, jti: str, ttl: int) -> None    # :178, still used by auth.py:665
async def open_session(self, request, user, extra=None, expiration=None) -> dict  # :214
# navigator_auth/auth.py
async def _record_refresh_jti(self, token, user_id, exp) -> None    # :646, already fails closed; leave as is
async def _unbound_refresh_exchange(self, conn, binding_key, binding) -> web.Response  # :667
async def _token_is_revoked(self, payload: dict) -> bool            # :1507
```

### Does NOT Exist
- ~~`IdentityProvider.index_token`~~, ~~`IdentityProvider.access_token_storage`~~ — this task creates them.
- ~~A shared `jti` indexing helper~~ — only `BasicAuth._index_user_jti`.
- ~~An async `create_token`~~ — it is synchronous; do not await it.
- ~~`IdentityProvider.on_cleanup`~~ — register the hook in `setup()`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/idp/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/basic.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/external.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/troc.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_basic_open_session.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_jti_revocation_failures.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/identity/test_external_token_capture.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.__init__",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.setup",
    "sym:navigator_auth/backends/basic.py#BasicAuth.open_session",
    "sym:navigator_auth/backends/basic.py#BasicAuth.authenticate",
    "sym:navigator_auth/backends/external.py#ExternalAuth.validate_user_info",
    "sym:navigator_auth/backends/troc.py#TrocToken.authenticate",
    "sym:navigator_auth/auth.py#AuthHandler._login_token",
    "sym:navigator_auth/auth.py#AuthHandler._backend_auth",
    "sym:navigator_auth/auth.py#AuthHandler.api_login",
    "sym:navigator_auth/auth.py#AuthHandler._unbound_refresh_exchange",
    "sym:navigator_auth/auth.py#AuthHandler.api_create_token",
    "sym:navigator_auth/auth.py#AuthHandler._token_is_revoked",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage"
  ]
}
```

---

## Implementation Notes

- `web.HTTPServiceUnavailable` is an `Exception`: any broad handler on the path turns it into a 400 or a redirect unless it is re-raised first.
- `AccessTokenStorage` computes TTLs with a naive `datetime.now()`, so `expires_at` must be `datetime.fromtimestamp(exp)`.
- In `troc.py` the payload's `user_id` is the **email**. Index with `user[self.userid_attribute]`, the integer id.
- Never log the token, the `jti` or the exception text; log the exception type.

---

## Implementation Blueprint

### Steps (in order)
1. Edit the identity provider — *why*: every other edit calls it.
2. Replace the best-effort block in `open_session` — *why*: a login whose token cannot be revoked must fail.
3. Index in `external.py` and `troc.py`, then in `auth.py`.
4. Add the 503 passthroughs — *why*: without them the client gets a 400 or 403 for a storage outage.
5. Extend `_token_is_revoked` — *why*: a deployment without BasicAuth or OAuth2 has no other storage.
6. Update the mocked-provider test, then add the new tests.

### `navigator_auth/backends/idp/__init__.py` (MODIFY)
```python
# occurrences: 1 — AFTER, insert below `self.logger = logging.getLogger("Auth.IdP")` (:72)
        # Local import: backends.oauth2 imports the backends that import this module.
        from ..oauth2.code_backend import AccessTokenStorage

        self.access_token_storage = AccessTokenStorage()

# occurrences: 1 — AFTER, insert below `self.logger.notice(":: Initializing Identity Provider ::")` (:84)
        app.on_cleanup.append(self._close_token_storage)

# occurrences: 1 — BEFORE, insert above
# `def create_ephemeral_token(self, data: dict = None, expiration: int = 1800) -> tuple:` (:334)
    async def _close_token_storage(self, app: web.Application) -> None:
        """Close the Redis client of the token storage."""
        try:
            await self.access_token_storage.redis.aclose()
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(f"IdP: error closing token storage: {type(err).__name__}")

    async def index_token(self, token: str, user_id: Any, client_id: str = "user") -> None:
        """Record the token's jti and add it to auth:user:jti:{user_id}.

        The index TTL is never shortened. A user_id that is not an integer
        (partner or anonymous identity) is ignored.

        Raises:
            web.HTTPServiceUnavailable: the record or the index could not be written.
        """
        if not str(user_id).isdecimal():
            return
        from ..oauth2.models import OauthAccessTokenRecord

        try:
            _, claims = self.decode_token(token)
            uid, jti, exp = int(user_id), claims["jti"], claims["exp"]
            await self.access_token_storage.save(
                OauthAccessTokenRecord(
                    jti=jti, user_id=uid, client_id=client_id, expires_at=datetime.fromtimestamp(exp)
                )
            )
            # Same key as BasicAuth._index_user_jti and SessionRevoker.
            key = f"auth:user:jti:{uid}"
            redis = self.access_token_storage.redis
            await redis.sadd(key, jti)
            ttl = max(int(exp - time.time()), 1)
            await redis.expire(key, max(await redis.ttl(key), ttl))
        except Exception as err:
            self.logger.error(f"IdP: token could not be indexed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Token storage unavailable") from err
```
**Why**: the storage is created with the provider so it exists before any login. `TTL` returns a negative number for a key without expiry, so `max` covers the first insert. `str(True)` is not decimal, so booleans are ignored too.

### `navigator_auth/backends/basic.py` (MODIFY)
```python
# occurrences: 1 — in open_session, below
# `token, refresh_token, exp, scheme = self._idp.create_token(data=payload, expiration=expiration)` (:288)
# REPLACE the comment and the whole `if getattr(self, "access_token_storage", None) is not None:` block
# (:289-313, ending at the warning "unable to record jti") with:
        # A token that cannot be revoked later is not handed out: a failed index write answers 503.
        # Token-exchange and passkey sessions also come through here.
        await self._idp.index_token(token, uid, client_id="basic")

# occurrences: 1 — in authenticate(), `return await self.open_session(request, user)` (:375)
# is followed by `except (FailedAuth, InvalidAuth):` (:376). REPLACE that except line with:
            except (FailedAuth, InvalidAuth, web.HTTPServiceUnavailable):
```
**Why**: `authenticate()` would otherwise log the 503 and return `False`. Keep `self.access_token_storage` in `on_startup` and keep `_index_user_jti`: `AuthHandler._record_refresh_jti` uses both. Correct the `_index_user_jti` docstring, which says failures are best-effort. Remove imports that become unused (`datetime`, `time`, `OauthAccessTokenRecord`) only after checking no other line uses them.

### `navigator_auth/backends/external.py` (MODIFY)
```python
# occurrences: 1 — AFTER, insert below
# `token, refresh_token, exp, scheme = self._idp.create_token(data=payload)` (:1248)
            await self._idp.index_token(token, uid)
```
**Why**: `uid` is the local `auth.users.user_id`; the surrounding `except` already re-raises.

### `navigator_auth/backends/troc.py` (MODIFY)
```python
# occurrences: 1 — AFTER, insert below
# `token, refresh_token, exp, scheme = self._idp.create_token(data=payload)` (:146)
                await self._idp.index_token(token, user[self.userid_attribute])

# occurrences: 1 — AFTER, insert below `return {"token": token, **userdata}` (:172), before `except Exception as err:`
            except web.HTTPServiceUnavailable:
                raise
```
**Why**: the broad `except` there returns `False`.

### `navigator_auth/auth.py` (MODIFY)
```python
# (a) 503 passthrough in _login_token. occurrences: 1 — AFTER, insert below
# `raise self.Unauthorized(reason="Invalid credentials", exception=err)` (:412)
            except web.HTTPServiceUnavailable:
                raise

# (b) 503 passthrough in _backend_auth. occurrences: 1 — AFTER, insert below
# `raise self.Unauthorized(reason="Invalid Credentials", exception=err)` (:427)
        except web.HTTPServiceUnavailable:
            raise

# (c) 503 passthrough in the api_login loop. occurrences: 1 — BEFORE, insert above
# `except (AuthException, UserNotFound, InvalidAuth, FailedAuth):` (:866)
                    except web.HTTPServiceUnavailable:
                        raise

# (d) _unbound_refresh_exchange. occurrences: 1 — AFTER, insert below
# `raise web.HTTPServiceUnavailable(reason="Token storage unavailable") from err` (:681)
        else:
            await self._idp.index_token(token, user.user_id)

# (e) api_create_token, non-Basic path. occurrences: 1 — AFTER, insert below
# `token, _, exp, scheme = self._idp.create_ephemeral_token(data=payload)` (:761)
                await self._idp.index_token(token, user.user_id)
# and BEFORE the `except Exception as err:` whose body is
# `raise self.auth_error(reason=f"Error Creating Token: {err}", exception=err) from err` (:767, occurrences: 1)
            except web.HTTPServiceUnavailable:
                raise

# (f) _token_is_revoked (:1507). REPLACE the loop header and the two lookup lines
#         for backend in self.backends.values():
#             storage = getattr(backend, "access_token_storage", None)
# (each line occurs twice in the file: match them together, inside this method) with:
        for owner in (*self.backends.values(), getattr(self, "_idp", None)):
            storage = getattr(owner, "access_token_storage", None)
```
**Why**: in (d) the `else` pairs with `if any(isinstance(b, BasicAuth) ...)` (:676), whose branch already records the token.

### `tests/unit/identity/test_external_token_capture.py` (MODIFY)
```python
# occurrences: 3 (:217, :254, :756) — after EACH `backend._idp.get_user = AsyncMock(return_value=MagicMock())`
        backend._idp.index_token = AsyncMock()
```
**Why**: a plain `MagicMock` cannot be awaited. All three sites get the same line.

### `tests/test_basic_open_session.py` and `tests/test_jti_revocation_failures.py` (MODIFY)
```python
# Append the tests of the Test Specification.
# FILL IN: bodies — bounded by the Test Specification table
```
**Why**: both files are in the Validation Contract and already own the fixtures needed (`open_session_app`, `_auth()`).

### FILL IN checklist
- [ ] `basic.py` — which imports became unused; bounded by "no unused import, no removed import still in use"
- [ ] test bodies — bounded by the Test Specification

---

## Acceptance Criteria

- [ ] A login through BasicAuth, SSO, TROC and `/api/v1/token/create` writes `oauth2:jti:{jti}` and adds the `jti` to `auth:user:jti:{user_id}`.
- [ ] When that write fails, the login or token request answers 503 and the body holds no token.
- [ ] The index TTL is never shortened; a non-integer user id is ignored without error.
- [ ] A `jti` revoked only in the provider's storage is rejected when no backend has a storage.
- [ ] No other public symbol is added.

---

## Validation Commands

- `pytest tests/test_basic_open_session.py -q`
- `pytest tests/test_jti_revocation_failures.py -q`
- `pytest tests/unit/identity/test_external_token_capture.py -q`
- `pytest tests/test_basic_auth.py -q`

---

## Test Specification

| Test | File | Checks |
|---|---|---|
| `test_index_token_records_and_indexes` | `tests/test_basic_open_session.py` | record and set written after `open_session`; a longer existing TTL is kept |
| `test_index_token_failure_is_503` | `tests/test_jti_revocation_failures.py` | `storage.save` raising gives 503 in: the provider, `_backend_auth`, `_login_token`, `api_create_token`; no token in the response |
| `test_index_token_skips_non_integer_user` | `tests/test_jti_revocation_failures.py` | `None`, `"a@b.c"`, `True` do not touch storage |
| `test_provider_storage_is_consulted` | `tests/test_jti_revocation_failures.py` | `backends={}` and a revoked `jti` in `_idp.access_token_storage` gives `True` |

The existing `test_provider_revocation_result` and `test_middleware_*` tests must pass unchanged.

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


- Task: TASK-271
- Feature: invalidate-user-sessions
- Implementation SHA: 5b5b7a6cd0544072fee1498cbd9594a4a056f3f9
- Closed at (UTC): 2026-12-24T00:01:48+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 406s · Tokens: 128501 total |
