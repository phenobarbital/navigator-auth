---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [sessions, token-revocation, oauth2, password-reset, redis, security]
docs:
  policy: none
---

# Feature Specification: Recovery revoker fixes

**Feature ID**: FEAT-129
**Date**: 2026-12-24
**Author**: Jesus Lara
**Status**: approved
**Target version**: 0.31.0

---

## 1. Motivation & Business Requirements

### Problem Statement

Ledger group `fixgroup:40cda16d595e` holds five issues on `navigator_auth/handlers/recovery/revoke.py`.
Checked against `dev` at `bbd9ecd`:

| Issue | State in the code | Work here |
|---|---|---|
| `issue:248ca2b99d92` — password reset does not revoke OAuth tokens | Behaviour fixed by FEAT-106 TASK-185 (`ae37e5b`): a reset increments the credential generation, and refresh, introspection and the middleware refuse older tokens. No test proves it: every OAuth test stubs the generation check. | Regression test (M2) |
| `issue:af191ca8c856` — reset assumes revocation errors propagate | Behaviour fixed by FEAT-106 TASK-176 (`d842fa6`): `strict=True` raises `RevocationError`. The revoker and the reset are tested apart; the reset test uses a fake revoker. | Regression test through the real revoker (M2) |
| `issue:99b1fcec19f0` — one bad key aborts the session scan | Reproduced: a hash under `session:*` gives `ResponseError`; a non-UTF-8 key or value gives `UnicodeDecodeError`. Each one makes `session_scan` fail on every retry. | Fix (M1) |
| `issue:0201c7c6b579` — one GET per key | Present | Fix (M1) |
| `issue:e8b73eb9b49c` — purge ignores the session storage decoder | Present | Fix (M1) |

### Goals
- **G1** — One unreadable key never stops `purge_user_sessions` and never reports a failure.
- **G2** — The purge reads values with one `MGET` per `SCAN` page.
- **G3** — Session rows are decoded with the decoder of the session storage that wrote them.
- **G4** — Tests with the real generation check prove that a password reset voids the user's OAuth refresh and
  access tokens, and that a token failure inside `SessionRevoker` rolls the reset back.

### Non-Goals (explicitly out of scope)
- Changing how OAuth tokens are invalidated. The generation check is the mechanism; `SessionRevoker` does not
  delete OAuth refresh records.
- Revoking tokens on a self-service `password_change` (FEAT-106 review-fixes spec, Non-Goals and Q3).
- Deferred: an index of sessions by user id instead of a scan — justified when the scan cost shows up in production.

---

## 2. Architectural Design

### Overview

`purge_user_sessions` keeps its contract (signature, counts, failure names). Its loop moves to a private async
generator, `_scan_rows`, that reads raw bytes with redis-py's `NEVER_DECODE` option: `SCAN` for a page of keys, then
one `MGET` for the keys of that page with a purged prefix. `MGET` answers nil for a key that is not a string, and
raw replies cannot raise `UnicodeDecodeError`, so a bad row affects only itself.

Session rows are decoded with `storage._decoder`; `json.loads` is the fallback when the application has no session
storage. Refresh bindings always use `json.loads`, because `AuthHandler` writes them with `json.dumps`. A row that
the storage's own decoder cannot read is not a usable session, so skipping it is not a failed revocation.

A lost connection still fails the whole scan with `session_scan`.

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `SessionInvalidationHandler` | caller, unchanged | `handlers/session_invalidation.py:123` |
| `navigator_session` `RedisStorage` | uses `_redis` and `_decoder` | `_redis` is already used by `_pool_for` |

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: Purge scan | R7 | `SessionRevoker._pool_for` — verified: `navigator_auth/handlers/recovery/revoke.py:93`; redis-py `NEVER_DECODE`. Nothing reads session rows in raw pages: Does NOT Exist `SessionRevoker._scan_rows` (query: `grep -rn "NEVER_DECODE" navigator_auth --include=*.py`) | G1, G2, G3, AC1-AC4 | 2 private helpers, 1 changed loop | ~40 |
| M2: Reset regression tests | R2 | `increment_generation` — verified: `navigator_auth/security_state/store.py:64` | G4, AC5, AC6 | tests only | ~0 |

Totals: 2 modules — reuse 1 · stdlib/platform 0 · dependency 0 · single change 0 · new 1 · deferred 1 · est. new LOC 40

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1: Purge scan | yes | Code fixed in the task blueprint; prototyped and tested | — |
| M2: Reset regression tests | yes | Tests fixed in the task blueprint; prototyped and mutation-checked | — |

### Module 1: Purge scan
- **Path**: `navigator_auth/handlers/recovery/revoke.py`
- **Responsibility**: read session and binding rows in raw pages and decode each kind with the right decoder.
- **Depends on**: nothing
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/handlers/recovery/revoke.py
  _ROW_KINDS = {b"session:": "session", b"auth:refresh_binding:": "refresh_binding"}
  _SCAN_PAGE = 1000

  class SessionRevoker:  # verified: navigator_auth/handlers/recovery/revoke.py:57
      @staticmethod
      def _session_storage(request) -> Any:
          """Return the navigator_session storage of the running application, or None."""
      @staticmethod
      async def _scan_rows(redis: aioredis.Redis) -> AsyncIterator[tuple[str, bytes, bytes]]:
          """Yield (kind, key, value) of every session and refresh binding, one MGET per page."""
      async def _delete_session_row(self, redis, key: bytes, row: dict, failures: list[str]) -> int:
          """Unchanged contract; the key is now bytes."""
      @staticmethod
      def _decode_row(raw: bytes, decoder: Callable[[bytes], Any]) -> dict:
          """Return the stored object, or an empty dict when decoder cannot read it."""
  ```

### Module 2: Reset regression tests
- **Path**: `tests/test_mfa_review_fixes_transitions.py`
- **Responsibility**: prove G4 with real Postgres generations, real Redis token storages and the real revoker.
- **Depends on**: nothing (no symbol of Module 1)
- **Interface Skeleton**: none; tests only.

---

## 4. Test Specification

### Unit Tests
| Test | Module | Description |
|---|---|---|
| `test_purge_survives_bad_rows` | M1 | Hash value, non-UTF-8 value, non-UTF-8 key and non-JSON value: the good rows are purged, no failure |
| `test_purge_uses_the_storage_decoder` | M1 | A session encoding that is not JSON is matched and deleted; bindings stay JSON |
| `test_purge_reads_pages_not_keys` | M1 | No `GET`; at most one `MGET` per `SCAN` |

### Integration Tests
| Test | Description |
|---|---|
| `test_password_reset_voids_oauth_tokens` | Refresh works before the reset and answers `invalid_grant` after it; the access-token generation check turns false |
| `test_password_reset_rolls_back_on_real_revoker_failure` | A failing `storage.revoke` inside the real revoker gives 503 with password and generation unchanged; the retry succeeds |

### Validation Contract

tests:
- tests/test_password_recovery.py
- tests/test_session_invalidation.py
- tests/test_mfa_review_fixes_transitions.py
- tests/test_mfa_review_fixes_revocation.py
- tests/test_disabled_user.py
markers: none

### Test Data / Fixtures

Existing fixtures only: `purge_pools` (`tests/test_password_recovery.py`), `mfa_db` and `mfa_user_factory` (`tests/fixtures/mfa.py`).

---

## 5. Acceptance Criteria

- [ ] **AC1** — With a hash, a non-UTF-8 value or a non-UTF-8 key under `session:*`, the purge deletes the target's
      rows and leaves `failures` empty.
- [ ] **AC2** — The purge sends no `GET` for rows it does not delete, and at most one `MGET` per `SCAN`.
- [ ] **AC3** — Session rows are decoded with the storage's `_decoder`; refresh bindings with `json.loads`.
- [ ] **AC4** — An unreachable session Redis still reports `session_scan` and zero counts.
- [ ] **AC5** — After an admin password reset, an OAuth refresh token issued before it answers `invalid_grant`
      and its generation claim no longer matches. The test does not stub the generation check.
- [ ] **AC6** — A token revocation failure inside the real `SessionRevoker` leaves password and generation unchanged.
- [ ] The Validation Contract passes.
- [ ] No public symbol, file or dependency beyond §3 and §6.

---

## 6. Codebase Contract

### Verified Imports
```python
import redis.asyncio as aioredis                     # handlers/recovery/revoke.py:25
from redis.client import NEVER_DECODE                # redis 5.2.1, installed
from navigator_auth.handlers.recovery.revoke import JTI_INDEX_PREFIX, RevocationError, SessionRevoker
from navigator_auth.auth import AuthHandler
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.backends.oauth2.client_backend import MemoryClientStorage
from navigator_auth.backends.oauth2.code_backend import AccessTokenStorage, RefreshTokenStorage
from navigator_auth.backends.oauth2.models import OAuthClient, OauthRefreshToken
```

### Existing Class Signatures
```python
async def purge_user_sessions(self, request, user_ids, failures) -> dict[int, dict[str, int]]  # handlers/recovery/revoke.py:203
async def _user_generation(self, request, user_id)                # backends/oauth2/backend.py:943
async def _handle_refresh_token(self, payload, request)           # backends/oauth2/backend.py
async def _oauth_generation_ok(self, request, payload) -> bool    # auth.py
async def increment_generation(conn, user_id: int) -> int         # navigator_auth/security_state/store.py:64
class RefreshTokenStorage  # save_token, list_tokens, prefix, user_index_prefix  # backends/oauth2/code_backend.py:148
```
`navigator_session`'s `AbstractStorage.__init__` sets `self._decoder = json_decoder`; it accepts bytes and raises
`ParserError`, which is not a `ValueError`.

### Integration Points
| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| `_scan_rows` | session Redis | `redis.execute_command(..., NEVER_DECODE=True)` | `navigator_auth/handlers/recovery/revoke.py:93` (pool) |

### Does NOT Exist (Anti-Hallucination)
- ~~`SessionRevoker._scan_rows`~~ and ~~`SessionRevoker._session_storage`~~ — added by Module 1.
- ~~`RedisStorage.iter_sessions`~~ — `navigator_session` has no API that lists sessions.
- ~~`RefreshTokenStorage.revoke_user`~~ — there is no user-wide OAuth revocation method, and none is added.

### Edit Sites (Blueprint Anchors)

Verified against: `bbd9ecd`

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | `                async for key in redis.scan_iter(count=1000):` | `revoke.py:230` | 1 |
| `tests/test_password_recovery.py` | MODIFY | `    async def test_purge_reports_scan_failure(self, broken_redis_pool, caplog):` | `test_password_recovery.py:598` | 1 |
| `tests/test_mfa_review_fixes_transitions.py` | MODIFY | `from navigator_auth.handlers.recovery.revoke import RevocationError` | `test_mfa_review_fixes_transitions.py:12` | 1 |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- Log exception type names only; never a key, a session id or a user name.
- Keep the counts and the failure names `session_scan` and `session_delete`.

### Known Risks / Gotchas
- A value is now read up to one page before its row is deleted. If a browser reuses the same session id for another
  user in that window, that user must log in again. The old code had the same window, one round trip long.
- redis-py returns `SCAN` keys as bytes under `NEVER_DECODE`. Compare the sid with the decoded index value only after
  decoding it.
- The Redis database of a developer machine holds other sessions: tests must assert on their own keys and ids.
- `tests/fixtures/mfa.py::mfa_db` skips when Postgres is unavailable. A skipped M2 test is not evidence.

### External Dependencies
None.

---

## 8. Open Questions

None.

---

## 9. Design Research Cross-Check

Status: skipped (no accepted brainstorm or proposal: the spec comes from a ledger fix group)

---

## 10. Documentation

- **Policy**: `none` — no endpoint, setting or response changes.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-24 | Jesus Lara | Initial draft from `fixgroup:40cda16d595e` |
