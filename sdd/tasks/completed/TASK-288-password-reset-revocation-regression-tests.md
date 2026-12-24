# TASK-288: Password reset revocation regression tests

**Feature**: FEAT-129 — Recovery revoker fixes
**Spec**: `sdd/specs/recovery-revoke-fixes.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:248ca2b99d92`
**Discovered-from**: `issue:af191ca8c856`

---

## Context

Implements spec §3 Module 2. The product code already behaves correctly: a reset increments the credential generation
(`ae37e5b`), and strict revocation raises (`d842fa6`). No test proves either one end to end: every OAuth test stubs
`_user_generation`/`_generation_ok`, and the reset test uses a fake revoker.

---

## Scope

**Ladder**: R2 · reuses `increment_generation` (`navigator_auth/security_state/store.py:64`) · est. 0 LOC

- Add two tests, with their helpers, to `tests/test_mfa_review_fixes_transitions.py`.

**NOT in scope**: any product code. If a test fails, stop and report it: that is a real defect, not a test to adapt.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_mfa_review_fixes_transitions.py` | MODIFY | Imports, two helpers, two tests |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth.auth import AuthHandler
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.backends.oauth2.client_backend import MemoryClientStorage
from navigator_auth.backends.oauth2.code_backend import AccessTokenStorage, RefreshTokenStorage
from navigator_auth.backends.oauth2.models import OAuthClient, OauthRefreshToken
from navigator_auth.conf import REDIS_AUTH_URL
from navigator_auth.handlers.recovery.revoke import JTI_INDEX_PREFIX, RevocationError, SessionRevoker
```

### Existing Signatures to Use
```python
# navigator_auth/backends/oauth2/backend.py:943
async def _user_generation(self, request, user_id)  # real advisory lock and generation read on app["authdb"]
# navigator_auth/backends/oauth2/code_backend.py:148
class RefreshTokenStorage:  # save_token(token), list_tokens(user_id), prefix, user_index_prefix
# tests/test_mfa_review_fixes_transitions.py — already in the file
class _Revoker
def _response_body(response) -> dict
async def _password_reset(pool, actor, user, app, password="ResetPw1!")
async def _stored_password(pool, user_id) -> str
```

### Does NOT Exist
- ~~`RefreshTokenStorage.revoke_user`~~ — OAuth tokens are voided by the generation, not deleted by user.
- `SessionRevoker` does not touch OAuth refresh records: do not assert that it does.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "tests/test_mfa_review_fixes_transitions.py", "action": "MODIFY"}
  ],
  "contract_symbols": []
}
```

---

## Implementation Blueprint

The hunks below ran green against `bbd9ecd`, and both tests failed when the generation check in
`_handle_refresh_token` was disabled. Apply them as they are; there is no `FILL IN` gap.

### Steps (in order)
1. Extend the imports — *why*: the tests use the real provider, storages and revoker.
2. Append the helpers and the two tests at the end of the file — *why*: they use helpers defined above them.
3. Run the Validation Commands and check that the two tests ran — *why*: `mfa_db` skips without Postgres, and a skip
   proves nothing.

### `tests/test_mfa_review_fixes_transitions.py` (MODIFY)

```python
# occurrences: 1 (verified: grep -cF 'from navigator_auth.handlers.recovery.revoke import RevocationError' tests/test_mfa_review_fixes_transitions.py)
```

```diff
@@ -2,14 +2,24 @@
 
 import asyncio
 import json
+import time
 from contextlib import asynccontextmanager
+from datetime import datetime, timedelta
 from types import SimpleNamespace
+from unittest.mock import AsyncMock, MagicMock
+from uuid import uuid4
 
 import pytest
+import redis.asyncio as aioredis
 from navigator_session import AUTH_SESSION_OBJECT
 
-from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
-from navigator_auth.handlers.recovery.revoke import RevocationError
+from navigator_auth.auth import AuthHandler
+from navigator_auth.backends.oauth2.backend import Oauth2Provider
+from navigator_auth.backends.oauth2.client_backend import MemoryClientStorage
+from navigator_auth.backends.oauth2.code_backend import AccessTokenStorage, RefreshTokenStorage
+from navigator_auth.backends.oauth2.models import OAuthClient, OauthRefreshToken
+from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE, REDIS_AUTH_URL
+from navigator_auth.handlers.recovery.revoke import JTI_INDEX_PREFIX, RevocationError, SessionRevoker
 from navigator_auth.handlers.users.passwd import check_password, set_basic_password
 from navigator_auth.handlers.users.session import UserSession
 from navigator_auth.mfa.events import TransitionAborted, security_transition
```

Helpers, appended at the end of the file:

```diff
@@ -459,3 +469,115 @@
     await asyncio.wait_for(_password_change(single_connection_authdb, user, app), timeout=10)
     await asyncio.wait_for(_password_reset(single_connection_authdb, actor, user, app), timeout=10)
     assert single_connection_authdb.acquires_inside_lock == []
+
+
+async def _oauth_provider(user_id: int):
+    """Return an Oauth2Provider with real token storages, its client id and one refresh token."""
+    client = OAuthClient(
+        client_id=f"reset-client-{uuid4().hex}",
+        client_name="Reset regression",
+        client_type="public",
+        redirect_uris=["https://app.example.com/cb"],
+        enforce_access_gate=False,
+    )
+    provider = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
+    provider.logger = MagicMock()
+    provider.client_storage = MemoryClientStorage()
+    await provider.client_storage.save_client(client)
+    provider.refresh_token_storage = RefreshTokenStorage()
+    provider.access_token_storage = AccessTokenStorage()
+    # Only the owner's session claims and the JWT signing are stubbed: the generation check is real.
+    provider._token_session_claims = AsyncMock(return_value={})
+    provider._idp.create_token = MagicMock(return_value=("tok", None, time.time() + 60, "Bearer"))
+    token = f"reset-rt-{uuid4().hex}"
+    now = datetime.now()
+    await provider.refresh_token_storage.save_token(
+        OauthRefreshToken(
+            client=client,
+            user_id=user_id,
+            refresh_token=token,
+            scope="default",
+            expires_at=now + timedelta(minutes=5),
+            absolute_expires_at=now + timedelta(minutes=5),
+        )
+    )
+    return provider, client.client_id, token
+
+
+async def _drop_oauth_records(provider, user_id: int) -> None:
+    """Delete the Redis records of one test user and close the storage clients."""
+    refresh, access = provider.refresh_token_storage, provider.access_token_storage
+    index = f"{refresh.user_index_prefix}{user_id}"
+    tokens = await refresh.redis.smembers(index)
+    await refresh.redis.delete(index, *(f"{refresh.prefix}{token}" for token in tokens))
+    await refresh.redis.aclose()
+    await access.redis.delete(f"{JTI_INDEX_PREFIX}{user_id}")
+    await access.redis.aclose()
+
+
```

OAuth token test:

```diff
+@pytest.mark.asyncio
+async def test_password_reset_voids_oauth_tokens(mfa_db, mfa_user_factory, monkeypatch):
+    """issue:248ca2b99d92 — a reset voids the user's OAuth refresh and access tokens."""
+    await ensure_security_state_tables(mfa_db)
+    actor, user = await mfa_user_factory(superuser=True), await mfa_user_factory()
+    uid, app = user["user_id"], {"authdb": mfa_db}
+    request = SimpleNamespace(app=app)
+    provider, client_id, token = await _oauth_provider(uid)
+    monkeypatch.setattr(
+        "navigator_auth.handlers.users.session.PasswordRecoveryHandler.session_revoker",
+        classmethod(lambda cls: _Revoker()),
+    )
+    claims = {"user_id": uid, "client_id": client_id, "jti": uuid4().hex}
+    try:
+        # Control: both tokens work before the reset.
+        before = await provider._handle_refresh_token({"refresh_token": token, "client_id": client_id}, request)
+        assert before.status == 200
+        current = _response_body(before).get("refresh_token", token)
+        assert await AuthHandler._oauth_generation_ok(MagicMock(), request, claims) is True
+
+        assert (await _password_reset(mfa_db, actor, user, app)).status == 202
+
+        after = await provider._handle_refresh_token({"refresh_token": current, "client_id": client_id}, request)
+        assert after.status == 400
+        assert _response_body(after)["error"] == "invalid_grant"
+        assert all(rt.revoked for rt in await provider.refresh_token_storage.list_tokens(uid))
+        assert await AuthHandler._oauth_generation_ok(MagicMock(), request, claims) is False
+    finally:
+        await _drop_oauth_records(provider, uid)
+
+
```

Rollback test:

```diff
+@pytest.mark.asyncio
+async def test_password_reset_rolls_back_on_real_revoker_failure(mfa_db, mfa_user_factory, monkeypatch):
+    """issue:af191ca8c856 — a token failure inside SessionRevoker aborts the reset; a retry succeeds."""
+    await ensure_security_state_tables(mfa_db)
+    actor, user = await mfa_user_factory(superuser=True), await mfa_user_factory()
+    uid = user["user_id"]
+    provider, client_id, token = await _oauth_provider(uid)
+    storage = provider.access_token_storage
+    app = {"authdb": mfa_db, "auth": SimpleNamespace(backends={"basic": provider})}
+    pool = aioredis.ConnectionPool.from_url(REDIS_AUTH_URL, decode_responses=True, encoding="utf-8")
+    monkeypatch.setattr(
+        "navigator_auth.handlers.users.session.PasswordRecoveryHandler.session_revoker",
+        classmethod(lambda cls: SessionRevoker(pool)),
+    )
+    before = await _stored_password(mfa_db, uid)
+    await storage.redis.sadd(f"{JTI_INDEX_PREFIX}{uid}", uuid4().hex)
+    try:
+        with monkeypatch.context() as patched:
+            patched.setattr(storage, "revoke", AsyncMock(side_effect=ConnectionError("injected")))
+            failed = await _password_reset(mfa_db, actor, user, app)
+        assert failed.status == 503
+        assert _response_body(failed) == {"error": "temporarily_unavailable"}
+        assert await _stored_password(mfa_db, uid) == before
+        async with await mfa_db.acquire() as conn:
+            assert await current_generation(conn, uid) == 0
+
+        assert (await _password_reset(mfa_db, actor, user, app)).status == 202
+        assert await _stored_password(mfa_db, uid) != before
+        refused = await provider._handle_refresh_token(
+            {"refresh_token": token, "client_id": client_id}, SimpleNamespace(app=app)
+        )
+        assert refused.status == 400
+    finally:
+        await _drop_oauth_records(provider, uid)
+        await pool.disconnect()
```

**Why this shape**: only the owner's session claims and the JWT signing are stubbed, so the generation read, the user lock
and the token storage are real. The refresh before the reset is the control: without it, a broken fixture would also
answer `invalid_grant`.

### FILL IN checklist
- None.

---

## Acceptance Criteria

- [ ] AC5 and AC6 of the spec.
- [ ] Both tests pass and are not skipped.
- [ ] No product file changes.

---

## Validation Commands

- `pytest tests/test_mfa_review_fixes_transitions.py -q`

---

## Test Specification

See the blueprint.

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug recovery-revoke-fixes --feature-id FEAT-129`).
2. Verify the Codebase Contract and re-run the anchor counts before writing.
3. Set the task to `in-progress` in `sdd/tasks/index/recovery-revoke-fixes.json`.
4. Apply the blueprint, run the Validation Commands, and commit only the files listed above.
5. Close with `parrot sdd task close TASK-288 recovery-revoke-fixes verified`, then fill in the note below.

---

## Completion Note


- Task: TASK-288
- Feature: recovery-revoke-fixes
- Implementation SHA: 969df6ae01dd6793b11084528d9c273277d9ac37
- Closed at (UTC): 2026-12-24T02:43:30+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: mistral · Backend: nova · Model: mistral.devstral-2-123b · Attempts: 1 · Duration: 130.2s · Tokens: 896995 in / 3638 out |
