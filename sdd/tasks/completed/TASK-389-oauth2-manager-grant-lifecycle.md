# TASK-389: Manager refresh, live-token read and disconnect on the shared account guard

**Feature**: FEAT-142 — Shared outbound OAuth2 manager, identity grants and resource server introspection
**Spec**: `sdd/specs/oauth2-outbound-identity.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-386, TASK-388
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 2, manager half. With the vault operations (TASK-385) and the shared refresh core (TASK-386) in place, this task gives consumers the three remaining public operations: refresh, read a live token for an exact account, and disconnect with best-effort remote revocation. All three use the same `IdentityStore.refresh_lock` key as `refresh_linked_identity`, so there is one refresh owner across workers.

---

## Scope

**Ladder**: R7 · reuses IdentityStore.refresh_lock (`navigator_auth/identity/store.py:270`) · est. 210 LOC

- Add `StandardOAuth2Manager.refresh_identity_tokens`, `get_valid_token` and `revoke`, plus the private remote-revocation helper.
- Append `test_delegated_rotation` and `test_delegated_disconnect` to `tests/unit/identity/test_delegated_grants.py`.

**NOT in scope**: `ExternalAuth`'s guard and login refresh; a plaintext or Redis token cache (forbidden); automatic account selection ("latest account"); events, channel mapping and UI; the integration round trip (TASK-390).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/oauth2.py` | MODIFY | Three lifecycle methods on the manager |
| `tests/unit/identity/test_delegated_grants.py` | MODIFY | Rotation and disconnect tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0a9c802`. Names from TASK-383/385/386/387 exist only after those tasks land; re-verify them first.

### Verified Imports

```python
from asyncdb.exceptions import NoDataFound  # verified: navigator_auth/identity/store.py:13
from .exceptions import ConfigError, UserNotFound  # verified: navigator_auth/exceptions.py:45,52
from .identity.refresh import _refresh_locked  # TASK-386: navigator_auth/identity/refresh.py
from .identity.store import IdentityCredentialError, IdentityRefreshBusy, IdentityStore  # verified: navigator_auth/identity/store.py:78,49,242
```

### Existing Signatures to Use

```python
# navigator_auth/identity/store.py
class IdentityRefreshBusy(AuthException):          # line 49 — lock stayed taken past the timeout
class IdentityCredentialError(Exception):          # line 78 — stored token cannot be opened
class IdentityStore:
    @asynccontextmanager
    async def refresh_lock(self, provider: str, user_id: Any, provider_user_id: Any, *,
                           timeout: Optional[float] = None) -> AsyncGenerator[None, None]:   # line 270
    async def get_for_provider_account(self, user_id, provider, provider_user_id) -> Optional[UserIdentity]:  # line 548
    def decrypt_credential(self, identity: UserIdentity) -> TokenResponse:                 # line 678
    async def disconnect_grant(self, user_id: int, provider: str, provider_user_id: str) -> bool:  # TASK-385;
        # reuses a lock this task already holds for the same account (no second acquisition)

# TASK-386 — navigator_auth/identity/refresh.py
async def _refresh_locked(store, refresher: Callable[[str], Awaitable[TokenResponse]], identity, *,
                          leeway: Optional[int] = None) -> tuple[Any, TokenResponse]:
    # caller holds the guard; raises UserNotFound (unlinked/disabled/re-bound), ConfigError (no refresh
    # token, changed account, broader scope), NoDataFound (row gone at write time)

# TASK-383/387 — navigator_auth/oauth2.py
_token_form(...), _normalize_token(payload, *, scopes=None, previous_refresh_token=None),
async _post_form(session, url, data) -> tuple[int, dict], OAuth2ClientError,
StandardOAuth2Manager: self.descriptor, self.provider_id, self.logger, self._client_id,
    self._client_secret, self._session, self._store
```

### Does NOT Exist

- ~~`StandardOAuth2Manager.refresh_guard`~~ — the manager takes `self._store.refresh_lock(self.provider_id, user_id, account_id)` directly; it has no in-process guard map.
- ~~`IdentityStore.get_by_provider` here~~ — never; it returns the newest account.
- ~~restoring a grant after a failed remote revocation~~ — forbidden by spec §3 M2.
- ~~a second lock inside `refresh_identity_tokens`~~ — its signature has only the refresh token, so it cannot name an account; the caller (`get_valid_token`) holds the guard. One acquisition per operation.
- ~~`_revoke_remote(token_set)` with a donor token-set object~~ — pass the decrypted `TokenResponse` snapshot.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/oauth2.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/identity/test_delegated_grants.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/identity/store.py#IdentityStore.refresh_lock",
    "sym:navigator_auth/identity/store.py#IdentityStore.get_for_provider_account",
    "sym:navigator_auth/identity/store.py#IdentityStore.decrypt_credential",
    "sym:navigator_auth/identity/store.py#IdentityRefreshBusy",
    "sym:navigator_auth/identity/store.py#IdentityCredentialError"
  ]
}
```

---

## Implementation Notes

AI-Parrot donor snapshot `388a90444e06265fafad4daa1ddf79db15d6e535` (read-only; resolve with the `git -C "$donor" show "$revision:<path>"` recipe in spec §6). Never import from Parrot.

| Donor source | Disposition |
|---|---|
| `packages/ai-parrot/src/parrot/auth/oauth2/descriptor.py:215-246` (`_refresh_request`) | Ported classification: `invalid_grant` is authoritative; transport, 429 and 5xx are transient; other failures are invalid responses. |
| `packages/ai-parrot/src/parrot/auth/oauth2_base.py:681-711` (`get_valid_token`) | Replaced by the vault read plus `_refresh_locked`. No Redis cache. |
| `oauth2_base.py:782-914` (`revoke`, `_refresh_tokens`) | Ported rotation and transient semantics. **Intentional ordering change**: local disconnect commits first, remote revocation second (the donor revoked remotely first). |
| `descriptor.py:309-331` (`_revoke_remote`) | Ported: prefer the refresh token, `token_type_hint`, best effort. |
| `packages/ai-parrot/src/parrot/auth/o365_oauth.py:224-272` | Check only: expiry conversion and `grant_origin` survive a refresh untouched (they live in `auth_data`, which `update_tokens` does not write). |
| Tests `tests/unit/auth/test_oauth2_refresh_legacy.py:114-241` | Adapt invalid grant, transient and concurrent cases. **Reverse** the old remote-first assertion explicitly for AC 6. |

Error mapping at the manager boundary (the only place that raises `OAuth2ClientError` for lifecycle calls):

| Cause | `code` | `retryable` |
|---|---|---|
| No enabled grant for the exact account; `UserNotFound`; `IdentityCredentialError`; `ConfigError` from the core; provider `invalid_grant` | `relink_required` | False |
| `IdentityRefreshBusy`; transport error, 429, 5xx before any rotation was received | `temporary` | True |
| Malformed or unusable provider response | `invalid_response` | False |
| Rotation received but the vault write failed (`NoDataFound` or any store error after the provider answered) | `persistence` | False — never return the uncommitted secret |

---

## Implementation Blueprint

### Steps (in order)

1. Add `refresh_identity_tokens` — *why*: it is the `refresher` callable handed to `_refresh_locked`.
2. Add `get_valid_token` — *why*: one guard acquisition around the shared core, with the error mapping above.
3. Add `revoke` and `_revoke_remote` — *why*: local-first disconnect under the same guard.
4. Append the tests — *why*: AC 5 and AC 6.

### `navigator_auth/oauth2.py` (MODIFY)

```python
# merge the "Verified Imports" above into the module import block.
# occurrences: created by TASK-387 — re-verify: grep -c '    async def _exchange_code(self, code: str, record: Mapping\[str, Any\]) -> TokenResponse:' navigator_auth/oauth2.py → 1
# BEFORE — insert above `    async def _exchange_code(` inside class StandardOAuth2Manager
    async def refresh_identity_tokens(self, refresh_token: str) -> TokenResponse:
        """Exchange under the shared account guard and distinguish invalid_grant from temporary failure.

        The caller holds the account guard; this method performs exactly one provider request.
        """
        form = _token_form("refresh_token", client_id=self._client_id, client_secret=self._client_secret,
                           include_secret=self.descriptor.client_type == "confidential",
                           refresh_token=refresh_token)
        status, payload = await _post_form(self._session, self.descriptor.token_url, form)
        # FILL IN: error == "invalid_grant" -> OAuth2ClientError("relink_required"); 429 or >= 500 ->
        # OAuth2ClientError("temporary", retryable=True); other non-200 -> "invalid_response"; else
        # return _normalize_token(payload, previous_refresh_token=refresh_token) — bounded by the table above
        raise NotImplementedError

    async def get_valid_token(self, *, user_id: int, account_id: str, leeway: int = 60) -> TokenResponse:
        """Return a live credential to a trusted caller or fail without switching accounts."""
        identity = await self._store.get_for_provider_account(user_id, self.provider_id, account_id)
        if identity is None:
            raise OAuth2ClientError("relink_required", "no grant for this account")
        # FILL IN: fast path — decrypt; if not token.is_expiring(leeway=leeway) return it with NO lock and
        # NO provider I/O. Otherwise `async with self._store.refresh_lock(self.provider_id, user_id,
        # account_id):` then `_, token = await _refresh_locked(self._store, self.refresh_identity_tokens,
        # identity, leeway=leeway)`. Map exceptions per the table above. A failure raised AFTER
        # refresh_identity_tokens returned (track it with a local flag set by a small wrapper around the
        # refresher) is "persistence". Never retry inside this method — bounded by AC 5, spec §3 M2
        raise NotImplementedError

    async def revoke(self, *, user_id: int, account_id: str) -> dict:
        """Disconnect locally and report the best-effort remote revocation result separately."""
        # FILL IN: under ONE `self._store.refresh_lock(self.provider_id, user_id, account_id)`:
        # 1. snapshot = decrypted credential of get_for_provider_account (None if absent/undecryptable);
        # 2. local = await self._store.disconnect_grant(...) — an exception here propagates as
        #    OAuth2ClientError("persistence") and the provider is NOT contacted;
        # 3. remote = await self._revoke_remote(snapshot) when a snapshot exists, else "skipped".
        # Return {"local": "disconnected" | "already_disconnected", "remote": "confirmed" | "failed" |
        # "skipped"}. Never restore the grant when remote fails — bounded by AC 6, RFC 7009
        raise NotImplementedError

    async def _revoke_remote(self, token: TokenResponse) -> str:
        """Best-effort RFC 7009 call. Returns "confirmed", "failed" or "skipped"; never raises."""
        if not self.descriptor.revoke_url:
            return "skipped"
        # FILL IN: prefer token.refresh_token, else access_token, with the matching token_type_hint;
        # _token_form-style client fields; one _post_form attempt; 2xx -> "confirmed"; anything else,
        # OAuth2ClientError included -> "failed"; log the status only — bounded by AC 6
        raise NotImplementedError
```

**Why this shape**: the three public signatures are fixed by the spec §3 M1/M2 Interface Skeletons. `get_valid_token` returns a live token without locking because the fast path is read-only; the lock is taken only when a refresh may happen, and the core rereads inside it. `revoke` holds one guard for snapshot, local commit and remote call so a concurrent refresh cannot rotate the credential between the snapshot and the revocation.

### `tests/unit/identity/test_delegated_grants.py` (MODIFY)

```python
# occurrences: created by TASK-386 — re-verify: grep -c 'async def test_refresh_core_rechecks_after_wait' tests/unit/identity/test_delegated_grants.py → 1
# AFTER — append at the end of the file
from navigator_auth.oauth2 import OAuth2ClientError, OAuth2ProviderDescriptor, StandardOAuth2Manager  # merge


@pytest.mark.asyncio
async def test_delegated_rotation():
    """Shared guard, reread, retained or rotated refresh token, invalid grant, failed write, concurrent disconnect."""
    # FILL IN — bounded by AC 5; cases under Test Specification
    raise NotImplementedError


@pytest.mark.asyncio
async def test_delegated_disconnect():
    """Local commit failure, no revoke endpoint, remote timeout, refresh preference and idempotence."""
    # FILL IN — bounded by AC 6; cases under Test Specification
    raise NotImplementedError
```

**Why**: both test names are fixed by spec §4.

### FILL IN checklist

- [ ] `oauth2.py::refresh_identity_tokens` — response classification; bounded by the error table.
- [ ] `oauth2.py::get_valid_token` — fast path, single guard, error mapping, no retry; bounded by AC 5.
- [ ] `oauth2.py::revoke` — snapshot, local-first commit, remote result; bounded by AC 6.
- [ ] `oauth2.py::_revoke_remote` — token preference and outcome mapping; bounded by AC 6.
- [ ] `test_delegated_grants.py` — both tests; bounded by AC 5, AC 6.

---

## Acceptance Criteria

- [ ] AC 4 — `get_valid_token` and `revoke` act on the exact `account_id` only; with accounts A and B linked, an operation on A never reads, refreshes or clears B.
- [ ] AC 5 — two concurrent `get_valid_token` calls (two manager instances over one store, like two workers) make one provider refresh and both return the committed rotation; disconnect, invalid grant, stale refresh and transient failure produce `relink_required` / `relink_required` / the already-rotated token / `temporary` respectively.
- [ ] AC 6 — after `revoke` the credential is unreadable even when the remote call times out; a failed local commit makes no provider call; no token appears in the returned dict, logs or exceptions.
- [ ] A live token is returned with zero provider requests and zero lock acquisitions.
- [ ] `pytest tests/unit/identity/test_delegated_grants.py tests/test_outbound_oauth2.py -q` passes.

---

## Validation Commands

- `pytest tests/unit/identity/test_delegated_grants.py -q`
- `pytest tests/unit/identity/test_identity_refresh.py -q`

---

## Test Specification

Also run `pytest tests/test_outbound_oauth2.py -q` (written by TASK-383, TASK-387 and TASK-388) to confirm the earlier manager tests still pass.

`test_delegated_rotation`: live token returns without I/O; expiring token refreshes once under `refresh_lock` (record the lock keys: exactly one `(provider, user, account)` acquisition); provider omits a new refresh token and the old one is retained; provider rotates and the new one is persisted before the method returns; `invalid_grant` maps to `relink_required` and the stored grant is left as is; 503 and a timeout map to `temporary` with the stored grant unchanged and exactly one request; the store raising at `update_tokens` after a successful provider answer maps to `persistence` and the rotated secret is not returned; a disconnect that lands while the caller waits yields `relink_required` with no provider call.

`test_delegated_disconnect`: `disconnect_grant` raising gives `persistence` and zero provider calls; no `revoke_url` gives `remote: skipped`; remote timeout gives `local: disconnected, remote: failed` and the grant stays cleared; the refresh token is sent when present, else the access token; a second `revoke` returns `local: already_disconnected, remote: skipped`.

---

## Agent Instructions

1. Work in the FEAT-142 feature worktree (`parrot sdd worktree ensure --slug oauth2-outbound-identity --feature-id FEAT-142`), never on `dev`. Read the spec and confirm every Depends-on task is `"done"` in `sdd/tasks/index/oauth2-outbound-identity.json`.
2. Verify the Codebase Contract before writing code: re-run the `grep -c` of every anchor and re-read every cited signature. Line numbers shift once dependencies land; refresh them in this file first. Never use an import, attribute or method that is not listed without verifying it exists.
3. Mark TASK-389 `"in-progress"` in the index (set `started_at`) and commit only that index file.
4. Start from the Implementation Blueprint, complete every `# FILL IN:` marker and never change a signature, class name or path the blueprint fixes. Add no public symbol, file or dependency beyond this task's table.
5. Run the Validation Commands and check each acceptance criterion. Save the output under `artifacts/logs/`. Stage only the files this task lists (never `git add .` / `-A`) and commit.
6. Close with `parrot sdd task close TASK-389 oauth2-outbound-identity verified`, fill in the Completion Note and commit the SDD state.

---

## Completion Note


- Task: TASK-389
- Feature: oauth2-outbound-identity
- Implementation SHA: 50cd56d132508732e8396436e98654fdd9978cd2
- Closed at (UTC): 2026-12-27T10:46:40+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 127s · Tokens: n/a |
