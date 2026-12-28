# TASK-385: IdentityStore public delegated-grant save and disconnect

**Feature**: FEAT-142 — Shared outbound OAuth2 manager, identity grants and resource server introspection
**Spec**: `sdd/specs/oauth2-outbound-identity.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 2. Consumers (AI-Parrot today) write the vault with private SQL and cipher calls. This task adds the two public `IdentityStore` operations that replace them: an exact-account save and an exact-account disconnect, both under the existing per-account lock. The manager binds them in TASK-387 (save) and TASK-389 (disconnect).

---

## Scope

**Ladder**: R7 · reuses IdentityStore.refresh_lock (`navigator_auth/identity/store.py:270`) · est. 210 LOC

- Add `IdentityStore.save_delegated_grant` and `IdentityStore.disconnect_grant`.
- Make the account lock safe to use from a caller that already holds it for the same account (one guard acquisition per operation).
- Create `tests/unit/identity/test_delegated_grants.py` with `test_delegated_account_isolation`.

**NOT in scope**: `save_linked_identity`, `update_tokens` and `get_by_provider` behavior; schema or DDL (reuse the existing columns); the refresh core (TASK-386); the manager (TASK-387/389); deleting sibling accounts (explicitly forbidden); any application cache.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/identity/store.py` | MODIFY | Two public methods and lock re-entrancy for the same account |
| `tests/unit/identity/test_delegated_grants.py` | CREATE | Account-isolation tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0a9c802`.

### Verified Imports

```python
from collections.abc import Mapping  # stdlib; NOT yet imported in store.py — add it
from typing import Any, AsyncGenerator, Optional  # verified: navigator_auth/identity/store.py:10
from ..models import UserIdentity  # verified: navigator_auth/identity/store.py:17
from .types import TokenResponse  # verified: navigator_auth/identity/store.py:19
from asyncdb.exceptions import NoDataFound  # verified: navigator_auth/identity/store.py:13
```

### Existing Signatures to Use

```python
# navigator_auth/identity/store.py
_REFRESH_CONNECTION: ContextVar[Optional[tuple[Any, Any]]]          # line 36: (pool, connection) of the lock this task holds
_JSONB_COLUMNS = frozenset({"scopes", "auth_data", "attributes"})   # line 139
async def _update_identity_row(conn, identity_id, provider_user_id, changes: dict[str, Any]) -> bool:  # line 142
    # writes None as SQL NULL; refuses a row re-bound to another account
async def _filter_identities(conn: Any, **criteria: Any) -> list[UserIdentity]:  # line 196

class IdentityStore:                                                 # line 242
    def __init__(self, db_pool: Any, cipher: Optional[IdentityCipher] = None):   # line 245
    @asynccontextmanager
    async def _connection(self) -> AsyncGenerator[Any, None]:        # line 250: reuses the lock's connection
    @asynccontextmanager
    async def refresh_lock(self, provider: str, user_id: Any, provider_user_id: Any, *,
                           timeout: Optional[float] = None) -> AsyncGenerator[None, None]:  # line 270
        # raises IdentityRefreshBusy; NOT re-entrant today: a second acquisition takes another
        # pooled connection and waits on itself until the timeout.
    def _seal(self, value, user_id, provider, provider_user_id, field) -> bytes:  # line 347
    async def save_linked_identity(self, user_id, provider, token: TokenResponse,
                                   userinfo: Optional[dict] = None) -> UserIdentity:  # line 399
    async def get_for_provider_account(self, user_id, provider, provider_user_id) -> Optional[UserIdentity]:  # line 548
        # enabled + credential-bearing rows only; never falls back to another account
    async def delete(self, user_id: Any, identity_id: Any) -> bool:   # line 602
    async def update_tokens(self, identity: UserIdentity, token: TokenResponse) -> UserIdentity:  # line 614
    def decrypt_credential(self, identity: UserIdentity) -> TokenResponse:  # line 678
    def masked(self, identity: UserIdentity) -> dict:                 # line 699

# navigator_auth/models.py:77
class UserIdentity(Model):
    identity_id, user_id, auth_provider, auth_data: Optional[dict], attributes: Optional[dict],
    provider_user_id: str, scopes: Optional[list], access_token / refresh_token / id_token: Optional[bytes],
    token_type, expires_at, refreshed_at, enabled: bool, key_version: int, created_at
```

`_REFRESH_CONNECTION` is used only in `store.py` (lines 36, 259, 322, 326; `grep -rn _REFRESH_CONNECTION navigator_auth tests` shows no other user), so widening its tuple is local.

### Does NOT Exist

- ~~`IdentityStore.save_delegated_grant`~~, ~~`IdentityStore.disconnect_grant`~~ — absent (`rg 'def save_delegated_grant|def disconnect_grant' navigator_auth` is empty).
- ~~a "grant version" column~~ — there is none. The grant version is the row's `refreshed_at`, as `refresh_linked_identity` already uses it.
- ~~a `metadata` column~~ — display and provider metadata go to the existing `auth_data` jsonb column.
- ~~`IdentityStore.get_by_provider` in these paths~~ — it selects the newest grant; never call it here.
- ~~transaction helpers (`conn.transaction()`) on the pooled asyncdb connection~~ — not used anywhere in `store.py`; atomicity here is the account lock plus one keyed `UPDATE`/insert.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/identity/store.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/identity/test_delegated_grants.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/identity/store.py#IdentityStore.refresh_lock",
    "sym:navigator_auth/identity/store.py#IdentityStore._connection",
    "sym:navigator_auth/identity/store.py#IdentityStore._seal",
    "sym:navigator_auth/identity/store.py#IdentityStore.save_linked_identity",
    "sym:navigator_auth/identity/store.py#IdentityStore.get_for_provider_account",
    "sym:navigator_auth/identity/store.py#IdentityStore.decrypt_credential",
    "sym:navigator_auth/identity/store.py#_update_identity_row",
    "sym:navigator_auth/identity/store.py#_filter_identities",
    "sym:navigator_auth/models.py#UserIdentity"
  ]
}
```

---

## Implementation Notes

AI-Parrot donor snapshot `388a90444e06265fafad4daa1ddf79db15d6e535` (read-only; resolve with the `git -C "$donor" show "$revision:<path>"` recipe in spec §6). Never import from Parrot.

| Donor source | Disposition |
|---|---|
| `packages/ai-parrot-server/src/parrot/services/identity_credential_sink.py:18-30` (`_METADATA_KEYS`) | Ported as the metadata allowlist: `display_name`, `email`, `cloud_id`, `site_url`, `grant_origin`, `tenant_id`, `user_principal_name`. `account_id` and `scopes_granted` are dropped because the row already holds them. |
| `identity_credential_sink.py:67-264` (`_replace_account_tx`, `_update_selected_tx`, stale-account checks) | Replaced by these public methods over existing vault primitives. **Not copied**: deletion of sibling accounts. |
| `packages/ai-parrot/src/parrot/auth/oauth2_base.py:620-711` | Durable-first write and caller-visible failure are preserved; the plaintext Redis token cache is not reproduced. |
| Tests `packages/ai-parrot-server/tests/unit/test_identity_credential_sink.py:107-194` | Adapt round-trip and selected-row tests; replace provider-wide deletion with "B survives disconnect of A". |

Difference from `save_linked_identity`, on purpose: a newly authorized delegated grant **drops** omitted old secrets (a missing `refresh_token` or `id_token` becomes NULL), while `save_linked_identity` keeps them (its D10 rule). Do not route one through the other.

Tests use a fake pool. Model it on `tests/unit/identity/test_identity_store.py:24` (`_make_pool`); there is no live PostgreSQL fixture in this repository.

---

## Implementation Blueprint

### Steps (in order)

1. Record which account the held lock belongs to — *why*: `refresh_lock` is not re-entrant, and TASK-389's `revoke` must hold the guard across "snapshot, local disconnect, remote revoke" while `disconnect_grant` also guards itself; spec §3 M2 requires exactly one acquisition per operation.
2. Add `_account_guard` and the two public methods — *why*: every mutation goes through the same provider/user/account key that `refresh_linked_identity` uses.
3. Write the isolation tests — *why*: AC 4 forbids deleting or substituting a different account.

### `navigator_auth/identity/store.py` (MODIFY)

```python
# occurrences: 1 (verified: grep -c 'from typing import Any, AsyncGenerator, Optional' navigator_auth/identity/store.py)
# AFTER — insert below `from typing import Any, AsyncGenerator, Optional` (verified: navigator_auth/identity/store.py:10)
from collections.abc import Mapping

# occurrences: 1 (verified: grep -c '            held = _REFRESH_CONNECTION.set((self._pool, conn))' navigator_auth/identity/store.py)
# REPLACE `            held = _REFRESH_CONNECTION.set((self._pool, conn))` (verified: navigator_auth/identity/store.py:322) WITH
            held = _REFRESH_CONNECTION.set((self._pool, conn, key))
# and widen the annotation at line 36 to ContextVar[Optional[tuple[Any, ...]]]; _connection reads
# only held[0] and held[1], so it needs no change.

# module level, next to _JSONB_COLUMNS (line 139):
_GRANT_METADATA_KEYS = frozenset(
    {"display_name", "email", "cloud_id", "site_url", "grant_origin", "tenant_id", "user_principal_name"}
)

# occurrences: 1 (verified: grep -c '    def decrypt_credential(self, identity: UserIdentity) -> TokenResponse:' navigator_auth/identity/store.py)
# BEFORE — insert above `    def decrypt_credential(self, identity: UserIdentity) -> TokenResponse:` (verified: navigator_auth/identity/store.py:678)
    @asynccontextmanager
    async def _account_guard(self, provider: str, user_id: Any, provider_user_id: Any) -> AsyncGenerator[None, None]:
        """Hold the account lock, or reuse it when this task already holds it for the SAME account."""
        key = _REFRESH_LOCK_KEY.format(provider=provider, user_id=user_id, provider_user_id=provider_user_id)
        held = _REFRESH_CONNECTION.get()
        if held is not None and held[0] is self._pool and len(held) > 2 and held[2] == key:
            yield
            return
        async with self.refresh_lock(provider, user_id, provider_user_id):
            yield

    async def save_delegated_grant(self, user_id: int, provider: str, token: TokenResponse,
                                   *, metadata: Mapping[str, str]) -> UserIdentity:
        """Save the verified account atomically, seal credentials and reject ambiguous or missing bindings.

        Raises:
            ValueError: no verified ``provider_user_id``, no access token, or a metadata key outside the allowlist.
            NoDataFound: the row changed or is ambiguous; nothing was stored.
            IdentityRefreshBusy: the account lock stayed taken.
        """
        puid = token.provider_user_id
        if not puid or not token.access_token:
            raise ValueError("save_delegated_grant: a verified account id and an access token are required")
        unknown = set(metadata) - _GRANT_METADATA_KEYS
        if unknown:
            raise ValueError(f"save_delegated_grant: metadata keys not allowed: {sorted(unknown)}")
        async with self._account_guard(provider, user_id, puid):
            # FILL IN: read ALL rows for (user_id, provider, puid) with _filter_identities (enabled or not);
            # more than one -> raise NoDataFound (ambiguous); one -> _update_identity_row with access_token
            # sealed, refresh_token/id_token sealed or None (omitted old secrets are dropped), scopes,
            # token_type, expires_at, refreshed_at=now, enabled=True, key_version, auth_data=dict(metadata);
            # none -> UserIdentity(...).insert() as save_linked_identity does at store.py:468-473.
            # A False from _update_identity_row raises NoDataFound — bounded by spec §3 M2, AC 4, AC 6
            raise NotImplementedError

    async def disconnect_grant(self, user_id: int, provider: str, provider_user_id: str) -> bool:
        """Disable and clear only the matching delegated credential under the account lock.

        Returns:
            True when a live credential was cleared; False when it was already disconnected or absent.
        """
        if not provider_user_id:
            return False
        async with self._account_guard(provider, user_id, provider_user_id):
            # FILL IN: exact-account rows only; write enabled=False and access_token/refresh_token/id_token
            # = None on each matching row that is enabled or still holds a token; never touch another
            # provider_user_id or another user_id; a failed write raises, it never returns True
            # — bounded by AC 4, AC 6
            raise NotImplementedError
```

**Why**: the two public signatures are fixed by the spec §3 M2 Interface Skeleton. `_account_guard` compares the full lock key, so a lock held for another account is never mistaken for this account's guard. `_GRANT_METADATA_KEYS` is private: the spec names the keys' meaning, the donor names the keys.

### `tests/unit/identity/test_delegated_grants.py` (CREATE)

```python
"""Delegated grants on the Identity Vault: exact accounts, rotation, disconnect (FEAT-142)."""
from datetime import datetime, timedelta, timezone

import pytest

from navigator_auth.identity.store import IdentityStore
from navigator_auth.identity.types import TokenResponse

PROVIDER = "acme-tools"
OWNER_1, OWNER_2 = 41, 42


def grant(account: str, *, access: str = "at", refresh: str | None = "rt") -> TokenResponse:
    """A verified grant for one external account."""
    return TokenResponse(access_token=access, refresh_token=refresh, provider_user_id=account,
                         scopes=["read"], expires_at=datetime.now(timezone.utc) + timedelta(hours=1))


# FILL IN: a fake pool + in-memory rows modelled on tests/unit/identity/test_identity_store.py:24
# (_make_pool), and a pass-through cipher or the real IdentityCipher fixture used there
# — bounded by "no production DSN" (spec §4 Test Data)


@pytest.mark.asyncio
async def test_delegated_account_isolation():
    """Two owners, accounts A and B, a disabled account, replacement and provider mismatch."""
    # FILL IN: save A and B for OWNER_1 and A for OWNER_2; replacing A keeps B and OWNER_2's row intact;
    # disconnect_grant(OWNER_1, PROVIDER, "A") returns True then False; B is still readable through
    # get_for_provider_account; a save with a second provider id never matches — bounded by AC 4
    raise NotImplementedError
```

**Why**: the file and test names are fixed by spec §3 M2 and §4. TASK-386 and TASK-389 append to this file.

### FILL IN checklist

- [ ] `store.py::IdentityStore.save_delegated_grant` — exact-account upsert, omitted secrets dropped, ambiguous rows refused; bounded by spec §3 M2, AC 4.
- [ ] `store.py::IdentityStore.disconnect_grant` — clear and disable the exact account only; bounded by AC 4, AC 6.
- [ ] `test_delegated_grants.py` — fake pool, isolation matrix, metadata allowlist rejection, missing account id, re-entrant guard (a call made inside `refresh_lock` for the same account does not wait; for another account it takes its own lock).

---

## Acceptance Criteria

- [ ] AC 4 — saving or disconnecting account A of one user never deletes, disables or rewrites account B or another user's row.
- [ ] AC 6 (part) — after `disconnect_grant` the row holds no token bytes and `get_for_provider_account` returns `None`; no plaintext token is logged or cached.
- [ ] A new grant for an existing account replaces its credentials and drops a refresh or id token the new grant omits.
- [ ] Existing store tests still pass: `pytest tests/unit/identity/test_identity_store.py -q`.
- [ ] No linting errors from the linters the repository configures.

---

## Validation Commands

- `pytest tests/unit/identity/test_delegated_grants.py -q`

---

## Test Specification

Also run `pytest tests/unit/identity/test_identity_store.py tests/unit/identity/test_identity_vault_v2.py -q` (existing store regressions, outside the feature contract) and record the result.

Synthetic users 41/42, accounts `"A"`/`"B"` (spec §4 Test Data). Required cases: first save inserts; second save for the same account updates the same `identity_id`; omitted refresh token becomes `None`; disabled row is re-enabled by a new grant; two rows for one exact account raise; metadata key `"access_token"` is refused; `disconnect_grant` idempotence; guard re-entrancy for the same key and separate locking for a different key.

---

## Agent Instructions

1. Work in the FEAT-142 feature worktree (`parrot sdd worktree ensure --slug oauth2-outbound-identity --feature-id FEAT-142`), never on `dev`. Read the spec and confirm every Depends-on task is `"done"` in `sdd/tasks/index/oauth2-outbound-identity.json`.
2. Verify the Codebase Contract before writing code: re-run the `grep -c` of every anchor and re-read every cited signature. Line numbers shift once dependencies land; refresh them in this file first. Never use an import, attribute or method that is not listed without verifying it exists.
3. Mark TASK-385 `"in-progress"` in the index (set `started_at`) and commit only that index file.
4. Start from the Implementation Blueprint, complete every `# FILL IN:` marker and never change a signature, class name or path the blueprint fixes. Add no public symbol, file or dependency beyond this task's table.
5. Run the Validation Commands and check each acceptance criterion. Save the output under `artifacts/logs/`. Stage only the files this task lists (never `git add .` / `-A`) and commit.
6. Close with `parrot sdd task close TASK-385 oauth2-outbound-identity verified`, fill in the Completion Note and commit the SDD state.

---

## Completion Note


- Task: TASK-385
- Feature: oauth2-outbound-identity
- Implementation SHA: ebd709ed66e6e68514121ebcf0f32f3ec65dee4a
- Closed at (UTC): 2026-12-27T10:20:36+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 340s · Tokens: n/a |
