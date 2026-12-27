# TASK-386: Split the guarded refresh core out of refresh_linked_identity

**Feature**: FEAT-142 — Shared outbound OAuth2 manager, identity grants and resource server introspection
**Spec**: `sdd/specs/oauth2-outbound-identity.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-385
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 2: "Consolidate renewal into the existing reread-under-lock path. Keep the existing public refresh helper compatible with ExternalAuth callers … Split out the shared guarded operation if necessary, with exactly one guard acquisition per operation." Today the reread, the decision and the write live inside `refresh_linked_identity`, behind `backend.refresh_guard`. The manager (TASK-389) has no `ExternalAuth` backend, so it needs the same body behind `IdentityStore.refresh_lock` instead. This task extracts that body once.

---

## Scope

**Ladder**: R7 · reuses IdentityStore.refresh_lock (`navigator_auth/identity/store.py:270`) · est. 210 LOC

- Extract the body that runs inside the guard into the private coroutine `_refresh_locked` in `navigator_auth/identity/refresh.py`.
- Add the post-wait rechecks the spec lists (identity id, owner, provider, external account, enabled, grant version) and reject a changed account or a broader scope.
- Keep `refresh_linked_identity`'s signature, return value, docstring contract and exceptions.

**NOT in scope**: `ExternalAuth._refresh_guard`, `get_live_provider_token`, `refresh_provider_tokens` and login-scope handling (all in `external.py`, untouched); the manager's `get_valid_token` (TASK-389); mapping errors to `OAuth2ClientError` (TASK-389 does that at its boundary).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/identity/refresh.py` | MODIFY | Extract `_refresh_locked`; `refresh_linked_identity` delegates to it |
| `tests/unit/identity/test_delegated_grants.py` | MODIFY | Tests for the shared core |

---

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0a9c802`.

### Verified Imports

```python
from typing import Any, Optional  # verified: navigator_auth/identity/refresh.py:2
from collections.abc import Awaitable, Callable  # stdlib; add
from ..exceptions import ConfigError, UserNotFound  # verified: navigator_auth/identity/refresh.py:4
from .store import IdentityStore  # verified: navigator_auth/identity/refresh.py:5
from .types import TokenResponse  # verified: navigator_auth/identity/refresh.py:6
```

### Existing Signatures to Use

```python
# navigator_auth/identity/refresh.py:9
async def refresh_linked_identity(store: IdentityStore, backend: Any, identity: Any, *,
                                  leeway: Optional[int] = None) -> tuple[Any, TokenResponse]:
    # line 46:     async with backend.refresh_guard(identity.user_id, identity.provider_user_id, store=store):
    # lines 47-64: reread with store.get_one, decide (leeway None = explicit renew), refresh, update_tokens

# navigator_auth/identity/store.py
class IdentityStore:
    async def get_one(self, user_id: Any, identity_id: Any) -> Optional[UserIdentity]:
    async def update_tokens(self, identity: UserIdentity, token: TokenResponse) -> UserIdentity:  # line 614
        # keeps stored refresh_token / id_token / scopes when the refresh omits them; raises NoDataFound
        # when the row is gone or re-bound to another account
    def decrypt_credential(self, identity: UserIdentity) -> TokenResponse:  # line 678

# navigator_auth/identity/types.py
class TokenResponse:
    def is_expiring(self, leeway: int = 0) -> bool:
    provider_user_id: Optional[str]; scopes: list; refresh_token: Optional[str]

# navigator_auth/backends/external.py:932 — the callable passed in by refresh_linked_identity
async def refresh_identity_tokens(self, refresh_token: str) -> "TokenResponse":
```

Existing regression contract: `tests/unit/identity/test_identity_refresh.py` drives `refresh_linked_identity` with `FakeBackend` / `FakeStore` doubles whose rows are `SimpleNamespace(identity_id, user_id, auth_provider, provider_user_id, refreshed_at, enabled, token)` and whose `refresh_lock` takes no `timeout` argument. The doubles have **no** `scopes` attribute on the row.

### Does NOT Exist

- ~~`_refresh_locked`~~ — created here.
- ~~`IdentityStore.refresh_guard`~~ — the guard is `ExternalAuth.refresh_guard` (in-process lock, then `IdentityStore.refresh_lock`). `_refresh_locked` takes **no** lock itself.
- ~~a retry loop~~ — spec §3 M2 forbids blind refresh retries after an ambiguous rotation.
- ~~`identity.grant_version`~~ — the version is `refreshed_at`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/identity/refresh.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/identity/test_delegated_grants.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/identity/refresh.py#refresh_linked_identity",
    "sym:navigator_auth/identity/store.py#IdentityStore.get_one",
    "sym:navigator_auth/identity/store.py#IdentityStore.update_tokens",
    "sym:navigator_auth/identity/store.py#IdentityStore.decrypt_credential",
    "sym:navigator_auth/backends/external.py#ExternalAuth.refresh_identity_tokens"
  ]
}
```

---

## Implementation Notes

AI-Parrot donor snapshot `388a90444e06265fafad4daa1ddf79db15d6e535` (read-only; resolve with the `git -C "$donor" show "$revision:<path>"` recipe in spec §6). Never import from Parrot.

| Donor source | Disposition |
|---|---|
| `packages/ai-parrot/src/parrot/auth/oauth2_base.py:858-914` (`_refresh_tokens`) | Replaced by the existing Navigator reread-under-lock path. One Navigator guard instead of a second Redis lock. |
| Tests `packages/ai-parrot/tests/unit/auth/test_oauth2_refresh_legacy.py:114-241` | Adapt the concurrent-refresh and transient cases against `_refresh_locked`. |

Read every attribute the existing doubles lack with `getattr(row, name, default)`, so `tests/unit/identity/test_identity_refresh.py` passes without an edit.

---

## Implementation Blueprint

### Steps (in order)

1. Add `_refresh_locked` above `refresh_linked_identity` and move lines 47-64 into it — *why*: one implementation of "reread, decide, refresh, persist" for both guard owners.
2. Reduce `refresh_linked_identity` to "take the backend guard, call the core" — *why*: existing callers keep their guard and their result.
3. Add the rechecks and the scope/account rejection inside the core — *why*: the waiter must not write over a disconnect or a rebind.
4. Append tests — *why*: AC 5.

### `navigator_auth/identity/refresh.py` (MODIFY)

```python
# occurrences: 1 (verified: grep -c 'async def refresh_linked_identity(' navigator_auth/identity/refresh.py)
# BEFORE — insert above `async def refresh_linked_identity(` (verified: navigator_auth/identity/refresh.py:9)
async def _refresh_locked(
    store: IdentityStore,
    refresher: Callable[[str], Awaitable[TokenResponse]],
    identity: Any,
    *,
    leeway: Optional[int] = None,
) -> tuple[Any, TokenResponse]:
    """Reread one grant and refresh it if still needed. The CALLER holds the account guard.

    Args:
        store: Store the row was read from.
        refresher: Performs the refresh grant for a refresh token.
        identity: The row as the caller read it before waiting for the guard.
        leeway: As in ``refresh_linked_identity``.

    Raises:
        UserNotFound: The grant was unlinked, disabled or re-bound while the caller waited.
        ConfigError: No refresh token is stored, or the provider answered for another
            account or with a broader scope.
    """
    provider = identity.auth_provider
    current = await store.get_one(identity.user_id, identity.identity_id)
    if current is None or not getattr(current, "enabled", True):
        raise UserNotFound(f"{provider}: identity {identity.identity_id} is no longer linked")
    # FILL IN: recheck owner, provider and external account of `current` against `identity` and raise
    # UserNotFound on any mismatch (use getattr defaults: the existing test doubles lack some
    # attributes) — bounded by spec §3 M2 "Recheck identity ID, owner, provider, external account"
    token = store.decrypt_credential(current)
    if leeway is None:
        if current.refreshed_at != identity.refreshed_at:
            return current, token  # renewed by another caller while this one waited
    elif not token.is_expiring(leeway=leeway):
        return current, token
    if not token.refresh_token:
        raise ConfigError(
            f"{provider}: credential expired and no refresh token stored; the identity must be re-linked."
        )
    rotated = await refresher(token.refresh_token)
    # FILL IN: reject `rotated` with ConfigError when it names a different provider_user_id, or scopes
    # that are not a subset of the stored ones (skip the scope check when either side is empty)
    # — bounded by spec §3 M2 "Reject a changed account or broader scope"
    current = await store.update_tokens(current, rotated)
    return current, rotated

# occurrences: 1 (verified: grep -c '    async with backend.refresh_guard(identity.user_id, identity.provider_user_id, store=store):' navigator_auth/identity/refresh.py)
# REPLACE everything below `    async with backend.refresh_guard(identity.user_id, identity.provider_user_id, store=store):`
# (verified: navigator_auth/identity/refresh.py:46; lines 47-64) WITH
        return await _refresh_locked(store, backend.refresh_identity_tokens, identity, leeway=leeway)
```

**Why**: the public helper keeps its arguments and result (spec §6 "retaining current helper arguments and result"); only where the body lives changes. `_refresh_locked` takes a callable, not a backend, so the manager can pass its own `refresh_identity_tokens`. The line `provider = identity.auth_provider` at refresh.py:45 becomes unused in `refresh_linked_identity`; delete it there.

### `tests/unit/identity/test_delegated_grants.py` (MODIFY)

```python
# occurrences: created by TASK-385 — re-verify: grep -c 'async def test_delegated_account_isolation' tests/unit/identity/test_delegated_grants.py → 1
# AFTER — append at the end of the file
from navigator_auth.identity.refresh import _refresh_locked  # merge into the import block


@pytest.mark.asyncio
async def test_refresh_core_rechecks_after_wait():
    """A grant disabled, re-bound or already renewed while waiting is never refreshed again."""
    # FILL IN: drive _refresh_locked with a recording `refresher` and a store double (get_one,
    # decrypt_credential, update_tokens); assert zero provider calls for: disabled row, changed
    # provider_user_id, changed refreshed_at with leeway=None; assert ConfigError for a rotated
    # token naming another account or a broader scope, with update_tokens NOT called — bounded by AC 5
    raise NotImplementedError
```

**Why**: the store double here mirrors `FakeStore` in `tests/unit/identity/test_identity_refresh.py:36`; do not edit that file.

### FILL IN checklist

- [ ] `refresh.py::_refresh_locked` — owner/provider/account recheck; bounded by spec §3 M2.
- [ ] `refresh.py::_refresh_locked` — changed-account and broader-scope rejection before `update_tokens`; bounded by spec §3 M2.
- [ ] `test_delegated_grants.py::test_refresh_core_rechecks_after_wait` — the five cases above; bounded by AC 5.

---

## Acceptance Criteria

- [ ] AC 5 (part) — a waiter that finds the grant renewed, disabled or re-bound makes no provider call and writes nothing.
- [ ] AC 7 (part) — `tests/unit/identity/test_identity_refresh.py` passes with no edit to that file.
- [ ] `_refresh_locked` acquires no lock (`grep -c "refresh_guard\|refresh_lock" navigator_auth/identity/refresh.py` still counts only the one `backend.refresh_guard` call plus docstring mentions).
- [ ] No linting errors from the linters the repository configures.

---

## Validation Commands

- `pytest tests/unit/identity/test_delegated_grants.py tests/unit/identity/test_identity_refresh.py -q`

---

## Test Specification

See the blueprint test. Add one positive case: an expiring token is refreshed once, `update_tokens` receives the rotated token and the returned pair is `(row, rotated)`.

---

## Agent Instructions

1. Work in the FEAT-142 feature worktree (`parrot sdd worktree ensure --slug oauth2-outbound-identity --feature-id FEAT-142`), never on `dev`. Read the spec and confirm every Depends-on task is `"done"` in `sdd/tasks/index/oauth2-outbound-identity.json`.
2. Verify the Codebase Contract before writing code: re-run the `grep -c` of every anchor and re-read every cited signature. Line numbers shift once dependencies land; refresh them in this file first. Never use an import, attribute or method that is not listed without verifying it exists.
3. Mark TASK-386 `"in-progress"` in the index (set `started_at`) and commit only that index file.
4. Start from the Implementation Blueprint, complete every `# FILL IN:` marker and never change a signature, class name or path the blueprint fixes. Add no public symbol, file or dependency beyond this task's table.
5. Run the Validation Commands and check each acceptance criterion. Save the output under `artifacts/logs/`. Stage only the files this task lists (never `git add .` / `-A`) and commit.
6. Close with `parrot sdd task close TASK-386 oauth2-outbound-identity verified`, fill in the Completion Note and commit the SDD state.

---

## Completion Note


- Task: TASK-386
- Feature: oauth2-outbound-identity
- Implementation SHA: 1b5f8555cad0e1ae6c97c5fa4efcb180642ea7de
- Closed at (UTC): 2026-12-27T10:31:12+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 418s · Tokens: n/a |
