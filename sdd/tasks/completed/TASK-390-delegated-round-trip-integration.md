# TASK-390: Delegated grant round-trip integration test across code, device, refresh and disconnect

**Feature**: FEAT-142 — Shared outbound OAuth2 manager, identity grants and resource server introspection
**Spec**: `sdd/specs/oauth2-outbound-identity.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-389
**Assigned-to**: unassigned

---

## Context

Spec §4 Integration Tests, `test_delegated_round_trip`, and AC 9. The unit tasks test each operation against doubles. This task wires the real `IdentityStore` (real sealing through `IdentityCipher`), the `IdentityFlowStore` contract and a controlled provider into one scenario, including a simultaneous `refresh_linked_identity` caller on the same account guard.

---

## Scope

**Ladder**: R7 · reuses IdentityStore.refresh_lock (`navigator_auth/identity/store.py:270`) · est. 210 LOC

- Append `test_delegated_round_trip` to `tests/test_outbound_oauth2.py`.
- Record the source-to-test mapping for M1 and M2 required by AC 9 in the Completion Note.

**NOT in scope**: any change to `navigator_auth/` (a defect found here is reported, not patched silently in another task's file); live SaaS calls; production DSNs; recorded grants.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_outbound_oauth2.py` | MODIFY | Round-trip integration test |

---

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0a9c802`. Manager and store methods come from TASK-383 to TASK-389; re-verify their signatures first.

### Verified Imports

```python
from navigator_auth.identity.store import IdentityStore  # verified: navigator_auth/identity/store.py:242
from navigator_auth.identity.crypto import IdentityCipher  # verified: navigator_auth/identity/__init__.py:7
from navigator_auth.identity.refresh import refresh_linked_identity  # verified: navigator_auth/identity/refresh.py:9
from navigator_auth.backends.external import ExternalAuth  # verified: navigator_auth/backends/external.py:128
from navigator_auth.oauth2 import OAuth2ClientError, OAuth2ProviderDescriptor, StandardOAuth2Manager  # TASK-383/387
```

### Existing Signatures to Use

```python
# tests/unit/identity/test_identity_store.py:21-39 — the repository's pool and cipher doubles
MASTER_KEYS = {1: b"\x00" * 32}
def _make_pool(): ...            # MagicMock pool whose acquire() yields an AsyncMock connection
IdentityStore(pool, cipher=IdentityCipher(master_keys=MASTER_KEYS))

# tests/unit/identity/conftest.py:22
class FakeFlowStore:             # dict-backed set/get/getdel/delete with single-use semantics

# tests/unit/identity/test_identity_refresh.py:17
class FakeBackend:               # refresh_guard = ExternalAuth._refresh_guard; _service_name; refresh_identity_tokens

# manager API (spec §3 skeletons)
create_authorization_url(*, user_id, binding, scopes=None, resource=None) -> tuple[str, str]
handle_callback(*, user_id, binding, state, code) -> dict
start_device_authorization(*, user_id, binding, scopes=None) -> dict
complete_device_authorization(handle, *, user_id, binding) -> dict
get_valid_token(*, user_id, account_id, leeway=60) -> TokenResponse
revoke(*, user_id, account_id) -> dict
```

### Does NOT Exist

- ~~live Redis or PostgreSQL fixtures~~ — this repository has none (no database fixture in `tests/conftest.py` or `tests/unit/identity/`). Do not invent a DSN. The live cross-process case is gated on environment variables and skipped otherwise.
- ~~`tests/integration/` as the target~~ — spec §3 and §6 Edit Sites list only `tests/test_outbound_oauth2.py` for this test.
- ~~fixtures from `tests/unit/identity/conftest.py`~~ — not visible from `tests/`; build the small doubles locally in this file.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_outbound_oauth2.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/identity/store.py#IdentityStore",
    "sym:navigator_auth/identity/refresh.py#refresh_linked_identity",
    "sym:navigator_auth/backends/external.py#ExternalAuth._refresh_guard"
  ]
}
```

---

## Implementation Notes

AI-Parrot donor snapshot `388a90444e06265fafad4daa1ddf79db15d6e535` (read-only; resolve with the `git -C "$donor" show "$revision:<path>"` recipe in spec §6). Never import from Parrot. Regression sources to adapt: `packages/ai-parrot/tests/unit/auth/test_oauth2_principal_keys.py:64-125` (callback ownership, durable-first failure) and `packages/ai-parrot-server/tests/unit/test_identity_credential_sink.py:107-194` (round trip, selected row). Channel events stay downstream.

Two tiers, both in the one test file:

1. **Always runs**: real `IdentityStore` + real `IdentityCipher` over an in-memory row table reached through a pool double (extend the `_make_pool` idea so the row queries operate on a dict of rows and the advisory-lock statements operate on an `asyncio.Lock` table shared by every "worker"), a dict flow store, and a scripted provider session.
2. **Live, skipped by default**: the same scenario against a real Redis pool and a real database when `NAVAUTH_TEST_REDIS_URL` and `NAVAUTH_TEST_PG_DSN` are both set. Spec §4: "A skipped database concurrency case is outstanding coverage" — say so in the Completion Note when it was skipped.

---

## Implementation Blueprint

### Steps (in order)

1. Build the in-memory vault backing and the scripted provider — *why*: sealing, exact-account lookup and the lock key must be the real code paths.
2. Write the scenario — *why*: AC 4, AC 5 and AC 6 must hold end to end, not only per method.
3. Add the env-gated live variant — *why*: cross-process locking can only be proven on PostgreSQL.
4. Fill the AC 9 mapping in the Completion Note — *why*: the spec requires a source-to-test map per module.

### `tests/test_outbound_oauth2.py` (MODIFY)

```python
# occurrences: created by TASK-388 — re-verify: grep -c 'async def test_outbound_device_poll' tests/test_outbound_oauth2.py → 1
# AFTER — append at the end of the file
import asyncio
import os

from navigator_auth.backends.external import ExternalAuth
from navigator_auth.identity.crypto import IdentityCipher
from navigator_auth.identity.refresh import refresh_linked_identity
from navigator_auth.identity.store import IdentityStore

LIVE = bool(os.environ.get("NAVAUTH_TEST_REDIS_URL") and os.environ.get("NAVAUTH_TEST_PG_DSN"))
MASTER_KEYS = {1: b"\x00" * 32}


class _LegacyRefresher:
    """An existing ExternalAuth-style caller: same guard, same store, same account."""

    refresh_guard = ExternalAuth._refresh_guard
    _service_name = "acme-tools"

    def __init__(self, manager: StandardOAuth2Manager) -> None:
        self._manager = manager

    async def refresh_identity_tokens(self, refresh_token: str):
        return await self._manager.refresh_identity_tokens(refresh_token)


# FILL IN: _MemoryVault (row table + lock table + pool double) and _Provider (scripted token,
# device, probe and revoke endpoints that count requests) — bounded by "no production DSN"


@pytest.mark.asyncio
async def test_delegated_round_trip():
    """Code and device entry, restart, one refresh across two workers, disconnect."""
    # FILL IN, in this order — bounded by spec §4 Integration Tests, AC 4, AC 5, AC 6:
    # 1. link account A for user 41 through the code flow and account B through the device flow;
    # 2. build a NEW manager over the same vault ("restart") and read A with get_valid_token;
    # 3. expire A, then asyncio.gather: two managers' get_valid_token(A) plus
    #    refresh_linked_identity(store, _LegacyRefresher(manager), row_A, leeway=60);
    #    assert the provider saw exactly ONE refresh and all three results carry the same token;
    # 4. revoke A: the stored row holds no token bytes, get_valid_token(A) raises relink_required,
    #    B is still readable, user 42 has nothing;
    # 5. no stored value and no captured log line contains a plaintext token.
    raise NotImplementedError


@pytest.mark.skipif(not LIVE, reason="needs NAVAUTH_TEST_REDIS_URL and NAVAUTH_TEST_PG_DSN")
@pytest.mark.asyncio
async def test_delegated_round_trip_live():
    """Same scenario on real Redis and PostgreSQL: the advisory lock serializes two processes."""
    # FILL IN: isolated key prefix and a throwaway user id; clean up only the rows this test created
    # — bounded by spec §4 "isolated Redis and PostgreSQL fixtures", §7 "no table-wide cleanup"
    raise NotImplementedError
```

**Why**: `_LegacyRefresher` reproduces "a simultaneous existing identity refresh caller using the same account guard" (spec §4) with the real `ExternalAuth._refresh_guard`, the technique `tests/unit/identity/test_identity_refresh.py:17` uses. The live variant is separate so the default run never needs services.

### FILL IN checklist

- [ ] `_MemoryVault` / `_Provider` doubles; bounded by spec §4 Test Data.
- [ ] `test_delegated_round_trip` — five steps; bounded by AC 4, AC 5, AC 6.
- [ ] `test_delegated_round_trip_live` — env-gated, self-cleaning; bounded by spec §7.
- [ ] Completion Note — AC 9 source-to-test mapping for M1 and M2, and whether the live case ran.

---

## Acceptance Criteria

- [ ] AC 5 — three concurrent refreshers of one account (two managers and one `refresh_linked_identity` caller) cause exactly one provider refresh.
- [ ] AC 4 / AC 6 — disconnecting A leaves B and other users untouched and A unreadable.
- [ ] AC 9 (part) — the Completion Note maps every M1 and M2 donor source row of spec §6 to the test that covers it, and states each intentional behavior change (local-first disconnect, no sibling deletion, no plaintext cache).
- [ ] The default run needs no network and no services; the live test is skipped with its reason shown.

---

## Validation Commands

- `pytest tests/test_outbound_oauth2.py -q`
- `pytest tests/test_outbound_oauth2.py::test_delegated_round_trip -q`

---

## Test Specification

See the five numbered steps in the blueprint. Users 41/42, accounts `"A"`/`"B"`, ephemeral credentials generated in fixtures (spec §4 Test Data).

---

## Agent Instructions

1. Work in the FEAT-142 feature worktree (`parrot sdd worktree ensure --slug oauth2-outbound-identity --feature-id FEAT-142`), never on `dev`. Read the spec and confirm every Depends-on task is `"done"` in `sdd/tasks/index/oauth2-outbound-identity.json`.
2. Verify the Codebase Contract before writing code: re-run the `grep -c` of every anchor and re-read every cited signature. Line numbers shift once dependencies land; refresh them in this file first. Never use an import, attribute or method that is not listed without verifying it exists.
3. Mark TASK-390 `"in-progress"` in the index (set `started_at`) and commit only that index file.
4. Start from the Implementation Blueprint, complete every `# FILL IN:` marker and never change a signature, class name or path the blueprint fixes. Add no public symbol, file or dependency beyond this task's table.
5. Run the Validation Commands and check each acceptance criterion. Save the output under `artifacts/logs/`. Stage only the files this task lists (never `git add .` / `-A`) and commit.
6. Close with `parrot sdd task close TASK-390 oauth2-outbound-identity verified`, fill in the Completion Note and commit the SDD state.

---

## Completion Note


- Task: TASK-390
- Feature: oauth2-outbound-identity
- Implementation SHA: 531f89328ed1b531c9c9e15abcf91bf842a013a0
- Closed at (UTC): 2026-12-27T10:54:17+00:00
- Fix commits: 5c93d1bd87397c9e0ae0c1f0b3d5df1fe89e32ec

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| host_deferred | tests/test_outbound_oauth2.py::test_delegated_round_trip_live :: command=pytest tests/test_outbound_oauth2.py::test_delegated_round_trip_live :: prerequisite=NAVAUTH_TEST_REDIS_URL, NAVAUTH_TEST_PG_DSN (live Redis and migrated PostgreSQL) |
| host_run | 2026-12-27 /sdd-done host run: `pytest tests/test_outbound_oauth2.py::test_delegated_round_trip_live -rA` — 1 passed (exit 0) against the local PostgreSQL (`conf.default_dsn`) and Redis (`conf.REDIS_URL`) |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 355s · Tokens: n/a · Feedback: coder-feedback:9de8caf0a230222aff83cda7 (live test ignored the users foreign key; fixed in 5c93d1b, checked against the DDL only) |

### Source-to-test mapping (AC 9, spec §6)

Recorded from the TASK-390 coder's report; the older unit tests are listed by name, not re-audited.

| Donor behaviour | Tests |
|---|---|
| M1 descriptor validation | `test_outbound_descriptor` |
| M1 code exchange, probe, callback ownership and binding | `test_outbound_code_binding`, `test_outbound_requires_a_binding`, `test_outbound_probe_outage_after_exchange_is_terminal`, `test_delegated_round_trip` |
| M1 device flow | `test_outbound_device_poll`, `test_delegated_round_trip` |
| M2 durable-first writes, selected row | `test_delegated_round_trip`, `tests/unit/identity/test_delegated_grants.py` |
| M2 rotation and concurrent refresh | `test_delegated_rotation`, `test_delegated_round_trip` |
| M2 o365 expiry and account handling | not covered |

Intentional changes: disconnect is local first (the ordering is not asserted by the round trip; see
`test_delegated_disconnect`), no sibling account is deleted, no plaintext token cache.
Outstanding: `test_delegated_round_trip_live` has not been run.
