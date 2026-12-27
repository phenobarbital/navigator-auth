# TASK-340: Live evidence for the reuse race on Redis and PostgreSQL

**Feature**: FEAT-137 — OAuth2 delegation, credential lifecycle and code reuse
**Spec**: `sdd/specs/oauth2-compliance-hardening.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-339
**Assigned-to**: unassigned

---

## Context

Spec §4 (live tests) and AC 7 to AC 9. The race depends on a PostgreSQL advisory lock and a Redis transaction together. The prototype used a real Redis but a stubbed lock, so the combination has never been run. The spec treats a skipped live test as missing evidence.

---

## Scope

**Ladder**: R7 · part of M4 · tests only, 0 production LOC

- Run concurrent exchanges through `Oauth2Provider` with the real owner lock and the real stores.
- Check independent issuances, revocation after rotation, and Redis content.
- Save the sanitized run log under `artifacts/logs/`.

**NOT in scope**: production changes. A failure here reopens TASK-339 or TASK-338.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_oauth2_code_reuse.py` | MODIFY | Live cases |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `0273267` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers move when an earlier task edits the file: locate every anchor by its text.

### Verified Imports
```python
from tests.unit.migrations._live import throwaway_database    # check how sibling live tests import it before using this path
from navigator_auth.security_state.migrations import ensure_security_state_tables
```

### Existing Signatures to Use
```python
# tests/unit/migrations/_live.py — skips without NAVAUTH_MIGRATIONS_TEST_DSN
@asynccontextmanager
async def throwaway_database() -> AsyncIterator[str]          # yields an admin DSN, drops the database afterwards
# navigator_auth/mfa/security.py:136
async def advisory_user_lock(db_pool, user_id, *, timeout=None)   # db_pool is an asyncdb pool exposing acquire()
# navigator_auth/security_state/migrations.py:18
async def ensure_security_state_tables(db_pool) -> None       # creates oauth_user_generation
# fixture `stores` in tests/test_oauth2_code_reuse.py (TASK-338) — skips without OAUTH_TEST_REDIS_URL
```

### Does NOT Exist
- ~~`fakeredis`, a bundled Redis or PostgreSQL~~ — not installed; use disposable containers
- ~~`rotate_client_secret`, `oauth_client_secrets`~~ — M3 is not decomposed yet; do not start it here

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_oauth2_code_reuse.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._user_generation",
    "sym:navigator_auth/mfa/security.py#advisory_user_lock",
    "sym:navigator_auth/security_state/migrations.py#ensure_security_state_tables",
    "sym:tests/unit/migrations/_live.py#throwaway_database"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Never point the variables at a shared or production server.
- Use an `asyncio.Barrier` or `Event`, not sleeps.
- Two provider instances with separate pools show that the lock works between processes better than one instance does.
- The log must contain versions, pass and skip counts, and no token, code or DSN.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Build the provider fixture on real stores and a real pool — *why*: a stubbed lock hides ordering errors.
2. Add the race and isolation cases — *why*: AC 7 and AC 8 are about their combination.
3. Run with both variables set and save the log — *why*: AC 10 asks for release evidence.

### `tests/test_oauth2_code_reuse.py` (MODIFY)
```python
# AFTER — append at the end of the file (created by TASK-338, extended by TASK-339):
@pytest_asyncio.fixture
async def live_providers(stores):
    """Two providers sharing Redis and one throwaway database, each with its own pool."""
    async with throwaway_database() as dsn:
        # FILL IN: asyncdb pools for dsn, ensure_security_state_tables on one, then two Oauth2Provider instances whose
        # _auth_pool returns their own pool — leave _user_generation real; stub only user lookup and session claims
        yield ()


@pytest.mark.asyncio
async def test_two_providers_race_one_code(live_providers):
    """At most one 200; the loser gets invalid_grant or a retryable 503."""
    # FILL IN: repeat at least 20 times with a barrier — bounded by AC 7


@pytest.mark.asyncio
async def test_replay_after_rotation_revokes_descendants(live_providers):
    """Exchange, refresh, replay: both access tokens and the live refresh token stop working."""
    # FILL IN: bounded by AC 7


@pytest.mark.asyncio
async def test_other_grants_survive(live_providers):
    """A second issuance of the same user and client, another client, and a device grant keep working."""
    # FILL IN: bounded by AC 8


@pytest.mark.asyncio
async def test_redis_holds_no_client_or_secret(live_providers):
    """Scan every key of the test database for the canary secret and the raw consumed code."""
    # FILL IN: bounded by AC 3 and AC 8
```
**Why this shape**: the advisory lock is per connection, so separate pools are needed to make the two providers compete.

### FILL IN checklist
- [ ] The fixture and four test bodies — bounded by AC 3, AC 7 and AC 8

---

## Acceptance Criteria

- [ ] The live cases ran with both variables set: pass and skip counts are in `artifacts/logs/` (AC 10).
- [ ] At most one exchange succeeds in every repetition (AC 7).
- [ ] Unrelated grants survive (AC 8).
- [ ] If the services are not available, the task is not closed as verified.

---

## Validation Commands

- `pytest tests/test_oauth2_code_reuse.py -q`

---

## Test Specification

See the blueprint. `OAUTH_TEST_REDIS_URL` and `NAVAUTH_MIGRATIONS_TEST_DSN` must both be set.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec section named in Context.
2. Check that every `Depends-on` task is `"done"` in `sdd/tasks/index/oauth2-compliance-hardening.json`.
3. Verify the Codebase Contract before writing code; if an anchor moved, find it by its text.
4. Implement from the blueprint, complete every `# FILL IN:` marker, run the Validation Commands one file at a time.
5. Commit only the files this task lists, then close it with
   `parrot sdd task close TASK-340 oauth2-compliance-hardening verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-340
- Feature: oauth2-compliance-hardening
- Implementation SHA: 59cd30e03e8cbee0111531d0c1bb1133efe7b33e
- Closed at (UTC): 2026-12-26T16:27:12+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_oauth2_code_reuse.py (7 skipped, 4 of them the new live cases, never executed) :: command=OAUTH_TEST_REDIS_URL=<isolated redis> NAVAUTH_MIGRATIONS_TEST_DSN=<disposable postgres> pytest tests/test_oauth2_code_reuse.py -q -rs :: prerequisite=isolated Redis and disposable PostgreSQL |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 281s · Tokens: 146811 total |
