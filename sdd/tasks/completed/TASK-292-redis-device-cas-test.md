# TASK-292: Run the Redis compare_and_set_device test

**Feature**: FEAT-130 — OAuth2 backend fixes (consent CSRF, device verification)
**Spec**: `sdd/specs/oauth2-backend-fixes.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:a161e0a2b6c3`

---

## Context

Spec §3 Module 4 (test part). `test_device_snapshot_conflict[redis]` calls
`pytest.importorskip("fakeredis.aioredis")`; `fakeredis` is neither installed nor declared, so the Redis
WATCH/MULTI path of `RedisDeviceCodeStorage.compare_and_set_device` never runs.

---

## Scope

**Ladder**: R6 · reuses the existing parametrized test (`tests/test_device_code_storage.py:283`) · est. 0 LOC (tests only)

- Make the `redis` variant use `fakeredis` when importable, otherwise a real `redis.asyncio` client on `REDIS_AUTH_URL`.
- Skip only when no Redis server answers.
- Use a unique key prefix per run and delete the keys afterwards.

**NOT in scope**: adding `fakeredis` to `pyproject.toml`; production code.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_device_code_storage.py` | MODIFY | Redis store construction for the conflict test |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
import redis.asyncio as aioredis                      # verified: tests/test_mfa_e2e.py:33
from navigator_auth.conf import REDIS_AUTH_URL        # verified: navigator_auth/conf.py:340
from navigator_auth.backends.oauth2.code_backend import MemoryDeviceCodeStorage, RedisDeviceCodeStorage  # verified: tests/test_device_code_storage.py:31
import secrets                                        # verified: tests/test_device_code_storage.py:14
```

### Existing Signatures to Use
```python
# tests/test_device_code_storage.py
@pytest.mark.parametrize("kind", ["memory", "redis"])
async def test_device_snapshot_conflict(kind):       # line 278
#   line 283: fakeredis = pytest.importorskip("fakeredis.aioredis")
#   line 284: store = RedisDeviceCodeStorage.__new__(RedisDeviceCodeStorage)
#   line 285: store.redis = fakeredis.FakeRedis(decode_responses=True)
#   lines 286-287: store.prefix / store.user_index_prefix

# navigator_auth/backends/oauth2/code_backend.py — RedisDeviceCodeStorage
async def compare_and_set_device(self, expected, replacement) -> bool:   # line 583 (pipeline WATCH/GET/TTL/MULTI/SET)
# it needs only self.redis, self.prefix, self.user_index_prefix
```

### Does NOT Exist
- ~~`fakeredis`~~ — not installed, not in `pyproject.toml`; do not add it.
- ~~a shared Redis fixture in `tests/conftest.py`~~ — (unverified — check before use); build the client inline.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_device_code_storage.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- The real client uses `decode_responses=True`, like the fake one.
- Close the client (`await client.aclose()`) and delete the test keys in a `finally`.
- `pytest.skip` only on a connection error from `await client.ping()`.

---

## Implementation Blueprint

### Steps (in order)
1. Replace the `importorskip` line with a fake-or-real client — *why*: the test must run wherever the other Redis-backed tests run.
2. Wrap the test body so the keys are removed — *why*: a real server keeps them until the TTL otherwise.

### `tests/test_device_code_storage.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'fakeredis = pytest.importorskip("fakeredis.aioredis")' tests/test_device_code_storage.py)
# REPLACE lines 283-287 (the `else:` branch body) with:
        store = RedisDeviceCodeStorage.__new__(RedisDeviceCodeStorage)
        try:
            import fakeredis.aioredis as fake_aioredis

            store.redis = fake_aioredis.FakeRedis(decode_responses=True)
        except ImportError:
            import redis.asyncio as aioredis
            from navigator_auth.conf import REDIS_AUTH_URL

            store.redis = aioredis.from_url(REDIS_AUTH_URL, decode_responses=True)
            try:
                await store.redis.ping()
            except Exception as err:  # noqa: BLE001
                pytest.skip(f"Redis unavailable: {type(err).__name__}")
        run = secrets.token_hex(4)
        store.prefix = f"oauth2:test:{run}:device:"
        store.user_index_prefix = f"oauth2:test:{run}:device:user:"
# FILL IN: wrap the rest of the test in try/finally that deletes the saved device key and its user-index key
# and closes store.redis for the redis kind — bounded by: no key with the run prefix remains.
```
**Why**: the unique prefix keeps parallel runs on a shared server apart.

### FILL IN checklist
- [ ] cleanup `finally` for the redis kind

---

## Acceptance Criteria

- [ ] Spec AC11: with a Redis server reachable, `pytest tests/test_device_code_storage.py -q -rs` reports no skip for `test_device_snapshot_conflict[redis]`.
- [ ] Without Redis the variant skips with a clear reason.
- [ ] `pyproject.toml` is unchanged.

---

## Validation Commands

- `pytest tests/test_device_code_storage.py -q`

---

## Test Specification

The task modifies a test; see the blueprint.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug oauth2-backend-fixes --feature-id FEAT-130`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/oauth2-backend-fixes.json`
4. **Verify the Codebase Contract** before writing any code; if a line number moved, re-locate the anchor and update the contract first
5. **Update status** in `sdd/tasks/index/oauth2-backend-fixes.json` → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** from the Implementation Blueprint; complete every `# FILL IN:` marker; never change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-292 oauth2-backend-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-292
- Feature: oauth2-backend-fixes
- Implementation SHA: 4713e160fe33397c08d5c1e5f2aab500408b5d41
- Closed at (UTC): 2026-12-24T02:51:41+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_device_code_storage.py::test_device_snapshot_conflict[redis] :: command=pytest tests/test_device_code_storage.py -q -rs :: prerequisite=Redis server |
| seat_summary | Seat: mistral · Backend: nova · Model: mistral.devstral-2-123b · Attempts: 1 · Duration: 86.3s · Tokens: 457857/3186 |
