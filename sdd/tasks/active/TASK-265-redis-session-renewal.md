# TASK-265: Commit renewal and guard ordinary Redis session saves

**Feature**: FEAT-126 - BasicAuth token renewal and sliding sessions
**Spec**: `sdd/specs/refresh-token-session-extension-basicauth.spec.md`
**Status**: pending
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-264
**Assigned-to**: unassigned

## Context

Implement the storage transaction and its caller contract in the companion navigator-session checkout. Exercise the full load/save path and record the companion commit for downstream work. TASK-264 supplies the SessionData deadline semantics consumed on every load and before commit.

## Scope

**Ladder**: R7 · M1 Session persistence · reuses existing age check and Redis codec (§6) · loader rule, transaction and guarded save · goals 2–3 · est. 100 non-test LOC across M1.

Implement the storage transaction and its caller contract in the companion navigator-session checkout. Exercise the full load/save path and record the companion commit for downstream work.

Use the companion navigator-session feature worktree. The paths in this packet are relative to the paired navigator-auth checkout, following TASK-110. Resolve both repository roots explicitly when worktrees have different parents. Commit the changes in the companion repository and record its SHA in the completion evidence.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `../navigator-session/navigator_session/storages/redis.py` | MODIFY | Attach async def renew_session(self, session_id, identity, *, deadline, prepare) -> bool to RedisStorage |
| `../navigator-session/tests/test_redis_load_session_merge.py` | MODIFY | Expand TestLoadSessionMerge and its Redis fixture |

## Codebase Contract

### Verified Imports

- `from redis import asyncio as aioredis` — ../navigator-session/navigator_session/storages/redis.py:6

### Existing Signatures to Use

../navigator-session/navigator_session/storages/redis.py:247 (RedisStorage.save_session)

```python
    async def save_session(
        self,
        request: web.Request,
        response: Optional[web.StreamResponse],
        session: SessionData
    ) -> None:
```

../navigator-session/navigator_session/storages/redis.py:111 (RedisStorage.load_session)

```python
    async def load_session(
        self,
        request: web.Request,
        userdata: dict = None,
        response: web.StreamResponse = None,
        new: bool = False,
        ignore_cookie: bool = True,
        merge_userdata: bool = False
    ) -> SessionData:
```


### Does NOT Exist

RedisStorage has no renew_session operation. save_session currently writes the whole snapshot.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "../navigator-session/navigator_session/storages/redis.py",
      "action": "MODIFY"
    },
    {
      "path": "../navigator-session/tests/test_redis_load_session_merge.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:../navigator-session/navigator_session/storages/redis.py#RedisStorage.save_session",
    "sym:../navigator-session/navigator_session/storages/redis.py#RedisStorage.load_session"
  ]
}
```

## Implementation Blueprint

### Steps (in order)

1. Attach async def renew_session(self, session_id, identity, *, deadline, prepare) -> bool to RedisStorage. WATCH the exact session and index on the session pool, verify live state, matching index, policy cap and positive remaining TTL. Await prepare(pipeline, snapshot) before MULTI; a rejection returns False. Queue its synchronous writes together with session bytes and index expiry. Return True only after EXEC. Re-read and re-run predicates on bounded conflicts. Surface infrastructure failures. Reserve renewal_expires_at against userdata merges and reject malformed stored data on load. Guard normal save against stale snapshots, changed generations and missing keys, preserve the committed deadline and use its remaining TTL for Redis and cookies. Preserve explicit new_session semantics.
2. Expand TestLoadSessionMerge and its Redis fixture. Verify both key TTLs and cookie lifetime, preserved unrelated data, independent sessions, declined prepare, retry revalidation, expiry/deletion during renewal, stale ordinary save after logout or renewal, and untrusted merge attempts. Use a transaction-capable fixture for contention.

### `../navigator-session/navigator_session/storages/redis.py` (MODIFY)

Verified anchor at ../navigator-session/navigator_session/storages/redis.py:247. Occurrences: 1.

```text
async def save_session(
```

Attach async def renew_session(self, session_id, identity, *, deadline, prepare) -> bool to RedisStorage. WATCH the exact session and index on the session pool, verify live state, matching index, policy cap and positive remaining TTL. Await prepare(pipeline, snapshot) before MULTI; a rejection returns False. Queue its synchronous writes together with session bytes and index expiry. Return True only after EXEC. Re-read and re-run predicates on bounded conflicts. Surface infrastructure failures. Reserve renewal_expires_at against userdata merges and reject malformed stored data on load. Guard normal save against stale snapshots, changed generations and missing keys, preserve the committed deadline and use its remaining TTL for Redis and cookies. Preserve explicit new_session semantics.

### `../navigator-session/tests/test_redis_load_session_merge.py` (MODIFY)

Verified anchor at ../navigator-session/tests/test_redis_load_session_merge.py:55. Occurrences: 1.

```text
class TestLoadSessionMerge:
```

Expand TestLoadSessionMerge and its Redis fixture. Verify both key TTLs and cookie lifetime, preserved unrelated data, independent sessions, declined prepare, retry revalidation, expiry/deletion during renewal, stale ordinary save after logout or renewal, and untrusted merge attempts. Use a transaction-capable fixture for contention.

### FILL IN checklist

- [ ] Lost races, missing keys and aborted callbacks never return success or recreate records.
- [ ] Round-trip the same SID twice across its original window. Key TTLs and cookie agree with the effective deadline within two seconds.

## Acceptance Criteria

- [ ] Lost races, missing keys and aborted callbacks never return success or recreate records.
- [ ] Round-trip the same SID twice across its original window. Key TTLs and cookie agree with the effective deadline within two seconds.

## Validation Commands

- `pytest ../navigator-session/tests/test_redis_load_session_merge.py`

## Test Specification

This upstream test is an explicit navigator-session gate in §4 of the approved spec. The cached navigator-auth contract contains only auth test operands. Run the companion suite from the paired layout above, or strip the ../navigator-session/ prefix when executing from the companion root. Record the separate upstream result alongside the auth gate. Lost races, missing keys and aborted callbacks never return success or recreate records. Round-trip the same SID twice across its original window. Key TTLs and cookie agree with the effective deadline within two seconds.

## Agent Instructions

Record the exact command, repository revision and result in completion evidence.

## Completion Note

Pending implementation.
