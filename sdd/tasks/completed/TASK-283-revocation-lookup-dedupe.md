# TASK-283: One revocation lookup per distinct store

**Feature**: FEAT-128 — navigator_auth/auth.py fixes (ledger group a646aac908f8)
**Spec**: `sdd/specs/navigator-auth-auth-fixes.spec.md`
**Status**: done
**Priority**: low
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-281
**Assigned-to**: unassigned
**Discovered-from**: `issue:3f9a7a95a0b7`

---

## Context

Spec §2 "Lookup dedupe (G4)" and §3 Module 4. `_token_is_revoked` asks every backend's `access_token_storage` and
the IdP's. Each is its own `AccessTokenStorage` on the same Redis URL and prefix, so the same `EXISTS` repeats on every
authenticated request.

---

## Scope

**Ladder**: R6 · reuses the storage loop (auth.py:1645) · est. 12 LOC

- Skip a storage whose store identity was already asked in this call.
- Add `test_token_is_revoked_asks_each_store_once` to `tests/test_basic_auth.py`.

**NOT in scope**: sharing one `AccessTokenStorage` instance between backends; caching results across requests; `_device_token_revoked`.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | seen-set in `_token_is_revoked` |
| `tests/test_basic_auth.py` | MODIFY | one test |

---

## Codebase Contract (Anti-Hallucination)

Line numbers were verified at `origin/dev` 354214b. Earlier tasks of this feature edit
`navigator_auth/auth.py`, so find each anchor by its text, not its number.

### Verified Imports
```python
# navigator_auth/auth.py already imports (lines 12-28) — add nothing unless stated
import contextlib, hashlib, json, time
from redis.exceptions import WatchError                                   # auth.py:22
from aiohttp import hdrs, web                                             # auth.py:26
from navigator_session import SESSION_KEY, SessionHandler, get_session, SESSION_ID, SESSION_OBJECT  # auth.py:28
# function-local where Redis is used (auth.py:419, 571, 1099) — keep it function-local
import redis.asyncio as aioredis
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
class AuthHandler:
    async def _token_is_revoked(self, payload: dict) -> bool:                       # line 1633
        for owner in (*self.backends.values(), getattr(self, "_idp", None)):        # line 1645
            storage = getattr(owner, "access_token_storage", None)                  # line 1646
            if storage is None: continue                                            # lines 1647-1648
            try:
                if await storage.is_revoked(jti): return True                       # lines 1650-1651
            except Exception as exc: ... raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable")  # lines 1652-1654

# navigator_auth/backends/oauth2/code_backend.py
class AccessTokenStorage:                                                           # line 352
    self.redis = redis.from_url(dsn, decode_responses=True)                         # line 358
    self.revoked_prefix = "oauth2:jti:revoked:"                                     # line 360
    async def is_revoked(self, jti: str) -> bool:                                   # line 409
# redis-py: client.connection_pool.connection_kwargs is a dict with "host", "port", "db" (or "path" for a unix socket)
```

### Does NOT Exist
- ~~`AccessTokenStorage.dsn`~~ / ~~`.url`~~ — the storage keeps no DSN; identity comes from `redis.connection_pool.connection_kwargs`
- ~~a module-level cache of revocation answers~~ — none, and none is added
- ~~a new helper method~~ — the identity is computed inline in the loop

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_basic_auth.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler._token_is_revoked"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Redis access in `auth.py` goes through `aioredis.Redis(connection_pool=self._session.storage._redis)`. Never asyncdb `setex`.
- Log the exception type only; never a token, a digest or a key.
- Google-style docstrings and type hints on every new method.
- Do not add any public symbol, file or dependency this task does not list.
- A storage whose attributes are missing (a test double, another storage type) is never treated as a duplicate: its identity is `id(storage)`.
- The 503 on a storage error is unchanged.

---

## Implementation Blueprint

### Steps (in order)
1. Before the loop create `seen: set = set()`; inside, after the `storage is None` check, compute the identity and `continue` when it is in `seen`, else add it — *why*: identical stores answer identically.
2. Add the test with two storage doubles that expose `redis.connection_pool.connection_kwargs` and `revoked_prefix`.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c -F 'for owner in (*self.backends.values(), getattr(self, "_idp", None)):' navigator_auth/auth.py)
# Inside _token_is_revoked: `seen: set = set()` above the loop; then AFTER the `if storage is None: continue` lines
            try:
                kwargs = storage.redis.connection_pool.connection_kwargs
                identity = (
                    storage.revoked_prefix,
                    kwargs.get("host"),
                    kwargs.get("port"),
                    kwargs.get("db"),
                    kwargs.get("path"),
                )
            except AttributeError:
                identity = id(storage)
            if identity in seen:
                continue
            seen.add(identity)
```
**Why**: spec §2 fixes the identity tuple. Extend the docstring with one sentence: storages on the same store are asked once.

### `tests/test_basic_auth.py` (MODIFY)
```python
# Append at the end of the file.
# FILL IN: test_token_is_revoked_asks_each_store_once — two doubles with equal identity -> is_revoked awaited once;
# different db -> twice; a double without `redis` -> always asked; a raising storage -> web.HTTPServiceUnavailable.
```

### FILL IN checklist
- [ ] `tests/test_basic_auth.py::test_token_is_revoked_asks_each_store_once` — bounded by AC9

---

## Acceptance Criteria

- [ ] AC9. `_token_is_revoked` calls `is_revoked` once per distinct store; a storage error still answers 503.
- [ ] `tests/test_jti_revocation_failures.py` shows no new failure against the base.

---

## Validation Commands

- `pytest tests/test_basic_auth.py -q`
- `pytest tests/test_jti_revocation_failures.py -q`

---

## Test Specification

Spec §4 Unit Tests, row M4.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug navigator-auth-auth-fixes --feature-id FEAT-128`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in
   `sdd/tasks/index/navigator-auth-auth-fixes.json`
4. **Verify the Codebase Contract** before writing any code; line numbers move as earlier tasks land,
   so locate each anchor by its text
5. **Update status** in the index → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** — start from the Implementation Blueprint, complete every `# FILL IN:` marker, and never
   change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands, one test file per pytest process
   (no `--timeout`: pytest-timeout is not installed). The local 6-byte `AUTH_SECRET_KEY` fails a known
   set of tests on `dev`; compare against the base before treating a failure as yours
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-283 navigator-auth-auth-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-283
- Feature: navigator-auth-auth-fixes
- Implementation SHA: 6c759957b84ff7a77788aaa7f7c6c33bff2a2e46
- Closed at (UTC): 2026-12-24T02:54:33+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 192.872s · Tokens: n/a |
