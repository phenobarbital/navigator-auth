# TASK-282: Tests describe the refresh binding actually written

**Feature**: FEAT-128 — navigator_auth/auth.py fixes (ledger group a646aac908f8)
**Spec**: `sdd/specs/navigator-auth-auth-fixes.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:0928e4c710a8`

---

## Context

Spec §2 "Stale tests (G3)" and §3 Module 3. The asyncdb `setex` argument-order bug is gone from `auth.py`:
`finalize_login` writes `auth:refresh_binding:<sha256(refresh_token)>` through `redis.asyncio` with `(key, ttl, value)`
(auth.py:1111). `tests/test_mfa_e2e.py` still carries a strict `xfail` for the old bug and asserts the legacy key exists.

---

## Scope

**Ladder**: R6 · reuses the binding write (auth.py:1111) · est. 0 LOC (tests only)

- Remove the `@pytest.mark.xfail(...)` decorator of `test_refresh_token_key_maps_to_user` and assert on the binding.
- Replace the legacy-key assertion at the end of `test_mfa_verify_finalizes_session` the same way.

**NOT in scope**: any change under `navigator_auth/`. If the binding turns out NOT to map to the user, stop and report it; do not patch `auth.py` here.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_mfa_e2e.py` | MODIFY | two tests assert on `auth:refresh_binding:<sha256>` |

---

## Codebase Contract (Anti-Hallucination)

Line numbers were verified at `origin/dev` 354214b. Earlier tasks of this feature edit
`navigator_auth/auth.py`, so find each anchor by its text, not its number.

### Verified Imports
```python
# tests/test_mfa_e2e.py already uses
import redis.asyncio as aioredis   # as `aioredis.from_url(REDIS_AUTH_URL, decode_responses=True)` (line 825)
# add if missing:  import hashlib, json
```

### Existing Signatures to Use
```python
# tests/test_mfa_e2e.py
async def test_mfa_verify_finalizes_session(live):                       # line 807
    async with aioredis.from_url(REDIS_AUTH_URL, decode_responses=True) as redis:               # line 825
        assert await redis.exists(f"auth:refresh_token:{verified['refresh_token']}") == 1       # line 826  (stale)
@pytest.mark.xfail(strict=True, reason=(...))                            # lines 829-836 (remove)
async def test_refresh_token_key_maps_to_user(live):                     # line 838
        key = f"auth:refresh_token:{body['refresh_token']}"              # line 844  (stale)

# navigator_auth/auth.py — what is written at login
digest = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()       # line 1078
binding_key = f"auth:refresh_binding:{digest}"                           # line 1079
await conn.setex(binding_key, 7776000, json.dumps(binding))              # line 1111, conn on self._session.storage._redis
# binding JSON: {"v": 1, "kind": "basic"|"non-basic", "user_id": "<str>", ...}
```

### Does NOT Exist
- ~~`auth:refresh_token:<raw>` writes~~ — `auth.py` writes no such key any more
- ~~the binding in `REDIS_AUTH_URL`~~ — not guaranteed: it is written to the session storage pool (`app["auth"]._session.storage._redis`), which can be another database. Read it from that pool, or from the URL the `live` fixture's session storage uses

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_mfa_e2e.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Tests only. No `xfail`, no `skip` added.
- This file needs live services. If they are not available in the worktree, say so in the Completion Note; do not report a pass you did not see.

---

## Implementation Blueprint

### Steps (in order)
1. Find how the `live` fixture exposes the application (read the fixture) — *why*: the binding must be read from the session Redis, not assumed to be in `REDIS_AUTH_URL`.
2. Rewrite both assertions: key `auth:refresh_binding:<sha256(token)>`, `json.loads(value)["user_id"] == str(user_id)`, `ttl > 86400 * 30`.
3. Remove the xfail decorator. Run the file.

### `tests/test_mfa_e2e.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c -F 'async def test_refresh_token_key_maps_to_user(live):' tests/test_mfa_e2e.py)
# REPLACE the body lines that build and read `auth:refresh_token:...` (verified: test_mfa_e2e.py:843-846), and delete the
# @pytest.mark.xfail(...) decorator above the function (lines 829-836)
    digest = hashlib.sha256(body["refresh_token"].encode("utf-8")).hexdigest()
    # FILL IN: open a client on the session Redis (see step 1), then:
    #   raw = await redis.get(f"auth:refresh_binding:{digest}")
    #   assert json.loads(raw)["user_id"] == str(user["user_id"])
    #   assert await redis.ttl(f"auth:refresh_binding:{digest}") > 86400 * 30
# Same replacement for the last two lines of test_mfa_verify_finalizes_session (lines 825-826), with verified["refresh_token"].
```
**Why**: AC8 — the suite must describe the record that exists.

### FILL IN checklist
- [ ] how to reach the session Redis from the `live` fixture; bounded by "Does NOT Exist" above

---

## Acceptance Criteria

- [ ] AC8. `tests/test_mfa_e2e.py` has no `xfail` on `test_refresh_token_key_maps_to_user` and no reference to `auth:refresh_token:`.
- [ ] Both tests pass where live services are available; otherwise the Completion Note says they were not run.

---

## Validation Commands

- `pytest tests/test_mfa_e2e.py::test_refresh_token_key_maps_to_user -q`
- `pytest tests/test_mfa_e2e.py::test_mfa_verify_finalizes_session -q`

---

## Test Specification

The two existing tests named above, rewritten.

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
9. **Close the task** with `parrot sdd task close TASK-282 navigator-auth-auth-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-282
- Feature: navigator-auth-auth-fixes
- Implementation SHA: f02405e341f9f4e299878dc31d76bdf209fcbf72
- Closed at (UTC): 2026-12-24T02:46:16+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: mistral · Backend: nova · Model: mistral.devstral-2-123b · Attempts: 1 · Duration: 112.582s · Tokens: 1039152 in / 3263 out |
