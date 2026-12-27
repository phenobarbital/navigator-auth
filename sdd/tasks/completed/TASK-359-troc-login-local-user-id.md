# TASK-359: Local user id in the TrocToken login

**Feature**: FEAT-141 — TrocToken backend fixes
**Spec**: `sdd/specs/backends-troc-fixes.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:c3fec96f4e21`

---

## Context

Spec §2 M1 / §3 Module 1. `TrocToken.authenticate` writes the username (email) as `user_id` in the JWT
payload and as the id of the user object. `SessionRevoker._row_owner` accepts only integers and decimal
strings, so a session row built from that claim is never purged by a session invalidation.
`BasicAuth` writes the local user id in the same places (`navigator_auth/backends/basic.py:348`).

---

## Scope

**Ladder**: R6 · reuses `self.userid_attribute` (`navigator_auth/backends/troc.py:231`) and the `BasicAuth` pattern (`navigator_auth/backends/basic.py:348`) · est. 6 LOC

- In `authenticate`: `uid` is `user[self.userid_attribute]`; the session key and the `remember` identity are the username.
- In `auth_middleware`: `usr.id` is `user[self.userid_attribute]`.
- Add three tests to `tests/test_troctoken_claims.py`.
- Before finishing, search `navigator_auth/` for code that reads the email from the id of a TrocToken user
  (`user.id` / `request.user.id` after a TrocToken login). Report any hit in the Completion Note; do not adapt it.

**NOT in scope**: `_merge_claims` (TASK-360), `SessionRevoker`, the codec, the key ring, the JWT payload keys
other than the value of `user_id`.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/troc.py` | MODIFY | user id source in `authenticate` and `auth_middleware` |
| `tests/test_troctoken_claims.py` | MODIFY | three tests at the end of the file |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth.handlers.recovery.revoke import SessionRevoker  # navigator_auth/handlers/recovery/revoke.py:68
# already imported in tests/test_troctoken_claims.py: time, pytest, RECORD, EMAIL, _request, _middleware
```

### Existing Signatures to Use
```python
# navigator_auth/backends/troc.py
class TrocToken(BaseAuthBackend):  # line 90
    async def authenticate(self, request):  # line 203
    async def auth_middleware(self, request, handler):  # line 277
# inside authenticate, line 231:
#     self.user_property: user[self.userid_attribute],

# navigator_auth/handlers/recovery/revoke.py
class SessionRevoker:  # line 68
    @staticmethod
    def _row_owner(row: dict, user_ids: Collection[int]) -> Optional[int]:  # line 365

# tests/test_troctoken_claims.py
EMAIL = "user@example.com"  # line 24
RECORD = {"user_id": 42, "username": "user", "email": EMAIL, "first_name": "Real"}  # line 25
def backend(monkeypatch):  # fixture, line 96: userid_attribute "user_id", username_attribute "email",
                           # session_key_property "id"; remember is an AsyncMock; _idp.create_token is a lambda
def _request(backend, claims, purpose) -> web.Request:  # line 128
async def _middleware(backend, claims) -> tuple:  # line 141, returns (user.userdata, user)
```

### Does NOT Exist
- ~~`TrocToken.userid`~~ — the attribute is `self.userid_attribute`.
- ~~`SessionRevoker.row_owner`~~ — the method is `_row_owner` (static).

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/backends/troc.py", "action": "MODIFY"},
    {"path": "tests/test_troctoken_claims.py", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/troc.py#TrocToken.authenticate",
    "sym:navigator_auth/backends/troc.py#TrocToken.auth_middleware",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._row_owner"
  ]
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Add the three tests and run them — *why*: `test_login_jwt_carries_local_user_id`, `test_revoker_matches_login_claims` and `test_middleware_user_id_is_local_id` must fail before the change.
2. Edit `authenticate` — *why*: the JWT `user_id` claim and the user object id must be the local id so the revoker can match them.
3. Edit `auth_middleware` — *why*: the user object of an access request must carry the same id as the one of a login.
4. Run the Validation Commands, then do the consumer search of the Scope.

### `navigator_auth/backends/troc.py` (MODIFY) — `authenticate`
```python
# occurrences: 1 (verified: grep -c '            uid = user\[self.username_attribute\]' navigator_auth/backends/troc.py)
# REPLACE the seven lines that start at `            uid = user[self.username_attribute]` (verified: navigator_auth/backends/troc.py:223-229) with:
            uid = user[self.userid_attribute]
            username = user[self.username_attribute]
            userdata[self.session_key_property] = username
            usr = await self.create_user(userdata[AUTH_SESSION_OBJECT])
            usr.id = uid
            usr.set(self.username_attribute, username)
            session = await self.remember(request, username, userdata, usr)
```
**Why this shape**: only three values change (`uid`, the session key, the `remember` identity). The payload below
keeps its lines: `"user_id": uid` now carries the local id and `self.session_key_property: username` stays.
Do not touch `index_token` — it already uses `user[self.userid_attribute]`.

### `navigator_auth/backends/troc.py` (MODIFY) — `auth_middleware`
```python
# occurrences: 1 (verified: grep -c '            usr.id = user\[self.username_attribute\]' navigator_auth/backends/troc.py)
# REPLACE `            usr.id = user[self.username_attribute]` (verified: navigator_auth/backends/troc.py:295) with:
            usr.id = user[self.userid_attribute]
```
**Why**: same identity as the login path.

### `tests/test_troctoken_claims.py` (MODIFY)
```python
# Add next to the other navigator_auth imports at the top of the file:
from navigator_auth.handlers.recovery.revoke import SessionRevoker

# APPEND at the end of the file, after test_ignored_claims_logged_by_name_only:


async def _login_claims(backend) -> dict:
    """Log in and return the data given to the JWT issuer."""
    seen = {}

    def create_token(data):
        seen.update(data)
        return "jwt", "refresh", int(time.time()) + 60, "Bearer"

    backend._idp.create_token = create_token
    await backend.authenticate(_request(backend, {}, "login"))
    return seen


@pytest.mark.asyncio
async def test_login_jwt_carries_local_user_id(backend):
    claims = await _login_claims(backend)
    args = backend.remember.await_args.args
    assert claims["user_id"] == RECORD["user_id"]
    assert claims["id"] == EMAIL
    assert args[1] == EMAIL
    assert args[3].id == RECORD["user_id"]


@pytest.mark.asyncio
async def test_revoker_matches_login_claims(backend):
    claims = await _login_claims(backend)
    assert SessionRevoker._row_owner({"user_id": claims["user_id"]}, {RECORD["user_id"]}) == RECORD["user_id"]


@pytest.mark.asyncio
async def test_middleware_user_id_is_local_id(backend):
    _, user = await _middleware(backend, {})
    assert user.id == RECORD["user_id"]
```
**Why**: the first test fixes the claim, the object id and the unchanged session identity; the second proves the
revoker matches the claim; the third covers the middleware.

### FILL IN checklist
- [ ] none — every block is complete.

---

## Acceptance Criteria

- [ ] AC1 and AC2 of the spec hold.
- [ ] The three new tests fail before the change and pass after it.
- [ ] `tests/test_troctoken_claims.py`, `tests/test_troctoken_iat.py` and `tests/test_troctoken_jti.py` pass.
- [ ] The consumer search of the Scope is reported in the Completion Note.

---

## Validation Commands

- `pytest tests/test_troctoken_claims.py -q`
- `pytest tests/test_troctoken_iat.py -q`
- `pytest tests/test_troctoken_jti.py -q`

---

## Test Specification

The tests are in the blueprint above.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug backends-troc-fixes --feature-id FEAT-141`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in the
   per-spec index `sdd/tasks/index/backends-troc-fixes.json`
4. **Verify the Codebase Contract** — before writing ANY code, confirm every import and
   signature listed still exists; if anything changed, update the contract FIRST
5. **Update status** in `sdd/tasks/index/backends-troc-fixes.json` → `"in-progress"`
   (set `started_at`) and commit only that index file
6. **Implement** — start from the Implementation Blueprint blocks and never change a
   signature or path the blueprint fixes
7. **Verify** all acceptance criteria are met — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-359 backends-troc-fixes verified`
   — it moves this file to `sdd/tasks/completed/` and marks it `"done"` in the
   index; never move or copy the file by hand
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-359
- Feature: backends-troc-fixes
- Implementation SHA: f2ad763d16e83b64b12d326adf925109caffe66a
- Closed at (UTC): 2026-12-27T00:59:46+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| consumer_search | No code in navigator_auth/ reads the email from the id of a TrocToken user; auth.py:2133, saml/idp.py:291 and abac/audit.py:212 read user.id as a user id. |
| reuse | Decision: reuse self.userid_attribute and the BasicAuth pattern; no new symbol. |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 192s · Tokens: n/a |
