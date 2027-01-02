# TASK-472: Logout owner from the user claim and from a nested row owner

**Feature**: FEAT-157 — Auth and API-key fixes from the ledger, second group
**Spec**: `sdd/specs/navigator-auth-auth-tech-debt-2.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:9ecdc1c7a7a4`
**Discovered-from**: `issue:0e8bd6f84ca2`

---

## Context

Spec §3 Module 2, Goals 3 and 4.

A verified bearer with no `jti` and no `user_id`, only a `user` claim, has no owner in `api_logout`, so a body refresh
token is deleted whoever owns it. `_end_token_session` reads only the top-level `user_id` of a row.

---

## Scope

**Ladder**: R6 · reuses `row_owner_id` (`navigator_auth/handlers/recovery/revoke.py:98`) · est. 6 LOC

- `api_logout`: fall back to a decimal `user` claim; update the docstring.
- `_end_token_session`: also accept the owner `row_owner_id` finds.
- One test for each.

**NOT in scope**: the `jti` branch of `api_logout`; `_drop_refresh_bindings`; impersonation logout (FEAT-149);
`CHANGELOG.md` and the wiki (TASK-474).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | Two owner expressions and one docstring |
| `tests/test_basic_auth.py` | MODIFY | Two tests |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from .handlers.recovery.revoke import REFRESH_EPOCH_PREFIX, row_owner_id  # already in navigator_auth/auth.py:126
# already in tests/test_basic_auth.py: json, jwt, idp_module, SESSION_KEY, AUTH_SESSION_OBJECT
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
class AuthHandler:
    async def api_logout(self, request) -> web.Response: ...           # L435
    async def _end_token_session(self, claims: dict) -> bool: ...      # L570
    async def _bearer_user(self, payload: dict) -> Any: ...            # L2401, same claim order: user_id, then user
# navigator_auth/handlers/recovery/revoke.py
def row_owner_id(row: Any) -> Optional[int]: ...                       # L98: top-level first, then nested; ints and decimal strings
# tests/test_basic_auth.py
async def _login(live_app) -> dict: ...                                # L351
async def _session_redis(live_app): ...                                # L362
def _binding_key(refresh_token: str) -> str: ...                       # L669
def _bearer(token: str) -> dict: ...                                   # L963
async def _foreign_binding(conn, user_id: int) -> tuple[str, str]: ... # L2616
```

### Does NOT Exist
- ~~`pytest --timeout`~~ — the plugin is not installed.
- ~~a `user` lookup in `_drop_refresh_bindings`~~ — it reads `claims["user_id"]` only; pass it the resolved owner.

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
    "sym:navigator_auth/auth.py#AuthHandler.api_logout",
    "sym:navigator_auth/auth.py#AuthHandler._end_token_session",
    "sym:navigator_auth/handlers/recovery/revoke.py#row_owner_id"
  ]
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Write both tests and see them fail. — *why*: each failure proves the reported gap.
2. Make the two edits, then run the whole file.

### `navigator_auth/auth.py` (MODIFY) — `api_logout`
```python
# occurrences: 1 (verified: grep -cF '# A valid bearer without jti identifies its caller too: it keeps the owner match.' navigator_auth/auth.py)
# REPLACE the comment at L485 and the two lines below it
            # A valid bearer without jti identifies its caller too: it keeps the owner match.
            if owner is None and claims:
                owner = claims.get("user_id")
                if owner is None and str(claims.get("user")).isdecimal():
                    owner = int(claims["user"])
```
In the docstring, complete the possession sentence: it also covers a valid bearer that names no user id, neither in
`user_id` nor as a decimal `user`.

**Why**: same claims and order as `_bearer_user`. A non-decimal `user` is not an id and keeps the possession rule.

### `navigator_auth/auth.py` (MODIFY) — `_end_token_session`
```python
# occurrences: 1 (verified: grep -cF 'same_user = owner is not None and str(row.get("user_id")) == str(owner)' navigator_auth/auth.py)
# REPLACE L615
                    # The raw top-level value stays accepted: a TROC session stores an email there.
                    owners = (str(row.get("user_id")), str(row_owner_id(row)))
                    same_user = owner is not None and str(owner) in owners
```
**Why**: this only adds rows. `row_owner_id` returns a valid top-level id first, so a nested id never overrides one.

### `tests/test_basic_auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^async def test_row_owner_id_rules' tests/test_basic_auth.py)
# BEFORE — insert above `async def test_row_owner_id_rules():` (L2715)
async def test_logout_user_claim_keeps_the_owner_match(live_app: TestClient):
    """A valid bearer that names its user only in ``user`` deletes its own refresh token, never another user's."""
    conn = await _session_redis(live_app)
    data = await _login(live_app)
    live_app.session.cookie_jar.clear()
    # FILL IN: build the bearer as `test_logged_in_logout_still_ignores_foreign_refresh_token` builds `no_jti_token`,
    #          then pop "user_id" and set "user" to data["user_id"] before signing — bounded by AC4.
    # FILL IN: logout with the token of `_foreign_binding` -> 202 and the binding survives (delete it in `finally`);
    #          logout with data["refresh_token"] -> 202 and its binding is gone — bounded by AC4.


async def test_end_session_matches_the_nested_owner(live_app: TestClient):
    """``end_session`` finds the owner of a row that names it only in the auth object."""
    data = await _login(live_app)
    live_app.session.cookie_jar.clear()
    conn = await _session_redis(live_app)
    key = f"session:{data['session_id']}"
    original = json.loads(await conn.get(key))
    try:
        for nested, survives in ((-1, 1), (data["user_id"], 0)):
            # FILL IN: copy `original`, pop "user_id", set row[SESSION_KEY] = "someone-else" (so that only the user can
            #          match) and the nested AUTH_SESSION_OBJECT user_id to `nested`; store it with ex=60.
            # FILL IN: logout with ?end_session=true -> 202, and conn.exists(key) == survives — bounded by AC5.
            ...
    finally:
        live_app.session.cookie_jar.clear()
        await conn.delete(key)
```
**Why**: the first logout revokes the `jti` of the bearer, but `api_logout` does not read the revocation marker. If
that is not so in practice, log in again for the second case.

### FILL IN checklist
- [ ] `test_logout_user_claim_keeps_the_owner_match` — token and both logouts; bounded by AC4
- [ ] `test_end_session_matches_the_nested_owner` — row and assertions; bounded by AC5

---

## Acceptance Criteria

- [ ] AC4 and AC5 of the spec.
- [ ] `test_end_session_never_deletes_another_users_session` and
  `test_headless_logout_deletes_refresh_token_by_possession` still pass unchanged.

---

## Validation Commands

- `pytest tests/test_basic_auth.py -q`
- `pytest tests/test_bearer_session_user.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every `Depends-on` task is done.
2. Verify the Codebase Contract before writing code; line numbers move, the anchors do not.
3. Implement from the blueprint, complete every `FILL IN`, and change no signature or path it fixes.
4. Run the Validation Commands, commit only the files listed above, and close the task with
   `parrot sdd task close TASK-472 navigator-auth-auth-tech-debt-2 verified`.

---

## Completion Note


- Task: TASK-472
- Feature: navigator-auth-auth-tech-debt-2
- Implementation SHA: 7d1f89be1f0aabf595f9cc9aa828c640eae4e828
- Closed at (UTC): 2027-01-02T11:32:32+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| reuse | R6, two expressions in navigator_auth/auth.py reusing row_owner_id |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 294.5s · Tokens: n/a |
