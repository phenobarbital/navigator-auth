# TASK-473: No authorization stamp on anonymous routes, no private keys in the session answer

**Feature**: FEAT-157 — Auth and API-key fixes from the ledger, second group
**Spec**: `sdd/specs/navigator-auth-auth-tech-debt-2.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-472
**Assigned-to**: unassigned
**Discovered-from**: `issue:b74a5dee7d0f`
**Discovered-from**: `issue:3b714ba63748`
**Discovered-from**: `issue:a823015f3513`

---

## Context

Spec §3 Module 3, Goals 5, 6 and 7.

The owner decided that an `@allow_anonymous` route stays open but no longer counts as authorized downstream
(QuerySource reads `request["authz_backend"]`). `AuthHandler.get_session` returns the private
`_verified_non_password_login` marker. `api_create_token` describes a session recreation that FEAT-155 removed.

---

## Scope

**Ladder**: R6 · reuses `AuthHandler.verify_exceptions` (`navigator_auth/auth.py:2093`) · est. 5 LOC

- `verify_exceptions`: drop the `"anonymous"` stamp; correct the `_mark_authz` docstring.
- `get_session`: leave underscore-prefixed keys out of the answer.
- `api_create_token`: correct the docstring and the comment. Behaviour unchanged.

**NOT in scope**: scope checks or other credential types on anonymous routes; the stamp of excluded, static, system or
`OPTIONS` requests and of authorization backends; `UserSession.user_session`; removing the `new` check of
`api_create_token` (it fails closed); `CHANGELOG.md` and the wiki (TASK-474).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | Stamp, session answer and comments |
| `tests/test_auth_middleware_mechanism.py` | MODIFY | Stamp test |
| `tests/test_get_session_keeps_session_user.py` | MODIFY | Private key test |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth.conf import AUTHORIZED_KEY, AUTHZ_BACKEND_KEY  # verified: navigator_auth/conf.py:66 and :72
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
class AuthHandler:
    async def api_create_token(self, request) -> web.Response: ...     # L1138
    async def get_session(self, request) -> web.Response: ...          # L1649
    def _mark_authz(self, request, reason: str) -> None: ...           # L2075
    async def verify_exceptions(self, request) -> bool: ...            # L2093
# tests/test_auth_middleware_mechanism.py: _serve_app (L49), `_create_session` (excluded route /_test/session),
#   `_anonymous` (L89, /_test/anonymous), fixture served_app
# tests/test_get_session_keeps_session_user.py: _Storage, _handler, _saved_session
```

### Does NOT Exist
- ~~a reader of `AUTHORIZED_KEY` inside navigator_auth~~ — only `_mark_authz` uses it.
- ~~`pytest --timeout`~~ — the plugin is not installed.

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
      "path": "tests/test_auth_middleware_mechanism.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_get_session_keeps_session_user.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.api_create_token",
    "sym:navigator_auth/auth.py#AuthHandler.get_session",
    "sym:navigator_auth/auth.py#AuthHandler._mark_authz",
    "sym:navigator_auth/auth.py#AuthHandler.verify_exceptions"
  ]
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Write both tests and see them fail. — *why*: each failure proves the reported behaviour.
2. Make the code edits, then the docstrings and comments.

### `navigator_auth/auth.py` (MODIFY) — `verify_exceptions`
```python
# occurrences: 1 (verified: grep -cF 'self._mark_authz(request, "anonymous")' navigator_auth/auth.py)
# REPLACE `self._mark_authz(request, "anonymous")` (L2137); keep the `if` above it and the `return True` below it
            # Open, not authorized: a downstream enforcer must not take it for a grant.
```
In the `_mark_authz` docstring (L2081-2082), remove "or anonymous access" from the examples and say that an
`@allow_anonymous` route is not stamped.

### `navigator_auth/auth.py` (MODIFY) — `get_session`
```python
# occurrences: 1 (verified: grep -cF 'del userdata["user"]' navigator_auth/auth.py)
# REPLACE the whole try/except around `del userdata["user"]` (L1691-1694)
        # The encoded user and the private ("_") markers are not part of the answer.
        userdata = {key: value for key, value in userdata.items() if key != "user" and not str(key).startswith("_")}
```
**Why**: every branch above builds a dict of its own, so a new dict leaves the stored session untouched.

### `navigator_auth/auth.py` (MODIFY) — `api_create_token`
```python
# occurrences: 1 (verified: grep -cF '# The middleware may have synthesized a replacement when the' navigator_auth/auth.py)
# REPLACE the three comment lines at L1173-1175
                # The middleware refuses a Basic token whose session has ended.
                # Fail closed all the same: only the original live session is renewable.
```
In the docstring (L1148), "A Basic proof whose session was recreated by the authentication middleware, expired, ..."
becomes "A Basic proof whose session has expired, was deleted, ...".

### `tests/test_auth_middleware_mechanism.py` (MODIFY)
```python
# In `_serve_app`, add to the JSON of `_create_session` and of `_anonymous`:
#     "stamped": AUTHORIZED_KEY in request or AUTHZ_BACKEND_KEY in request
# occurrences: 1 (verified: grep -c '^async def test_allow_anonymous_identifies_a_cookie_session' tests/test_auth_middleware_mechanism.py)
# BEFORE — insert above `async def test_allow_anonymous_identifies_a_cookie_session` (L381)
@pytest.mark.parametrize("served_app", ["mechanism_app", "open_cookie_app"], indirect=True)
async def test_allow_anonymous_does_not_stamp_authorization(served_app):
    """An anonymous route is open, not authorized; an excluded route keeps its stamp."""
    client, _ = served_app
    resp = await client.get("/_test/anonymous")
    assert (resp.status, (await resp.json())["stamped"]) == (200, False)
    resp = await client.post("/_test/session")
    assert (resp.status, (await resp.json())["stamped"]) == (200, True)
```

### `tests/test_get_session_keeps_session_user.py` (MODIFY)
```python
# APPEND at the end of the file
@pytest.mark.asyncio
async def test_get_session_hides_private_keys():
    """Private markers stay in the session and out of the answer."""
    session = _saved_session()
    session.session_data()["_verified_non_password_login"] = True
    session.is_changed = False
    request = make_mocked_request("GET", "/api/v1/user/session")
    response = await _handler(_Storage(session)).get_session(request)
    body = json.loads(response.text)
    assert not [key for key in body if key.startswith("_")]
    assert body["user_id"] == 7
    assert session.session_data()["_verified_non_password_login"] is True
    assert session.is_changed is False
```

### FILL IN checklist
- [ ] `_serve_app` — the `stamped` field in both handlers; bounded by AC6

---

## Acceptance Criteria

- [ ] AC6, AC7 and AC8 of the spec.
- [ ] `git diff` shows no change of behaviour in `api_create_token`.

---

## Validation Commands

- `pytest tests/test_auth_middleware_mechanism.py -q`
- `pytest tests/test_get_session_keeps_session_user.py -q`
- `pytest tests/test_get_session_none.py -q`
- `pytest tests/unit/test_exclusions.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every `Depends-on` task is done.
2. Verify the Codebase Contract before writing code; line numbers move, the anchors do not.
3. Implement from the blueprint, complete every `FILL IN`, and change no signature or path it fixes.
4. Run the Validation Commands, commit only the files listed above, and close the task with
   `parrot sdd task close TASK-473 navigator-auth-auth-tech-debt-2 verified`.

---

## Completion Note


- Task: TASK-473
- Feature: navigator-auth-auth-tech-debt-2
- Implementation SHA: 3d9bbe03f3fce9dabf956c9cea92504ff7f336f8
- Closed at (UTC): 2027-01-02T11:39:03+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| lint | engine autofix 1b32e5a7; navigator_auth/auth.py formatter pass skipped as out_of_scope |
| reuse | R6, single-site edits in _mark_authz, verify_exceptions, get_session and api_create_token |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 225.8s · Tokens: 85965 total |
