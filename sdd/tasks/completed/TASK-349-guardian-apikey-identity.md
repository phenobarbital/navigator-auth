# TASK-349: ABAC evaluates API-key requests without a session

**Feature**: FEAT-138 — Disallow authentication using API keys
**Spec**: `sdd/specs/disallow-auth-using-apikeys.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Implements spec §3 Module 8. `Guardian.get_user` reads the user from the session only. An API-key request has none, so ABAC would evaluate it with no user and deny it.

---

## Scope

**Ladder**: R6 · reuses `Guardian.get_user` (`navigator_auth/abac/guardian.py:34`) · est. 8 LOC

- Return the request-scoped identity for an API-key request without a session.
- Test it, and that other session-less requests are unaffected.

**NOT in scope**: `PDP.authorize`, the policy engine, the session-reading decorators.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/guardian.py` | MODIFY | one branch |
| `tests/test_guardian_filter_resources.py` | MODIFY | two tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against efdf383. Re-check an anchor with `grep -c` before using it.

### Verified Imports
```python
from navigator_auth.conf import AUTH_SESSION_OBJECT  # verified: navigator_auth/abac/guardian.py:7 (add AUTH_MECHANISM_APIKEY, AUTH_MECHANISM_KEY)
```

### Existing Signatures to Use
```python
# navigator_auth/abac/guardian.py
async def get_user(self, request: web.Request) -> tuple:  # line 34 -> (session, user)
# navigator_auth/abac/pdp.py:672 — userinfo = session[AUTH_SESSION_OBJECT]
# set by APIKeyAuth: request["userdata"] = {AUTH_SESSION_OBJECT: {...}, ...}; request.user = APIKeyUser
```

### Does NOT Exist
- ~~`request["session"]` on API-key requests~~ — there is none
- ~~a general fallback to `request.user`~~ — do not add it: guests and IP-authorized requests would gain an identity

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/guardian.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_guardian_filter_resources.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/guardian.py#Guardian.get_user"
  ]
}
```

---

## Implementation Notes

- Async only; `self.logger`; Google-style docstrings; type hints.
- Run each test file on its own with a timeout: the suite hangs in one process. `--timeout` is not available (no pytest-timeout).
- Tests that mint JWTs patch `idp.SECRET_KEY`: the local `env/.env` has a 6-byte secret.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths are fixed.

### Steps (in order)
1. Extend the import and add the branch.
2. Append the tests.

### `navigator_auth/abac/guardian.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '            user = session.decode("user")' navigator_auth/abac/guardian.py)
# BEFORE — insert above the `        try:` that precedes `            user = session.decode("user")` (guardian.py:41)
        if session is None and request.get(AUTH_MECHANISM_KEY) == AUTH_MECHANISM_APIKEY:
            # FEAT-138: an API key authorizes one request and has no session.
            return (request["userdata"], request.user)

# REPLACE line 7, the module-level import (occurrences at column 0: 1; three indented copies stay): `from navigator_auth.conf import AUTH_SESSION_OBJECT`
from navigator_auth.conf import AUTH_MECHANISM_APIKEY, AUTH_MECHANISM_KEY, AUTH_SESSION_OBJECT
```
**Why**: The condition names the mechanism so no other request changes. `userdata` stands in for the session because the PDP only indexes it with `AUTH_SESSION_OBJECT`.

### `tests/test_guardian_filter_resources.py` (MODIFY)
```python
# APPEND at the end of the file
@pytest.mark.asyncio
async def test_guardian_uses_apikey_user():
    """An API-key request yields its own identity; another session-less request yields none."""
    # FILL IN: patch navigator_auth.abac.guardian.get_session with AsyncMock(return_value=None); use
    # make_mocked_request, set the mechanism, userdata and user; repeat with mechanism "token" and expect
    # user None — bounded by AC 16
```
**Why**: `_make_request` in this file returns a MagicMock whose `get` ignores its key; use a real mocked request.

### FILL IN checklist
- [ ] `test_guardian_filter_resources.py` — patch navigator_auth.abac.guardian.get_session with AsyncMock(return_value=None); use

---

## Acceptance Criteria

- [ ] With ABAC, an API-key request is evaluated with the owner's groups (AC 16).
- [ ] Session-less requests with another mechanism still yield no user.
- [ ] The Validation Commands pass; `ruff check` reports nothing new on the changed Python files.
- [ ] No public symbol, file or dependency beyond the spec's Interface Skeletons and Edit Sites.

---

## Validation Commands

- `pytest tests/test_guardian_filter_resources.py -q`

---

## Test Specification

The scaffolds for `tests/test_guardian_filter_resources.py` are in the blueprint above; test names come from spec §4.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug disallow-auth-using-apikeys --feature-id FEAT-138`).
2. Read the spec; check that every `Depends-on` task is `"done"` in `sdd/tasks/index/disallow-auth-using-apikeys.json`.
3. Verify the Codebase Contract before writing code; correct it first if an anchor moved.
4. Set the task `"in-progress"` in the index and commit only that file.
5. Implement from the blueprint, run the Validation Commands, commit only the files listed above.
6. Close with `parrot sdd task close TASK-349 disallow-auth-using-apikeys verified`, fill in the Completion Note, commit the SDD state.

---

## Completion Note


- Task: TASK-349
- Feature: disallow-auth-using-apikeys
- Implementation SHA: c58d33bffdcd571f9c9c9f1b587fc06664dbddb4
- Closed at (UTC): 2026-12-26T18:10:48+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: n/a · Tokens: n/a |
