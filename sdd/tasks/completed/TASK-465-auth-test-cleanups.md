# TASK-465: Test cleanups left by the FEAT-126, FEAT-128 and FEAT-131 reviews

**Feature**: FEAT-154 — Auth middleware and logout fixes from the ledger
**Spec**: `sdd/specs/navigator-auth-auth-tech-debt.spec.md`
**Status**: done
**Priority**: low
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-463
**Assigned-to**: unassigned

**Discovered-from**: `issue:27e93d6f8d2b`
**Discovered-from**: `issue:f0a67902c5d4`
**Discovered-from**: `issue:235edcc9b742`

---

## Context

Spec §3 Module 4, Goal 5. Tests only.

- `issue:27e93d6f8d2b`: no HTTP test waits past the original session deadline on the refresh path, nor
  keeps an unrenewed control session; the refresh test's docstring names the vault but does not check it.
- `issue:f0a67902c5d4`: `test_renewal_claims_same_for_refresh_and_create` calls `_basic_session_claims` once
  and checks the key set, so it would not catch the two call sites passing different arguments.
- `issue:235edcc9b742` (test part): `test_cookie_logout_with_valid_stored_owner_deletes_matching_binding`
  repeats `test_cookie_logout_drops_body_refresh_binding`; the foreign-binding test would pass if owner
  recovery never ran; `forges_session` should read `forgets_session`; the `is` assertion on the prefix in
  `tests/test_refresh_epoch.py` proves little.

---

## Scope

**Ladder**: R6 · reuses `_shorten_session`, `_refresh`, `_cookie_login`, `_corrupt_session_user` (`tests/test_basic_auth.py`) · est. 0 LOC of production code

- Add, fix, rename and remove the tests listed in the blueprint.

**NOT in scope**: any production code. If a new test exposes a production defect, do not fix it here: open
a ledger issue (`wikitoolkit ledger open`) and mark the test `xfail(strict=True)` with the issue id.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_basic_auth.py` | MODIFY | deadline test, renewal-claims test, cookie-logout cleanups |
| `tests/test_refresh_epoch.py` | MODIFY | replace the `is` assertion |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
# already in tests/test_basic_auth.py — add nothing new beyond what the file imports
```

### Existing Signatures to Use
```python
# tests/test_basic_auth.py
REFRESH_URL = "/api/v1/auth/token"; SESSION_INFO_URL = "/api/v1/user/session"            # L500-501
async def _login(live_app) -> dict: ...                                                    # L342
async def _session_redis(live_app): ...                                                    # L353
async def _refresh(live_app, refresh_token, **kwargs): ...                                 # L504
async def _shorten_session(live_app, sid: str, ttl: int = 2): ...                          # L509
async def test_successful_headless_rotation_after_access_expiry(live_app): ...             # L548 (docstring names the vault)
async def _cookie_login(live_app, monkeypatch) -> tuple[dict, dict]: ...                   # L628
async def test_cookie_logout_drops_body_refresh_binding(live_app, monkeypatch): ...        # L641
async def test_renewal_claims_same_for_refresh_and_create(): ...                           # L1322
async def _corrupt_session_user(live_app, sid: str) -> None: ...                           # L1367
async def test_cookie_logout_ignores_foreign_binding_when_user_decoding_fails(...): ...    # L1400
async def test_cookie_logout_with_valid_stored_owner_deletes_matching_binding(...): ...    # L1430
async def test_cookie_logout_with_malformed_user_still_forges_session(...): ...            # L1448

# navigator_auth/auth.py — the two renewal call sites of _basic_session_claims
#   L867  (api_refresh_token): self._basic_session_claims(user, identity, username_attribute, sid, generation, snapshot)
#   L1228 (session renew):     self._basic_session_claims(account, identity, username_attribute, sid, generation, snapshot)

# tests/test_refresh_epoch.py:122
#   assert auth_module.REFRESH_EPOCH_PREFIX is REFRESH_EPOCH_PREFIX
```
Line numbers are from `origin/dev` at `d44b379a`; TASK-463 appends tests to the same file, so re-locate by name.

### Does NOT Exist
- ~~a test that reads a protected resource after the original deadline~~ — you add it
- ~~`pytest --timeout`~~ — not installed
- ~~`freezegun` in the test dependencies~~ — verify before using; otherwise wait with short TTLs

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "tests/test_basic_auth.py", "action": "MODIFY"},
    {"path": "tests/test_refresh_epoch.py", "action": "MODIFY"}
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Keep waits short: shorten the session to a few seconds with `_shorten_session` and wait just past it.
- The renewal tests need the live Redis/Postgres the file already uses.

---

## Implementation Blueprint

### Steps (in order)
1. Deadline test and vault check — `issue:27e93d6f8d2b`.
2. Renewal-claims comparison — `issue:f0a67902c5d4`.
3. Cookie-logout cleanups and the epoch assertion — `issue:235edcc9b742`.

### `tests/test_basic_auth.py` (MODIFY)
```python
# Append near the refresh tests (after test_successful_headless_rotation_after_access_expiry).
async def test_refreshed_session_is_readable_after_the_original_deadline(live_app: TestClient):
    """A refreshed session still serves a protected read after the deadline it had before the refresh;
    a control session that was not refreshed is refused by then."""
    # FILL IN: two logins (two sessions). _shorten_session both to ttl=3. Refresh only the first.
    # Wait past the original deadline. GET SESSION_INFO_URL with the refreshed bearer -> 200.
    # The control: its session row is gone (conn.get(f"session:{sid}") is None) and its refresh token
    # answers 401. — AC9
    # If one test user cannot hold two sessions at once, say so in the Completion Note and keep the
    # control as a second phase of the same test (login, shorten, wait, assert refused).

# In test_successful_headless_rotation_after_access_expiry:
# FILL IN: either assert the vault the docstring names (read what the fresh request returns for it), or
# correct the docstring so that it only claims what the test checks — bounded by issue:27e93d6f8d2b.

# REPLACE the body of test_renewal_claims_same_for_refresh_and_create so that it compares the two call sites:
# FILL IN: drive both renewals from ONE session over HTTP (the refresh exchange, then the session renew
# route used by test_bearer_renew_slides_session_and_keeps_refresh), with AuthHandler._basic_session_claims
# wrapped by a spy (monkeypatch) that records its arguments and result; assert the two recorded calls
# carry equal arguments apart from the account object's identity, and equal claims apart from
# time/id claims (exp, iat, jti). It needs the live_app fixture now. — AC9

# test_cookie_logout_with_valid_stored_owner_deletes_matching_binding:
# FILL IN: remove it (it repeats test_cookie_logout_drops_body_refresh_binding, nothing is corrupted), or
# make it differ by exercising a case that test does not — bounded by issue:235edcc9b742.

# test_cookie_logout_ignores_foreign_binding_when_user_decoding_fails:
# FILL IN: make it fail when owner recovery does not run — e.g. also send the owner's own token in a
# second logout-free assertion is not possible after logout, so add to the same scenario a positive
# control: a sibling test (or a first phase) where the body holds the OWNER's token and the binding is
# deleted with the user corrupted. If test_cookie_logout_recovers_owner_from_session_when_user_decoding_fails
# (L1379) is already that control, state the pairing in both docstrings. — bounded by issue:235edcc9b742.

# Rename: test_cookie_logout_with_malformed_user_still_forges_session
#      -> test_cookie_logout_with_malformed_user_still_forgets_session
```

### `tests/test_refresh_epoch.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'assert auth_module.REFRESH_EPOCH_PREFIX is REFRESH_EPOCH_PREFIX' tests/test_refresh_epoch.py)
# REPLACE that assertion.
# FILL IN: assert what matters — that the key the test then reads and deletes is built from the prefix
# the handler uses (compare the value, and check the epoch key written by the revocation starts with it) —
# or drop the line if the rest of the test already proves it. Bounded by issue:235edcc9b742.
```

### FILL IN checklist
- [ ] deadline test with control; AC9
- [ ] vault check or docstring; AC9
- [ ] renewal claims compared across both call sites; AC9
- [ ] duplicate test removed or differentiated; foreign-binding test paired with a positive control
- [ ] rename; epoch assertion

---

## Acceptance Criteria

- [ ] The tests of Goal 5 exist and pass (AC9)
- [ ] `grep -n "forges_session" tests/test_basic_auth.py` prints nothing (AC9)
- [ ] No production file is changed by this task

---

## Validation Commands

- `pytest tests/test_basic_auth.py -q`
- `pytest tests/test_refresh_epoch.py -q`

---

## Test Specification

See the blueprint.

---

## Agent Instructions

1. Work in the feature worktree; TASK-463 must be `done`.
2. Verify the Codebase Contract before writing code.
3. Set the task `in-progress` in `sdd/tasks/index/navigator-auth-auth-tech-debt.json`.
4. Implement from the blueprint, run the Validation Commands, commit only the listed files.
5. Close with `parrot sdd task close TASK-465 navigator-auth-auth-tech-debt verified` and fill in the
   Completion Note.

---

## Completion Note


- Task: TASK-465
- Feature: navigator-auth-auth-tech-debt
- Implementation SHA: 2f28d7d6056b51f1a82c2eac034074b16bf41658
- Closed at (UTC): 2027-01-01T22:56:45+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| notes | tests only, as blueprinted |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 118s · Tokens: n/a |
| validation | merge tier: 535 passed, 2 skipped, exit 0 |
