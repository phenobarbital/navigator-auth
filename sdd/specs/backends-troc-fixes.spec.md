---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [troctoken, sessions, session-invalidation, security]
docs:
  policy: none
---

# Feature Specification: TrocToken backend fixes

**Feature ID**: FEAT-141
**Date**: 2026-12-27
**Author**: Jesus Lara
**Status**: approved
**Target version**: unreleased

---

## 1. Motivation & Business Requirements

### Problem Statement

Ledger group `fixgroup:25f1a49f012a` holds two issues on `navigator_auth/backends/troc.py`.
Checked against `dev` at `2d4b06d`:

| Issue | State in the code | Work here |
|---|---|---|
| `issue:c3fec96f4e21` — TROC cookie session can survive session invalidation (vulnerability, major) | `TrocToken.authenticate` sets `uid = user[self.username_attribute]` (the email) and writes it as `"user_id"` in the JWT payload and as `usr.id`. `SessionRevoker._row_owner` accepts only integers and decimal strings, so a session row whose `user_id` came from that claim is never matched by `purge_user_sessions`. `BasicAuth` writes the local user id in the same places. | M1 |
| `issue:5d1eb4232a2a` — `_merge_claims` can merge protocol fields (bug, minor) | `_merge_claims` keeps every claim named in `TROCTOKEN_ALLOWED_CLAIMS`. The codec always returns `iss, aud, purpose, sub, iat, exp, jti`, so a configuration that names one of them puts it in the session data. | M2 |

### Goals
- G1. A TrocToken login writes the local user id, not the username, as `user_id` in the JWT payload and as the id of the user object, as `BasicAuth` does.
- G2. `SessionRevoker._row_owner` matches a session row built from the claims of a TrocToken login JWT.
- G3. `_merge_claims` never puts a protocol field in the session data, whatever `TROCTOKEN_ALLOWED_CLAIMS` names.

### Non-Goals (explicitly out of scope)
- No change to the TrocToken v2 wire format, the codec or the key ring.
- No change to `SessionRevoker`.
- Deferred: matching the username in `SessionRevoker._row_owner` for JWTs issued before this fix — they expire with the JWT lifetime and their `jti` is already indexed under the local user id (`index_token(token, user[self.userid_attribute])`), so invalidation revokes the bearer. Build it only if such rows are found in production after the fix.

---

## Governing Decisions

---

## 2. Architectural Design

### Overview

Two single-site changes in `navigator_auth/backends/troc.py`, with tests in `tests/test_troctoken_claims.py`.

**M1.** In `authenticate`, read the user id with `self.userid_attribute` and the username with `self.username_attribute`, as `BasicAuth` does (`navigator_auth/backends/basic.py:347-374`):

- `uid = user[self.userid_attribute]`
- `userdata[self.session_key_property] = username` (same value as today)
- `usr.id = uid`
- `self.remember(request, username, userdata, usr)` — the session identity stays the username
- payload `"user_id": uid`; `self.session_key_property: username` stays

In `auth_middleware`, `usr.id = user[self.userid_attribute]`.

Consumers of the `user_id` claim already expect the local id: `navigator_auth/auth.py` compares it with the refresh binding owner as a string, and its device and generation checks require a decimal value (`str(user_id).isdecimal()`, `int(payload["user_id"])`).

**M2.** In `_merge_claims`, a claim in `_EXPECTED_CLAIMS` is never merged: `allowed` keeps a claim only when it is in `TROCTOKEN_ALLOWED_CLAIMS` **and not** in `_EXPECTED_CLAIMS`. The `ignored` log line keeps its meaning (protocol fields are still not reported). The user record still wins over an allowed claim.

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `TrocToken.authenticate` | modifies | user id source for `usr.id` and the JWT `user_id` claim |
| `TrocToken.auth_middleware` | modifies | user id source for `usr.id` |
| `TrocToken._merge_claims` | modifies | excludes `_EXPECTED_CLAIMS` |
| `SessionRevoker._row_owner` | used by a test | not changed |

### Data Models
None.

### New Public Interfaces
None.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: Local user id in the TrocToken login | R6 | `self.userid_attribute` — verified: `navigator_auth/backends/troc.py:231`; pattern `BasicAuth` — verified: `navigator_auth/backends/basic.py:348` | G1, G2, AC1, AC2 | changed lines in `authenticate` and `auth_middleware` | ~6 |
| M2: Protocol fields never merged | R6 | `_EXPECTED_CLAIMS` — verified: `navigator_auth/backends/troc.py:37` | G3, AC3 | one condition in `_merge_claims` | ~3 |

Totals: 2 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 2 · new 0 · deferred 1 · est. new LOC 9

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1: Local user id in the TrocToken login | yes | exact lines and values in §2 M1 | — |
| M2: Protocol fields never merged | yes | exact condition in §2 M2 | — |

### Module 1: Local user id in the TrocToken login
- **Path**: `navigator_auth/backends/troc.py`
- **Responsibility**: `authenticate` and `auth_middleware` identify the user by the local user id; the username stays the session identity.
- **Depends on**: nothing
- **Interface Skeleton**: no signature changes.
  ```python
  # navigator_auth/backends/troc.py  (modifies :203 and :277)
  async def authenticate(self, request):
      """... The JWT user_id claim and the user object id are the local user id."""
  ```

### Module 2: Protocol fields never merged
- **Path**: `navigator_auth/backends/troc.py`
- **Responsibility**: `_merge_claims` drops every claim in `_EXPECTED_CLAIMS` even when `TROCTOKEN_ALLOWED_CLAIMS` names it.
- **Depends on**: Module 1 (same file: run after it)
- **Interface Skeleton**: no signature changes.
  ```python
  # navigator_auth/backends/troc.py  (modifies :171)
  def _merge_claims(self, userinfo: dict, claims: dict) -> dict:
      """... A protocol field (_EXPECTED_CLAIMS) is never merged, whatever the allow-list names."""
  ```

---

## 4. Test Specification

### Unit Tests
| Test | Module | Description |
|---|---|---|
| `test_login_jwt_carries_local_user_id` | Module 1 | After a login, the data given to `_idp.create_token` has `user_id == 42` (the record id, an int) and `id == EMAIL`; the user object passed to `remember` has `id == 42`; `remember` receives the email as identity. |
| `test_revoker_matches_login_claims` | Module 1 | `SessionRevoker._row_owner({"user_id": claim}, {42})` returns `42`, where `claim` is the `user_id` of the login. |
| `test_middleware_user_id_is_local_id` | Module 1 | The user object set by `auth_middleware` has `id == 42`. |
| `test_protocol_fields_never_merged` | Module 2 | With `TROCTOKEN_ALLOWED_CLAIMS` naming the seven protocol fields plus `firstName` (set on both `conf` and `troc`), the session has `firstName` and none of the seven; runs for login and middleware (`enter` parameter). |

All four go in `tests/test_troctoken_claims.py`, using its `backend` fixture. `test_login_jwt_carries_local_user_id` replaces the fixture's `create_token` lambda with one that records its `data`.
Each new test must fail on `dev` at `2d4b06d` and pass after the change.

### Integration Tests
None.

### Validation Contract

tests:
- tests/test_troctoken_claims.py
- tests/test_troctoken_iat.py
- tests/test_troctoken_jti.py
markers: none

### Test Data / Fixtures

Existing fixtures only: `backend` (`tests/test_troctoken_claims.py`).

---

## 5. Acceptance Criteria

- [ ] AC1. A TrocToken login puts the local user id in the JWT `user_id` claim and in the user object id; the session identity is still the username.
- [ ] AC2. `SessionRevoker._row_owner` returns the user for a row whose `user_id` is that claim.
- [ ] AC3. No claim in `_EXPECTED_CLAIMS` reaches the session data through `_merge_claims`, for login and for the middleware, when `TROCTOKEN_ALLOWED_CLAIMS` names it.
- [ ] AC4. The four tests of §4 pass and the Validation Contract files pass.
- [ ] AC5. No public symbol, file or dependency beyond §3 and §6.

---

## 6. Codebase Contract

### Verified Imports
```python
from navigator_auth.backends import troc  # verified: tests/test_troctoken_claims.py:15
from navigator_auth.backends.troc import TrocToken  # verified: tests/test_troctoken_claims.py:17
from navigator_auth.handlers.recovery.revoke import SessionRevoker  # verified: navigator_auth/handlers/recovery/revoke.py:68
from navigator_auth import conf  # verified: tests/test_troctoken_claims.py:98
```

### Existing Class Signatures
```python
# navigator_auth/backends/troc.py
_EXPECTED_CLAIMS: frozenset = frozenset({"iss", "aud", "purpose", "sub", "iat", "exp", "jti"})  # line 37
class TrocToken(BaseAuthBackend):  # line 90
    def _merge_claims(self, userinfo: dict, claims: dict) -> dict:  # line 171
    async def authenticate(self, request):  # line 203
    async def auth_middleware(self, request, handler):  # line 277

# navigator_auth/backends/basic.py
        uid = user[self.userid_attribute]  # line 348

# navigator_auth/handlers/recovery/revoke.py
class SessionRevoker:  # line 68
    @staticmethod
    def _row_owner(row: dict, user_ids: Collection[int]) -> Optional[int]:  # line 365

# tests/test_troctoken_claims.py
RECORD = {"user_id": 42, "username": "user", "email": EMAIL, "first_name": "Real"}  # line 25
def backend(monkeypatch):  # fixture, line 96; userid_attribute "user_id", username_attribute "email", session_key_property "id"
async def _login(backend, claims) -> tuple:  # line 135
async def _middleware(backend, claims) -> tuple:  # line 141
```

### Integration Points
| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| `test_revoker_matches_login_claims` | `SessionRevoker._row_owner` | static call | `navigator_auth/handlers/recovery/revoke.py:365` |

### Does NOT Exist (Anti-Hallucination)
- ~~`navigator_auth.backends.troc._DISPLAY_CLAIMS`~~ — it is private to `navigator_auth/libs/troctoken.py:25`; do not import it.
- ~~`TrocToken.userid`~~ — the attribute is `self.userid_attribute`.

### Edit Sites (Blueprint Anchors)

Verified against: 2d4b06d

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/backends/troc.py` | MODIFY | `            uid = user[self.username_attribute]` | `troc.py:223` | 1 |
| `navigator_auth/backends/troc.py` | MODIFY | `            usr.id = user[self.username_attribute]` | `troc.py:295` | 1 |
| `navigator_auth/backends/troc.py` | MODIFY | `        allowed = {key: value for key, value in claims.items() if key in TROCTOKEN_ALLOWED_CLAIMS}` | `troc.py:185` | 1 |
| `tests/test_troctoken_claims.py` | MODIFY | `def test_ignored_claims_logged_by_name_only(backend, caplog):` | `test_troctoken_claims.py:179` | 1 |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- Mirror `BasicAuth` (`navigator_auth/backends/basic.py:347-374`): `uid` is the local id, `username` is the session identity.
- Log with `self.logger`; never log claim values.

### Known Risks / Gotchas
- `usr.id` of a TrocToken user changes from the email to the local id. `BasicAuth` already behaves this way; a consumer that read the email from `user.id` must read `user.email`. Search `navigator_auth/` for such a consumer before finishing M1 and report any hit instead of adapting it.
- In `tests/test_troctoken_claims.py` the codec reads `conf.TROCTOKEN_ALLOWED_CLAIMS` and the backend reads `troc.TROCTOKEN_ALLOWED_CLAIMS`: the M2 test sets both.
- Both modules edit the same file: run them one after the other.

### External Dependencies
None.

---

## 8. Open Questions

None.

---

## 9. Design Research Cross-Check

> Status: skipped (no accepted exploration document; the spec was authored by `/sdd-fix` from a ledger group)

---

## 10. Documentation

- **Policy**: `none`

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-27 | Jesus Lara | Initial draft from `fixgroup:25f1a49f012a` |
