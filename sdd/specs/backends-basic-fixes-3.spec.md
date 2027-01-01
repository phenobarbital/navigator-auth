---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [basic-auth, sessions, passkey, token-exchange, ledger-fix]
discovered_from: [issue:64c8607e7aa2]
docs:
  policy: none
---

# Feature Specification: Basic credential checks after mixed logins

**Feature ID**: FEAT-156
**Date**: 2027-01-02
**Author**: Codex
**Status**: approved
**Target version**: next patch

## 1. Motivation & Business Requirements

### Problem Statement

`issue:9ee62bdec35b` in `fixgroup:cf0f6df1403e` came from the review of TASK-468.
A user can log in by password on one device and by passkey or token exchange on another.
RedisStorage.new_session follows the identity index and replaces the row at the shared
SID. Only password logins receive a generation. At dev commit `6b547788`, the identity
and SID check accepts the earlier bearer. FEAT-155 at `04997368` adds a generation
presence check that would reject it along with synthesized rows. This is a prospective
regression on that branch. Verify the behavior with a real stored row.

### Goals

Preserve the 200 response for a valid password bearer naming the same live login
across either transition. Reject fallback rows even if they contain method claims.
Keep renewal limited to the matching password generation.

### Non-Goals

No changes to middleware, logout, token issuance, TTLs, refresh eligibility, storage
dependencies or the FEAT-155 worktree. No closure of other ledger issues.

## 2. Architectural Design

Use a private boolean on the stored row to distinguish a completed passkey or
token-exchange login from a fallback. Derive it only in `BasicAuth.open_session`
from the trusted method or external origin supplied by the backend. Logins of the
other backends that replace the same row are marked by `mark_verified_login`
(amendment below). Exclude all other methods. Keep it out of JWTs and returned login data. Never take its value
from a request, a JWT, arbitrary user data or an extra field of the same name.

In `_live_session`, keep the identity and SID check mandatory. For a bearer with
a generation, require a truthy stored password generation or the explicit marker
set to boolean true. Preserve generation-less bearer behavior. Never compare two
password generations here. Never copy or issue a password generation to a
non-password login. Cookie renewal reads the stored generation directly in
`navigator_auth/auth.py:1177`, and refresh checks it at line 859.

### Amendment: other login backends (`issue:64c8607e7aa2`)

OAuth2 indexes its session by username, and ADFS, TROC and other external backends
index theirs by a value that can equal it. Their login replaces the row at the shared
SID, so the earlier password bearer answered 401 where dev answers 200. Reproduced
with real stored rows for OAuth2, ADFS and TROC.

`mark_verified_login(userdata, identity, user)` in `navigator_auth/backends/abstract.py`
sets the marker in `ExternalAuth.validate_user_info`, `TrocToken.authenticate` and
`Oauth2Provider._create_user_session`. It requires the session identity to equal the
username of the local user that the backend resolved, and discards a supplied marker.
Not marked: partner tokens (the name is not a local user), Django sessions and
impersonations (own identity), and provider account ids.

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1 Mixed logins | R6 | BasicAuth.open_session and BasicAuth._live_session in navigator_auth/backends/basic.py:463,757 | AC1–AC4 | Private stored flag and predicate | 18 |

### Module 1 — Mixed logins

Modify the existing writer and reader together with integration coverage in
`tests/test_basic_auth.py`. No new public interfaces.

#### Interface Skeletons

- `async def open_session(self, request: web.Request, user: dict, extra: Optional[dict] = None, expiration: Optional[int] = None) -> dict`
- `async def _live_session(self, request: web.Request, claims: dict) -> Optional[SessionData]`
- Add parameterized async coverage using `live_app`, `monkeypatch` and the existing helpers.

## 4. Test Specification

### Integration Tests

Use the real password login followed by the real open_session with passkey or
external exchange extras, following the wrapper in `tests/test_basic_auth.py:1213`.
Assert SID reuse before checking the first bearer without cookies. Verify the
second JWT, login result and stored row lack a password generation. Remove only
the marker in a copy of the stored row, retain method metadata and expect 401.
Check existing password multi-device, logout, disabled user, outages and
refresh coverage. A test of 200 alone already passes on the original dev baseline.

### Validation Contract

tests:
- tests/test_basic_auth.py
- tests/test_basic_open_session.py
markers: none

## 5. Acceptance Criteria

- AC1. Both mixed sequences preserve a 200 response with the matching SID for the first bearer.
- AC2. Missing, mismatched and unmarked generation-free rows refuse that bearer, including rows with method claims alone.
- AC3. Neither later login acquires Basic renewal rights. The old password refresh cannot renew the replaced row. No private marker leaks into login results or tokens.
- AC4. Password-to-password checks still support both devices. Existing refusal and outage behavior is unchanged.
- AC5. A login through OAuth2, or through ADFS or TROC with the username as identity, preserves the 200 response of the earlier password bearer. A row whose identity equals the username of a different local user does not.

## 6. Codebase Contract

### Verified Imports

`navigator_auth/backends/basic.py:10-13` already imports Optional, web, SessionData,
SESSION_ID, SESSION_KEY and get_session. The integration module imports pytest,
TestClient, SESSION_ID and SESSION_KEY. No additional libraries.

### Integration Points

`BaseAuthBackend.remember` in `navigator_auth/backends/abstract.py:338` passes
userdata to new_session. See `navigator_auth/backends/passkey.py:499-507` and
`navigator_auth/backends/exchange.py:205-216` for the two trusted call shapes.
The latter uses method basic with an external origin. Use the existing
`_is_password_login` classification and keep its generation assignment intact.

### Does NOT Exist

There is no stored `_verified_non_password_login` field in this baseline.
Method claims alone cannot prove that open_session wrote a row.

### Edit Sites (Blueprint Anchors)

| Path and line | Anchor | Occurrences |
|---|---|---|
| navigator_auth/backends/basic.py:520 | `session = await self.remember(request, username, userdata, usr, record=user)` | 1 |
| navigator_auth/backends/basic.py:780 | `return session if same else None` | 1 |
| tests/test_basic_auth.py:2242 | `return await live_app.get("/auth/basic/check_credentials", headers=_bearer(token))` | 1 |

## 7. Implementation Notes & Constraints

### Worktree Strategy

Use `feat-FEAT-156-backends-basic-fixes-3` from origin/dev. If FEAT-155 lands
during development, reconcile the shared predicate and run both sets of
regression tests before merging. Leave its branch and task state untouched.

### External Dependencies

Existing PostgreSQL and Redis integration fixtures only. No package changes.

### Known Risks

Rows from before deployment without either proof fail closed for generated
password tokens until a fresh login. Keep session metadata in storage when
filtering the response. The Redis writer populates the SID on the input mapping.

## 8. Open Questions

None. The compatibility target is the existing dev response for an active session.

## 10. Documentation

Internal compatibility correction with no public API changes. Explain both
proofs and the distinction from renewal in the reader docstring.
