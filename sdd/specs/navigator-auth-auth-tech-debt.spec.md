---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [auth-middleware, logout, refresh-token, security, tech-debt, ledger-fix]
docs:
  policy: required
  pages: [wiki/users/session-invalidation.md]
---

# Feature Specification: Auth middleware and logout fixes from the ledger

**Feature ID**: FEAT-154
**Date**: 2027-01-01
**Author**: Jesus Lara
**Status**: approved
**Target version**: next release (the number is set by the maintainer at release time)

---

## 1. Motivation & Business Requirements

### Problem Statement

Seven open ledger issues of group `fixgroup:4790b4e44cfc` concern `navigator_auth/auth.py` and its tests.
Two are security defects that were parked twice for lack of an owner decision; the owner decided both on
2027-01-01 (see §8):

- `issue:8c37f103abc5` (vulnerability, major) — `AuthHandler._auth_middleware` calls the handler of a
  protected route without any identity when the request carries no bearer token and the handler was built
  with `secure_cookies=False`. Only the `secure_cookies is True` branch answers 401.
- `issue:02a14cd6583f` (bug, major) — `POST /api/v1/logout` with an expired or invalid bearer, no session
  cookie and a `refresh_token` in the body answers 202 and leaves that refresh token exchangeable, because
  the body token is deleted only when a session names its owner.

The other five are review remarks left by FEAT-126, FEAT-128, FEAT-131 and FEAT-144:
`issue:c0cf503f1f51`, `issue:0c793c870a59`, `issue:235edcc9b742`, `issue:27e93d6f8d2b`,
`issue:f0a67902c5d4`.

### Goals

1. A request that reaches the protected part of `_auth_middleware` with no bearer payload and no identity
   set by an earlier backend middleware (`request["authenticated"] is not True`) answers 401, whatever
   `secure_cookies` is. (`issue:8c37f103abc5`)
2. On logout, when no owner can be established (no usable bearer, no session), a `refresh_token` sent in a
   POST body is deleted: possession of the token is proof of the right to revoke it. When an owner is
   known, the existing owner-match check is unchanged. (`issue:02a14cd6583f`)
3. Cookie logout and `SessionRevoker` extract a row's owner with one shared helper that reads both the
   top-level `user_id` and the one inside `row[AUTH_SESSION_OBJECT]`, accepts integers and decimal strings
   and refuses booleans. The silent `except Exception: pass` and the redundant `isinstance` guard in
   `api_logout` are removed or logged. (`issue:c0cf503f1f51`)
4. FEAT-144 review remarks (`issue:0c793c870a59`):
   1. "resource identity, else session" is one helper, used by `abac/guardian.py`, `abac/decorators.py`
      and `decorators.py`.
   2. `AuthHandler._bearer_user` resolves a token that carries only a `user` claim.
   3. `get_jwk` does not return an encryption key (`"use": "enc"`) when a signing key with the same `kid`
      follows it.
   4. A duplicate `Authorization` header on an Entra-only route is not audited under the `apikey_usage`
      rule.
5. Test and docstring cleanups (`issue:235edcc9b742`, `issue:27e93d6f8d2b`, `issue:f0a67902c5d4`):
   - an HTTP test reads a protected resource after the original session deadline on the refresh path, with
     an unrenewed control session that is refused; the refresh test checks the vault its docstring names;
   - the renewal-claims test compares the claims of the two renewal call sites;
   - the duplicate cookie-logout test is removed or made to differ, the foreign-binding test fails when
     owner recovery does not run, `forges_session` is renamed `forgets_session`, the `is` assertion in
     `tests/test_refresh_epoch.py` is replaced, and the `_session_redis_client` docstring states the real
     reason for its local import.

### Non-Goals (explicitly out of scope)

- `issue:1beea80eb42d` (API-key JWT transports): its code is on the FEAT-153 branch, not on `dev`. It was
  released from this group on 2027-01-01.
- `issue:c66e5ddfe5e9` (TrocToken refresh binding with `user_id` `"None"`): another group.
- Honouring the session cookie when `secure_cookies` is False. The owner chose the plain 401.
- Decoding an expired bearer to name the logout owner. The owner chose possession of the refresh token.
- Any change to the refresh exchange, to the token format or to a migration.

---

## Governing Decisions

Omitted when the decision audit is not configured in this repository.

---

## 2. Architectural Design

### Overview

All changes are local edits to existing functions; no module, setting or route is added.

**Goal 1.** In `AuthHandler._auth_middleware` the chain `if payload: … elif self.secure_cookies is True: …`
gains a final branch: when there is no payload, `secure_cookies` is not True and
`request.get("authenticated") is not True`, raise `self.Unauthorized(reason="There is no Session or
Authentication is missing")`. Backend middlewares are appended before `auth_middleware`
(`navigator_auth/auth.py:1834-1841`), so an identity they set is already on the request and is kept.
Nothing changes before the `verify_exceptions` early return: excluded and public routes stay open.

**Goal 2.** `AuthHandler._drop_refresh_bindings(request, claims)` deletes the body binding only when
`claims["user_id"]` matches the binding. `api_logout` calls it only when `owner is not None`. The change:
in the no-`jti` branch of `api_logout`, when `owner is None`, call the drop with a flag that allows the
body binding to be deleted without an owner match. The bearer branch (valid `jti`) and the owner-known
cookie branch keep the owner match: a logged-in caller still cannot delete another user's token by
guessing — and a caller that holds the token could exchange it anyway. A delete failure answers 503, as
in the owner-known path.

**Goal 3.** `SessionRevoker._row_owner(row, user_ids)` already has the wanted rule. Extract the candidate
walk into a module-level function in `navigator_auth/handlers/recovery/revoke.py` that returns the first
valid owner id of a row; `_row_owner` filters it by `user_ids`, and `api_logout` calls it on
`session.session_data()`.

**Goal 4.** A helper beside `resource_identity` in `navigator_auth/backends/api.py` returns the resource
identity or awaits the caller's `get_session` with the caller's keyword arguments; the seven call sites use it.
`_bearer_user` gains the `user` claim as a user-id source. `get_jwk` skips a key whose `use` is `"enc"`.
The audit label is fixed where the duplicate header is rejected (to be located by the task: see §8).

### Component Diagram

```
request ─▶ backend middlewares ─▶ AuthHandler.auth_middleware ─▶ handler
                                   └─ no payload, no identity ─▶ 401 (Goal 1)

POST /api/v1/logout ─▶ api_logout ─┬─ jti            ─▶ revoke + drop (owner match)
                                   ├─ session owner  ─▶ drop (owner match) + forget
                                   └─ no owner       ─▶ drop body token by possession (Goal 2)
```

### Integration Points

| Point | File | Change |
|---|---|---|
| Middleware fall-through | `navigator_auth/auth.py` `_auth_middleware` | 401 branch |
| Logout | `navigator_auth/auth.py` `api_logout`, `_drop_refresh_bindings` | possession path, shared owner helper |
| Revoker | `navigator_auth/handlers/recovery/revoke.py` | owner helper extracted |
| Identity helper | `navigator_auth/backends/api.py`, `abac/guardian.py`, `abac/decorators.py`, `decorators.py` | one helper |
| JWKS | `navigator_auth/backends/jwksutils.py` `get_jwk` | skip `enc` keys |

### Data Models

None.

### New Public Interfaces

None. The two new helpers are internal.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: middleware fails closed | R6 | `self.Unauthorized` — `navigator_auth/auth.py` `_auth_middleware`; fixture pattern of `tests/test_auth_middleware_mechanism.py:63` | Goal 1 | 1 branch, tests, changelog entry | ~10 |
| M2: logout | R6 | `SessionRevoker._row_owner` — `navigator_auth/handlers/recovery/revoke.py:399`; `_drop_refresh_bindings` — `navigator_auth/auth.py:639` | Goals 2, 3, part of 5 | 1 helper, 1 parameter, 1 branch | ~30 |
| M3: FEAT-144 remarks | R6 | `resource_identity` — `navigator_auth/backends/api.py:66`; `get_jwk` — `navigator_auth/backends/jwksutils.py:223` | Goal 4 | 1 helper, 3 small edits | ~30 |
| M4: test cleanups | R6 | `_shorten_session`, `_refresh`, `_cookie_login`, `_corrupt_session_user` — `tests/test_basic_auth.py` | Goal 5 | tests only | ~0 |

Totals: 4 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 4 · new 0 · deferred 2 · est. new LOC 70

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1: middleware fails closed | no | — | security path; tests built with `secure_cookies=False` must be checked for reliance on the old pass-through |
| M2: logout | no | — | security path: who may delete which binding |
| M3: FEAT-144 remarks | yes | helper name and call sites fixed below | — |
| M4: test cleanups | yes | tests listed below | — |

### Module 1: Middleware fails closed

- **Issue**: `issue:8c37f103abc5`
- **Files**: `navigator_auth/auth.py`, `navigator_auth/handlers/__init__.py`,
  `tests/test_auth_middleware_mechanism.py`, `tests/test_basic_open_session.py`,
  `tests/test_apikey_authorization.py`, `tests/test_password_recovery.py` (fixture), `CHANGELOG.md`
- **Change**: the 401 branch of §2 Goal 1. `/api/v1/password-recovery` and its sub-routes join the exclude
  list: they are anonymous by design and worked only through the pass-through. Two test apps that relied on
  the pass-through are corrected.
- **Tests**: with `AuthHandler(secure_cookies=False, …)`, a protected route without credentials answers
  401; the same route with a valid bearer answers 200; an excluded route still answers 200; a request an
  earlier backend middleware authenticated is still served.
- **Changelog**: one entry under the top "Fixes" heading of `CHANGELOG.md`, naming the behaviour change
  for deployments that run with `secure_cookies=False`.
- **Depends on**: nothing.

### Module 2: Logout — possession and shared owner rule

- **Issues**: `issue:02a14cd6583f`, `issue:c0cf503f1f51`, and the `auth.py` part of `issue:235edcc9b742`
- **Files**: `navigator_auth/auth.py`, `navigator_auth/handlers/recovery/revoke.py`,
  `tests/test_basic_auth.py`, `CHANGELOG.md`
- **Change**:
  - `revoke.py`: module-level `row_owner_id(row: dict) -> Optional[int]` holding the candidate walk;
    `SessionRevoker._row_owner` delegates to the same walk and keeps its `user_ids` filter and behaviour.
  - `auth.py` `api_logout`: owner fallback calls `row_owner_id(session.session_data())`; the silent
    `except Exception: pass` logs the exception type like its neighbours; the redundant guard goes.
  - `auth.py` `_drop_refresh_bindings`: keyword-only `by_possession: bool = False`; when True the body
    binding is deleted without an owner match. `api_logout` passes it only when `owner is None` in the
    no-`jti` branch. A failure answers 503.
  - `auth.py` `_session_redis_client` docstring: state the real reason for the local import, or move the
    import to module level if nothing forbids it.
  - `api_logout` docstring: describe the possession rule.
- **Tests** (`tests/test_basic_auth.py`): headless logout with an expired bearer and the body token → 202,
  binding gone, refresh answers 401; same with a garbage bearer and with no `Authorization` at all; a
  logged-in cookie caller sending another user's token still deletes nothing; a session row that holds the
  owner only in the nested auth object has its binding deleted; unit test of `row_owner_id` (int, decimal
  string, bool refused, nested).
- **Depends on**: M1 (same file, serialized).

### Module 3: FEAT-144 review remarks

- **Issue**: `issue:0c793c870a59`
- **Files**: `navigator_auth/backends/api.py`, `navigator_auth/abac/guardian.py`,
  `navigator_auth/abac/decorators.py`, `navigator_auth/decorators.py`, `navigator_auth/auth.py`,
  `navigator_auth/backends/jwksutils.py`, tests beside the existing ones of each
- **Change**:
  - `backends/api.py`: `async def identity_or_session(request, *, reader=None, **session_kwargs)` returning
    `resource_identity(request)` when not None, else `await (reader or get_session)(request, **session_kwargs)`.
    Every call site passes `reader=get_session` from its own module, so that module stays the one place that
    reads (and that tests replace) the session.
    Each of the seven call sites keeps the keyword arguments and the error handling it has today.
    `decorators.py` keeps its late import.
  - `auth.py` `_bearer_user`: after the `userid_attribute` lookup, a decimal `user` claim is resolved with
    `user_from_id`. A non-decimal `user` claim is ignored.
  - `jwksutils.py` `get_jwk`: both loops skip a key whose `use` is `"enc"`; a key without `use` still
    matches. No matching signing key still raises `InvalidToken("Unknown kid")`.
  - Audit label: the record written for a duplicate `Authorization` header on a route that accepts only
    Entra carries the Entra rule, not `apikey_usage`.
- **Depends on**: M2 (same file, serialized).

### Module 4: Test cleanups

- **Issues**: `issue:27e93d6f8d2b`, `issue:f0a67902c5d4`, and the test part of `issue:235edcc9b742`
- **Files**: `tests/test_basic_auth.py`, `tests/test_refresh_epoch.py`
- **Change**: the tests of Goal 5. No production code.
- **Depends on**: M2 (same test file, serialized).

### Module 5: Documentation

- **Files**: `wiki/users/session-invalidation.md`
- **Change**: the page updates of §10.
- **Depends on**: M1, M2.

---

## 4. Test Specification

### Unit Tests

| Test | Module | Checks |
|---|---|---|
| `row_owner_id` cases | M2 | int, decimal string, nested object, bool and garbage refused |
| `_bearer_user` with only `user` | M3 | decimal resolves by id; non-decimal returns None |
| `get_jwk` with `enc` key first | M3 | the signing key is returned; only-`enc` raises |
| `identity_or_session` | M3 | identity wins beside a cookie; kwargs reach `get_session` |
| renewal claims of both call sites | M4 | equal claims apart from time and id claims |

### Integration Tests

| Test | Module | Checks |
|---|---|---|
| protected route, `secure_cookies=False`, no credentials | M1 | 401 |
| headless logout by possession (expired, invalid, absent bearer) | M2 | 202, binding deleted, refresh 401 |
| cookie logout with a foreign body token | M2 | binding survives |
| protected read after the original deadline on the refresh path | M4 | renewed 200, control 401 |

### Validation Contract

tests:
- tests/test_auth_middleware_mechanism.py
- tests/test_basic_auth.py
- tests/test_refresh_epoch.py
- tests/test_session_invalidation.py
- tests/test_protected_paths.py
- tests/test_abac_middleware_order.py
- tests/test_disabled_user.py
- tests/test_basic_open_session.py
- tests/test_token_exchange_integration.py
- tests/test_resource_credentials_markers.py
- tests/test_entra_resource_bearer.py
- tests/test_apikey_authorization.py
- tests/test_bearer_session_user.py
- tests/test_jwks_cache.py
- tests/test_password_recovery.py
- tests/test_mfa_e2e.py
markers: none

### Test Data / Fixtures

Existing only: `live_app`, `_login`, `_cookie_login`, `_session_redis`, `_shorten_session`, `_refresh`,
`_binding_key`, `_corrupt_session_user` in `tests/test_basic_auth.py`; the server fixture of
`tests/test_auth_middleware_mechanism.py`.

---

## 5. Acceptance Criteria

- [ ] AC1 — With `secure_cookies=False`, a protected route without credentials answers 401; with a valid
  bearer 200; an excluded route is unchanged. Password recovery is served without credentials in both modes.
- [ ] AC2 — Every test file of the Validation Contract that builds `AuthHandler(secure_cookies=False)`
  passes, or fails only with a failure already present on `origin/dev`.
- [ ] AC3 — `POST /api/v1/logout` with an expired, invalid or absent bearer, no cookie and a body
  `refresh_token` deletes that binding; the refresh exchange then answers 401.
- [ ] AC4 — A caller with a session or a valid bearer cannot delete a binding of another user.
- [ ] AC5 — `api_logout` and `SessionRevoker._row_owner` use one owner walk; no silent `pass` remains in
  the owner fallback.
- [ ] AC6 — `guardian.py`, `abac/decorators.py` and `decorators.py` read the identity through
  `identity_or_session`; `grep -n "resource_identity(request)" navigator_auth/abac navigator_auth/decorators.py`
  shows no "else session" pair left.
- [ ] AC7 — `_bearer_user({"user": 42})` resolves the user; `get_jwk` returns the signing key when an
  `enc` key with the same `kid` comes first.
- [ ] AC8 — The duplicate-`Authorization` rejection on an Entra-only route is not audited as
  `apikey_usage`.
- [ ] AC9 — The tests of Goal 5 exist and pass; no test named `forges_session` remains.
- [ ] AC10 — `CHANGELOG.md` has the entry of M1 and M2; `wiki/users/session-invalidation.md` describes
  logout by possession.

---

## 6. Codebase Contract

Verified on `origin/dev` at `a0d789f7`.

### Verified Imports

- `from navigator_session import get_session, SESSION_ID, SESSION_KEY` — used in `navigator_auth/auth.py`.
- `from ..backends.api import RESOURCE_AUTH_DONE, resource_identity` — `navigator_auth/abac/guardian.py:14`.
- `from navigator_auth.backends.api import resource_identity` — `navigator_auth/abac/decorators.py:21`.

### Existing Class Signatures

```python
# navigator_auth/auth.py
class AuthHandler:
    async def api_logout(self, request: web.Request) -> web.Response: ...            # L433
    def _session_redis_client(self) -> Any: ...                                       # L622
    async def _drop_refresh_bindings(self, request: web.Request, claims: dict) -> None: ...  # L639
    def _basic_session_claims(self, ...) -> dict: ...                                 # L903, called at L867 and L1228
    async def _bearer_user(self, payload: dict) -> Any: ...                           # L2387
    async def _auth_middleware(self, request, handler) -> web.StreamResponse: ...     # L2465

# navigator_auth/handlers/recovery/revoke.py
class SessionRevoker:
    @staticmethod
    def _row_owner(row: dict, user_ids: Collection[int]) -> Optional[int]: ...        # L399

# navigator_auth/backends/api.py
def resource_identity(request: web.Request) -> Optional[dict]: ...                    # L66

# navigator_auth/backends/jwksutils.py
def get_jwk(kid: str, tenant_id=None, discovery_url=None, jwks_url=None) -> dict: ... # L223
```

### Integration Points

- Backend middlewares are appended before `self.auth_middleware`: `navigator_auth/auth.py:1834-1841`.
- "identity, else session" call sites: `navigator_auth/abac/guardian.py:98` and `:382`,
  `navigator_auth/abac/decorators.py:50`, `navigator_auth/decorators.py:45`, `:141`, `:175` and `:1400`.

### Does NOT Exist (Anti-Hallucination)

- `row_owner_id` and `identity_or_session` do not exist yet.
- `_drop_refresh_bindings` has no `by_possession` parameter yet.
- `pytest-timeout` is not installed: no `--timeout` option.
- `navigator_auth/backends/api.py` has no `_decode_key` change in scope (the method exists, from FEAT-153).

### Edit Sites (Blueprint Anchors)

- `navigator_auth/auth.py`: `elif self.secure_cookies is True:` (one occurrence, in `_auth_middleware`).
- `navigator_auth/auth.py`: `# Recover ownership from the stored session row when user decoding fails`.
- `navigator_auth/auth.py`: `# The route is public: only the owner's refresh token may be deleted.`
- `navigator_auth/handlers/recovery/revoke.py`: `def _row_owner(row: dict, user_ids: Collection[int])`.
- `navigator_auth/backends/jwksutils.py`: `if jwk.get("kid") == kid:` (two occurrences, both in `get_jwk`).

---

## 7. Implementation Notes & Constraints

### Patterns to Follow

- Log the exception type only (`type(err).__name__`), never the token or the body.
- Google-style docstrings and type hints on every new function.

### Known Risks / Gotchas

- Many test modules build `AuthHandler(secure_cookies=False)`. A test that relied on the pass-through must
  be corrected to send credentials or to exclude its route; it must not be weakened.
- One-process runs of the whole suite hang; run the Validation Contract files one by one.
  `tests/test_oauth2_passkey_session.py` hangs at baseline and is not in the contract.
- asyncdb Redis `setex` argument order is `(key, value, timeout)`.
- M1, M2 and M3 edit `navigator_auth/auth.py`; M2 and M4 edit `tests/test_basic_auth.py`. Serialize them.

### External Dependencies

None.

---

## Worktree Strategy

- **Isolation**: one feature worktree; tasks run in sequence M1 → M2 → M3 → M4.
- **Shared files**: `navigator_auth/auth.py` (M1, M2, M3), `tests/test_basic_auth.py` (M2, M4).
- **Cross-feature dependencies**: FEAT-153 (not merged) edits `navigator_auth/backends/api.py`; M3 adds one
  function beside `resource_identity`, so a textual conflict is possible at merge time and is resolved by
  keeping both.

---

## Decisions

Omitted when the decision audit is not configured in this repository.

## Consequences

<!-- GENERATED by `parrot sdd spec consequences <spec> --render` — do not edit by hand. -->

---

## 8. Open Questions

- [x] Is the pass-through with `secure_cookies=False` intended? — *Resolved with the owner, 2027-01-01*:
  no. Fail closed with 401; the cookie is not honoured in that mode.
- [x] How does headless logout prove ownership? — *Resolved with the owner, 2027-01-01*: possession of the
  refresh token is proof.
- [x] Where do the fixes go, given that FEAT-153 is the group's open parent? — *Resolved with the owner,
  2027-01-01*: a new feature off `dev`; `issue:1beea80eb42d` is left for after FEAT-153 is merged.
- [ ] Which code path writes the `apikey_usage` record for a duplicate `Authorization` header on an
  Entra-only route? — *To be located by the M3 task* (`APIKeyAuth.resource_key`,
  `navigator_auth/backends/api.py:159`, and `AuthHandler.resource_middleware`). If it cannot be
  reproduced, the task says so in its Completion Notes and the remark stays open in the ledger.

---

## 9. Design Research Cross-Check

Status: skipped (no accepted brainstorm or proposal; `reviewer` is `none` in `sdd/config.json`)

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

Summary: **0** confirmed · **0** rejected · **0** escalated.

---

## 10. Documentation

- **Policy**: `required`
- **Pages**:
  - `wiki/users/session-invalidation.md` — update: logout with only a refresh token (possession), and the
    401 for a request without credentials when `secure_cookies` is False.
- **API modules**: none.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2027-01-01 | Jesus Lara | Authored by `/sdd-fix` from `fixgroup:4790b4e44cfc`; owner decisions recorded; approved |
| 0.2 | 2027-01-01 | Jesus Lara | Task decomposition: documentation as Module 5; two M3 test files added to the Validation Contract |
| 0.3 | 2027-01-01 | Jesus Lara | M1: password-recovery routes made public; two test apps corrected; recovery and MFA tests added to the Validation Contract |
| 0.4 | 2027-01-02 | Jesus Lara | M3: `identity_or_session` takes the caller's `get_session` as `reader` (owner approved); seven call sites; `_decode_key` note corrected |
