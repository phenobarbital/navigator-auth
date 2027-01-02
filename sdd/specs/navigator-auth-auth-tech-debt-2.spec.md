---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [auth-middleware, api-keys, logout, anonymous, tech-debt, ledger-fix]
docs:
  policy: required
  pages: [wiki/users/api-keys.md, wiki/users/session-invalidation.md]
---

# Feature Specification: Auth and API-key fixes from the ledger, second group

**Feature ID**: FEAT-157
**Date**: 2027-01-02
**Author**: Jesus Lara
**Status**: approved
**Target version**: next release (the number is set by the maintainer at release time)

---

## 1. Motivation & Business Requirements

### Problem Statement

Seven open ledger issues of one fix group concern `navigator_auth/auth.py` and
`navigator_auth/backends/api.py`: `issue:446158e704f1`, `issue:1beea80eb42d`, `issue:3b714ba63748`,
`issue:9ecdc1c7a7a4`, `issue:b74a5dee7d0f`, `issue:0e8bd6f84ca2` and `issue:a823015f3513`.

`issue:446158e704f1` was filed as a major vulnerability: a legacy device JWT gets `200` on a Basic-key
resource route, even for a revoked key. Checked on `ae0d4cfa` on 2027-01-02: **it is an artefact of the test
fixture**. `AuthHandler._device_token_revoked` already runs on the resource path and refuses a device JWT that
has any `auth.api_keys` row, live or revoked. The fixture `Store.fetchval` of
`tests/test_apikey_basic_transport.py` always returns None, so `to_regclass` reports that the table does not
exist and the check is skipped. With a `fetchval` that reports the table and the row, `/res/basic`, `/res/both`
and `/res/view` answer `401 token_revoked`. What is missing is a regression test and the documentation of the
code, which differs from the `device_token_disabled` of the other routes.

### Goals

1. Tests prove that a device JWT of an API-key row, live or revoked, is refused on every kind of resource
   route, with a store that models `auth.api_keys`. No production change. (`issue:446158e704f1`)
2. An API-key JWT presented as `?apikey=` is refused with `401 apikey_invalid`. `X-API-KEY`, the Basic
   password and the bearer keep accepting it, documented and tested. Opaque keys are unchanged.
   (`issue:1beea80eb42d`)
3. Logout names the owner of a verified bearer that has no `jti` and no `user_id` but a decimal `user` claim,
   so the owner match applies to it. (`issue:9ecdc1c7a7a4`)
4. `_end_token_session` also recognises the owner of a session row that names it only in the nested auth
   object. Every row it accepts today stays accepted. (`issue:0e8bd6f84ca2`)
5. An `@allow_anonymous` route is served without stamping the request as authorized. (`issue:b74a5dee7d0f`)
6. `AuthHandler.get_session` answers without private (underscore-prefixed) session keys.
   (`issue:3b714ba63748`)
7. The docstring and comment of `api_create_token` describe the middleware as it is now.
   (`issue:a823015f3513`)
8. The wiki states what is enforced and what is not on an `@allow_anonymous` route. (`issue:b74a5dee7d0f`)

### Non-Goals (explicitly out of scope)

- `issue:48bb36b80dd2`, `issue:abc210433d40`, `issue:8a29fdd3867b`, `issue:2c508f343784`: their code is on the
  unmerged FEAT-149 branch.
- Enforcing the OAuth2 baseline scopes on anonymous routes, or judging Django, Token, Troc or API-key
  credentials there. The owner chose to document it.
- Changing the code `token_revoked` of a device JWT on a resource route.
- The `GET /api/v2/user/session` answer (`UserSession.user_session`): reported separately in the ledger.
- Deferred: removing the `new` check of `api_create_token` — needs proof that no caller can reach it; it fails
  closed and costs nothing.

---

## Governing Decisions

Omitted when the decision audit is not configured in this repository.

---

## 2. Architectural Design

### Overview

All changes are local edits to existing functions; no module, setting, route or public symbol is added.

**Goal 2.** `APIKeyAuth.authorize` is the one place every transport passes through. After the key is decoded and
`request[_APIKEY_ROW]` is set (so that the usage record names the key), it refuses the request when the key was
selected from the query and `is_apikey_jwt(token)` is true. The transport is the first element of
`self._explicit_key(request)`. A Basic password is used only when no explicit key is present, so the transport
is never `query` for it. The refusal happens before the row is read. On a route that did not opt in, the answer
stays `403 apikey_not_allowed`.

**Goal 3.** In the no-`jti` branch of `api_logout`, the owner fallback reads `claims["user_id"]`, else a decimal
`claims["user"]`, the same order as `AuthHandler._bearer_user`. A verified bearer that names no user id either
way still falls to the possession rule; the docstring says so.

**Goal 4.** In `_end_token_session`, `same_user` compares the token's user id with the row's top-level `user_id`
**or** with `row_owner_id(row)`. The top-level comparison stays because a TROC session stores an email there,
which `row_owner_id` refuses. A valid top-level id always wins over the nested one.

**Goal 5.** `AuthHandler.verify_exceptions` returns True for an anonymous route without calling `_mark_authz`.
Nothing inside navigator-auth reads the stamp. A downstream enforcer that trusted it (QuerySource reads
`request["authz_backend"]`) now sees a request without a session and without authorization.

**Goal 6.** The answer is filtered once, for every source of `userdata`. The stored session is not modified.

### Component Diagram

```
key ─▶ _explicit_key / resource_key ─▶ _apikey_request ─▶ authorize ─▶ typed JWT from ?apikey= ─▶ 401
GET anonymous route ─▶ verify_exceptions ─▶ True, no stamp ─▶ handler
POST /api/v1/logout ─▶ api_logout ─▶ owner (session, user_id, user) ─▶ _drop_refresh_bindings
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `APIKeyAuth.authorize` | modifies | transport check |
| `AuthHandler.api_logout`, `_end_token_session` | modifies | owner resolution |
| `AuthHandler.verify_exceptions`, `_mark_authz` | modifies | no anonymous stamp, docstring |
| `AuthHandler.get_session` | modifies | private keys filtered |
| `AuthHandler.api_create_token` | modifies | docstring and comment only |

### Data Models

None.

### New Public Interfaces

None.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: API-key credentials | R6 | `is_apikey_jwt` — verified: `navigator_auth/backends/api.py:21`; `_explicit_key` — verified: `navigator_auth/backends/api.py:153` | Goals 1, 2 | 1 check, tests | ~4 |
| M2: logout owner | R6 | `row_owner_id` — verified: `navigator_auth/handlers/recovery/revoke.py:98` | Goals 3, 4 | 2 expressions, tests | ~6 |
| M3: anonymous stamp and session answer | R6 | `verify_exceptions` — verified: `navigator_auth/auth.py:2093` | Goals 5, 6, 7 | 1 line removed, 1 filter, comments, tests | ~5 |
| M4: documentation | R6 | `wiki/users/api-keys.md`, `wiki/users/session-invalidation.md` | Goals 1, 2, 3, 5, 8 | documentation only | ~0 |

Totals: 4 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 4 · new 0 · deferred 1 · est. new LOC 15

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1: API-key credentials | yes | the check, its position and its answer are fixed in §2 | — |
| M2: logout owner | yes | both expressions are fixed in §2 | — |
| M3: anonymous stamp and session answer | yes | the edits are fixed in §2 | — |
| M4: documentation | no | — | prose |

### Module 1: API-key credentials

- **Issues**: `issue:446158e704f1`, `issue:1beea80eb42d`
- **Path**: `navigator_auth/backends/api.py`, `tests/test_apikey_bearer_jwt.py`
- **Responsibility**: refuse a typed JWT taken from the query; prove both credential rules with tests.
- **Depends on**: nothing.
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/backends/api.py:310
  async def authorize(self, request: web.Request, *, token: Optional[str] = None) -> Optional[dict]:
      """Validate the API key of one request. Raises InvalidAuth ``apikey_invalid`` also for an
      API-key JWT presented in ``?apikey=``, where it would reach access logs."""
  ```

### Module 2: Logout owner

- **Issues**: `issue:9ecdc1c7a7a4`, `issue:0e8bd6f84ca2`
- **Path**: `navigator_auth/auth.py`, `tests/test_basic_auth.py`
- **Responsibility**: resolve the owner of a bearer with only a `user` claim, and of a row with a nested owner.
- **Depends on**: nothing.
- **Interface Skeleton**: no signature changes (`api_logout` at `navigator_auth/auth.py:435`,
  `_end_token_session` at `navigator_auth/auth.py:570`).

### Module 3: Anonymous stamp and session answer

- **Issues**: `issue:b74a5dee7d0f`, `issue:3b714ba63748`, `issue:a823015f3513`
- **Path**: `navigator_auth/auth.py`, `tests/test_auth_middleware_mechanism.py`,
  `tests/test_get_session_keeps_session_user.py`
- **Responsibility**: no authorization stamp on anonymous routes, no private keys in the session answer, true
  comments in `api_create_token`.
- **Depends on**: Module 2 (both modify `navigator_auth/auth.py`).
- **Interface Skeleton**: no signature changes (`verify_exceptions` at `navigator_auth/auth.py:2093`,
  `get_session` at `navigator_auth/auth.py:1649`, `api_create_token` at `navigator_auth/auth.py:1138`).

### Module 4: Documentation

- **Path**: `wiki/users/api-keys.md`, `wiki/users/session-invalidation.md`, `CHANGELOG.md`
- **Responsibility**: the page updates of §10 and the changelog entries.
- **Depends on**: Modules 1, 2 and 3 (it documents their behaviour).

---

## 4. Test Specification

### Unit Tests

None: every module is a single change at an existing site; the tests below cover them.

### Integration Tests

| Test | Description |
|---|---|
| `test_device_jwt_refused_on_resource_routes` | M1: live and revoked rows, every `/res/*` route answers 401 and no handler runs |
| `test_apikey_jwt_transports` | M1: query refused, header, Basic and bearer accepted, opaque query key accepted |
| `test_logout_user_claim_keeps_the_owner_match` | M2: a foreign refresh token survives, the caller's own is deleted |
| `test_end_session_matches_the_nested_owner` | M2: a row with only a nested owner is deleted by its owner's token |
| `test_allow_anonymous_does_not_stamp_authorization` | M3: no `AUTHORIZED_KEY`, no `AUTHZ_BACKEND_KEY` |
| `test_get_session_hides_private_keys` | M3: no underscore key in the answer; the stored session keeps it |

### Validation Contract

tests:
- tests/test_apikey_bearer_jwt.py
- tests/test_apikey_basic_transport.py
- tests/test_apikey_authorization.py
- tests/test_apikey_jwt_codec.py
- tests/test_resource_credentials_markers.py
- tests/test_resource_route_oauth_token.py
- tests/test_entra_resource_bearer.py
- tests/test_basic_auth.py
- tests/test_auth_middleware_mechanism.py
- tests/test_get_session_keeps_session_user.py
- tests/test_get_session_none.py
- tests/test_bearer_session_user.py
- tests/unit/test_exclusions.py
markers: none

### Test Data / Fixtures

Existing only: `env` and `resource_app` of `tests/test_apikey_basic_transport.py`; `live_app`, `_login`,
`_session_redis`, `_foreign_binding`, `_binding_key`, `_bearer` of `tests/test_basic_auth.py`; `served_app` of
`tests/test_auth_middleware_mechanism.py`.

---

## 5. Acceptance Criteria

- [ ] AC1 — With a store that reports `auth.api_keys`, a device JWT of a live and of a revoked row answers `401`
  on `/res/basic`, `/res/both`, `/res/view`, `/res/header` and `/res/plain`, and no handler runs.
- [ ] AC2 — `?apikey=<jwt>` answers `401 apikey_invalid` on an opted-in route and leaves one usage record with
  `transport=query outcome=invalid` that names the key's user; the JWT itself is not in the record.
- [ ] AC3 — The same JWT answers `200` in `X-API-KEY`, as the Basic password and as the bearer; an opaque
  `?apikey=` answers `200`.
- [ ] AC4 — Logout with a verified bearer that carries only a decimal `user` claim does not delete a refresh
  token of another user and deletes its own.
- [ ] AC5 — `end_session` deletes a row that names the token's user only in the nested auth object, and still
  refuses a row of another user.
- [ ] AC6 — A request to an `@allow_anonymous` route carries neither `AUTHORIZED_KEY` nor `AUTHZ_BACKEND_KEY`;
  an excluded route keeps both.
- [ ] AC7 — No key that starts with `_` is in the answer of `AuthHandler.get_session`; the stored session keeps
  them and is not marked as changed.
- [ ] AC8 — `api_create_token` no longer says that the middleware recreates a Basic session; its behaviour is
  unchanged.
- [ ] AC9 — Documentation pages of §10 are updated and `CHANGELOG.md` has the entries.
- [ ] AC10 — No public symbol, file or dependency beyond §3 and §6 is added.

---

## 6. Codebase Contract

Verified on `dev` at `ae0d4cfa`.

### Verified Imports

- `from ..libs.apikey_jwt import decode_apikey_jwt, is_apikey_jwt` — `navigator_auth/backends/api.py:21`.
- `row_owner_id` is already imported and used in `navigator_auth/auth.py` (line 482); it is defined at
  `navigator_auth/handlers/recovery/revoke.py:98`.
- `from navigator_auth.conf import AUTHORIZED_KEY, AUTHZ_BACKEND_KEY` — `navigator_auth/conf.py`.

### Existing Class Signatures

```python
# navigator_auth/backends/api.py
class APIKeyAuth(BaseAuthBackend):
    @staticmethod
    def _explicit_key(request: web.Request) -> tuple[str | None, str | None]: ...          # L153
    async def authorize(self, request, *, token: Optional[str] = None) -> Optional[dict]: ...  # L310

# navigator_auth/auth.py
class AuthHandler:
    async def api_logout(self, request: web.Request) -> web.Response: ...                  # L435
    async def _end_token_session(self, claims: dict) -> bool: ...                           # L570
    async def api_create_token(self, request: web.Request) -> web.Response: ...             # L1138
    async def get_session(self, request: web.Request) -> web.Response: ...                  # L1649
    def _mark_authz(self, request: web.Request, reason: str) -> None: ...                   # L2075
    async def verify_exceptions(self, request: web.Request) -> bool: ...                    # L2093
    async def _device_token_revoked(self, request: web.Request, payload: dict) -> bool: ... # L2195

# navigator_auth/handlers/recovery/revoke.py
def row_owner_id(row: Any) -> Optional[int]: ...                                            # L98
```

### Integration Points

| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| query check | `_apikey_request` and `@apikey_required` | both call `authorize` | `navigator_auth/backends/api.py:496`, `navigator_auth/decorators.py:830` |

### Does NOT Exist (Anti-Hallucination)

- ~~`authorize(transport=...)`~~ — it has no such parameter; do not add one.
- ~~`pytest --timeout`~~ — the plugin is not installed.
- ~~a reader of `AUTHORIZED_KEY` inside navigator_auth~~ — only `_mark_authz` uses it.

### Edit Sites (Blueprint Anchors)

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/backends/api.py` | MODIFY | `request[_APIKEY_ROW] = {**payload, "name": None}` | `navigator_auth/backends/api.py:335` | 1 |
| `navigator_auth/auth.py` | MODIFY | `# A valid bearer without jti identifies its caller too: it keeps the owner match.` | `navigator_auth/auth.py:485` | 1 |
| `navigator_auth/auth.py` | MODIFY | `same_user = owner is not None and str(row.get("user_id")) == str(owner)` | `navigator_auth/auth.py:615` | 1 |
| `navigator_auth/auth.py` | MODIFY | `self._mark_authz(request, "anonymous")` | `navigator_auth/auth.py:2137` | 1 |
| `navigator_auth/auth.py` | MODIFY | `del userdata["user"]` | `navigator_auth/auth.py:1692` | 1 |
| `navigator_auth/auth.py` | MODIFY | `# The middleware may have synthesized a replacement when the` | `navigator_auth/auth.py:1173` | 1 |
| `navigator_auth/auth.py` | MODIFY | `A Basic proof whose session was recreated by the authentication` | `navigator_auth/auth.py:1148` | 1 |
| `wiki/users/api-keys.md` | MODIFY | ``apply to it. The row stores the `jti`, not the JWT itself.`` | `wiki/users/api-keys.md:126` | 1 |
| `wiki/users/session-invalidation.md` | MODIFY | ```secure_cookies=True`. A handler marked `@allow_anonymous` is served without credentials in both modes.`` | `wiki/users/session-invalidation.md:256` | 1 |
| `CHANGELOG.md` | MODIFY | ``migration `012` adds `auth.api_keys.jti`.`` | `CHANGELOG.md:10` | 1 |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow

- Refusals of a key are `_coded(InvalidAuth("API Key: Invalid Token", status=401), "apikey_invalid")`.
- Never log or record a token, a key or the query string.

### Known Risks / Gotchas

- FEAT-149 (not merged) rewrites parts of `api_logout` and `session.py`, and FEAT-152 edits `auth.py`: keep the
  edits small, and expect textual conflicts when they merge.
- Behaviour changes for deployments: a client that sends the JWT in `?apikey=` gets `401`; an anonymous route
  whose downstream enforcer relied on the stamp is refused there.
- One-process runs of the whole suite hang; run the contract files one by one. `tests/test_basic_auth.py` needs
  Redis and the database.

### External Dependencies

None.

---

## Worktree Strategy

- **Isolation**: one feature worktree; the engine gives each task its own sub-worktree.
- **Module dependency graph**: M3 → M2 (both modify `navigator_auth/auth.py`); M4 → M1, M2, M3 (documents their
  behaviour). M1 and M2 are independent.
- **Shared files**: `navigator_auth/auth.py` (M2, M3).
- **Exclusive resources**: none.
- **Cross-feature dependencies**: none to start; FEAT-149 and FEAT-152 touch the same file.

---

## Decisions

Omitted when the decision audit is not configured in this repository.

## Consequences

<!-- GENERATED by `parrot sdd spec consequences <spec> --render` — do not edit by hand. -->

---

## 8. Open Questions

- [x] What does an `@allow_anonymous` route mean downstream? — *Resolved with the owner, 2027-01-02*: it is open,
  but no longer counts as authorized; document that the OAuth2 baseline scopes are not enforced there and that
  Django, Token, Troc and API-key credentials give no identity.
- [x] Which transports accept the API-key JWT? — *Resolved with the owner, 2027-01-02*: all but `?apikey=`;
  `X-API-KEY` and the Basic password are documented and tested.
- [x] When does this start? — *Resolved with the owner, 2027-01-02*: after FEAT-154 and FEAT-155 are on `dev`, as a
  new feature with these seven issues.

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
  - `wiki/users/api-keys.md` — update: transports of the API-key JWT and the `?apikey=` refusal; the code of a
    device JWT on a resource route.
  - `wiki/users/session-invalidation.md` — update: what an `@allow_anonymous` route enforces; logout with a bearer
    that names its user only in `user`.
- **API modules**: none.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2027-01-02 | Jesus Lara | Authored by `/sdd-fix` from the fix group; owner decisions recorded; approved |
