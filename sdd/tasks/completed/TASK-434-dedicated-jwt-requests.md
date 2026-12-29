# TASK-434: Authenticate requests with the dedicated impersonation JWT

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-429
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 6, "Common validation" and "Ephemeral projection" (G4, AC5–AC7). A bearer signed with the dedicated
issuer makes the ordinary decoder raise `InvalidIssuer`. At both decode sites of `AuthHandler._auth_middleware` that case
— and only that case — is handed to `_impersonated_request`, which verifies the dedicated profile, the live record and
both stored users, then installs the target's identity for this one request. Nothing is written to Redis, and nothing
outlives the request.

---

## Scope

**Ladder**: R7 (M6, part 2 of 5) · reuses `decode_token(issuer=)` (navigator_auth/backends/idp/__init__.py:536) and the user construction of `TrocToken._impersonate` (navigator_auth/backends/troc.py:290) · est. ~75 of ~160 LOC

- `AuthHandler._impersonated_request(request, token) -> None` and its private pieces: mapper selection, trusted claim builder, profile check, common live check, detach.
- Both decode sites of `_auth_middleware` call it on `InvalidIssuer` and run the handler once inside `try/finally`.
- Tests `test_jwt_profile`, `test_impersonated_request_refusals`, `test_jwt_request_is_ephemeral` in `tests/test_impersonation_tokens.py`.

**NOT in scope**: minting the JWT (TASK-436); ticket bearer and cookie validation (TASK-439); logout (TASK-438); the audit listener (TASK-435).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | `_impersonated_request`, helpers, two call sites |
| `tests/test_impersonation_tokens.py` | MODIFY | profile, refusal and ephemerality tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from navigator_session import SESSION_KEY, SessionHandler, get_session, SESSION_ID, SESSION_OBJECT   # verified: navigator_auth/auth.py:27 — add SessionData to this line
from navigator_session.conf import SESSION_REQUEST_KEY                         # value "session" (read from the installed package); SESSION_OBJECT is "NAV_SESSION"
from .conf import AUTH_SESSION_OBJECT, IMPERSONATION_ISSUER                    # NEITHER is imported by auth.py today: add both to the `from .conf import (` list (auth.py:68)
from .exceptions import InvalidIssuer                                          # navigator_auth/exceptions.py:161; add to the list at auth.py:107
from .security_state.impersonation import (                                    # created by TASK-428/429
    JWT_MAX_DURATION, JWT_MIN_DURATION, Impersonation, get_impersonation, impersonation_allowed)
from .security_state.store import SecurityStateError                           # verified: navigator_auth/auth.py:62 (already imported)
from .backends.abstract import user_is_active                                  # verified: navigator_auth/auth.py:46 (already imported)
from .backends.basic import BASIC_HEADER_LOGIN, BasicAuth                      # verified: navigator_auth/auth.py:55 (already imported)
from .abac.context import bearer_context_from_claims                           # verified: navigator_auth/auth.py:140 (already imported)
from .scopes import enforce_baseline                                           # verified: navigator_auth/auth.py:61 (already imported)
import math                                                                    # new stdlib import
from uuid import UUID                                                          # new stdlib import
# already imported in auth.py: time, AUTH_MECHANISM_KEY, AUTH_MECHANISM_BEARER, AUTH_BEARER_CONTEXT_KEY,
#   IdentityStoreUnavailable, UserNotFound, Forbidden, AuthException
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
def _session_identity(self, user) -> Tuple[Any, str]:        # line 948; line 954 is the BasicAuth lookup:
#       backend = next((b for b in self.backends.values() if isinstance(b, BasicAuth)), None)
def get_token_backend(self):                                 # line 706; self.backends.get("TrocToken") or None
async def get_session_user(self, session, name="user"):      # line 1851; session.decode(name)
async def _user_enabled(self, request, payload=None, user=None) -> bool   # line 2218 — CACHED: not proof for an impersonation
def _resource_token_allowed(self, payload: dict) -> bool     # line 2359; resource routes (used at auth.py:2514)
self.Unauthorized(reason=..., exception=None, code=None)     # the 401 factory used throughout _auth_middleware
enforce_baseline(request)                                    # called once before the handler (auth.py:2663)

# the two decode sites inside _auth_middleware (anchor text occurs twice; the following line tells them apart)
#   auth.py:2478   `_, payload = self._idp.decode_token(code=token)` followed by `if (`             excluded route, inside `try: ... except Exception: pass`
#   auth.py:2501   `_, payload = self._idp.decode_token(code=token)` followed by `except Forbidden as err:`   main path

# navigator_auth/backends/idp/__init__.py
async def user_from_id(self, uid: int, *, conn=None) -> Identity:        # UserNotFound, IdentityStoreUnavailable
def create_token(self, data=None, issuer=None, expiration=None, audience=None) -> tuple   # payload = {"exp": float, "iat": datetime, "iss", "jti": uuid4, **data}
def decode_token(self, code, issuer=None, audience=None)                 # leeway=30; a "<tenant>:<jwt>" prefix is split off and returned as tenant

# navigator_auth/backends/abstract.py — the mapper (BasicAuth or TrocToken instance)
def get_userdata(self, user: dict, **kwargs) -> dict:        # line 200; {AUTH_SESSION_OBJECT: {...}}
async def create_user(self, userdata) -> Identity:           # line 182; sets no id
#   attributes: .username_attribute, .userid_attribute, .user_property, .session_key_property (== SESSION_KEY)

# navigator_session (installed; checked by running it)
SessionData(*args, data=None, new=False, id=None, identity=None, max_age=None)   # item assignment sets is_changed True; .encode(obj), .decode(name); is_changed is assignable
# session_middleware saves request[SESSION_OBJECT] after the handler when it is_changed
```

### Does NOT Exist
- ~~`get_session(request, payload, new=True)` for this profile~~ — never: no stored session is created, read or renewed
- ~~`save_encoded_data`, `open_session`, `remember`, `new_session`, a login callback~~ — forbidden on this path
- ~~falling back to the session cookie when the dedicated JWT is refused~~ — a refused credential never selects another session
- ~~`_user_enabled` as the liveness proof~~ — it is cached; load both users with `user_from_id` on every request
- ~~a `SESSION_ID`, `client_id`, `aud`, scope or refresh claim in the profile~~ — each makes the token invalid
- ~~the 30 s decoder leeway for `exp`~~ — the profile re-checks `iat <= now < exp` without grace
- ~~`AUTH_SESSION_OBJECT` already imported in `auth.py`~~ — it is not; add it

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
      "path": "tests/test_impersonation_tokens.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler._auth_middleware",
    "sym:navigator_auth/auth.py#AuthHandler._session_identity",
    "sym:navigator_auth/auth.py#AuthHandler.get_token_backend",
    "sym:navigator_auth/auth.py#AuthHandler.get_session_user",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.decode_token",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.user_from_id"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Only `InvalidIssuer` from the ordinary decode leads here. If the dedicated decode fails with `InvalidIssuer` too, answer 401 with the ORIGINAL error and code (`invalid_issuer`); expiry and signature failures keep their own 401 codes.
- Exact claim set: `iss`, `iat`, `exp`, `jti`, `user_id`, `impersonated_by`, `act`, `impersonation_id`, `SESSION_KEY`, the mapper's `username_attribute` and `user_property`. Any missing or extra claim, a boolean id, a non-canonical UUID, a tenant prefix or conflicting aliases → 401.
- Time: integer `iat`, finite numeric `exp`, `60 <= floor(exp) - iat <= 3600`, `iat <= now < exp`.
- Record: kind `jwt`, `live` true (database clock), `id`, actor and target equal to the claims. Then both users loaded fresh, both active, and `impersonation_allowed` true.
- Denial → 401 `session_ended`; unavailable store (`SecurityStateError`, `IdentityStoreUnavailable`) → 503. No compatible mapper → 503.
- Detach in `finally`: clear the transient session's dirty flag and remove both session request keys, also on redirect, exception and cancellation.
- Excluded route: a denial leaves the request unauthenticated and the handler runs once; a 503 is never swallowed; no cookie fallback.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Add the imports and the private helpers — *why*: TASK-436 reuses the mapper and the claim builder, TASK-439 reuses the live check; one implementation keeps issue and use in agreement.
2. Add `_impersonated_request` — *why*: it is the only place that turns a verified dedicated JWT into a request identity.
3. Wire the main decode site — *why*: `InvalidIssuer` is an `AuthException`, so its `except` must come before the general one.
4. Wire the excluded-route site — *why*: optional authentication there must not hide a store outage or reuse a cookie.
5. Write the tests; run the Validation Commands.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def _require_session_store(self) -> None:' navigator_auth/auth.py)
# BEFORE — insert above `async def _require_session_store(self) -> None:` (verified: navigator_auth/auth.py:1105)
    def _impersonation_mapper(self) -> Any:
        """Return the local backend that maps a stored user (BasicAuth, else TrocToken), or answer 503."""
        mapper = next((b for b in self.backends.values() if isinstance(b, BasicAuth)), None) or self.get_token_backend()
        if mapper is None:
            raise web.HTTPServiceUnavailable(reason="Impersonation is not available")
        return mapper

    @staticmethod
    def _impersonation_claims(mapper: Any, record: Impersonation, target: Any) -> dict:
        """Build the dedicated JWT claims from trusted values only (the IdP adds iss, iat, exp and jti)."""
        username = getattr(target, mapper.username_attribute)
        return {
            mapper.user_property: record.target_user_id,
            mapper.username_attribute: username,
            "user_id": record.target_user_id,
            "impersonated_by": record.actor_user_id,
            "act": {"sub": str(record.actor_user_id)},
            "impersonation_id": str(record.id),
            SESSION_KEY: f"impersonation:{record.id}",
        }

    async def _impersonation_live(
        self, request: web.Request, *, impersonation_id: Any, kind: str, actor_id: Any, target_id: Any
    ) -> tuple[Impersonation, Any, Any, dict]:
        """Return (record, actor, target, target userdata) of a live, still allowed impersonation.

        Raises:
            web.HTTPUnauthorized: code session_ended — unknown, ended, expired or mismatching record, lost eligibility.
            web.HTTPServiceUnavailable: The record or a user could not be read.
        """
        # FILL IN: record = await get_impersonation(request.app, impersonation_id); require record is not None,
        #   record.live, record.kind == kind, and int actor/target equal to record.actor_user_id/target_user_id
        #   (reject bool and non-int ids) — bounded by "one private check for a live matching record"
        # FILL IN: actor = await self._idp.user_from_id(...); target = likewise; UserNotFound -> denial;
        #   both must pass user_is_active(); userdata = self._impersonation_mapper().get_userdata(target);
        #   await impersonation_allowed(request.app, actor_id, target_id, userdata[AUTH_SESSION_OBJECT]) must be True
        # FILL IN: map SecurityStateError and IdentityStoreUnavailable to
        #   web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable"); every denial to
        #   self.Unauthorized(reason="Impersonation session has ended", code="session_ended"); log ids only

    @staticmethod
    def _detach_impersonation(request: web.Request) -> None:
        """Drop the request-local session so the session middleware has nothing to save."""
        session = request.get(SESSION_OBJECT)
        if session is not None:
            session.is_changed = False
        for key in (SESSION_OBJECT, SESSION_REQUEST_KEY):
            request.pop(key, None)
```
**Why**: These helpers are private to `AuthHandler` and placed above `_require_session_store` (auth.py:1105). `_impersonation_claims` is the single source of the claim set: TASK-436 signs exactly this dict and the profile check below compares against it.

### `navigator_auth/auth.py` (MODIFY)
```python
# AFTER — insert below `_detach_impersonation` (same place as the block above)
    async def _impersonated_request(self, request: web.Request, token: str) -> None:
        """Handle only the ordinary decoder's InvalidIssuer case.

        Verify with decode_token(code=token, issuer=IMPERSONATION_ISSUER) and require the
        complete dedicated profile. Reject other issuers, never fall back to cookie auth.
        Validate the live row and fresh users before installing a request-local identity.
        Raise 401 on denial, 503 on an unavailable store.
        """
        tenant, claims = self._idp.decode_token(code=token, issuer=IMPERSONATION_ISSUER)
        mapper = self._impersonation_mapper()
        # FILL IN: profile check — tenant is None; set(claims) equals the keys of _impersonation_claims plus
        #   {"iss", "iat", "exp", "jti"}; ids are positive ints, not bool; act == {"sub": str(impersonated_by)};
        #   impersonation_id and jti satisfy str(UUID(v)) == v; claims[SESSION_KEY] == f"impersonation:{id}";
        #   claims[mapper.user_property] == claims["user_id"]; type(iat) is int; math.isfinite(exp);
        #   JWT_MIN_DURATION <= math.floor(exp) - iat <= JWT_MAX_DURATION; iat <= time.time() < exp
        #   — any failure: self.Unauthorized(reason="Invalid token", code="invalid_token")
        record, actor, target, userdata = await self._impersonation_live(
            request, impersonation_id=claims["impersonation_id"], kind="jwt",
            actor_id=claims["impersonated_by"], target_id=claims["user_id"],
        )
        # FILL IN: require claims[mapper.username_attribute] == getattr(target, mapper.username_attribute)
        #   (else 401 session_ended) — "the configured username ... for the same target"
        identity = claims[SESSION_KEY]
        userdata[mapper.session_key_property] = identity
        userdata["impersonator"] = {
            "user_id": record.actor_user_id, "username": getattr(actor, mapper.username_attribute)}
        userdata["impersonation_id"] = str(record.id)
        userdata["auth_method"] = "impersonation"
        usr = await mapper.create_user(userdata[AUTH_SESSION_OBJECT])
        usr.id = record.target_user_id
        usr.set(mapper.username_attribute, getattr(target, mapper.username_attribute))
        usr.is_authenticated = True
        session = SessionData(data=userdata, new=False)
        session["user"] = session.encode(usr)
        session.is_changed = False
        request[SESSION_OBJECT] = request[SESSION_REQUEST_KEY] = session
        request[SESSION_KEY] = identity
        request.pop(SESSION_ID, None)
        request.user = usr
        request["userdata"] = claims
        request["authenticated"] = True
        request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_BEARER
        request[AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims(claims)
```
**Why**: The docstring is the spec skeleton. The user is built as `TrocToken._impersonate` builds it (troc.py:329-331). The transient `SessionData` gets a random internal id from its constructor: keep it out of claims, cookies, responses and logs.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 2 (verified: grep -cF '_, payload = self._idp.decode_token(code=token)' navigator_auth/auth.py) — both sites change.

# SITE 1 — main path: the anchor line FOLLOWED BY `        except Forbidden as err:` (verified: navigator_auth/auth.py:2501).
# INSERT a new except clause between the `except Forbidden` block and `except AuthException as err:` (5 occurrences in the file; the one meant is navigator_auth/auth.py:2505, right below site 1):
        except InvalidIssuer as err:
            try:
                await self._impersonated_request(request, token)
            except InvalidIssuer:
                raise self.Unauthorized(reason=err.message, exception=err, code=err.code or "invalid_token") from err
            except AuthException as other:
                code = other.code or "invalid_token"
                raise self.Unauthorized(reason=other.message, exception=other, code=code) from other
            try:
                # FILL IN: when `resource` is true require self._resource_token_allowed(request["userdata"]), else
                #   self.Unauthorized(reason="Invalid token for this resource", code="invalid_token")
                #   — bounded by "Preserve ... resource credential selection, _resource_token_allowed"
                enforce_baseline(request)
                return await handler(request)
            finally:
                self._detach_impersonation(request)

# SITE 2 — excluded route: the anchor line FOLLOWED BY `                    if (` (verified: navigator_auth/auth.py:2478), inside
# `try: ... except Exception: pass`.
# FILL IN: wrap only the decode in its own `try/except InvalidIssuer`; in that except call
#   `await self._impersonated_request(request, token)`; on web.HTTPServiceUnavailable re-raise (never swallowed);
#   on any other exception leave the request unauthenticated; then `try: return await handler(request)
#   finally: self._detach_impersonation(request)` so the handler runs exactly once and the cookie session is never
#   consulted — bounded by spec §3 M6 "For an excluded route, keep optional authentication only when a refusal
#   leaves no identity, cached session or cookie fallback"
```
**Why**: On the main path a dedicated-issuer failure must keep the 401 code the ordinary path would give (`invalid_issuer`, `token_expired`, `invalid_signature`), which is why the two inner `except` clauses rebuild the same response as the existing `except AuthException` block.

### `tests/test_impersonation_tokens.py` (MODIFY)
```python
# occurrences: 1 (verify after TASK-429: grep -cF 'async def test_events_follow_the_record(store, monkeypatch):' tests/test_impersonation_tokens.py)
# AFTER — append at the end of the file. New imports: json, logging, time; jwt; from aiohttp import web;
#   from aiohttp.test_utils import make_mocked_request; from navigator_auth.auth import AuthHandler;
#   from navigator_auth import auth as auth_module; from navigator_auth.backends import idp as idp_module;
#   from navigator_auth.backends.idp import IdentityProvider
_SECRET = "impersonation-test-secret-of-at-least-32-bytes"


def _auth(monkeypatch, **overrides) -> AuthHandler:
    """An AuthHandler without application wiring, as tests/test_jwt_issuer.py:91 builds it."""
    monkeypatch.setattr(idp_module, "SECRET_KEY", _SECRET)
    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger(__name__)
    auth._idp = IdentityProvider()
    auth._json = json
    auth.verify_exceptions = AsyncMock(return_value=False)
    auth.backends = {}
    for name, value in overrides.items():
        setattr(auth, name, value)
    return auth


def _dedicated(**changes) -> str:
    """A token of the dedicated profile for record id R, actor 7, target 42; ``changes`` overrides or drops (None) claims."""
    # FILL IN: build the exact claim set of _impersonation_claims + iss/iat/exp/jti with jwt.encode(..., _SECRET,
    #   "HS256"); iat = int(time.time()), exp = iat + 900.5 — bounded by spec §2 "Dedicated JWT profile"


@pytest.mark.asyncio
async def test_jwt_profile(monkeypatch):
    """Only the complete dedicated profile is accepted; every deviation is a 401 before any record is read."""
    # FILL IN: with _impersonation_live and _impersonation_mapper mocked, parametrize over: unknown issuer (code
    #   invalid_issuer), wrong signature, each missing claim, extra claims (aud, client_id, scope, SESSION_ID),
    #   bool ids, act.sub != impersonated_by, uppercase uuid, tenant prefix "t:<jwt>", exp - iat of 59 and 3601,
    #   nan/inf exp, a token expired 5 s ago (inside the 30 s leeway) — each raises web.HTTPUnauthorized and
    #   _impersonation_live is never awaited — bounded by spec §4 test_jwt_profile


@pytest.mark.asyncio
async def test_impersonated_request_refusals(monkeypatch):
    """Record and user checks: 401 session_ended on denial, 503 on an unavailable store."""
    # FILL IN: patch auth_module.get_impersonation / impersonation_allowed and auth._idp.user_from_id; cases:
    #   None record, live False, kind "troctoken", other actor, other target, inactive actor, inactive target,
    #   UserNotFound, rule False -> 401 session_ended; SecurityStateError, IdentityStoreUnavailable -> 503;
    #   no BasicAuth and no TrocToken backend -> 503 — bounded by spec §4 test_impersonated_request_refusals


@pytest.mark.asyncio
async def test_jwt_request_is_ephemeral(monkeypatch):
    """The identity exists during the handler only, and a dirty session is not left for the session middleware."""
    # FILL IN: accept a valid token through auth.auth_middleware with a handler that asserts request.user.id == 42,
    #   request["userdata"]["act"] == {"sub": "7"}, session.decode("user") works, then writes session["x"] = 1
    #   and raises web.HTTPFound; afterwards SESSION_OBJECT and SESSION_REQUEST_KEY are absent from the request
    #   and the handler ran once — bounded by AC6
```
**Why**: These are unit tests with doubles; the end-to-end versions against Redis (`test_jwt_stores_nothing`, `test_jwt_beside_admin_cookie`) belong to TASK-440.

### FILL IN checklist
- [ ] `_impersonation_live` — three stubs: record match, fresh users and rule, error mapping
- [ ] `_impersonated_request` — profile check and username check
- [ ] `_auth_middleware` site 1 — the resource-route check
- [ ] `_auth_middleware` site 2 — the excluded-route wrapper
- [ ] `test_impersonation_tokens.py` — `_dedicated`, `test_jwt_profile`, `test_impersonated_request_refusals`, `test_jwt_request_is_ephemeral`

---

## Acceptance Criteria

- [ ] A valid dedicated JWT authenticates the request as the target with `request["userdata"]["act"]` naming the actor, and stores nothing (AC5, AC6)
- [ ] Unknown issuers keep answering 401 `invalid_issuer`; expired and forged dedicated tokens keep their 401 codes (AC7)
- [ ] An ended, expired or mismatching record, a disabled or missing user, or a lost grant answers 401 `session_ended` on the next request (AC3, AC8); an unavailable store answers 503
- [ ] A refused dedicated JWT never falls back to a cookie session, also on an excluded route
- [ ] The handler runs exactly once and the transient session is detached in every exit path
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_impersonation_tokens.py -q`
- `pytest tests/test_jwt_issuer.py -q`
- `pytest tests/test_resource_route_oauth_token.py -q`
- `pytest tests/test_disabled_user.py -q`

---

## Test Specification

See the `tests/test_impersonation_tokens.py` block: `test_jwt_profile`, `test_impersonated_request_refusals`, `test_jwt_request_is_ephemeral`. `tests/test_jwt_issuer.py::test_middleware_401_carries_the_code` must pass unchanged.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug short-lived-tokens --feature-id FEAT-149`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/short-lived-tokens.json`
4. **Verify the Codebase Contract** before writing any code; if something moved, update the contract first.
   Never reference an import, attribute or method that is not in the contract without verifying it exists
5. **Update status** in `sdd/tasks/index/short-lived-tokens.json` → `"in-progress"` and commit only that index file
6. **Implement** — start from the Implementation Blueprint blocks, complete every `FILL IN` marker, and never
   change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands, one file at a time
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-434 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-434
- Feature: short-lived-tokens
- Implementation SHA: fea6635270ecba82f6ae850a38a82104748acfd6
- Closed at (UTC): 2026-12-29T01:52:35+00:00
- Fix commits: 844a4f38be2a599231e5d2885b0a696cf2626c90

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 223s · Tokens: 131573 total |
