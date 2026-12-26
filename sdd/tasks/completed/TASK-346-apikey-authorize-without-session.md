# TASK-346: Authorize API keys per request, without login or session

**Feature**: FEAT-138 — Disallow authentication using API keys
**Spec**: `sdd/specs/disallow-auth-using-apikeys.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-342, TASK-343
**Assigned-to**: unassigned

---

## Context

Implements spec §3 Module 2, the core of the feature: a key can no longer be exchanged for a session or a token, works only on routes that opted in, expires, and writes nothing to the session store. It also closes the device-JWT path in this backend.

---

## Scope

**Ladder**: R7 · reuses `get_payload` (`navigator_auth/backends/api.py:54`), `check_token_info` (`:189`), `validate_user` (`navigator_auth/backends/abstract.py:280`) · est. 100 LOC

- Make `authenticate` refuse API keys and device JWTs.
- Add `authorize` (session-less validation).
- Rewrite `auth_middleware`: marker check, `authorize`, request-scoped identity, no `get_session`.
- Make `check_token_info` return the expiration and stop returning the `token` column.
- Create `tests/test_apikey_authorization.py`; update `tests/test_apikey_authenticate_bearer.py`.

**NOT in scope**: the usage record (TASK-347); the main middleware (TASK-344); ABAC (TASK-349).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/api.py` | MODIFY | authorization path |
| `tests/test_apikey_authorization.py` | CREATE | unit tests with fakes |
| `tests/test_apikey_authenticate_bearer.py` | MODIFY | bearer expectations |

---

## Codebase Contract (Anti-Hallucination)

Verified against efdf383. Re-check an anchor with `grep -c` before using it.

### Verified Imports
```python
from uuid import UUID
from ..libs.json import json_encoder  # verified: navigator_auth/models.py:15
from ..exceptions import AuthException, InvalidAuth, FailedAuth, AuthExpired, UserNotFound  # verified: navigator_auth/backends/api.py:13
from .abstract import BaseAuthBackend, user_is_active  # verified: navigator_auth/backends/api.py:24
# remove: from navigator_session import get_session  (api.py:11) — no longer used here
```

### Existing Signatures to Use
```python
# navigator_auth/backends/api.py
async def get_payload(self, request):  # line 54 -> [mech, token]; mech "api" | "bearer" | None
async def get_token_info(self, request, mech, token) -> dict:  # line 93
async def authenticate(self, request):  # line 141
async def check_token_info(self, request, payload):  # line 189
async def check_credentials(self, request):  # line 218
async def auth_middleware(self, request, handler):  # line 252
# navigator_auth/backends/abstract.py
async def create_user(self, userdata) -> Identity:  # line 182 — reads TOP-LEVEL keys only
def get_userdata(self, user: dict, **kwargs) -> dict:  # line 200 -> {AUTH_SESSION_OBJECT: {...}}
async def validate_user(self, login=None, userid=None):  # line 280, raises UserNotFound
def _set_user_request(self, request, user, mechanism=None):  # line 549 — user, is_authenticated, authenticated, mechanism
def sanitize(self, request) -> web.Request:  # line 562
# asyncdb pg driver
async def fetch_one(self, sentence: str, *args):  # None when no row; raises on a database error
# navigator_auth/exceptions.py: InvalidAuth(message, status=401), FailedAuth(message, status=403),
#   AuthExpired(message, status=410); .code is a class attribute, set it on the instance
```

### Does NOT Exist
- ~~`code=` argument on `InvalidAuth` / `self.Unauthorized`~~ — `auth_error` (abstract.py:226) forwards it to aiohttp and fails; a `dict` reason raises `KeyError` there. Use `_refusal`
- ~~an error from `conn.queryrow` that differs from "no row"~~ — it returns both as a string; use `fetch_one`
- ~~groups or superuser on `APIKeyUser(data=userdata)`~~ — they sit under `userdata["session"]`; pass that inner dict

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/api.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_apikey_authorization.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_apikey_authenticate_bearer.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/api.py#APIKeyAuth.authenticate",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.get_token_info",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.check_token_info",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.check_credentials",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.auth_middleware"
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
1. Add the module helpers and `_decode_key`, `_load_key_row`, `authorize`.
2. Rewrite `authenticate`, the end of `get_token_info`, `check_token_info` and `check_credentials`.
3. Rewrite `auth_middleware` and add `_apikey_request` — *why*: TASK-347 wraps that one method.
4. Remove `get_session` and other unused imports (`ruff check`).
5. Write the tests; replace `test_authenticate_missing_attributes_still_invalid`, whose branch no longer exists.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^class APIKeyUser(AuthUser):' navigator_auth/backends/api.py)
# BEFORE — insert above `class APIKeyUser(AuthUser):` (api.py:33)
#: Request key with what is known about the presented key: user_id, device_id, name. Read by the usage record.
APIKEY_ROW: str = "_apikey_row"


def _coded(err: AuthException, code: str) -> AuthException:
    """Attach a machine-readable code to an exception instance."""
    err.code = code
    return err


# --- methods of APIKeyAuth: insert above `    async def authenticate(self, request):` (occurrences: 1, api.py:141) ---
    @staticmethod
    def _refusal(status: int, code: str, message: str) -> web.HTTPException:
        """Build the JSON refusal of a presented credential."""
        errors = {401: web.HTTPUnauthorized, 403: web.HTTPForbidden, 503: web.HTTPServiceUnavailable}
        return errors.get(status, web.HTTPUnauthorized)(
            text=json_encoder({"reason": message, "code": code}),
            content_type="application/json",
            headers={"X-AUTH": message},
        )

    def _decode_key(self, token: str) -> Optional[dict]:
        """Return {"user_id", "device_id"} from an API key, or None when it is not one."""
        try:
            payload = orjson.loads(self.cipher.decode(token))
            return {"user_id": int(payload["user_id"]), "device_id": str(UUID(str(payload["device_id"])))}
        except Exception:  # pylint: disable=W0703  # attacker-supplied text: any failure means "not a key"
            return None

    async def _load_key_row(self, request: web.Request, payload: dict) -> Optional[dict]:
        """Return the live (not revoked) row of a key, or None. Raises when the database cannot be read."""
        sql = """
         SELECT user_id, name, device_id, duration_days, expires_at, (expires_at <= now()) AS expired
         FROM auth.api_keys WHERE user_id = $1 AND device_id = $2 AND revoked = FALSE
        """
        async with await request.app["authdb"].acquire() as conn:
            row = await conn.fetch_one(sql, payload["user_id"], payload["device_id"])
        return dict(row) if row else None
```
**Why**: `_decode_key` normalises the ids so a malformed key is `apikey_invalid` and never reaches the database as a type error, which would look like an outage. `_load_key_row` raises so the caller can fail closed.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# AFTER _load_key_row — new method
    async def authorize(self, request: web.Request) -> Optional[dict]:
        """Validate the API key of one request. Writes nothing to the session store.

        Returns:
            None when the request carries no API key; otherwise the userdata of the key owner.

        Raises:
            InvalidAuth: 401 ``apikey_invalid`` — undecodable, unknown or revoked key.
            AuthExpired: 401 ``apikey_expired``.
            FailedAuth: 403 ``user_disabled`` — user missing or not active.
            web.HTTPServiceUnavailable: the key or its user could not be read.
        """
        mech, token = await self.get_payload(request)
        if mech != "api" or not token:
            return None
        payload = self._decode_key(token)
        if payload is None:
            raise _coded(InvalidAuth("API Key: Invalid Token", status=401), "apikey_invalid")
        request[APIKEY_ROW] = {**payload, "name": None}
        try:
            row = await self._load_key_row(request, payload)
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"API Key Auth: key lookup failed: {type(err).__name__}")
            raise self._refusal(503, "unavailable", "Authentication temporarily unavailable") from err
        if row is None:
            raise _coded(InvalidAuth("API Key: Invalid Token", status=401), "apikey_invalid")
        request[APIKEY_ROW]["name"] = row["name"]
        if row["expired"]:
            raise _coded(AuthExpired("API Key expired", status=401), "apikey_expired")
        # FILL IN: user = await self.validate_user(userid=row["user_id"]); UserNotFound, a falsy user or
        # not user_is_active(user) -> _coded(FailedAuth("User account is disabled", status=403),
        # "user_disabled"); any other exception -> the same 503 refusal — bounded by AC 5 and the §2 table
        userdata = self.get_userdata(user)
        device_id = str(row["device_id"])
        # FILL IN: merge user_id, device_id, duration_days, expires_at and "apikey_name" (= row["name"]) into
        # userdata[AUTH_SESSION_OBJECT]; do NOT overwrite the user's own "name" — bounded by AC 2
        userdata[AUTH_USERID_ATTRIBUTE] = row["user_id"]
        userdata[self.session_key_property] = device_id
        userdata["auth_method"] = "apikey"
        return userdata
```
**Why**: `expired` is computed by the database, so the application clock does not matter. The key value is never put in `userdata`: handlers and ABAC receive that mapping (AC 9). `validate_user` must run after the expiration check so an expired key costs one query.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# REPLACE the body of authenticate (api.py:141-187)
    async def authenticate(self, request):
        """Login entry point: an API key is never exchanged for a session or a token (FEAT-138)."""
        try:
            mech, token = await self.get_payload(request)
        except Exception as err:
            raise AuthException(str(err), status=400) from err
        if not token or not mech:
            return None
        if mech == "api":
            raise _coded(InvalidAuth("API Keys cannot be used to log in", status=403), "apikey_login_disabled")
        await self.get_token_info(request, mech, token)  # raises for a device JWT
        return None  # any other bearer: the next backend may try it

# REPLACE the last two lines of get_token_info (`# getting user information` / `return await self.check_token_info(...)`)
        row = await self.check_token_info(request, payload)
        if mech == "bearer" and row and not payload.get("jti"):
            raise _coded(InvalidAuth("Device tokens are no longer accepted", status=401), "device_token_disabled")
        return False if mech == "bearer" else row

# REPLACE in check_token_info (api.py:189-216) the SQL block and the try/except that runs it; keep the empty
# payload and KeyError guards above it
        try:
            return await self._load_key_row(request, {"user_id": user_id, "device_id": device_id}) or False
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"API Key Auth: key lookup failed: {type(err).__name__}")
            return False

# REPLACE the body of check_credentials (api.py:218-249)
    async def check_credentials(self, request: web.Request):
        """Refuse a device JWT or an invalid bearer; decline (False) every other request."""
        mech, token = await self.get_payload(request)
        if not token or mech != "bearer":
            return False
        try:
            await self.get_token_info(request, mech, token)
        except AuthException:
            raise
        except Exception as err:
            raise AuthException(str(err), status=500) from err
        return False
```
**Why**: Keep the rest of `get_token_info` byte for byte: `tests/test_oauth2_conformance.py` inspects its source for `BEARER_CHALLENGE_KEY`, and the `jti` check is the resource-server path. A bearer whose lookup fails is declined here and refused with 503 by the main middleware.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# REPLACE in auth_middleware everything after the `except KeyError: pass` of the "already authenticated" check
# (api.py:270-293). Keep request.user = None, OPTIONS, verify_exceptions and that check as they are.
        mech, token = await self.get_payload(request)
        if mech == "api" and token:
            return await self._apikey_request(request, handler, token)
        try:
            await self.check_credentials(request)
        except (FailedAuth, InvalidAuth) as err:
            if err.code == "device_token_disabled":
                raise self._refusal(401, err.code, err.message) from err
            raise self.Unauthorized(reason=f"API Key: {err.message!s}", exception=err) from err
        # FILL IN: keep the existing AuthExpired, AuthException and Exception clauses — bounded by "bearer
        # branch unchanged" (spec §1 Non-Goals)
        return await handler(self.sanitize(request))

# AFTER auth_middleware — new method
    async def _apikey_request(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
        token: str,
    ) -> web.StreamResponse:
        """Serve one request that presents an API key: opt-in, authorization, request-scoped identity."""
        request[APIKEY_ROW] = {"name": None, **(self._decode_key(token) or {})}
        if not getattr(request.match_info.handler, "__allow_apikeys__", False):
            raise self._refusal(403, "apikey_not_allowed", "API Key: not allowed on this resource")
        try:
            userdata = await self.authorize(request)
            user = await self.create_user(dict(userdata[AUTH_SESSION_OBJECT]))
        except AuthException as err:
            raise self._refusal(err.status, err.code or "apikey_invalid", err.message) from err
        self._set_user_request(request, user, AUTH_MECHANISM_APIKEY)
        request["userdata"] = userdata
        request[self.session_key_property] = userdata[self.session_key_property]
        return await handler(self.sanitize(request))
```
**Why**: The marker is checked before any query. `create_user` gets the inner mapping because group and superuser checks read top-level attributes. `get_session` must not be called: creating a session here is what this feature removes. A request that also carries a valid bearer may later get the bearer identity from the main middleware; that is an identity the caller already holds.

### `tests/test_apikey_authorization.py` (CREATE)
```python
"""FEAT-138 — API keys authorize single requests and never open a session."""

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.backends.api import APIKeyAuth
from navigator_auth.decorators import allow_apikeys
from navigator_auth.exceptions import AuthExpired, InvalidAuth
from navigator_auth.libs.cipher import Cipher

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")

SECRET = "0123456789abcdef0123456789abcdef"
DEVICE = "11111111-2222-3333-4444-555555555555"


def make_key(user_id: int = 7, device_id: str = DEVICE) -> str:
    """Encode a key as the platform does; a Cipher instance encodes only once."""
    return Cipher(SECRET, type="AES").encode(json.dumps({"user_id": user_id, "device_id": device_id}))


@pytest.fixture
def api_key_row() -> dict:
    """A live auth.api_keys row."""
    return {
        "user_id": 7, "name": "ci", "device_id": DEVICE, "duration_days": 180,
        "expires_at": datetime.now(timezone.utc) + timedelta(days=180), "expired": False,
    }


@pytest.fixture
def expired_api_key_row(api_key_row) -> dict:
    """The same row, past its expiration."""
    return {**api_key_row, "expires_at": datetime.now(timezone.utc) - timedelta(days=1), "expired": True}


def make_backend(user: dict | None = None) -> APIKeyAuth:
    """APIKeyAuth without application wiring."""
    # FILL IN: object.__new__(APIKeyAuth); set logger, cipher, scheme, user_property, _user_attributes, _idp and
    # validate_user (AsyncMock returning an active user row with groups) — bounded by abstract.py:97-144


def make_request(row, *, handler, headers=None, path="/resource") -> web.Request:
    """A request whose app["authdb"] yields a connection with fetch_one -> row (or raising row)."""
    # FILL IN: follow _device_app in tests/test_jti_revocation_failures.py:179; set match_info.handler


# FILL IN one test per name — bounded by AC 1-3, 5, 7, 15:
#   test_authenticate_refuses_api_key          (header and query; remember() never awaited)
#   test_authorize_valid_key_no_session        (no session call; key value absent from userdata)
#   test_authorize_expired_key, test_authorize_revoked_or_unknown_key, test_authorize_db_error_fails_closed
#   test_middleware_denies_unmarked_route      (also with a Cookie and an Authorization header)
#   test_middleware_marked_route               (user groups, userdata, mechanism; ?apikey= stripped)
#   test_bearer_oauth_token_still_declined, test_device_jwt_refused_by_backend
```
**Why**: Pure unit tests: no Redis and no database. Set the cipher from `SECRET`; do not depend on `AUTH_TOKEN_SECRET` of the local environment.

### `tests/test_apikey_authenticate_bearer.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'async def test_authenticate_missing_attributes_still_invalid' <file>)
# REPLACE that test and its decorator
@pytest.mark.asyncio
async def test_authenticate_never_accepts_a_bearer():
    """Even a bearer that resolves to information is declined: this backend no longer logs anyone in."""
    backend = _backend()
    backend.get_token_info = AsyncMock(return_value={"user_id": 7, "device_id": "d"})
    assert await backend.authenticate(MagicMock()) is None
```
**Why**: `InvalidAuth` becomes an unused import in that file; remove it.

### FILL IN checklist
- [ ] `api.py` — user = await self.validate_user(userid=row["user_id"]); UserNotFound, a falsy user or
- [ ] `api.py` — merge user_id, device_id, duration_days, expires_at and "apikey_name" (= row["name"]) into
- [ ] `api.py` — keep the existing AuthExpired, AuthException and Exception clauses — bounded by "bearer
- [ ] `test_apikey_authorization.py` — object.__new__(APIKeyAuth); set logger, cipher, scheme, user_property, _user_attributes, _idp and
- [ ] `test_apikey_authorization.py` — follow _device_app in tests/test_jti_revocation_failures.py:179; set match_info.handler
- [ ] `test_apikey_authorization.py` — one test per name — bounded by AC 1-3, 5, 7, 15:

---

## Acceptance Criteria

- [ ] Login with a key raises 403 `apikey_login_disabled`; no session, no token (AC 1).
- [ ] A marked route is served without any session call; an unmarked one answers 403 `apikey_not_allowed` (AC 2, AC 3).
- [ ] Status and `code` match the spec §2 table; a database error answers 503 (AC 5, AC 7).
- [ ] A device JWT is refused; OAuth2 bearers are declined to the next backend (AC 15).
- [ ] The Validation Commands pass; `ruff check` reports nothing new on the changed Python files.
- [ ] No public symbol, file or dependency beyond the spec's Interface Skeletons and Edit Sites.

---

## Validation Commands

- `pytest tests/test_apikey_authorization.py -q`
- `pytest tests/test_apikey_authenticate_bearer.py -q`
- `pytest tests/test_resource_server_bearer.py -q`
- `pytest tests/test_oauth2_conformance.py -q`

---

## Test Specification

The scaffolds for `tests/test_apikey_authorization.py`, `tests/test_apikey_authenticate_bearer.py` are in the blueprint above; test names come from spec §4.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug disallow-auth-using-apikeys --feature-id FEAT-138`).
2. Read the spec; check that every `Depends-on` task is `"done"` in `sdd/tasks/index/disallow-auth-using-apikeys.json`.
3. Verify the Codebase Contract before writing code; correct it first if an anchor moved.
4. Set the task `"in-progress"` in the index and commit only that file.
5. Implement from the blueprint, run the Validation Commands, commit only the files listed above.
6. Close with `parrot sdd task close TASK-346 disallow-auth-using-apikeys verified`, fill in the Completion Note, commit the SDD state.

---

## Completion Note


- Task: TASK-346
- Feature: disallow-auth-using-apikeys
- Implementation SHA: e9ae6668051b42053c071ff87de50d84c3189d0d
- Closed at (UTC): 2026-12-26T18:26:40+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 227s · Tokens: n/a |
