# TASK-460: Accept the API-key JWT as a presented key in `APIKeyAuth`

**Feature**: FEAT-153 — API key as a Bearer JWT
**Spec**: `sdd/specs/apikey-bearer-jwt.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-457, TASK-459
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4 and §2 "Route before verifying" / "Verification". `APIKeyAuth._explicit_key` is the
single reader of a presented key; giving it a third transport, `"bearer"`, makes the JWT enter
`_apikey_request` from every caller with no change of their own: the backend middleware, the resource
middleware, `get_payload` (login refusal) and the fail-closed branch without the backend. The JWT is then
judged against its row exactly like the opaque key, plus the `jti` comparison.

This is the security path of the feature. Do not widen it: four methods change, nothing else.

---

## Scope

**Ladder**: R7 · reuses `APIKeyAuth._apikey_request` (`navigator_auth/backends/api.py:445`) · est. 35 LOC

- `_explicit_key`: return `("bearer", token)` for a single `Authorization: Bearer` header whose token
  has `typ` `apikey+jwt`. Precedence stays `X-API-KEY`, then `?apikey=`, then the bearer.
- `_decode_key`: an API-key JWT is decoded with `decode_apikey_jwt` and never tried as an opaque key.
- `_load_key_row`: also select `jti`.
- `authorize`: for a JWT, require the row's `jti` to be set and equal to the token's
  (`hmac.compare_digest`); answer `apikey_expired` when the row **or** the token is expired.
- Write `tests/test_apikey_bearer_jwt.py`.

**NOT in scope**: `_apikey_request`, `resource_key`, `get_payload`, `auth_middleware`, `authenticate`,
`get_token_info`, `check_token_info`, `_record_usage` and every method of `AuthHandler` — their code
does not change. No new refusal code. `check_token_info` failing open on a database error is a spec
Non-Goal.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/api.py` | MODIFY | Four methods of `APIKeyAuth` |
| `tests/test_apikey_bearer_jwt.py` | CREATE | Unit and integration tests |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from ..libs.apikey_jwt import decode_apikey_jwt, is_apikey_jwt    # created by TASK-457
from aiohttp import hdrs                                          # already imported: navigator_auth/backends/api.py:13
import hmac                                                       # already imported: navigator_auth/backends/api.py:10
# tests
from navigator_auth import conf
from navigator_auth.backends.api import _APIKEY_ROW, RESOURCE_AUTH_DONE, APIKeyAuth
from navigator_auth.conf import AUTH_API_KEY_IDENTITY_KEY, AUTH_MECHANISM_APIKEY, AUTH_MECHANISM_KEY
from navigator_auth.libs.apikey_jwt import APIKEY_JWT_TYP, apikey_jwt_key, encode_apikey_jwt
from tests.test_apikey_authorization import (       # helpers and fixtures; importing a fixture by name activates it here
    DEVICE, SECRET, api_key_row, apikey_app, body, expired_api_key_row, make_backend, make_key,
    make_request, marked_handler, no_session, plain_handler, _create_key,
)
from tests.test_apikey_basic_transport import KEY, _basic, _row, env, resource_app
```

### Existing Signatures to Use
```python
# navigator_auth/libs/apikey_jwt.py (TASK-457)
def is_apikey_jwt(token: str) -> bool
def decode_apikey_jwt(token: str) -> dict | None       # {"user_id": int, "device_id": str, "jti": str, "expired": bool}
def encode_apikey_jwt(*, user_id, device_id, jti, expires_at) -> str

# navigator_auth/backends/api.py — class APIKeyAuth (line 98)
@staticmethod
def _explicit_key(request) -> tuple[str | None, str | None]:        # line 143; `return "query", ...` at 148; `return None, None` at 149
def resource_key(self, request, *, basic: bool):                    # line 151 — refuses >1 Authorization header; returns _explicit_key's pair when it has one (166-168)
async def get_payload(self, request):                               # line 177 — _explicit_key hit ⇒ ["api", key] (181-184)
def _decode_key(self, token: str) -> Optional[dict]:                # line 269; docstring 270; `try:` 271
async def _load_key_row(self, request, payload, any_state=False):   # line 277; SELECT list at 284
async def authorize(self, request, *, token=None):                  # line 292
#   317: request[_APIKEY_ROW] = {**payload, "name": None}
#   324: stored = row.pop("api_key", None) if row else None
#   325: if row is None or (stored and not hmac.compare_digest(stored.encode(), token.encode())):
#   326:     raise _coded(InvalidAuth("API Key: Invalid Token", status=401), "apikey_invalid")
#   328: if row["expired"]:
#   329:     raise _coded(AuthExpired("API Key expired", status=401), "apikey_expired")
async def authenticate(self, request):                              # line 355 — mech "api" ⇒ 403 apikey_login_disabled
async def auth_middleware(self, request, handler):                  # line 400 — `transport, token = self._explicit_key(request)` at 412
async def _apikey_request(self, request, handler, token, *, transport="header"):   # line 445 — every non-"basic" transport shares the opt-in rule (456-465)
async def _record_usage(self, request, outcome, userdata, status, *, transport="header"):  # line 514 — fields listed explicitly (539-554)

# navigator_auth/auth.py — unchanged, relied upon
async def resource_middleware(self, request, handler):   # line 2258 — backend.resource_key at 2282; _apikey_request with RESOURCE_AUTH_DONE at 2290-2294
async def _auth_middleware(self, request, handler):      # line 2465 — skips RESOURCE_AUTH_DONE (2477) and the bearer of an API-key request (2485)

# tests/test_apikey_authorization.py
def make_backend(user=None) -> APIKeyAuth:               # line 76 — cipher built from SECRET
def make_request(row, *, handler, headers=None, path="/resource", remote="127.0.0.1"):   # line 102 — fetch_one returns `row`
# fixture apikey_app (line 600): yields (client, auth, store); routes /apikey/marked, /apikey/plain, /api/v1/api_keys;
#   module-scoped: tests using it need @pytest.mark.asyncio(loop_scope="module"); after TASK-459 the
#   create response carries "jwt" and FakeKeyStore stores and returns "jti".
# tests/test_apikey_basic_transport.py
def _row(**changes) -> dict:                             # line 58 — the store's single row; no "jti" unless passed
# fixture env (line 185): SimpleNamespace(client, auth, backend, store, audit, app); BasicAuth + APIKeyAuth;
#   routes /res/basic (Basic only), /res/both (Basic + API keys), /res/header (API keys), /res/plain; env.store.row is replaceable.
```

### Does NOT Exist
- ~~a `"bearer"` transport in `_explicit_key`~~ — this task adds it
- ~~`APIKeyAuth._jwt_key`~~ or any signing state on the backend — the codec derives the key per call
- ~~a new refusal code~~ — only `apikey_invalid`, `apikey_expired`, `apikey_not_allowed`,
  `apikey_login_disabled`, `user_disabled`, `unavailable`
- ~~a change in `navigator_auth/auth.py`~~ — none is needed; do not edit it
- ~~`jti` in the usage record~~ — `_record_usage` must not gain a field
- ~~`self._idp.decode_token` on an API-key JWT~~ — it must never be called for one

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/backends/api.py", "action": "MODIFY"},
    {"path": "tests/test_apikey_bearer_jwt.py", "action": "CREATE"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/api.py#APIKeyAuth._explicit_key",
    "sym:navigator_auth/backends/api.py#APIKeyAuth._decode_key",
    "sym:navigator_auth/backends/api.py#APIKeyAuth._load_key_row",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.authorize"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- **Fail closed.** A token whose `typ` is `apikey+jwt` is a presented API key from that point on: it is
  authorized or the request ends. It must never be handed to another verifier.
- **`typ` is read unverified** and only routes; the signature decides.
- **A row without `jti` accepts no JWT** and keeps accepting its opaque key (spec AC5).
- **Opaque keys keep their rule**: a row that stores no `api_key` still accepts a decryptable key
  (`stored and not compare` — line 325). Do not tighten it here.
- `_explicit_key` stays a `@staticmethod` and must not raise.
- Existing tests of `tests/test_apikey_authorization.py`, `tests/test_apikey_authenticate_bearer.py`,
  `tests/test_apikey_basic_transport.py` and `tests/test_resource_server_bearer.py` pass unmodified (spec AC8).

### References in Codebase
- `navigator_auth/backends/api.py:151-175` — `resource_key`, the header rules already in force
- `tests/test_apikey_basic_transport.py:203-281` — integration tests over the real middleware chain
- `tests/test_apikey_authorization.py:236-266` — middleware unit tests

---

## Implementation Blueprint

### Steps (in order)
1. Add the import and edit `_explicit_key` — *why*: it is the only place a bearer becomes a key.
2. Edit `_decode_key`, `_load_key_row`, `authorize` — *why*: the row, not the token, decides.
3. Update the docstrings of `_explicit_key`, `resource_key` and `_decode_key` to name the `"bearer"` transport.
4. Create `tests/test_apikey_bearer_jwt.py`; complete every stub.
5. Run every Validation Command.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'from ..libs.cipher import Cipher' navigator_auth/backends/api.py)
# BEFORE — insert above `from ..libs.cipher import Cipher` (verified: navigator_auth/backends/api.py:21)
from ..libs.apikey_jwt import decode_apikey_jwt, is_apikey_jwt

# occurrences: 1 (verified: grep -cF '            return "query", request.rel_url.query["apikey"]' navigator_auth/backends/api.py)
# AFTER — insert below `            return "query", request.rel_url.query["apikey"]` (verified: api.py:148),
#         before the `return None, None` of _explicit_key (api.py:149)
        authorization = request.headers.getall(hdrs.AUTHORIZATION, [])
        if len(authorization) == 1:
            words = authorization[0].split(None, 1)
            if len(words) == 2 and words[0].lower() == "bearer" and is_apikey_jwt(words[1].strip()):
                return "bearer", words[1].strip()
```
```python
# occurrences: 1 (verified: grep -cF '"""Return {"user_id", "device_id"} from an API key, or None when it is not one."""' navigator_auth/backends/api.py)
# AFTER — insert below that docstring (verified: api.py:270), above the `try:` of _decode_key
        if is_apikey_jwt(token):
            # Never tried as an opaque key: a typed token is verified as a JWT or refused.
            return decode_apikey_jwt(token)

# occurrences: 1 — REPLACE `         SELECT user_id, name, device_id, api_key, duration_days, expires_at,` (verified: api.py:284)
         SELECT user_id, name, device_id, api_key, jti, duration_days, expires_at,
```
```python
# occurrences: 1 each (verified with grep -cF on navigator_auth/backends/api.py)
# REPLACE lines 324-325:
#     stored = row.pop("api_key", None) if row else None
#     if row is None or (stored and not hmac.compare_digest(stored.encode(), token.encode())):
        stored = row.pop("api_key", None) if row else None
        stored_jti = row.pop("jti", None) if row else None
        if "jti" in payload:
            # A JWT is valid only for the row it was issued with; a row without a jti accepts none.
            issued = bool(stored_jti) and hmac.compare_digest(stored_jti.encode(), payload["jti"].encode())
        else:
            issued = not stored or hmac.compare_digest(stored.encode(), token.encode())
        if row is None or not issued:

# REPLACE `        if row["expired"]:` (verified: api.py:328)
        if row["expired"] or payload.get("expired"):
```
**Why**: `_decode_key` returns `"jti"` only for a JWT, so `"jti" in payload` tells the two forms apart
without re-reading the token. `row.pop("jti", None)` runs for both forms so the column never reaches
`userdata`. The `raise` lines that follow each condition are unchanged. Keep the comment at line 323.

### `tests/test_apikey_bearer_jwt.py` (CREATE)
```python
"""FEAT-153 — an API key presented as a Bearer JWT is judged like the opaque key of its row."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import jwt
import pytest
from aiohttp import web

from navigator_auth import conf
from navigator_auth.backends.api import _APIKEY_ROW, APIKeyAuth
from navigator_auth.conf import AUTH_API_KEY_IDENTITY_KEY, AUTH_MECHANISM_APIKEY, AUTH_MECHANISM_KEY
from navigator_auth.libs.apikey_jwt import APIKEY_JWT_TYP, encode_apikey_jwt
from tests.test_apikey_authorization import (  # noqa: F401  (fixtures are used by name)
    DEVICE,
    SECRET,
    _create_key,
    api_key_row,
    apikey_app,
    body,
    expired_api_key_row,
    make_backend,
    make_key,
    make_request,
    marked_handler,
    no_session,
    plain_handler,
)
from tests.test_apikey_basic_transport import KEY, _row, env, resource_app  # noqa: F401

# FILL IN: copy the module-level `pytestmark` of tests/test_apikey_basic_transport.py if it sets the
#   asyncio mode or warning filters the `env` tests rely on.

JTI = "issued-jti"


@pytest.fixture(autouse=True)
def device_secret():
    """Sign with the secret the fakes use; the codec reads the setting at call time."""
    with patch("navigator_auth.conf.AUTH_DEVICE_API_KEY", SECRET):
        yield


def make_jwt(*, user_id=7, device_id=DEVICE, jti=JTI, expires_in=timedelta(days=30)) -> str:
    return encode_apikey_jwt(
        user_id=user_id, device_id=device_id, jti=jti, expires_at=datetime.now(timezone.utc) + expires_in
    )


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# --- unit: _explicit_key -------------------------------------------------------------------------


def test_explicit_key_bearer():
    # FILL IN (parametrize): ("bearer", token) for bearer(make_jwt()) and for scheme "bearer"/"BEARER";
    #   (None, None) for a session-style JWT (typ "JWT"), "Bearer garbage", a Basic header, and two
    #   Authorization headers; "header" wins when X-API-KEY is also present; "query" wins for ?apikey=.
    #   Build requests with make_request(None, handler=plain_handler(), headers=..., path=...) — spec §4.
    raise NotImplementedError


# --- unit: authorize -----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_authorize_jwt_allowed(api_key_row, no_session):
    row = {**api_key_row, "jti": JTI, "api_key": make_key()}
    request = make_request(row, handler=marked_handler(), headers=bearer(make_jwt()))
    userdata = await make_backend().authorize(request)
    assert userdata["auth_method"] == "apikey"
    assert request[AUTH_API_KEY_IDENTITY_KEY] == (7, DEVICE)
    assert "jti" not in userdata and "jti" not in str(userdata)
    no_session.assert_not_awaited()


@pytest.mark.asyncio
async def test_authorize_jwt_refused():
    # FILL IN (parametrize row, token, expected code — every case raises with that `.code`):
    #   another jti on the row            -> apikey_invalid
    #   row["jti"] is None                -> apikey_invalid   (and the opaque key of that row is still accepted: AC5)
    #   row is None (revoked or unknown)  -> apikey_invalid
    #   expired row (expired_api_key_row) -> apikey_expired
    #   live row, token past its exp      -> apikey_expired
    #   make_request(RuntimeError(...))   -> web.HTTPServiceUnavailable
    #   a token signed with conf.SECRET_KEY and typ APIKEY_JWT_TYP -> apikey_invalid, and
    #     backend._idp.decode_token was never called
    raise NotImplementedError


# --- middleware over the real chain (BasicAuth + APIKeyAuth): tests/test_apikey_basic_transport.py `env` ---


async def test_bearer_jwt_routes(env):
    env.store.row = _row(jti=JTI)
    token = make_jwt(expires_in=timedelta(days=30))
    # FILL IN: /res/header -> 200, mechanism AUTH_MECHANISM_APIKEY, identity [7, DEVICE], same body as
    #   the same request with {"X-API-KEY": KEY} except nothing; one audit record with transport=bearer
    #   and outcome=allowed (see test_explicit_key_audit_transport, tests/test_apikey_basic_transport.py:239).
    #   /res/both (a resource route) -> 200 through resource_middleware.
    #   /res/plain and /res/basic -> 403 apikey_not_allowed, recorded. — spec AC6
    raise NotImplementedError


async def test_explicit_key_keeps_identity_over_jwt(env):
    # FILL IN: X-API-KEY: KEY plus the JWT of ANOTHER device (store row is KEY's) -> 200 as KEY's identity;
    #   X-API-KEY: "garbage" plus a valid JWT -> 401 apikey_invalid (the explicit key is the one judged).
    raise NotImplementedError


async def test_forged_typ_with_session_key(env):
    env.store.row = _row(jti=JTI)
    claims = {"user_id": 7, "device_id": DEVICE, "jti": JTI, "aud": "apikey",
              "exp": datetime.now(timezone.utc) + timedelta(days=1)}
    forged = jwt.encode(claims, conf.SECRET_KEY, algorithm="HS256", headers={"typ": APIKEY_JWT_TYP})
    resp = await env.client.get("/res/header", headers=bearer(forged))
    assert (resp.status, (await resp.json())["code"]) == (401, "apikey_invalid")
    assert env.app["calls"] == []


async def test_other_bearers_unchanged(env):
    # FILL IN: "Bearer garbage" and a SECRET_KEY-signed JWT with the default typ on /res/header answer
    #   what they answer on `dev` before this task (record the status and code from the existing
    #   behaviour first; do not assert a new one) and write no apikey_usage record — spec AC8.
    raise NotImplementedError


# --- endpoint flow: tests/test_apikey_authorization.py `apikey_app` --------------------------------


@pytest.mark.asyncio(loop_scope="module")
async def test_created_jwt_authorizes_and_dies_with_the_key(apikey_app):
    client, _, store = apikey_app
    created = await _create_key(client, "bearer")
    # FILL IN: GET /apikey/marked with bearer(created["jwt"]) -> 200 and the same JSON as with
    #   {"X-API-KEY": created["api_key"]}; /apikey/plain -> 403 apikey_not_allowed;
    #   POST /api/v1/login with the JWT -> 403 (and with X-Auth-Method: APIKeyAuth the reason
    #   "API Keys cannot be used to log in", as test_login_with_apikey_is_refused does, lines 672-706);
    #   then DELETE /api/v1/api_keys/<device_id> with cookies={"test_session": "owner"} and the JWT -> 401 apikey_invalid.
    #   Expiry: set store.rows[...]["expires_at"] to the past for a second key -> its JWT -> 401 apikey_expired.
    raise NotImplementedError
```
**Why this shape**: unit tests pin the decision table of `authorize`; the `env` tests prove the JWT
passes the real chain (`resource_middleware` → `APIKeyAuth` → `AuthHandler.auth_middleware`) with
`BasicAuth` also registered; the `apikey_app` test proves the token the endpoint returns is the one the
backend accepts. Do not edit the two helper test modules — TASK-459 already taught their fakes `jti`
(`env`'s store takes it through `_row(jti=...)`).

### FILL IN checklist
- [ ] `pytestmark` — copied only if the source module needs it
- [ ] `test_explicit_key_bearer` — every case; precedence
- [ ] `test_authorize_jwt_refused` — every case; AC5, AC6
- [ ] `test_bearer_jwt_routes` — marked, resource, unmarked; usage record `transport=bearer`; AC6
- [ ] `test_explicit_key_keeps_identity_over_jwt`
- [ ] `test_other_bearers_unchanged` — existing behaviour, measured first; AC8
- [ ] `test_created_jwt_authorizes_and_dies_with_the_key` — create, use, login refusal, revoke, expiry; AC7

---

## Acceptance Criteria

- [ ] Spec AC5: only the stored `jti` is accepted; a row with `jti` NULL accepts no JWT and still accepts its opaque key
- [ ] Spec AC6: JWT and opaque key of one row get the same decision on every route; the usage record differs only in `transport`
- [ ] Spec AC7: `/api/v1/login` refuses the JWT with `apikey_login_disabled`
- [ ] Spec AC8: every other bearer behaves as before; the four existing test files pass unmodified
- [ ] A JWT signed with `SECRET_KEY` and `typ` `apikey+jwt` answers 401 `apikey_invalid` and no handler runs
- [ ] `git diff --stat` shows only `navigator_auth/backends/api.py` and `tests/test_apikey_bearer_jwt.py`
- [ ] All Validation Commands pass; `darker` reports nothing on the changed files

---

## Validation Commands

- `pytest tests/test_apikey_bearer_jwt.py -q`
- `pytest tests/test_apikey_authorization.py -q`
- `pytest tests/test_apikey_authenticate_bearer.py -q`
- `pytest tests/test_apikey_basic_transport.py -q`
- `pytest tests/test_resource_server_bearer.py -q`
- `pytest tests/test_resource_credentials_markers.py -q`
- `pytest tests/test_auth_middleware_mechanism.py -q`

---

## Test Specification

The scaffold is the `tests/test_apikey_bearer_jwt.py` block of the blueprint.

---

## Agent Instructions

1. Work in the FEAT-153 feature worktree
   (`parrot sdd worktree ensure --slug apikey-bearer-jwt --feature-id FEAT-153`), never on `dev`.
2. Read spec §2 Overview in full and §7 Known Risks. Check TASK-457 and TASK-459 are `done` in
   `sdd/tasks/index/apikey-bearer-jwt.json`.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Implement from the blueprint, complete every `FILL IN`, run the Validation Commands one file at a
   time (the one-process suite hangs in this repository).
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-460 apikey-bearer-jwt verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-460
- Feature: apikey-bearer-jwt
- Implementation SHA: d0cb0a1617c217a89b5f89ed458bc13f4860ba21
- Closed at (UTC): 2026-12-31T19:27:25+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol · Attempts: 2 · Duration: 443s · Tokens: n/a |
