# TASK-312: `TrocToken` backend: v2 login, replay and access middleware

**Feature**: FEAT-134 — TrocToken v2 — AES-256-GCM and mandatory key replacement
**Spec**: `sdd/specs/troctoken-v2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-311
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 3 (backend half) plus the two backend methods of Module 4. Both live in `backends/troc.py` and share
`get_payload` and `get_token`, whose contracts change here, so splitting them would leave the middleware broken
between tasks. Terminal dispatch in `auth.py` is TASK-313; the standalone middleware is TASK-314.

---

## Scope

**Ladder**: R7 · reuses login `navigator_auth/backends/troc.py:183` · est. ~80 LOC (M3) plus the backend part of M4

- Add `extract_troc_v2`, the only reader of a TrocToken credential.
- Replace the cipher with `self.codec`, built at startup; remove the legacy decoder, the JWT retry and the redirect.
- Resolve and authorize the subject by user id, then spend the `jti`, then open the session.
- Make `auth_middleware` accept only `access` credentials and leave the login endpoint alone.
- Convert the three TrocToken test files to v2 POST requests.

**NOT in scope**: `api_login` and `_login_token` (TASK-313). `middlewares/` (TASK-314). `gen_token` (TASK-315).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/troc.py` | MODIFY | Extractor, login, replay, middleware |
| `tests/test_troctoken_iat.py` | MODIFY | Drop legacy `TestBackendGetToken`; v2 `get_token` cases |
| `tests/test_troctoken_claims.py` | MODIFY | Claims through v2 login and access |
| `tests/test_troctoken_jti.py` | MODIFY | Single use with v2 tickets |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `30d8575` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers in files an earlier task edits will have moved: locate the anchor by its text.

### Verified Imports
```python
from ..libs.troc_keys import ACCESS, LOGIN, TrocKeyRing       # created by TASK-310
from ..libs.troctoken import TrocTokenCodec                     # created by TASK-311
from ..libs.token_replay import claim_jti                       # verified: navigator_auth/libs/token_replay.py:50
from .abstract import BaseAuthBackend, user_is_active           # verified: navigator_auth/backends/api.py:26
from ..exceptions import AuthException, FailedAuth, IdentityStoreUnavailable, InvalidAuth, UserNotFound  # verified: navigator_auth/backends/troc.py:14
```

### Existing Signatures to Use
```python
# navigator_auth/backends/abstract.py
async def validate_user(self, login: str = None, userid: int = None)                              # line 280
async def _reject_disabled(self, request: web.Request, userdata: dict, record: object) -> None    # line 311, FailedAuth 403
async def remember(self, request, identity, userdata, user, record=None)                          # line 338
async def verify_exceptions(self, request: web.Request) -> bool                                   # line 465
def sanitize(self, request)          # line 562, returns the request unchanged when BACKEND_QUERY_PARAMS is empty
def Unauthorized(self, reason, **kwargs) -> web.HTTPError                                         # line 277
# navigator_auth/libs/token_replay.py:50
async def claim_jti(pool, jti: str, issued_at: float, max_age: int, now=None) -> bool   # False when already used
# navigator_auth/backends/idp/__init__.py:136 — user_from_id raises UserNotFound or IdentityStoreUnavailable
# navigator_auth/conf.py:74 — "/api/v1/login" is on the default exclude list
```

### Does NOT Exist
- ~~`extract_troc_v2`~~ and ~~`TrocToken.codec`~~ — created here
- ~~`self.cypher`~~ — remove it; nothing may call `Cipher` from this module
- ~~a second replay store~~ — reuse `claim_jti` with a namespaced input

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/troc.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_iat.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_claims.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_jti.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/troc.py#TrocToken.on_startup",
    "sym:navigator_auth/backends/troc.py#TrocToken.get_payload",
    "sym:navigator_auth/backends/troc.py#TrocToken.get_token",
    "sym:navigator_auth/backends/troc.py#TrocToken._merge_claims",
    "sym:navigator_auth/backends/troc.py#TrocToken._consume_token",
    "sym:navigator_auth/backends/troc.py#TrocToken.authenticate",
    "sym:navigator_auth/backends/troc.py#TrocToken.check_credentials",
    "sym:navigator_auth/backends/troc.py#TrocToken.auth_middleware"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Order in `authenticate`: open, resolve user, check active and identity, spend `jti`, create session. A refused subject must not spend the ticket; a downstream failure must never unspend it.
- A refused subject (unknown, inactive, mismatched) raises `InvalidAuth` (401), the same as a bad token. A store failure raises `HTTPServiceUnavailable` (503).
- Log result codes and exception type names only: never a token, header, claim value or `str(err)`. Remove the `print(e)`.
- Keep the post-login body (session, `create_token`, `index_token`, expiry fields, callbacks) as it is, so the login JSON does not change.
- Compare the scheme case-insensitively, so `troctoken x` is still a Troc attempt and cannot fall through. Preserve the token’s case.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Add `extract_troc_v2` and use it in `get_payload` — *why*: one reader means no path can accept a query token.
2. Replace startup, `get_token` and `_consume_token` — *why*: they define the new trust boundary.
3. Rework `authenticate` and `check_credentials` — *why*: identity comes from the store by id, not from an email claim.
4. Rework `auth_middleware` — *why*: it must end at the first rejection instead of retrying the value as a JWT.
5. Convert the tests — *why*: legacy success cases must become rejections with equal v2 coverage.

### `navigator_auth/backends/troc.py` (MODIFY) — extractor and setup
```python
# occurrences: 1 (verified: grep -Fc 'class TrocToken(BaseAuthBackend):' navigator_auth/backends/troc.py)
# INSERT ABOVE `class TrocToken(BaseAuthBackend):` (verified: navigator_auth/backends/troc.py:46)
_SCHEME = "troctoken"
_LOGIN_PATH = "/api/v1/login"


def extract_troc_v2(request: web.Request) -> str | None:
    """Parse one TrocToken header. Decline unrelated traffic and reject ambiguous Troc inputs with 403.

    Raises:
        web.HTTPForbidden: A Troc attempt with duplicate Authorization headers, another
            selector, ``X-Token``, ``?auth=`` or a malformed value.
    """
    values = request.headers.getall(hdrs.AUTHORIZATION, [])
    selectors = request.headers.getall("X-Auth-Method", [])
    is_troc = any(value.strip().split(" ", 1)[0].lower() == _SCHEME for value in values)
    selected = any(value.strip().lower() == _SCHEME for value in selectors)
    if not is_troc and not selected:
        return None
    # FILL IN: raise web.HTTPForbidden(reason="Invalid TrocToken request") unless there is exactly one
    #   Authorization value "TrocToken <one nonempty value without spaces>", every selector (if any, at most
    #   one) is TrocToken, and neither X-Token nor the "auth" query member is present — bounded by spec §2
    #   Integration Points (login and middleware rows)
    return values[0].strip().split(" ", 1)[1]

# occurrences: 1 (verified: grep -Fc 'BACKEND_QUERY_PARAMS: frozenset = frozenset({"auth"})' navigator_auth/backends/troc.py)
# REPLACE the value and its comment `BACKEND_QUERY_PARAMS: frozenset = frozenset({"auth"})` (verified: navigator_auth/backends/troc.py:57)
    # The credential travels only in the Authorization header.
    BACKEND_QUERY_PARAMS: frozenset = frozenset()

# occurrences: 1 (verified: grep -Fc 'self.cypher: Cipher = None' navigator_auth/backends/troc.py)
# REPLACE `self.cypher: Cipher = None` (verified: navigator_auth/backends/troc.py:74)
        self.codec: Optional[TrocTokenCodec] = None

# occurrences: 1 (verified: grep -Fc 'self.cypher = Cipher(PARTNER_KEY, type=CYPHER_TYPE)' navigator_auth/backends/troc.py)
# REPLACE `self.cypher = Cipher(PARTNER_KEY, type=CYPHER_TYPE)` (verified: navigator_auth/backends/troc.py:79)
        self.codec = TrocTokenCodec(TrocKeyRing.from_config(), TROCTOKEN_MAX_AGE)
```
**Why**: `ConfigError` from the ring stops startup, which is the required fail-closed behaviour. Add `import json` (used by `_consume_token`). Drop the imports of `Cipher`, `orjson`, `PARTNER_KEY`, `CYPHER_TYPE`, `TROCTOKEN_REDIRECT_URI`, `TROCTOKEN_REQUIRE_JTI`, `check_issued_at`, `get_jti`, `get_session` and any other name left unused.

### `navigator_auth/backends/troc.py` (MODIFY) — credential methods of `TrocToken`
```python
# occurrences: 1 (verified: grep -Fc 'async def get_payload(self, request: web.Request):' navigator_auth/backends/troc.py)
# REPLACE this method and get_token `async def get_payload(self, request: web.Request):` (verified: navigator_auth/backends/troc.py:94)
    async def get_payload(self, request: web.Request):
        """Extract v2 header only and enforce login transport on login requests."""
        token = extract_troc_v2(request)
        if token is not None and request.path == _LOGIN_PATH:
            if request.method != hdrs.METH_POST or "redirect_uri" in request.query:
                raise web.HTTPForbidden(reason="Invalid TrocToken request")
        return token

    async def get_token(self, token: str, *, purpose: str) -> tuple[dict, int]:
        """Return validated claims and subject ID or raise InvalidAuth without plaintext."""
        claims = self.codec.open(token, purpose=purpose)
        return claims, int(claims["sub"])

    async def _authorized_user(self, request: web.Request, userid: int):
        """Return the active stored user *userid*, InvalidAuth when refused, 503 when unavailable."""
        try:
            user = await self.validate_user(userid=userid)
            if int(user[self.userid_attribute]) != userid or not user_is_active(user):
                raise InvalidAuth("Invalid Token")
            await self._reject_disabled(request, {"user_id": userid}, user)
            return user
        except (UserNotFound, FailedAuth, InvalidAuth):
            raise InvalidAuth("Invalid Token") from None
        except Exception as err:
            self.logger.error(f"TrocToken: identity unavailable: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err

# occurrences: 1 (verified: grep -Fc 'async def _consume_token(self, data: dict) -> None:' navigator_auth/backends/troc.py)
# REPLACE this method `async def _consume_token(self, data: dict) -> None:` (verified: navigator_auth/backends/troc.py:155)
    async def _consume_token(self, data: dict) -> None:
        """Require and atomically spend a scoped login jti. Reject reuse or return 503 on store failure."""
        scope = json.dumps(["troctoken-v2", data["iss"], data["purpose"], data["jti"]], separators=(",", ":"))
        try:
            first_use = await claim_jti(self._pool, scope, float(data["iat"]), TROCTOKEN_MAX_AGE)
        except Exception as err:
            self.logger.error(f"TrocToken: cannot record token use: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Token storage unavailable") from err
        if not first_use:
            self.logger.warning("TrocToken: rejected an already used token")
            raise InvalidAuth("Invalid Token")
```
**Why**: The JSON array is an unambiguous encoding, and it leaves out `kid` so a rotation cannot make a spent ticket usable again. `_authorized_user` is shared by login and access.

### `navigator_auth/backends/troc.py` (MODIFY) — authenticate and middleware
```python
# occurrences: 1 (verified: grep -Fc 'async def authenticate(self, request):' navigator_auth/backends/troc.py)
# REPLACE everything above "userdata = self.get_userdata(user)" in `async def authenticate(self, request):` (verified: navigator_auth/backends/troc.py:183)
    async def authenticate(self, request):
        """Resolve and authorize a login subject before consumption and session issue. Deny invalid credentials."""
        token = await self.get_payload(request)
        if not token:
            raise InvalidAuth("Invalid Token")
        data, userid = await self.get_token(token, purpose=LOGIN)
        user = await self._authorized_user(request, userid)
        await self._consume_token(data)
        # Keep the rest of the method, except:
        # FILL IN: delete the redirect_uri branch and the "qs" variable — bounded by AC6
        # FILL IN: replace logger.exception(...) and str(err) with the exception type name — bounded by AC6

# occurrences: 1 (verified: grep -Fc 'async def check_credentials(self, request: web.Request, username: str, data: dict):' navigator_auth/backends/troc.py)
# REPLACE this method `async def check_credentials(self, request: web.Request, username: str, data: dict):` (verified: navigator_auth/backends/troc.py:263)
    async def check_credentials(self, request: web.Request, userid: int, data: dict):
        """Require the active matching user from storage, deny mismatch, propagate unavailable storage as 503."""
        user = await self._authorized_user(request, userid)
        userdata = self.get_userdata(user)
        userdata[AUTH_SESSION_OBJECT] = self._merge_claims(userdata[AUTH_SESSION_OBJECT], data)
        return user, userdata

# occurrences: 1 (verified: grep -Fc 'Description: Basic Authentication for Partner Token Auth.' navigator_auth/backends/troc.py)
# REPLACE the method body below this docstring `Description: Basic Authentication for Partner Token Auth.` (verified: navigator_auth/backends/troc.py:290)
        if request.path == _LOGIN_PATH or await self.verify_exceptions(request):
            return await handler(request)
        token = await self.get_payload(request)
        if token is None:
            return await handler(request)
        try:
            data, userid = await self.get_token(token, purpose=ACCESS)
            user, userdata = await self.check_credentials(request, userid, data)
            usr = await self.create_user(userdata[AUTH_SESSION_OBJECT])
            usr.id = user[self.username_attribute]
            usr.set(self.username_attribute, user[self.username_attribute])
        except AuthException:
            self.logger.warning("TrocToken: rejected an access credential")
            raise self.Unauthorized(reason="Invalid Token") from None
        self._set_user_request(request, usr, mechanism=AUTH_MECHANISM_PARTNER)
        return await handler(self.sanitize(request))
```
**Why**: `except AuthException` is the end of the attempt: no JWT decode and no session lookup follow. `verify_exceptions` already covers OPTIONS and the exclude list. `_merge_claims` keeps its body; set `_EXPECTED_CLAIMS` to the seven protocol names so they are never logged as ignored.

### `tests/test_troctoken_iat.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'class TestBackendGetToken:' tests/test_troctoken_iat.py)
# REPLACE this class, the "backend" fixture and _mint `class TestBackendGetToken:` (verified: tests/test_troctoken_iat.py:79)
class TestBackendGetToken:
    # FILL IN: a TrocToken.__new__ instance with obj.codec = the codec fixture of TASK-311:
    #   the login vector returns (claims, 42); access purpose, a legacy RNC hex token and "deadbeef"
    #   raise InvalidAuth("Invalid Token") — bounded by AC1 and AC5
    ...
```
**Why**: `get_token` keeps its place in this file but now has one strict success path. Mint the legacy input with `Cipher(KEY, type="RNC")`, in tests only.

### `tests/test_troctoken_claims.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'class TestSessionClaims:' tests/test_troctoken_claims.py)
# KEEP the class; change the fixture and request helper it uses `class TestSessionClaims:` (verified: tests/test_troctoken_claims.py:79)
# FILL IN: backend fixture — obj.codec from a two-key ring instead of obj.cypher; stub _consume_token,
#   _reject_disabled and validate_user (returns RECORD, user_id 42)
# FILL IN: _request(backend, claims, purpose) seals claims with test-only AESGCM and returns
#   POST /api/v1/login (login) or GET /resource (access) with "Authorization: TrocToken <jwe>"
# FILL IN: HOSTILE claims never change privileges; display claims pass; "store" stays out even when configured
#   — bounded by AC5 and spec §2 wire rule 5
```
**Why**: `test_configured_claim` must now expect `store` to be dropped, because a setting can no longer widen the allowed claims.

### `tests/test_troctoken_jti.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'async def test_gen_token_is_accepted_once(backend, monkeypatch):' tests/test_troctoken_jti.py)
# REMOVE this test (TASK-315 adds the v2 one); convert the fixture and TestLogin `async def test_gen_token_is_accepted_once(backend, monkeypatch):` (verified: tests/test_troctoken_jti.py:190)
# FILL IN: tickets from backend.codec.issue_troc_login(42), sent as POST with the TrocToken header
# FILL IN: 8 concurrent uses across two backend instances -> 1 success; same jti under a rotated kid -> InvalidAuth
# FILL IN: unknown, inactive and mismatched users -> InvalidAuth and the ticket is still usable afterwards
# FILL IN: identity outage and Redis outage -> HTTPServiceUnavailable, remember not awaited
# FILL IN: failure after consumption leaves the ticket spent
# FILL IN: GET, ?auth=, X-Token, redirect_uri, duplicate headers, conflicting X-Auth-Method -> HTTPForbidden
# FILL IN: an access token never logs in, a login ticket never passes auth_middleware, and access does not call claim_jti
#   — bounded by AC1, AC4, AC5; delete the two tests about a missing optional jti
```
**Why**: The `pool` fixture and the `get_jti`/`claim_jti` unit tests stay as they are. Duplicate headers need a `CIMultiDict` passed to `make_mocked_request`.

### FILL IN checklist
- [ ] `troc.py::extract_troc_v2` — ambiguity rules; bounded by spec §2 Integration Points
- [ ] `troc.py::authenticate` — remove redirect and unsafe logging; bounded by AC6
- [ ] Three test files — v2 conversions; bounded by AC1, AC4 and AC5

---

## Acceptance Criteria

- [ ] No legacy decoder, JWT retry or redirect remains in `backends/troc.py` (spec AC1).
- [ ] One login succeeds under concurrent use, also across a key rotation (spec AC4).
- [ ] Login and access credentials are mutually exclusive (spec AC5).
- [ ] No token, claim value or library error text is logged (spec AC6).

---

## Validation Commands

- `pytest tests/test_troctoken_iat.py -q`
- `pytest tests/test_troctoken_claims.py -q`
- `pytest tests/test_troctoken_jti.py -q`
- `pytest tests/test_jti_revocation_failures.py -q`

---

## Test Specification

See the three test blocks. `tests/test_troctoken_jti.py` needs the live Redis at `REDIS_AUTH_URL`. `make_mocked_request` supplies a mock app, so stub `_reject_disabled` with `AsyncMock()` except where it is under test.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug troctoken-v2 --feature-id FEAT-134`).
2. Read the spec §2 and this task's module in §3; check that every Depends-on task is `"done"` in `sdd/tasks/index/troctoken-v2.json`.
3. Re-verify the Codebase Contract, then implement from the blueprint and complete every `# FILL IN:`.
4. `source .venv/bin/activate` before any Python command; run the Validation Commands.
5. Commit only the files listed above; close with `parrot sdd task close TASK-312 troctoken-v2 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-312
- Feature: troctoken-v2
- Implementation SHA: 677905fad1c3bb9f2a8c91cc807dd9e4aee5efba
- Closed at (UTC): 2026-12-26T16:37:04+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 726.9s · Tokens: n/a |
