# TASK-433: Standalone token consumers refuse impersonation

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-427
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 6, "Selection and refusal" (G4, AC7). An impersonation credential is valid only where the record can be
checked: the main auth middleware. Every other consumer of a Navigator JWT must refuse one, because a signature cannot
show that the impersonation was ended. This task also removes the two places where the identity provider logs decoded
claims or user data.

---

## Scope

**Ladder**: R7 (M6, part 1 of 5) · reuses `IdentityProvider.decode_token(issuer=)` (navigator_auth/backends/idp/__init__.py:536) · est. ~30 of ~160 LOC

- `IdentityProvider.decode_token` no longer logs the payload; `user_from_id` logs the numeric id and the exception type only.
- `APIKeyAuth.check_credentials` declines (returns `False`) a bearer that verifies under the dedicated issuer; every other error is unchanged.
- OAuth2 userinfo, introspection and fallback authentication refuse a payload marked `act` or `impersonation_id`.
- `JWTStrategy.validate` refuses the dedicated issuer, and marked payloads when it verifies with Navigator's own key.
- Tests in `tests/test_jwt_issuer.py` and `tests/test_apikey_authenticate_bearer.py`.

**NOT in scope**: accepting the dedicated issuer anywhere (TASK-434); `get_token_info` (stays strict); ticket bearer validation in the main middleware (TASK-439).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/idp/__init__.py` | MODIFY | redact two log sites |
| `navigator_auth/backends/api.py` | MODIFY | narrow decline in `check_credentials` |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | three refusals |
| `navigator_auth/middlewares/strategies.py` | MODIFY | refusal in `JWTStrategy.validate` |
| `tests/test_jwt_issuer.py` | MODIFY | strategy, logging tests |
| `tests/test_apikey_authenticate_bearer.py` | MODIFY | decline tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from navigator_auth.conf import IMPERSONATION_ISSUER                 # created by TASK-427 ("urn:Navigator:impersonation")
from navigator_auth.exceptions import InvalidIssuer                  # verified: navigator_auth/exceptions.py:161 (subclass of InvalidAuth)
from navigator_auth.backends.api import APIKeyAuth                   # verified: tests/test_apikey_authenticate_bearer.py:7
from navigator_auth.middlewares.strategies import JWTStrategy        # verified: tests/test_jwt_issuer.py:30
from navigator_auth.backends.idp import IdentityProvider             # verified: tests/test_jwt_issuer.py:14
# navigator_auth/backends/api.py:24 today:  from ..exceptions import AuthException, InvalidAuth, FailedAuth, AuthExpired, UserNotFound
# navigator_auth/middlewares/strategies.py:10 today:  from navigator_auth.conf import AUTH_TOKEN_ISSUER, SECRET_KEY
```

### Existing Signatures to Use
```python
# navigator_auth/backends/idp/__init__.py
async def user_from_id(self, uid: int, *, conn: Any = None) -> Identity:   # line 139; log sites at lines 166, 167, 172
def decode_token(self, code: str, issuer: str = None, audience=None):      # line 536; returns [tenant, payload]; raises InvalidIssuer; debug log at line 602

# navigator_auth/backends/api.py
async def get_token_info(self, request, mech: str, token: str) -> dict:    # line 214; calls self._idp.decode_token(token); re-raises FailedAuth/AuthExpired/InvalidAuth
async def check_credentials(self, request: web.Request):                   # line 386; returns False ("decline") or raises

# navigator_auth/backends/oauth2/backend.py — the three decode sites
#   line 3570   _, payload = self._idp.decode_token(token)            userinfo: errors answer self._error_response("invalid_token", ..., status=401)
#   line 3895   _, token_payload = self._idp.decode_token(token)      introspect: inactive is JSONResponse({"active": False}, status=200)
#   line 4612   _, payload = self._idp.decode_token(code=token)       authenticate: raises InvalidAuth(..., status=401)

# navigator_auth/middlewares/strategies.py
class JWTStrategy:  # __init__ sets self._secret, self._algorithm, self._issuer (line 201-205)
    async def validate(self, token: str, scheme: str | None, app) -> Any:  # line 220; `payload = jwt.decode(` at line 236
```

### Does NOT Exist
- ~~`IdentityProvider.decode_impersonation`~~ — use `decode_token(token, issuer=IMPERSONATION_ISSUER)`
- ~~routing by unverified claims (`jwt.get_unverified_header`, `options={"verify_signature": False}`)~~ — never
- ~~`APIKeyAuth` establishing an identity for the impersonation bearer~~ — it only declines; the main middleware authenticates
- ~~a relaxed issuer check in `get_token_info`~~ — it stays strict for login

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/idp/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/api.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/middlewares/strategies.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_jwt_issuer.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_apikey_authenticate_bearer.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.user_from_id",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.decode_token",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.check_credentials",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.get_token_info",
    "sym:navigator_auth/middlewares/strategies.py#JWTStrategy.validate"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- `check_credentials`: catch `InvalidIssuer` before the general `AuthException`. Decline only when the same identity provider verifies the token under `IMPERSONATION_ISSUER`; when that second decode fails for any reason, re-raise the ORIGINAL `InvalidIssuer`.
- Introspection answers `{"active": false}`; userinfo answers 401 `invalid_token`; fallback authentication raises `InvalidAuth` with status 401.
- `JWTStrategy` with a custom secret keeps accepting foreign tokens that happen to carry `act` (it is the RFC 8693 actor claim); only the dedicated issuer is always refused.
- Never log a token, a payload or a user record.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Redact the identity provider logs — *why*: decoded claims of both profiles were written at debug level (spec §7 logging rule).
2. Add the decline to `APIKeyAuth.check_credentials` — *why*: with `APIKeyAuth` installed its middleware runs first and would answer 401 `invalid_issuer` before the main middleware sees the bearer.
3. Refuse marked payloads at the three OAuth2 sites and in `JWTStrategy` — *why*: these consumers accept a signature alone and cannot observe an ending.
4. Add the tests; run the Validation Commands.

### `navigator_auth/backends/idp/__init__.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'self.logger.debug(f"Decoded Token: {payload!s}")' navigator_auth/backends/idp/__init__.py)
# REPLACE `self.logger.debug(f"Decoded Token: {payload!s}")` (verified: navigator_auth/backends/idp/__init__.py:602) — delete the line; `return [tenant, payload]` stays

# occurrences: 2 (verified: grep -cF 'self.logger.error(f"Invalid User Information {search!s}: {ex}")' navigator_auth/backends/idp/__init__.py) — unique only together with the NEXT line `self.logger.warning(f"Error on User Model = {ex.payload!r}")`
# REPLACE `self.logger.error(f"Invalid User Information {search!s}: {ex}")` (verified: navigator_auth/backends/idp/__init__.py:166) — the site inside `user_from_id`; this line AND that next line become one line.
# The other occurrence (line 210, in another method) is NOT in scope.
            self.logger.error(f"IdP: invalid user record for user_id={uid}: {type(ex).__name__}")

# occurrences: 1 (verified: grep -cF 'self.logger.error(f"IdP: user lookup failed for {search!s}: {err!s}")' navigator_auth/backends/idp/__init__.py)
# REPLACE `self.logger.error(f"IdP: user lookup failed for {search!s}: {err!s}")` (verified: navigator_auth/backends/idp/__init__.py:172)
            self.logger.error(f"IdP: user lookup failed for user_id={uid}: {type(err).__name__}")
```
**Why**: `ex.payload` is the stored user row and `{err!s}` can quote SQL values. The `raise` statements around these lines do not change.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'from ..exceptions import AuthException, InvalidAuth, FailedAuth, AuthExpired, UserNotFound' navigator_auth/backends/api.py)
# REPLACE `from ..exceptions import AuthException, InvalidAuth, FailedAuth, AuthExpired, UserNotFound` (verified: navigator_auth/backends/api.py:24)
from ..exceptions import AuthException, InvalidAuth, InvalidIssuer, FailedAuth, AuthExpired, UserNotFound
# add IMPERSONATION_ISSUER to the `from ..conf import (` list (verified: navigator_auth/backends/api.py:25)

# occurrences: 1 (verified: grep -cF 'await self.get_token_info(request, mech, token)' navigator_auth/backends/api.py)
# AFTER — insert below `await self.get_token_info(request, mech, token)` (verified: navigator_auth/backends/api.py:392)
        except InvalidIssuer as err:
            # Only a bearer this deployment issued for an impersonation is left to the main middleware.
            try:
                self._idp.decode_token(token, issuer=IMPERSONATION_ISSUER)
            except Exception:  # pylint: disable=W0703
                raise err from None
            return False
```
**Why**: `except InvalidIssuer` must sit above the existing `except AuthException: raise` (api.py:393), because `InvalidIssuer` is an `AuthException`. Declining establishes no identity: `check_credentials` returning `False` already means "not mine".

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF '_, payload = self._idp.decode_token(token)' navigator_auth/backends/oauth2/backend.py)
# AFTER — insert below `_, payload = self._idp.decode_token(token)` (verified: navigator_auth/backends/oauth2/backend.py:3570) — below the `if not payload:` check that follows the try/except (verified: navigator_auth/backends/oauth2/backend.py:3574)
        if payload.get("act") or payload.get("impersonation_id"):
            return self._error_response("invalid_token", "Invalid token.", status=401)

# occurrences: 1 (verified: grep -cF '_, token_payload = self._idp.decode_token(token)' navigator_auth/backends/oauth2/backend.py)
# AFTER — insert below `_, token_payload = self._idp.decode_token(token)` (verified: navigator_auth/backends/oauth2/backend.py:3895) — below the `except Exception: token_payload = None` pair
        if token_payload and (token_payload.get("act") or token_payload.get("impersonation_id")):
            return JSONResponse({"active": False}, status=200)

# occurrences: 1 (verified: grep -cF '_, payload = self._idp.decode_token(code=token)' navigator_auth/backends/oauth2/backend.py)
# AFTER — insert below `_, payload = self._idp.decode_token(code=token)` (verified: navigator_auth/backends/oauth2/backend.py:4612) — below the `if not payload:` check that follows
        if payload.get("act") or payload.get("impersonation_id"):
            raise InvalidAuth("Oauth2: Invalid access token.", status=401)
```
**Why**: A dedicated-issuer JWT already fails these ordinary-issuer decodes; the new lines stop the ticket-derived JWT, which has the ordinary issuer and an `act` claim.

### `navigator_auth/middlewares/strategies.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'from navigator_auth.conf import AUTH_TOKEN_ISSUER, SECRET_KEY' navigator_auth/middlewares/strategies.py)
# REPLACE `from navigator_auth.conf import AUTH_TOKEN_ISSUER, SECRET_KEY` (verified: navigator_auth/middlewares/strategies.py:10)
from navigator_auth.conf import AUTH_TOKEN_ISSUER, IMPERSONATION_ISSUER, SECRET_KEY

# occurrences: 1 (verified: grep -cF 'raise web.HTTPForbidden(reason="Invalid authorization Token")' navigator_auth/middlewares/strategies.py)
# AFTER — insert below `raise web.HTTPForbidden(reason="Invalid authorization Token")` (verified: navigator_auth/middlewares/strategies.py:243) — before `return payload`
            own_key = self._secret == SECRET_KEY
            marked = payload.get("act") or payload.get("impersonation_id")
            if payload.get("iss") == IMPERSONATION_ISSUER or (own_key and marked):
                raise web.HTTPForbidden(reason="Invalid authorization Token")
```
**Why**: `except web.HTTPError: raise` (strategies.py:253) already lets this 403 through unchanged.

### `tests/test_jwt_issuer.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def test_strategy_custom_secret_skips_issuer():' tests/test_jwt_issuer.py)
# AFTER — insert below `async def test_strategy_custom_secret_skips_issuer():` (verified: tests/test_jwt_issuer.py:134) — append at the end of the file, after that test
# new import: from navigator_auth.conf import IMPERSONATION_ISSUER
@pytest.mark.asyncio
@pytest.mark.parametrize("claims", [{"act": {"sub": "7"}}, {"impersonation_id": "2b715c9a-7fea-4631-8b47-c00599fc985a"}])
async def test_strategy_refuses_impersonation(claims):
    """A Navigator-signed token marked as an impersonation is refused by the standalone strategy."""
    with pytest.raises(web.HTTPForbidden):
        await JWTStrategy().validate(_token(iss=AUTH_TOKEN_ISSUER, **claims), "Bearer", None)
    # FILL IN: JWTStrategy(issuer=IMPERSONATION_ISSUER) refuses _token(iss=IMPERSONATION_ISSUER) too;
    #   JWTStrategy(secret_key=other) still accepts a foreign token carrying "act" — bounded by the third constraint


def test_decode_token_does_not_log_claims(provider, caplog):
    """Neither profile writes decoded claims to the log, at any level."""
    with caplog.at_level(logging.DEBUG):
        provider.decode_token(_token(iss=AUTH_TOKEN_ISSUER, marker="private-claim-value"))
        provider.decode_token(_token(iss=IMPERSONATION_ISSUER, marker="private-claim-value"), issuer=IMPERSONATION_ISSUER)
    assert "private-claim-value" not in caplog.text
    # FILL IN: test_user_from_id_logs_id_only — provider.app = {"authdb": pool whose acquire raises
    #   RuntimeError("private-detail")}; IdentityStoreUnavailable is raised and the log has "user_id=7" and
    #   "RuntimeError" but not "private-detail" — bounded by "log only the numeric id and exception type"
```
**Why**: `_token`, `provider`, `SECRET` and the autouse `secret` fixture already exist in this file (lines 36-49).

### `tests/test_apikey_authenticate_bearer.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def test_check_token_info_empty_payload(payload):' tests/test_apikey_authenticate_bearer.py)
# AFTER — insert below `async def test_check_token_info_empty_payload(payload):` (verified: tests/test_apikey_authenticate_bearer.py:36) — append at the end of the file, after that test
# new imports: from navigator_auth.conf import IMPERSONATION_ISSUER; from navigator_auth.exceptions import InvalidIssuer, InvalidAuth
@pytest.mark.asyncio
async def test_check_credentials_declines_impersonation_bearer():
    """A bearer verified under the dedicated issuer is declined, not refused and not authenticated."""
    backend = _backend()
    backend.get_token_info = AsyncMock(side_effect=InvalidIssuer("Invalid Token Issuer"))
    backend._idp = MagicMock()
    backend._idp.decode_token.return_value = [None, {"iss": IMPERSONATION_ISSUER}]
    assert await backend.check_credentials(MagicMock()) is False
    backend._idp.decode_token.assert_called_once_with("jwt", issuer=IMPERSONATION_ISSUER)


@pytest.mark.asyncio
async def test_check_credentials_keeps_unknown_issuer():
    """Any other issuer, and a token the dedicated decode also rejects, keeps the original error."""
    backend = _backend()
    original = InvalidIssuer("Invalid Token Issuer")
    backend.get_token_info = AsyncMock(side_effect=original)
    backend._idp = MagicMock()
    backend._idp.decode_token.side_effect = InvalidAuth("expired or forged")
    with pytest.raises(InvalidIssuer) as err:
        await backend.check_credentials(MagicMock())
    assert err.value is original
    # FILL IN: a get_token_info raising InvalidAuth (not InvalidIssuer) never calls _idp.decode_token — bounded by
    #   "preserve all other errors"
```
**Why**: `_backend()` (line 10) builds an `APIKeyAuth` without wiring and already returns `("bearer", "jwt")` from `get_payload`.

### FILL IN checklist
- [ ] `test_jwt_issuer.py::test_strategy_refuses_impersonation` — dedicated issuer and custom-secret cases
- [ ] `test_jwt_issuer.py::test_user_from_id_logs_id_only` — whole test
- [ ] `test_apikey_authenticate_bearer.py::test_check_credentials_keeps_unknown_issuer` — the non-issuer error case

---

## Acceptance Criteria

- [ ] With `APIKeyAuth` installed, an unknown issuer still answers 401 `invalid_issuer`; a verified dedicated bearer is passed on (AC7, selection half)
- [ ] `JWTStrategy`, OAuth2 userinfo, introspection and fallback authentication refuse a marked Navigator token (AC7, standalone half)
- [ ] No decoded claim or user record is logged by `decode_token` or `user_from_id`
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_jwt_issuer.py -q`
- `pytest tests/test_apikey_authenticate_bearer.py -q`
- `pytest tests/test_oauth2_userinfo_logout.py -q`
- `pytest tests/test_resource_route_oauth_token.py -q`
- `pytest tests/test_oauth2_access_gate.py -q`

---

## Test Specification

See the two test blocks. The three OAuth2 files run unchanged; the end-to-end refusal through userinfo and introspection is `test_alternate_consumers` in TASK-440.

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
9. **Close the task** with `parrot sdd task close TASK-433 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-433
- Feature: short-lived-tokens
- Implementation SHA: 5772cbe8c020170f1277cfb29ce22dee741d76fb
- Closed at (UTC): 2026-12-29T02:11:01+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 84s · Tokens: 85073 total |
