# TASK-436: Issue endpoint: kinds, record and issuer gate

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-429, TASK-431, TASK-434
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4, issue half (G1–G3, AC1, AC2, AC4, AC12). `POST /api/v2/user/gen_token/{userid}` learns a second
kind. The handler first proves that the caller is an eligible first-party issuer, then parses the body, checks the rule,
commits the record, and only then mints: a ticket that carries the record id (`imp`), or a JWT that is started at once.
If anything fails after the insert, no credential is returned and the row is ended as `issue_failed`.

---

## Scope

**Ladder**: R7 (M4, part 1 of 2) · reuses `IdentityProvider.create_token` (navigator_auth/backends/idp/__init__.py:477) and `_strict_json` (navigator_auth/libs/troc_keys.py:55) · est. ~80 of ~110 LOC

- `TrocTokenCodec.issue_impersonation(user_id, actor_id, duration, impersonation_id)` and the `imp` claim in `_impersonation_claims`.
- `UserSession.gen_token` rewritten; `_impersonation_request` replaces `_impersonation_duration`; one private issuer gate shared with the DELETE handler of TASK-438.
- `impersonation_id` and `impersonated_by` added to `_RESERVED_SESSION_KEYS`.
- Tests updated in `tests/test_troctoken_impersonation.py` and `tests/test_troctoken_jti.py` (signature, rule double, response keys) plus `test_gen_token_kinds`, `test_no_record_no_token`, `test_ticket_requires_imp`.

**NOT in scope**: ticket redemption (`backends/troc.py`, TASK-437 — until then a redeemed ticket ignores `imp`); `end_token`, the DELETE route and logout (TASK-438).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/libs/troctoken.py` | MODIFY | `imp` claim on seal and open |
| `navigator_auth/handlers/users/session.py` | MODIFY | `gen_token`, `_impersonation_request`, issuer gate, reserved keys |
| `tests/test_troctoken_impersonation.py` | MODIFY | codec and issuer tests |
| `tests/test_troctoken_jti.py` | MODIFY | issuer boundary tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from uuid import UUID                                                              # stdlib; new in libs/troctoken.py and session.py
from datetime import datetime, timezone                                            # stdlib; new in session.py
from ...security_state.impersonation import (                                      # created by TASK-428/429
    JWT_DEFAULT_DURATION, JWT_MAX_DURATION, JWT_MIN_DURATION, end_impersonations, impersonation_allowed,
    open_impersonation, start_impersonation)
from ...security_state.store import SecurityStateError, increment_generation       # verified: navigator_auth/handlers/users/session.py:28 (already imported)
from ...exceptions import AuthException, UserNotFound                              # verified: navigator_auth/handlers/users/session.py:14 — add IdentityStoreUnavailable
from ...libs.troctoken import _DEFAULT_DURATION, _MAX_DURATION, _MIN_DURATION      # verified: navigator_auth/handlers/users/session.py:16 — add _MAX_USER_ID, _SUBJECT
from ...libs.troc_keys import _strict_json                                         # verified: navigator_auth/libs/troc_keys.py:55
from ...libs.expiry import expiry_fields                                           # verified: navigator_auth/libs/expiry.py:16
from ...backends.api import APIKeyAuth                                             # _explicit_key is a staticmethod (navigator_auth/backends/api.py:143)
from ...conf import IMPERSONATION_ISSUER, TROCTOKEN_MAX_AGE                        # TASK-427; navigator_auth/conf.py:427 — add to the `from ...conf import (` list (session.py:18)
# REMOVE from session.py:  from ...security_state.active import is_stored_superuser   (line 13; this handler was its last caller here)
from ...security_state.active import is_stored_member                              # created by TASK-427: is_stored_member(app, user_id, groups) -> bool
```

### Existing Signatures to Use
```python
# navigator_auth/libs/troctoken.py
def issue_impersonation(self, user_id: int, actor_id: int, duration: int) -> tuple[str, int]:   # line 67; returns (ticket, exp epoch int)
def _impersonation_claims(self, claims: dict, issuer: str, purpose: str) -> dict:               # line 122; ValueError on anything else; returns {"act", "dur"}
def _issue(self, user_id: int, typ: str, extra: dict) -> tuple[str, int]:                       # line 75; spends the issuance budget

# navigator_auth/handlers/users/session.py
async def gen_token(self, request):                          # line 137, decorated @first_party_only()
async def _impersonation_duration(request) -> int:           # line 179, static — replaced
def _ticket_subject(value) -> int:                           # line 197, static; canonical positive id or 403
# BaseHandler helpers used today: await self.session(request), self.match_parameters(request), self.json_response(response=..., headers=...)

# navigator_auth/auth.py (TASK-434) — reached as request.app["auth"]
def _impersonation_mapper(self) -> Any                       # BasicAuth, else TrocToken, else 503
def _impersonation_claims(mapper, record, target) -> dict    # static; the trusted JWT claim set
async def api_create_token(self, request)                    # line 1118 — the session-proof checks to mirror, WITHOUT renewal
#   mechanism = request.get(AUTH_MECHANISM_KEY); claims = request.get("userdata"); a bearer session that is None or .new is not a proof

# navigator_auth/backends/idp/__init__.py
def create_token(self, data=None, issuer=None, expiration=None, audience=None) -> tuple   # (jwt, refresh, exp float epoch, scheme); a falsy expiration means the session timeout
async def user_from_id(self, uid: int, *, conn=None) -> Identity

# navigator_auth/security_state/impersonation.py (TASK-428/429)
async def open_impersonation(app, *, kind, actor_id, target_id, ttl) -> Impersonation
async def start_impersonation(app, record, *, deadline: datetime, user) -> Impersonation | None
async def end_impersonations(conn, *, reason, ended_by, impersonation_id=None, user_id=None) -> list[Impersonation]
async def impersonation_allowed(app, actor_id, target_id, target_info) -> bool
```

### Does NOT Exist
- ~~`session["superuser"]` deciding who may issue~~ — the gate reads the stored rows through `impersonation_allowed`; stale session roles are ignored
- ~~an actor id taken from the body, the path or a header~~ — never accepted
- ~~`expiration=0` for the JWT~~ — the IdP would substitute its session timeout
- ~~a refresh token, binding or JTI index for the JWT~~ — discard the refresh value; index nothing
- ~~`get_token_backend()` on the JWT branch~~ — the `jwt` kind needs neither TrocToken nor its key ring
- ~~a token in the query string~~ — not accepted for the JWT path
- ~~`imp` on an ordinary login ticket~~ — it is exclusive to type `troctoken-v2-imp`

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/libs/troctoken.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/users/session.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_impersonation.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_jti.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/libs/troctoken.py#TrocTokenCodec.issue_impersonation",
    "sym:navigator_auth/libs/troctoken.py#TrocTokenCodec._impersonation_claims",
    "sym:navigator_auth/handlers/users/session.py#UserSession.gen_token",
    "sym:navigator_auth/handlers/users/session.py#UserSession._impersonation_duration",
    "sym:navigator_auth/handlers/users/session.py#UserSession._ticket_subject",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.create_token"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Order: issuer gate → body → target and rule → `open_impersonation` → mint → (JWT) `start_impersonation` → response.
- Body: empty or whitespace → defaults. Otherwise `_strict_json` on the raw bytes; only `kind` and `duration`; `kind` is exactly `"troctoken"` or `"jwt"`; `duration` is an `int` (not `bool`) inside the bounds of its kind; `null`, unknown keys, duplicates, non-objects and invalid UTF-8 → 400.
- Bounds: ticket 3600 default, 60..28800; JWT 900 default, 60..3600.
- Open with `ttl=TROCTOKEN_MAX_AGE` for a ticket and `ttl=duration` for a JWT.
- JWT: `create_token(data=<trusted claims>, issuer=IMPERSONATION_ISSUER, expiration=duration)`; pass `datetime.fromtimestamp(exp, tz=timezone.utc)` to `start_impersonation`; a `None` result means no token is returned.
- Failure after the insert: return nothing, try once to end this row with `issue_failed` (`ended_by=None`), log the record id and exception type, answer 503.
- Response keys: `impersonation_id`, `token`, `token_type` (`TrocToken` or the IdP scheme), `expires_at` (int epoch), `duration`, `actor` and `subject` as `{user_id, username}`. `Cache-Control: no-store` on success and on every error.
- Statuses: 400 body, 401 unauthenticated, 403 not eligible / target refused, 503 store or issuance unavailable.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Extend the codec — *why*: the ticket must name its record so redemption can start exactly that row.
2. Add the reserved session keys — *why*: `in_session` must not let a client write the markers the middleware trusts.
3. Add the issuer gate — *why*: POST and DELETE share it, and it must run before any input is read.
4. Replace `_impersonation_duration` by `_impersonation_request` and rewrite `gen_token` — *why*: record first, credential second.
5. Update the tests; run the Validation Commands.

### `navigator_auth/libs/troctoken.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'def issue_impersonation(self, user_id: int, actor_id: int, duration: int) -> tuple[str, int]:' navigator_auth/libs/troctoken.py)
# REPLACE `def issue_impersonation(self, user_id: int, actor_id: int, duration: int) -> tuple[str, int]:` (verified: navigator_auth/libs/troctoken.py:67) — signature, docstring, one new check and the last line
    def issue_impersonation(self, user_id: int, actor_id: int, duration: int, impersonation_id: str) -> tuple[str, int]:
        """As today, plus the record id in the ``imp`` claim. ``_impersonation_claims`` requires a canonical UUID there."""
        # ... keep the two existing checks (actor, duration) ...
        if not _canonical_uuid(impersonation_id):
            raise InvalidAuth("Invalid impersonation")
        return self._issue(
            user_id, _IMPERSONATION_TYPE, {"act": str(actor_id), "dur": duration, "imp": impersonation_id})

# occurrences: 1 (verified: grep -cF 'return {"act": act, "dur": dur}' navigator_auth/libs/troctoken.py)
# REPLACE `return {"act": act, "dur": dur}` (verified: navigator_auth/libs/troctoken.py:131)
        imp = claims["imp"]
        if not _canonical_uuid(imp):
            raise ValueError("impersonation id")
        return {"act": act, "dur": dur, "imp": imp}

# occurrences: 1 (verified: grep -cF 'def _split(token: str) -> tuple[bytes, dict, bytes, bytes]:' navigator_auth/libs/troctoken.py)
# BEFORE — insert above `def _split(token: str) -> tuple[bytes, dict, bytes, bytes]:` (verified: navigator_auth/libs/troctoken.py:33) — module level; add `from uuid import UUID` to the imports
def _canonical_uuid(value) -> bool:
    """True for a string that is exactly the canonical form of a UUID."""
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value
    except ValueError:
        return False
```
**Why**: `claims["imp"]` raising `KeyError` for a missing claim is already turned into `InvalidAuth` by `open()` (troctoken.py:113), so a ticket of the impersonation type without `imp` is refused, never downgraded.

### `navigator_auth/handlers/users/session.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF '"impersonator",' navigator_auth/handlers/users/session.py)
# AFTER — insert below `"impersonator",` (verified: navigator_auth/handlers/users/session.py:51)
        "impersonation_id",
        "impersonated_by",

# occurrences: 1 (verified: grep -cF 'async def _impersonation_duration(request: web.Request) -> int:' navigator_auth/handlers/users/session.py)
# REPLACE `async def _impersonation_duration(request: web.Request) -> int:` (verified: navigator_auth/handlers/users/session.py:179) — the whole method
    async def _impersonation_request(request: web.Request) -> tuple[str, int]:
        """Read cached request bytes. Empty or whitespace means the defaults.

        Use _strict_json on nonempty input. Accept only kind and duration. Require an exact
        kind string and an integer in its bounds, excluding bool. Only omitted fields default.
        Reject malformed, duplicate, non-object, unknown or null inputs with 400.
        """
        bounds = {
            "troctoken": (_DEFAULT_DURATION, _MIN_DURATION, _MAX_DURATION),
            "jwt": (JWT_DEFAULT_DURATION, JWT_MIN_DURATION, JWT_MAX_DURATION),
        }
        raw = await request.read() if request.can_read_body else b""
        try:
            data = _strict_json(raw) if raw.strip() else {}
        except (ValueError, LookupError, RecursionError):
            raise web.HTTPBadRequest(reason="Invalid request") from None
        kind = data.get("kind", "troctoken")
        if data.keys() - {"kind", "duration"} or not isinstance(kind, str) or kind not in bounds:
            raise web.HTTPBadRequest(reason="Invalid kind")
        default, low, high = bounds[kind]
        duration = data.get("duration", default)
        if type(duration) is not int or not low <= duration <= high:
            raise web.HTTPBadRequest(reason="Invalid duration")
        return kind, duration

    async def _impersonation_issuer(self, request: web.Request) -> int:
        """Return the id of the eligible first-party caller, or refuse before any input is read.

        Raises:
            web.HTTPUnauthorized, web.HTTPForbidden, web.HTTPServiceUnavailable
        """
        # FILL IN: refuse (403) an API key (APIKeyAuth._explicit_key(request) != (None, None)), more than one
        #   Authorization header, and a request whose "userdata" carries client_id / scope / "act" /
        #   "impersonation_id" (partner, delegated, impersonated) — bounded by spec §3 M4 "Issuer gate"
        # FILL IN: session = await self.session(request); a missing session, or request.get(SESSION_OBJECT) that is
        #   None or .new for a bearer (a synthesized session) is refused; actor_id = self._ticket_subject(str(
        #   session user_id)); it must equal request.user's id and, for a bearer, the token's user_id, sid and
        #   login_generation must agree with the session — mirror AuthHandler.api_create_token WITHOUT renewal
        # FILL IN: return actor_id only when is_stored_member(request.app, actor_id, conf.AUTH_IMPERSONATION_GROUPS)
        #   is True (403 otherwise; IdentityStoreUnavailable -> 503). Import is_stored_member from
        #   ...security_state.active (TASK-427). Stale session roles are ignored.
```
**Why**: `request.read()` returns the cached body bytes, so `_strict_json` sees duplicates and invalid UTF-8 that `request.json()` would hide (`UnicodeDecodeError` is a `ValueError`). The gate is a method, not a decorator, because TASK-438 calls it from `end_token` too.

### `navigator_auth/handlers/users/session.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def gen_token(self, request: web.Request):' navigator_auth/handlers/users/session.py)
# REPLACE `async def gen_token(self, request: web.Request):` (verified: navigator_auth/handlers/users/session.py:137) — the whole method body (keep the `@first_party_only()` decorator above it)
    async def gen_token(self, request: web.Request):
        """Issue an impersonation token of the requested kind.

        Require the active issuer before reading input. Parse the body, validate target and rule,
        then commit open_impersonation. Mint a ticket or sign and start a JWT. Return a JWT only
        after a successful start. On failure withhold the result and attempt issue_failed only
        for this operation's row. Never overwrite another ending. Report outages as 503.
        Log only ids, kind and duration, never the credential or decoded claims.
        """
        headers = {"Cache-Control": "no-store"}
        record = None
        try:
            actor_id = await self._impersonation_issuer(request)
            kind, duration = await self._impersonation_request(request)
            userid = self._ticket_subject(self.match_parameters(request).get("userid"))
            auth = request.app["auth"]
            mapper = auth._impersonation_mapper()
            # FILL IN: actor = await auth._idp.user_from_id(actor_id); target = await auth._idp.user_from_id(userid)
            #   (UserNotFound -> 403); both user_is_active; allowed = await impersonation_allowed(request.app,
            #   actor_id, userid, mapper.get_userdata(target)[AUTH_SESSION_OBJECT]); not allowed -> 403
            # FILL IN: ticket only — backend = auth.get_token_backend(); no backend or no codec -> 503, BEFORE the
            #   insert — bounded by "Only the ticket branch calls get_token_backend()"
            record = await open_impersonation(
                request.app, kind=kind, actor_id=actor_id, target_id=userid,
                ttl=TROCTOKEN_MAX_AGE if kind == "troctoken" else duration,
            )
            if kind == "troctoken":
                token, expires_at = backend.codec.issue_impersonation(userid, actor_id, duration, str(record.id))
                token_type = "TrocToken"
            else:
                claims = auth._impersonation_claims(mapper, record, target)
                token, _, exp, token_type = auth._idp.create_token(
                    data=claims, issuer=IMPERSONATION_ISSUER, expiration=duration)
                started = await start_impersonation(
                    request.app, record, deadline=datetime.fromtimestamp(exp, tz=timezone.utc), user=target)
                if started is None:
                    raise RuntimeError("impersonation not started")
                expires_at = expiry_fields(min(exp, started.expires_at.timestamp()))["expires_at"]
        except web.HTTPException as err:
            err.headers["Cache-Control"] = "no-store"
            # FILL IN: if record is not None, attempt the issue_failed cleanup below before re-raising
            raise
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"Impersonation issuance failed: {type(err).__name__}")
            # FILL IN: when record is not None: on one pooled connection call end_impersonations(conn,
            #   reason="issue_failed", ended_by=None, impersonation_id=str(record.id)); a failure of this cleanup is
            #   logged with the record id and exception type only — bounded by "attempt issue_failed only for this
            #   operation's row"
            raise web.HTTPServiceUnavailable(reason="Impersonation issuance unavailable", headers=headers) from None
        self.logger.info(
            f"Impersonation issued: id={record.id} kind={kind} actor={actor_id} target={userid} duration={duration}")
        # FILL IN: return self.json_response(response={impersonation_id, token, token_type, expires_at, duration,
        #   actor: {user_id, username}, subject: {user_id, username}}, headers=headers) — usernames read with
        #   getattr(user, mapper.username_attribute) — bounded by spec §2 "New Public Interfaces"
```
**Why**: The docstring is the spec skeleton. The log line keeps the substring `actor=<id> target=<id> duration=<n>` that `test_gen_token_logs_actor_target_duration_only` asserts. An unstarted row cannot authenticate, so a failed cleanup is safe.

### `tests/test_troctoken_impersonation.py` (MODIFY)
```python
# The file's doubles change with the rule and the signature (anchors verified in tests/test_troctoken_impersonation.py):
#  - line 100 `for module in (troc, session_module):` — `session_module` no longer has `is_stored_superuser`:
#    patch `troc.is_stored_superuser` only (TASK-437 removes that one), and give the issuer its record doubles:
    monkeypatch.setattr(troc, "is_stored_superuser", AsyncMock(return_value=False))
    monkeypatch.setattr(session_module, "impersonation_allowed", AsyncMock(return_value=True))
    monkeypatch.setattr(session_module, "open_impersonation", AsyncMock(return_value=_row("troctoken")))
#  - every `codec.issue_impersonation(TARGET_ID, ACTOR_ID, 1800)` (lines 139, 181, 288) and the parametrized call at line 151
#    gains a fourth argument `IMP_ID`; `_seal` (line 62) adds `"imp": IMP_ID` to its default payload.
IMP_ID = "2b715c9a-7fea-4631-8b47-c00599fc985a"


def _row(kind: str, **fields):
    """An Impersonation row double for the issuer tests."""
    # FILL IN: return impersonation.Impersonation(id=IMP_ID, kind=kind, actor_user_id=ACTOR_ID,
    #   target_user_id=TARGET_ID, expires_at=<aware now + 300 s>, started_at=None, ended_at=None, ended_by=None,
    #   end_reason=None, live=False, **fields)

# FILL IN: `_handler` / `_issuer_request` (lines 112, 124): the auth double also needs `_impersonation_mapper`
#   returning the backend, `_idp.user_from_id`, `_idp.create_token` and `_impersonation_claims`; `superuser=False`
#   now means `handler._impersonation_issuer` raises 403 — keep every existing assertion of the gen_token tests
#   (duration cases, "caller is checked before the body", superuser target refused, no budget spent, log line)
# NEW tests (spec §4):
#   test_ticket_requires_imp — `_seal(imp=None-dropped)`, uppercase, undashed and non-string imp are InvalidAuth;
#       an ordinary `troctoken-v2` ticket carrying imp opens without it; issue_impersonation refuses a bad id
#   test_gen_token_kinds — parametrized bodies: {"kind":"jwt"} -> duration 900 and token_type from the IdP;
#       jwt 3601, kind "other", kind null, duplicate keys b'{"kind":"jwt","kind":"troctoken"}', unknown field,
#       b"\xff", duration true -> 400 with no-store and open_impersonation never awaited
#   test_no_record_no_token — open_impersonation raising SecurityStateError -> 503, codec and create_token never
#       called; codec failure after the insert, and start_impersonation returning None -> 503, no token in the
#       response, end_impersonations awaited once with reason "issue_failed"; a failing cleanup still answers 503
#   test_impersonation_event_is_registered (line 298) stays unchanged in this task
# FILL IN: `_purge` (line 374) — after the Redis cleanup also delete the rows this fixture's two users own:
#   `DELETE FROM auth.impersonations WHERE actor_user_id = ANY($1) OR target_user_id = ANY($1) RETURNING 1` through
#   fetchval on one acquired connection (wrapped in a counting CTE) — bounded by "Clean up only fixture-owned rows"
```
**Why**: TASK-437 changes the redemption tests of this file; this task changes only the codec and issuer tests. Keep `UserImpersonated` imports: the event still exists until TASK-437.

### `tests/test_troctoken_jti.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'monkeypatch.setattr(session_module, "is_stored_superuser", AsyncMock(return_value=False))' tests/test_troctoken_jti.py)
# REPLACE `monkeypatch.setattr(session_module, "is_stored_superuser", AsyncMock(return_value=False))` (verified: tests/test_troctoken_jti.py:413)
    monkeypatch.setattr(session_module, "impersonation_allowed", AsyncMock(return_value=True))
    # FILL IN: also patch session_module.open_impersonation with an AsyncMock returning an unstarted
    #   `troctoken` Impersonation row for actor 7 and target 42 (same shape as _row in test_troctoken_impersonation)

# occurrences: 1 (verified: grep -cF 'assert set(payload) == {"token", "expires_at", "duration"}' tests/test_troctoken_jti.py)
# REPLACE `assert set(payload) == {"token", "expires_at", "duration"}` (verified: tests/test_troctoken_jti.py:462)
    assert set(payload) == {"impersonation_id", "token", "token_type", "expires_at", "duration", "actor", "subject"}
    assert payload["token_type"] == "TrocToken"
# FILL IN: `_issuer_handler` / `_issuer_request` (lines 423, 432) — give the auth double what gen_token now reads
#   (`_impersonation_mapper`, `_idp.user_from_id`) and make the handler's `_impersonation_issuer` an AsyncMock
#   returning 7, EXCEPT in test_issuer_requires_first_party_before_session_lookup, which must still prove that
#   `first_party_only` refuses before any session lookup. Keep the assertions of test_issuer_rejects_untrusted_subjects
#   and test_issuer_unavailable_is_no_store (no_backend, no_codec, spent_budget, store_outage -> 503 no-store).
```
**Why**: `test_issuer_route_is_post_only` stays as it is here; TASK-438 adds the DELETE route and updates it.

### FILL IN checklist
- [ ] `_impersonation_issuer` — three stubs: credential kind, session proof and binding, stored membership; bounded by spec §3 M4 "Issuer gate"
- [ ] `gen_token` — users and rule, ticket backend check, `issue_failed` cleanup (two places), response body
- [ ] `test_troctoken_impersonation.py` — `_row`, the auth/handler doubles, `test_ticket_requires_imp`, `test_gen_token_kinds`, `test_no_record_no_token`
- [ ] `test_troctoken_jti.py` — the record double and the issuer doubles
- [ ] `test_troctoken_impersonation.py::_purge` — delete the fixture users' impersonation rows

---

## Acceptance Criteria

- [ ] Without `kind` the endpoint returns a ticket for a 3600 s session; `{"kind":"jwt"}` returns a bearer for 900 s; a JWT duration above 3600 is 400 (AC1)
- [ ] A member of a configured issuer group can issue; a caller outside them gets 403 whatever the session says (AC2, AC12)
- [ ] The row is committed before any signing; when it cannot be written, or the start fails, the answer is 503 and no token is returned (AC4)
- [ ] The JWT carries exactly the claims of `_impersonation_claims` plus `iss`, `iat`, `exp`, `jti`; no refresh token is returned (AC5)
- [ ] Every response of the endpoint has `Cache-Control: no-store`; invalid input creates no row (AC12)
- [ ] A ticket of the impersonation type without a canonical `imp` is refused by the codec
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_troctoken_impersonation.py -q`
- `pytest tests/test_troctoken_jti.py -q`
- `pytest tests/test_troctoken_claims.py -q`
- `pytest tests/unit/test_first_party_only.py -q`
- `pytest tests/test_csrf_middleware.py -q`

---

## Test Specification

See the two test blocks. New tests: `test_ticket_requires_imp`, `test_gen_token_kinds`, `test_no_record_no_token` (spec §4). `tests/test_troctoken_claims.py`, `tests/unit/test_first_party_only.py` and `tests/test_csrf_middleware.py` run unchanged.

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
9. **Close the task** with `parrot sdd task close TASK-436 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-436
- Feature: short-lived-tokens
- Implementation SHA: 74d85735e155a26083f7b649b28fd51ee68a301f
- Closed at (UTC): 2026-12-29T02:03:53+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 497s · Tokens: 200236 total |
