# TASK-437: Ticket redemption starts the record

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: pending
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-435, TASK-436
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 5 (G3, AC3, AC13). Redeeming an impersonation ticket now binds it to its record: the row named by
`imp` must be the open ticket row of this actor and target, and the session exists only if the conditional start wins.
The session and its JWT carry `impersonation_id` and end at the deadline the database returned. With the record
publishing `ImpersonationStarted`, the old `UserImpersonated` event and `is_stored_superuser` have no callers left and
are removed.

---

## Scope

**Ladder**: R2 · reuses `TrocToken._impersonate` (navigator_auth/backends/troc.py:290) · est. ~40 LOC

- `TrocToken._impersonate`: common rule, record match, conditional start, fixed deadline, `impersonation_id` in session and JWT, re-read after indexing, `login_failed` cleanup.
- `imp` added to `_EXPECTED_CLAIMS`.
- `AuthHandler.finalize_login`: an impersonated JSON login requires the loaded session, with the same cleanup on failure.
- Remove `UserImpersonated` (class and registry entry) and `is_stored_superuser`; fix the comment in `backends/abstract.py`.
- Redemption tests in `tests/test_troctoken_impersonation.py`; drop the `is_stored_superuser` assertion in `tests/test_impersonation_tokens.py`.

**NOT in scope**: validating the ticket session on later requests (TASK-439); logout and DELETE (TASK-438); the wiki line that mentions `UserImpersonated` (TASK-441).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/troc.py` | MODIFY | `_impersonate`, `_EXPECTED_CLAIMS`, imports |
| `navigator_auth/backends/abstract.py` | MODIFY | one comment |
| `navigator_auth/auth.py` | MODIFY | `finalize_login` for an impersonated login |
| `navigator_auth/events/types.py` | MODIFY | remove `UserImpersonated` |
| `navigator_auth/security_state/active.py` | MODIFY | remove `is_stored_superuser` |
| `tests/test_troctoken_impersonation.py` | MODIFY | redemption tests |
| `tests/test_impersonation_tokens.py` | MODIFY | drop the delegation assertion |
| `tests/unit/events/test_event_types.py` | MODIFY | delete the `"UserImpersonated" in EVENT_TYPES` assertion only |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from ..security_state.impersonation import (       # created by TASK-428/429; replaces troc.py lines 24-25
    end_impersonations, get_impersonation, impersonation_allowed, publish_ended, start_impersonation)
from ..security_state.store import SecurityStateError                # verified: navigator_auth/security_state/store.py:20
from ..exceptions import IdentityStoreUnavailable, InvalidAuth       # already imported in troc.py (used at lines 306, 315)
from datetime import datetime, timezone                              # stdlib; new in troc.py
# troc.py lines 22-23 (`from ..events import publish`, `from ..events.dispatcher import new_trace`): remove them only if
#   nothing else in the file uses them after this change (check with grep -n 'publish(\|new_trace(' navigator_auth/backends/troc.py)
```

### Existing Signatures to Use
```python
# navigator_auth/backends/troc.py
_EXPECTED_CLAIMS: frozenset = frozenset({"iss", "aud", "purpose", "sub", "iat", "exp", "jti", "act", "dur"})   # line 43
async def _authorized_user(self, request, userid) -> dict            # active stored user or InvalidAuth
async def _consume_token(self, data: dict) -> None                   # line 203; single use; 503 when the store fails
async def _impersonate(self, request, claims: dict, userid: int)     # line 290; today's body is lines 300-376
async def _drop_session(self, storage, sid: str, identity: str) -> None                              # line 378
async def _cap_session(self, storage, request, session, identity, deadline: float, owners: tuple)    # line 386; saves, caps and SADDs both owner sets
def _stamp_token(userdata, usr, token, scheme, exp) -> None          # static, line 216
# claims after TASK-436: {"sub", "act": "<actor id>", "dur": int, "imp": "<canonical uuid>", "iss", "aud", "purpose", "iat", "exp", "jti"}
# self._idp.create_token(data=payload, expiration=ttl) -> (token, refresh, exp, scheme);  self._idp.index_token(token, user_id)

# navigator_auth/auth.py
async def finalize_login(self, request, userdata) -> web.Response    # line 1448; line 1483: `await self._session.storage.load_session(request, userdata, response=response)`
#   an impersonated login is recognised by userdata["impersonator"] (auth.py:1498); the redirect path already requires
#   `await storage.load_session(...) is not None` (navigator_auth/backends/troc.py:366)

# navigator_auth/security_state/impersonation.py (TASK-428/429)
async def get_impersonation(app, impersonation_id) -> Impersonation | None
async def impersonation_allowed(app, actor_id, target_id, target_info) -> bool
async def start_impersonation(app, record, *, deadline: datetime, user) -> Impersonation | None
async def end_impersonations(conn, *, reason, ended_by, impersonation_id=None, user_id=None) -> list[Impersonation]
def publish_ended(app, rows) -> None
```

### Does NOT Exist
- ~~`UserImpersonated`~~ and ~~`is_stored_superuser`~~ — removed by this task; nothing may import them afterwards
- ~~a downgrade of an impersonation ticket without `imp` to an ordinary login~~ — the codec already refuses it
- ~~ending the row of the request that won the start because another request lost~~ — a loser only raises `InvalidAuth`
- ~~a refresh binding, an ordinary login event or a login callback for an impersonation~~ — unchanged from FEAT-146: none
- ~~extending the deadline by the time spent opening the session~~ — session and JWT end at the returned `expires_at`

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
      "path": "navigator_auth/backends/abstract.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/events/types.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/security_state/active.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_impersonation.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_impersonation_tokens.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/events/test_event_types.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/troc.py#TrocToken._impersonate",
    "sym:navigator_auth/backends/troc.py#TrocToken._consume_token",
    "sym:navigator_auth/backends/troc.py#TrocToken._cap_session",
    "sym:navigator_auth/backends/troc.py#TrocToken._drop_session",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login",
    "sym:navigator_auth/events/types.py#UserImpersonated",
    "sym:navigator_auth/security_state/active.py#is_stored_superuser"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Order: both users through `_authorized_user` → `impersonation_allowed` → record match (`get_impersonation(imp)`: kind `troctoken`, unstarted, unended, actor = `act`, target = `sub`) → `_consume_token` → `start_impersonation` with deadline `now + min(dur, storage.max_age)` → session → JWT → cap → indexes → re-read.
- A mismatch, a replay or a lost start is `InvalidAuth("Invalid Token")`; an unavailable store is 503.
- The JWT lifetime is the time left until the returned `expires_at`, computed after the session was opened; never more.
- After both `index_token` calls, read the row again: if it is no longer live, clean up and answer 503 without a cookie or token.
- Cleanup after a won start: invalidate and drop the session, `SREM` the sid from both owner sets, and independently end the row with `login_failed` (`ended_by=None`), then `publish_ended`. A cleanup step that fails does not stop the others. `asyncio.CancelledError` propagates.
- Keep FEAT-146 behaviour: random sid, `impersonation:{sid}` identity, `remember`, `_cap_session`, both owner indexes, both `index_token` calls with the target last, no vault.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Swap the imports and add `imp` to `_EXPECTED_CLAIMS` — *why*: `_merge_claims` logs claims outside that set as ignored.
2. Rewrite the checks at the top of `_impersonate` — *why*: issuance and redemption must apply the same stored rule and bind the same row.
3. Start the record between `_consume_token` and `remember` — *why*: a session must not exist for a row that an administrator ended a moment ago.
4. Put the id in the session and JWT, derive both lifetimes from the returned deadline, re-read after indexing — *why*: a concurrent ending always wins.
5. Extend the failure path and `finalize_login` — *why*: no credential may escape a failed login, on the JSON path as on the redirect path.
6. Remove the two dead symbols, fix the comment, update the tests; run the Validation Commands.

### `navigator_auth/backends/troc.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF '_EXPECTED_CLAIMS: frozenset = frozenset({"iss", "aud", "purpose", "sub", "iat", "exp", "jti", "act", "dur"})' navigator_auth/backends/troc.py)
# REPLACE `_EXPECTED_CLAIMS: frozenset = frozenset({"iss", "aud", "purpose", "sub", "iat", "exp", "jti", "act", "dur"})` (verified: navigator_auth/backends/troc.py:43)
_EXPECTED_CLAIMS: frozenset = frozenset({"iss", "aud", "purpose", "sub", "iat", "exp", "jti", "act", "dur", "imp"})

# occurrences: 1 (verified: grep -cF 'async def _impersonate(self, request: web.Request, claims: dict, userid: int):' navigator_auth/backends/troc.py)
# REPLACE `async def _impersonate(self, request: web.Request, claims: dict, userid: int):` (verified: navigator_auth/backends/troc.py:290) — docstring and the body up to `storage, session, sid = ...` (current lines 291-320)
    async def _impersonate(self, request: web.Request, claims: dict, userid: int):
        """Open the capped session of an actor who may impersonate the target.

        Reuse _authorized_user for each principal. Check the common rule, then match the open
        ticket row by imp, kind, act and sub. Reuse _consume_token for single-use enforcement.
        Start conditionally at a fixed deadline bounded by dur and storage.max_age. A mismatch,
        replay or lost start is InvalidAuth. An outage is 503. Never end the winning request's row.

        Preserve FEAT-146's random sid, remember, _cap_session, both owner indexes and both
        index_token calls. Put impersonation_id in the session and ordinary-issuer JWT.
        Limit both to the returned deadline, including time spent opening the session.
        Re-read and verify the live row after indexing, before returning a cookie or token.
        On failure after winning start, invalidate and drop the session, prune both indexes
        and attempt login_failed independently. Preserve prior endings and propagate cancellation.
        No refresh binding, ordinary login event or login callback.
        """
        actor_id = int(claims["act"])
        try:
            actor = await self._authorized_user(request, actor_id)
            user = await self._authorized_user(request, userid)
        except InvalidAuth:
            self.logger.warning(f"TrocToken: impersonation refused: actor={actor_id} target={userid}")
            raise
        userdata = self.get_userdata(user)
        storage = request.get(SESSION_STORAGE)
        try:
            allowed = await impersonation_allowed(request.app, actor_id, userid, userdata[AUTH_SESSION_OBJECT])
            record = await get_impersonation(request.app, claims["imp"]) if allowed else None
        except (IdentityStoreUnavailable, SecurityStateError):
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None
        matches = (
            record is not None and record.kind == "troctoken" and record.started_at is None
            and record.ended_at is None and (record.actor_user_id, record.target_user_id) == (actor_id, userid)
        )
        if not matches:
            self.logger.warning(f"TrocToken: impersonation refused: actor={actor_id} target={userid}")
            raise InvalidAuth("Invalid Token")
        await self._consume_token(claims)
        deadline = datetime.fromtimestamp(time.time() + min(claims["dur"], int(storage.max_age)), tz=timezone.utc)
        try:
            started = await start_impersonation(request.app, record, deadline=deadline, user=user)
        except SecurityStateError:
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None
        if started is None:
            raise InvalidAuth("Invalid Token")  # lost the start: this request owns nothing to clean up
        session, sid = None, uuid4().hex
        # ... the existing `identity = f"impersonation:{sid}"` / `try:` block continues below with these changes:
        # FILL IN: userdata["impersonation_id"] = str(started.id); payload["impersonation_id"] = str(started.id)
        # FILL IN: ttl = int(started.expires_at.timestamp() - time.time()), computed right before create_token;
        #   ttl <= 0 raises RuntimeError("deadline passed"); _cap_session gets started.expires_at.timestamp() as its
        #   deadline when that is earlier than the JWT exp — bounded by "Limit both to the returned deadline"
        # FILL IN: after the two index_token calls: live = await get_impersonation(request.app, str(started.id));
        #   if live is None or not live.live: raise RuntimeError("impersonation ended")
        # FILL IN: delete the whole `try: fields = self._login_fields(...) publish(UserImpersonated...)` block
        #   (current lines 350-360); start_impersonation already published ImpersonationStarted
        # FILL IN: in the `except Exception` cleanup (current lines 370-376) add, each in its own try/except that
        #   logs the exception type: SREM sid from f"{_IMPERSONATION_PREFIX}{userid}" and ...{actor_id};
        #   end_impersonations(conn, reason="login_failed", ended_by=None, impersonation_id=str(started.id)) on one
        #   acquired connection followed by publish_ended(request.app, rows). Add `except asyncio.CancelledError:
        #   raise` semantics: cancellation is never converted to 503.
```
**Why**: The docstring is the spec skeleton. `time` and `uuid4` are already used by this module; check that `time` is imported at the top and add it if not. A request that loses the start has created nothing, so it only raises.

### `navigator_auth/backends/abstract.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF '# An impersonation is not a login of that user; it publishes UserImpersonated.' navigator_auth/backends/abstract.py)
# REPLACE `# An impersonation is not a login of that user; it publishes UserImpersonated.` (verified: navigator_auth/backends/abstract.py:361)
                    # An impersonation is not a login of that user; its record publishes ImpersonationStarted.
```
**Why**: The comment named an event that no longer exists.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'await self._session.storage.load_session(request, userdata, response=response)' navigator_auth/auth.py)
# REPLACE `await self._session.storage.load_session(request, userdata, response=response)` (verified: navigator_auth/auth.py:1483)
            loaded = await self._session.storage.load_session(request, userdata, response=response)
            if loaded is None and isinstance(userdata, dict) and userdata.get("impersonator"):
                # FILL IN: cleanup as on the redirect path, then answer 503 with a response that carries no cookie
                #   and no token: delete session:{sid} and user:{identity} (userdata[SESSION_KEY]/[SESSION_ID]), SREM
                #   the sid from both owner sets, end the record with reason "login_failed" through
                #   SessionRevoker-independent end_impersonations + publish_ended on one acquired connection
                #   (userdata["impersonation_id"]); each step independent — bounded by spec §3 M5 "Require a
                #   matching loaded session there as on the redirect path"
                raise web.HTTPServiceUnavailable(reason="Session storage unavailable")
```
**Why**: `web.HTTPServiceUnavailable` is an `Exception`, not an `AuthException`: the existing `except Exception` clause two lines below (auth.py:1486) would catch and re-wrap it, which keeps the 503. Make sure the cleanup also runs when `load_session` itself raises for an impersonated login. The vault exclusion at auth.py:1498 is untouched.

### `navigator_auth/events/types.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'class UserImpersonated(AuthUserEvent):' navigator_auth/events/types.py)
# REPLACE `class UserImpersonated(AuthUserEvent):` (verified: navigator_auth/events/types.py:75) — delete the class: its decorator line above, its docstring and its two fields (`actor_user_id: int`, `duration: int`)

# occurrences: 1 (verified: grep -cF 'UserImpersonated,' navigator_auth/events/types.py)
# REPLACE `UserImpersonated,` (verified: navigator_auth/events/types.py:90) — delete this entry of the `EVENT_TYPES` tuple
```
**Why**: Spec §7 "Compatibility": the event was never released; subscribers move to `ImpersonationStarted`.

### `navigator_auth/security_state/active.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def is_stored_superuser(app: Any, user_id: int) -> bool:' navigator_auth/security_state/active.py)
# REPLACE `async def is_stored_superuser(app: Any, user_id: int) -> bool:` (verified: navigator_auth/security_state/active.py:30) — delete the whole function (after TASK-427 it is a
# docstring plus `return await is_stored_member(app, user_id, (_SUPERUSER,))`). Keep `_SUPERUSER`, `_member_sql` and `is_stored_member`.
```
**Why**: Its two callers were `gen_token` (removed by TASK-436) and `_impersonate` (removed above). Confirm with `grep -rn is_stored_superuser navigator_auth tests` returning nothing after the test updates.

### `tests/test_troctoken_impersonation.py` (MODIFY)
```python
# Sites (verified in tests/test_troctoken_impersonation.py):
#  - line 30: import `ImpersonationStarted` instead of `UserImpersonated`
#  - the `backend` fixture (`troc.is_stored_superuser` patch left by TASK-436): patch `troc.impersonation_allowed`,
#    `troc.get_impersonation` (returns _row("troctoken")) and `troc.start_impersonation` instead
#  - line 298 `test_impersonation_event_is_registered`: assert `"UserImpersonated" not in EVENT_TYPES` and
#    `EVENT_TYPES["ImpersonationStarted"] is ImpersonationStarted`
#  - line 476 `assert isinstance(event, UserImpersonated)` (in test_no_refresh_token_no_vault): the published
#    event is an `ImpersonationStarted` whose impersonation_id equals the one in the login response and session
#  - `test_redeem_rechecks_actor` (line 279): the refusal now comes from `impersonation_allowed` returning False;
#    keep "the ticket is not spent, no session is opened"
# FILL IN: new unit cases in the same style — record None / kind "jwt" / already started / other actor / other
#   target -> InvalidAuth before claim_jti; start_impersonation returning None -> InvalidAuth and remember not
#   awaited; SecurityStateError -> 503 — bounded by spec §3 M5
# FILL IN: live tests (fixture `live`, line 318):
#   - the row is live after redemption; session row and JWT both carry impersonation_id; cookie Max-Age and JWT
#     exp do not exceed the row's expires_at
#   - a second redemption of the same ticket is 401/403 and leaves the first session working
#   - test_failed_cap_leaves_no_session (line 583) additionally asserts the row ended with "login_failed"
#     and both owner sets no longer hold the sid
#   - test_failed_ticket_finalization: make storage.load_session return None for the JSON login and for the
#     redirect login -> 503, no Set-Cookie, no token in the body, row ended "login_failed" — spec §4
#   - test_end_during_redemption: end the row (end_impersonations by id) between ticket issue and redemption ->
#     redemption refused; end it by monkeypatching between start and indexing -> 503 and no session left
```
**Why**: The helpers `_ticket`, `_redeem`, `_impersonate`, `_keys` and `_redis` of this file (lines 385-437) already drive a real login; reuse them.

### `tests/test_impersonation_tokens.py` (MODIFY)
```python
# occurrences: 1 (verify: grep -cF 'async def test_stored_member_binds_the_groups():' tests/test_impersonation_tokens.py)
# In `test_stored_member_binds_the_groups` (written by TASK-427) delete the assertion about `active.is_stored_superuser`
# and add in its place:
    assert not hasattr(active, "is_stored_superuser")
```
**Why**: The function the old assertion called no longer exists.

### FILL IN checklist
- [ ] `_impersonate` — five stubs: id in session and JWT, lifetimes from the returned deadline, re-read after indexing, remove the old event, extended cleanup
- [ ] `finalize_login` — cleanup for an impersonated login whose session did not load
- [ ] `test_troctoken_impersonation.py` — unit refusals and the five live cases

---

## Acceptance Criteria

- [ ] A ticket is redeemable only while its row is the open ticket row of the same actor and target, and only once (AC13)
- [ ] The session and its JWT carry `impersonation_id` and never outlive the row's `expires_at`
- [ ] Redemption re-applies the stored rule: a demoted actor or promoted target is refused before the ticket is spent (AC3)
- [ ] A failure after the start leaves no session, no index entry, no cookie and no token, and the row ends as `login_failed`
- [ ] `UserImpersonated` and `is_stored_superuser` no longer exist anywhere in `navigator_auth` or `tests`
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_troctoken_impersonation.py -q`
- `pytest tests/test_troctoken_jti.py -q`
- `pytest tests/test_troctoken_claims.py -q`
- `pytest tests/test_impersonation_tokens.py -q`
- `pytest tests/unit/events/test_event_types.py -q`

---

## Test Specification

See the two test blocks. New live tests named in spec §4: `test_failed_ticket_finalization`, `test_end_during_redemption`.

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
9. **Close the task** with `parrot sdd task close TASK-437 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note

**Blocker (2026-12-29, orchestrator)**: not implemented. This task removes `UserImpersonated`, but
`tests/unit/events/test_event_types.py:91` still asserts `"UserImpersonated" in EVENT_TYPES` and that file is
not in this task's file list. Proposed fix: add the file as MODIFY and remove that one assertion.
Resolved: the owner approved adding the file (2026-12-29).


*(Agent fills this in when done)*

**Completed by**:
**Date**:
**Notes**:

**Deviations from spec**: none | describe if any
