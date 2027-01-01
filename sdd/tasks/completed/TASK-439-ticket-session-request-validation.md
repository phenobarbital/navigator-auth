# TASK-439: Validate ticket bearers and cookies against the record

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-438
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 6 "Common validation", ticket half (G5, AC3, AC8). A redeemed ticket leaves a stored session and an
ordinary-issuer JWT with `act`. Until now only the session's existence was checked. Every request made with either the
bearer or the cookie must now also find a live record that matches the stored session, and both stored users must
still satisfy the rule — so an ended record, a demoted actor or a promoted target denies the very next request, even
when Redis still holds the session.

---

## Scope

**Ladder**: R7 (M6, part 4 of 5) · reuses `AuthHandler._impersonation_live` (TASK-434) and the missing-session refusal at navigator_auth/auth.py:2543 · est. ~25 of ~160 LOC

- One private check `AuthHandler._ticket_request(request, session, payload)` applied to the bearer branch, the cookie branch and the excluded-route branch of `_auth_middleware`.
- Ordinary bearers and cookies that carry no marker are unaffected, and can never inherit an impersonation session.
- Tests in `tests/test_troctoken_impersonation.py`.

**NOT in scope**: the dedicated JWT (TASK-434); logout (TASK-438); standalone consumers (TASK-433).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | `_ticket_request` and four call sites |
| `tests/test_troctoken_impersonation.py` | MODIFY | revalidation tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
# everything is already imported in navigator_auth/auth.py after TASK-434 and TASK-438:
from navigator_session import SESSION_KEY, SessionHandler, get_session, SESSION_ID, SESSION_OBJECT, SessionData   # auth.py:27
from .security_state.impersonation import Impersonation, get_impersonation, impersonation_allowed                   # TASK-434
from .security_state.store import SecurityStateError                                                                # auth.py:62
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py (TASK-434)
async def _impersonation_live(self, request, *, impersonation_id, kind, actor_id, target_id) -> tuple[Impersonation, Any, Any, dict]
#   401 session_ended on denial, 503 when the store is unavailable
async def _require_session_store(self) -> None            # line 1105 before this feature; 503 when the session Redis does not answer

# the branches of _auth_middleware (line numbers from before this feature; re-locate with grep)
#   bearer, session missing:  `if payload.get("act"):` → 401 session_ended                         (auth.py:2543; occurrences: 1)
#   bearer, session found:    the `else:` branch that calls `user = await self.get_session_user(session)`  (auth.py:2587-2617)
#   cookie:                   `session = await get_session(request, None, new=False, ignore_cookie=False)` followed by `if not session:`  (auth.py:2629-2630)
#                             this anchor text occurs 3 times in the file (also in api_logout and api_create_token); the following line tells them apart
#   excluded route:           `session = await get_session(request, payload, new=False)` inside the best-effort try (auth.py:2486)

# what a ticket session row holds (navigator_auth/backends/troc.py after TASK-437)
#   session[SESSION_KEY] == f"impersonation:{sid}", session["impersonation_id"], session["impersonator"] == {"user_id", "username"},
#   session["auth_method"] == "impersonation"; the JWT: "act": {"sub": "<actor>"}, "impersonation_id", SESSION_KEY, SESSION_ID, "user_id"
```

### Does NOT Exist
- ~~rebuilding a missing impersonation session from the token~~ — never; the existing 401 `session_ended` stays
- ~~repairing missing or inconsistent markers from the claims~~ — incomplete markers on either side are a refusal
- ~~an ordinary bearer (no `act`) using a session that carries impersonation markers~~ — refused
- ~~`_user_enabled` (cached) as the eligibility proof~~ — `_impersonation_live` loads both users fresh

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
      "path": "tests/test_troctoken_impersonation.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler._auth_middleware",
    "sym:navigator_auth/auth.py#AuthHandler._require_session_store",
    "sym:navigator_auth/auth.py#AuthHandler.get_session_user"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Bearer: `act.sub`, `impersonation_id`, `user_id`, `SESSION_ID` and `SESSION_KEY` of the token must equal the stored session's actor, id, target, sid and identity. The decoded session user must be the target.
- Cookie: the stored markers alone identify the impersonation; all of `impersonation_id`, `impersonator.user_id`, `auth_method == "impersonation"` and the `impersonation:{sid}` identity must be present and consistent.
- A marker on one side only (token without session markers, session markers without `act`) → 401 `session_ended`.
- When a ticket bearer finds no session, call `_require_session_store()` first: a Redis outage answers 503, not 401.
- Run the check before `request.user`, `request["userdata"]` or `request["authenticated"]` are set, on protected, excluded and resource paths. Existing JTI checks stay.
- Excluded route: a refusal leaves the request unauthenticated; a 503 is not swallowed.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Add `_ticket_request` — *why*: the branches need the same comparison and the same record check.
2. Call it in the bearer branch (session found) and keep the missing-session refusal, adding the store probe — *why*: a missing session must not mask an outage.
3. Call it in the cookie branch — *why*: a ticket cookie is a credential of the same impersonation.
4. Call it in the excluded-route branch — *why*: optional authentication must not expose an ended impersonation.
5. Write the tests; run the Validation Commands.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 after TASK-434 (verify: grep -cF 'async def _impersonated_request(self, request: web.Request, token: str) -> None:' navigator_auth/auth.py)
# BEFORE — insert above `async def _impersonated_request(...)`
    async def _ticket_request(self, request: web.Request, session: Any, payload: Optional[dict]) -> None:
        """Check a ticket session and its bearer against the record. Return silently for an ordinary request.

        Raises:
            web.HTTPUnauthorized: code session_ended — markers missing, inconsistent, or the record denies.
            web.HTTPServiceUnavailable: The record or a user could not be read.
        """
        stored = session.get("impersonation_id") if session is not None else None
        signed = payload.get("impersonation_id") if payload else None
        acting = bool(payload and payload.get("act"))
        if stored is None and signed is None and not acting:
            # FILL IN: still refuse when the session carries ANY other impersonation marker ("impersonator",
            #   auth_method == "impersonation", an "impersonation:" identity) — bounded by "Reject incomplete or
            #   inconsistent markers on either side"; otherwise return
            return
        denied = self.Unauthorized(reason="Impersonation session has ended", code="session_ended")
        # FILL IN: require session is not None and stored is a str; impersonator = session.get("impersonator");
        #   actor_id = impersonator["user_id"]; identity = session.get(SESSION_KEY) must be
        #   f"impersonation:{session.session_id}"; auth_method == "impersonation" — any gap: raise denied
        # FILL IN: with a payload: signed == stored, payload["act"] == {"sub": str(actor_id)},
        #   payload.get(SESSION_ID) == session.session_id, payload.get(SESSION_KEY) == identity — else raise denied
        # FILL IN: target_id = the session's stored user id (and payload["user_id"] when present, which must agree);
        #   await self._impersonation_live(request, impersonation_id=stored, kind="troctoken",
        #   actor_id=actor_id, target_id=target_id); then the decoded session user's id must equal target_id

# CALL SITES — re-locate each anchor with grep before editing; line numbers below predate this feature.
# 1) occurrences: 1 (verified: grep -cF 'if payload.get("act"):' navigator_auth/auth.py) — `if payload.get("act"):` (navigator_auth/auth.py:2543):
#    insert `await self._require_session_store()` as the first statement of that `if` body, before the existing raise.
# 2) bearer, session found — the `else:` branch whose first statements are `try:` / `user = await self.get_session_user(session)`
#    (navigator_auth/auth.py:2587-2589): insert `await self._ticket_request(request, session, payload)` as the first statement inside that `try:`.
# 3) cookie — occurrences: 3 (verified: grep -cF 'session = await get_session(request, None, new=False, ignore_cookie=False)' navigator_auth/auth.py);
#    the one FOLLOWED BY `                if not session:` and `raise self.Unauthorized(reason="There is no Session or Authentication is missing")`
#    (navigator_auth/auth.py:2629-2631): insert `await self._ticket_request(request, session, None)` right after that `if not session:` block.
# 4) excluded route — occurrences: 2 (verified: grep -cF 'session = await get_session(request, payload, new=False)' navigator_auth/auth.py);
#    the one FOLLOWED BY `                        if session:` (navigator_auth/auth.py:2486-2487).
#    FILL IN: call `await self._ticket_request(request, session, payload)` before `user = await self.get_session_user(session)`;
#    a web.HTTPUnauthorized from it leaves the request unauthenticated, a web.HTTPServiceUnavailable is re-raised
#    past the surrounding `except Exception: pass` — bounded by "Never swallow storage errors for an impersonation"
```
**Why**: `web.HTTPException` subclasses are re-raised by the existing `except web.HTTPException: raise` clauses of branches 2 and 3 (auth.py:2618, 2645), so the 401 and 503 keep their status and code.

### `tests/test_troctoken_impersonation.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'async def test_cookie_cannot_drop_the_impersonator(live, monkeypatch):' tests/test_troctoken_impersonation.py)
# AFTER — insert below `async def test_cookie_cannot_drop_the_impersonator(live, monkeypatch):` (verified: tests/test_troctoken_impersonation.py:613) — add the new tests after that test; all use the `live` fixture
# FILL IN: test_request_revalidation (spec §4), ticket kind, for the bearer AND for the cookie (`_cookie_of`, line 603):
#   - baseline: both authenticate as the target
#   - end the row (end_impersonations by id on one connection) while the Redis session still exists -> 401
#     session_ended for both (AC8)
#   - set the actor's is_superuser false (no issuer group) -> 401 on the next request; restore
#   - set the target's is_superuser true -> 401; restore
#   - deactivate the target -> 401; restore
#   - remove "impersonation_id" from the stored session row -> 401 (missing marker)
#   - an ORDINARY bearer of the target whose session_id is rewritten to the ticket session id cannot use it -> 401
#   - get_impersonation raising SecurityStateError -> 503 for both
#   - a ticket bearer whose session key was deleted: 401 session_ended; with the session Redis unreachable
#     (monkeypatch auth._require_session_store to raise web.HTTPServiceUnavailable): 503
# FILL IN: the same refusals leave an excluded route's handler unauthenticated (request.get("authenticated") is
#   not True) and return its normal response, except the store failure, which is 503
# The existing FEAT-146 tests of this file (session untouched, deadline, redirect form, credential escalation,
# in_session, check_credentials) must pass unchanged.
```
**Why**: Every case changes stored state owned by the fixture: restore it inside the test, and let `_purge` remove the rows.

### FILL IN checklist
- [ ] `_ticket_request` — four stubs: stray markers, session markers, signed bindings, record and user
- [ ] call site 4 — excluded route handling
- [ ] `test_troctoken_impersonation.py` — `test_request_revalidation` and the excluded-route variant

---

## Acceptance Criteria

- [ ] A committed end denies the next request of a ticket bearer and of a ticket cookie, even while the Redis session exists (AC8)
- [ ] A demoted actor, a promoted or disabled target, or a missing user denies the next request (AC3)
- [ ] Missing or inconsistent markers on the token or the session are refused; an ordinary bearer cannot inherit an impersonation session
- [ ] An unavailable record store or session store answers 503, on excluded routes too
- [ ] Requests without impersonation markers behave exactly as before
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_troctoken_impersonation.py -q`
- `pytest tests/test_troctoken_jti.py -q`
- `pytest tests/test_jti_revocation_failures.py -q`
- `pytest tests/test_disabled_user.py -q`
- `pytest tests/test_resource_route_oauth_token.py -q`

---

## Test Specification

See the `tests/test_troctoken_impersonation.py` block: `test_request_revalidation` (spec §4) for the ticket kind; its JWT half already exists as `test_impersonated_request_refusals` (TASK-434).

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
9. **Close the task** with `parrot sdd task close TASK-439 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-439
- Feature: short-lived-tokens
- Implementation SHA: 576b498e6f1249f95d64580d13ba863166f45a3f
- Closed at (UTC): 2027-01-01T23:57:13+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 2 · Duration: 1248s (final attempt) · Tokens: 156808 total |
