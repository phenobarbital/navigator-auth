# TASK-440: End-to-end tests for both impersonation kinds

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-430, TASK-433, TASK-439
**Assigned-to**: unassigned

---

## Context

Spec §4 Integration Tests (AC1-AC13). The earlier tasks tested each part with doubles or one route at a time. This
task proves the feature on a started application with real PostgreSQL and Redis: both kinds, every ending, the
credential and group matrix, and the refusals of the other consumers. It adds no production code; a failure here is a
defect of an earlier task and is reported, not patched around.

---

## Scope

**Ladder**: R2 · reuses the `live` fixture (tests/test_troctoken_impersonation.py:318) and its helpers · est. 0 LOC of production code

- Extend the `live` fixture: `APIKeyAuth` backend, a third user who is only in `security_admin`, and cleanup of every row the fixture owns.
- The integration tests of spec §4 that no earlier task wrote (list in the Test Specification).

**SCOPE ADDITION (owner approved 2027-01-02; overrides every "no production code" statement in this file, for these
four fixes only)**:

1. `navigator_auth/handlers/recovery/revoke.py`, `SessionRevoker._drop_ticket_sessions`: a candidate whose `session:`
   value exists but `_decode_row` cannot decode is not proof of a match, but it is incomplete cleanup (spec §3 M7).
   Record it with `_record_delete_failure` and keep it: do not delete it and do not `SREM` it from either owner set.
   A decodable row of another impersonation is still skipped silently. Accepted consequence: `DELETE` of another
   impersonation sharing an owner set also answers 503 until the bad row is gone.
   Test in `tests/test_impersonation_tokens.py` or `tests/test_troctoken_impersonation.py`:
   `test_undecodable_session_is_incomplete_cleanup` (failure recorded, DELETE 503, sid kept in both sets).
2. `navigator_auth/handlers/__init__.py`: every response of `/api/v2/user/gen_token/{...}` (POST and DELETE), including
   middleware rejections (CSRF 403, auth 401), carries `Cache-Control: no-store` (spec §2, AC12). Use an
   `app.on_response_prepare` hook limited to those paths, beside `apply_invitation_headers`. Test:
   `test_gen_token_responses_are_no_store` (live: CSRF 403 and unauthenticated 401, both verbs).

3. `navigator_auth/auth.py`, `_logout_impersonation`, cookie-only path (AC9; owner approved 2027-01-02): the storage
   swallows Redis read errors, so a session that did not load is not proof there is none. When a session cookie is
   present (`_cookie_session_id`) and `get_session` raised or returned nothing, read `session:{sid}` directly with
   `_session_redis_client()`. Raise `web.HTTPServiceUnavailable` if that read fails, or if it finds a readable
   (decodable mapping) row the normal load missed. An absent or undecodable row keeps today's behaviour.
   Test: `test_cookie_logout_read_failure_is_not_success` (503, record not ended, cookie session kept).
4. `navigator_auth/auth.py`, `_auth_middleware`, excluded-route branch (spec §3 M6; owner approved 2027-01-02): when a
   presented impersonation credential (dedicated JWT, or ticket bearer with `act`/`impersonation_id`) is refused,
   whatever the reason, and the request carries a session cookie, answer `web.HTTPUnauthorized` instead of running
   the handler. The ticket branch sits inside `except Exception: pass`, so raise outside it, as `outage` is. Without a
   cookie, and for ordinary invalid bearers, behaviour is unchanged. EXCEPT the v1 logout route (`/api/v1/logout`,
   GET and POST): it keeps its 202 no-op for invalid credentials (spec §3 M6) and must not answer 401 here.
   Test: `test_refused_impersonation_with_cookie_on_excluded_route` (401 for both kinds; v1 logout still 202).
   If an existing test asserts the old fallback, update it and report it.

**Repair after the live run (372/381 passed; owner approved 2027-01-02)**:
- `session:` ids are reused per user (`user:{identity}` in navigator-session), so a second login of the same user
  replaces the row and its `login_generation`; the earlier bearer is then correctly refused with 403 by
  `_impersonation_issuer`. Every test that logs the actor in again must issue and end with the CURRENT login's
  bearer (or log in before taking it). This also applies to refusal matrices that currently pass only because the
  bearer is stale: each refusal must be shown with a credential whose valid counterpart succeeds.
- `test_jwt_stores_nothing`: the actor's stored row changed across the issue call; cause unknown. Make one ordinary
  authenticated request with the actor's bearer before taking the baseline, keep the comparison across the issue
  and across the JWT requests, and make the assertion message name the changed keys/fields. Do not drop either
  comparison. If it still differs, that is a finding to report, not something to adapt the test to.
- `tests/test_session_invalidation.py::test_revoke_one_impersonation`: with scope addition 1 the successful retry
  reports `failures == ["session_delete"]` because of the undecodable candidate. Assert that, and that the
  undecodable sid stays in both owner sets; keep every other assertion. Change nothing else in that file.

**Test text corrections (under the owner rule, from a read-only audit; these override the Blueprint)**:
- `test_transition_revocation`: `end_reason` is always `revoked` (the CHECK constraint has no transition names).
- `test_jwt_sees_what_the_user_sees`: assert the fields `USER_MAPPING` maps; assert `groups` only if the fixture maps it.
- `test_jwt_is_refused_where_ticket_sessions_are`: for `APIKeyAuth.check_credentials` assert the decline described above.
- Write every row to the full spec §4 wording, including: BasicAuth alone as well as with the other backends,
  `session.decode("user")` and permissions; POST and DELETE, API key with cookie, partner and conflicting actor;
  unknown issuer with and without APIKeyAuth, resource routes, challenge, scope and precedence; sibling
  impersonations surviving a partial end; bus replacement, channels, delivery counts and unrelated forwarding
  flags; failing audit and no secrets in logs.

**NOT in scope**: any other change under `navigator_auth/`. If a test cannot pass without one, stop and report which acceptance criterion fails and where.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_troctoken_impersonation.py` | MODIFY | fixture extension and live tests |
| `tests/test_impersonation_tokens.py` | MODIFY | bus and audit integration tests |
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | report undecodable ticket sessions (scope addition 1) |
| `navigator_auth/handlers/__init__.py` | MODIFY | no-store on both gen_token routes (scope addition 2) |
| `navigator_auth/auth.py` | MODIFY | logout read failure and refused token on excluded routes (scope additions 3, 4) |
| `tests/test_session_invalidation.py` | MODIFY | only `test_revoke_one_impersonation` (owner approved 2027-01-02) |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
from navigator_auth.security_state.impersonation import end_impersonations, get_impersonation   # TASK-428
from navigator_auth.events import AuthEvents                                                      # verified: navigator_auth/auth.py:133
from navigator_auth.events.types import ImpersonationStarted, ImpersonationEnded                 # TASK-426
from navigator_auth.handlers.recovery.revoke import SessionRevoker                               # verified: already imported in tests/test_troctoken_impersonation.py
from navigator_auth import conf                                                                   # conf.AUTH_IMPERSONATION_GROUPS (TASK-427), conf.IMPERSONATION_ISSUER
```

### Existing Signatures to Use
```python
# tests/test_troctoken_impersonation.py — existing helpers (verified)
async def live(monkeypatch)                    # line 318; yields env(client, auth, storage, actor, actor_id, target_id)
#   backends=("navigator_auth.backends.BasicAuth", "navigator_auth.backends.TrocToken") at line 328
#   cleanup SQL at line 332; users inserted by the loop at line 341
async def _purge(env) -> None                  # line 374
def _redis(env)                                # line 385
def _bearer(data: dict) -> dict                # {"Authorization": "Bearer <token>"}
async def _password_login(client, username) -> dict
async def _ticket(env, duration=1800) -> str   # POST /api/v2/user/gen_token/{target}
async def _redeem(env, ticket)                 # the TrocToken login
async def _impersonate(env, duration=1800) -> dict
async def _bearer_status(env, data) -> int
async def _keys(env, pattern) -> set
async def _cookie_of(env, ticket) -> dict

# routes
#   POST   /api/v2/user/gen_token/{userid}  body {"kind": "jwt"|"troctoken", "duration": int}
#          both kinds -> 200 {"impersonation_id","token","token_type","expires_at","duration",
#          "actor":{"user_id","username"},"subject":{"user_id","username"}}; token_type is "Bearer" (jwt) or
#          "TrocToken" (ticket) — spec §2 "New Public Interfaces" (corrected, owner approved 2027-01-02)
#   DELETE /api/v2/user/gen_token/{impersonation_id} -> 200 {"impersonation_id","status":"ended"}
#   GET|POST /api/v1/logout (202), GET /api/v2/user/logout (redirect), POST /api/v1/users/sessions/revoke
#          (superuser; JSON body {"user_ids": [int], "reason": str|null}; 200 complete, 503 partial)
#
# STALE-REFERENCE CORRECTIONS (orchestrator, 2027-01-02, verified at commit 3f9d527; these override the text below):
#   * The revoke route takes no id in the path: it is the one above (handlers/__init__.py:42).
#   * `test_record_migration` (line 132) and `test_audit_listener` (line 632) ALREADY EXIST in
#     tests/test_impersonation_tokens.py. Extend those two in place with the missing assertions listed below; never
#     append a second function with the same name, and keep their current assertions.
#   * Both /api/v1/user/session (auth.py:2138, used by `_bearer_status`) and /api/v2/user/session exist; either is
#     fine. (An earlier correction here wrongly said v1 does not exist.)
#   * Coder sandboxes cannot reach PostgreSQL or Redis, so live tests erroring at fixture setup there is expected and
#     is not a reason to stop: write the tests; the engine's merge-tier validation runs them live.
#   * `APIKeyAuth.check_credentials` does not reject a valid dedicated JWT: it returns False without setting any
#     identity, and the main middleware judges the token (spec §3 M6, backends/api.py:387). In
#     `test_alternate_consumers` assert exactly that; OAuth2 introspection answers 200 with active=false.
#
# OWNER RULE (approved 2027-01-02, TASK-440 and TASK-441): where this task text disagrees with the spec or the shipped
# code, follow the spec, do not stop, and report every such change in the delivery summary. STOP only if the spec and
# the code disagree, a production file would have to change, a file outside the task's table is needed, or a test
# would have to check less than the spec requires. Each spec §4 test row is the MINIMUM a test of that name checks.
#   * Line numbers of the `live` fixture and its helpers have moved (fixture now at line 781, cleanup statement at
#     798). Find them by name. Adding 'feat149_admin' to that cleanup statement is correct: it is a username only
#     this fixture creates, like 'feat146_actor' and 'feat146_target'.
# groups: auth.groups(group_id, group_name), auth.user_groups(user_id, group_id) — the fixture inserts its own
#   membership row for the third user and deletes it on teardown; it never deletes or renames a shared group
```

### Does NOT Exist
- ~~a fix in `navigator_auth/` beyond the four of the scope addition~~ — report the failing criterion instead
- ~~`pytest --timeout`~~ — the plugin is not installed; bound a run with the shell `timeout` command
- ~~deleting rows the fixture did not create~~ — clean up by the fixture's own user ids and usernames only
- ~~a real message broker~~ — `attach_bus` is tested with an in-process object that has an async `emit(event_type, payload)`
- ~~sleeping for a real 900 s lifetime~~ — move the row's `expires_at` or patch the clock

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_troctoken_impersonation.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_impersonation_tokens.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/recovery/revoke.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_session_invalidation.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Every test restores the stored state it changes and ends its own impersonations; `_purge` removes whatever is left for the fixture's users.
- Assert through public behaviour: HTTP status and body, `Cache-Control`, `Set-Cookie`, the row in `auth.impersonations`, Redis keys, published events.
- "Stores nothing" is asserted as a set difference of Redis keys (`_keys`) and of refresh, session and token-index rows before and after.
- Skip, do not fail, when PostgreSQL (`authdb`) or Redis is unavailable — as the fixture already does.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Extend the fixture — *why*: the credential and group matrix needs an API key and a non-superuser issuer.
2. Write the JWT tests — *why*: no earlier task exercised the dedicated JWT over HTTP.
3. Write the ending and logout tests for both kinds — *why*: AC8 and AC9 are claims about every ending and both credentials.
4. Write the consumer, bus and audit tests in `tests/test_impersonation_tokens.py` — *why*: they need a started app but not the TrocToken fixture.
5. Run the Validation Commands per file.

### `tests/test_troctoken_impersonation.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'backends=("navigator_auth.backends.BasicAuth", "navigator_auth.backends.TrocToken"),' tests/test_troctoken_impersonation.py)
# REPLACE `backends=("navigator_auth.backends.BasicAuth", "navigator_auth.backends.TrocToken"),` (verified: tests/test_troctoken_impersonation.py:328)
            backends=(
                "navigator_auth.backends.BasicAuth",
                "navigator_auth.backends.TrocToken",
                "navigator_auth.backends.APIKeyAuth",
            ),
# FILL IN: in the same fixture — a third user "feat149_admin" (is_superuser false) with one auth.user_groups row for
#   the "security_admin" group (create the group row only if absent and remember whether the fixture created it);
#   add the username to the cleanup statement (line 332) and its id to `_purge`'s `ids`; expose `env.admin` (login
#   data) and `env.admin_id` — bounded by "Clean up only fixture-owned rows"
# FILL IN: helper `async def _jwt(env, issuer: dict | None = None, duration: int = 900) -> dict` — POST gen_token
#   with {"kind": "jwt", "duration": duration} and the issuer's bearer; returns the JSON body

# NEW TESTS — append at the end of the file; every one takes `live`
# FILL IN: test_jwt_sees_what_the_user_sees — /api/v1/user/session (or any protected route that echoes the user)
#   with the JWT returns the target's user_id, username and groups; request.user.is_authenticated; the actor's
#   identity appears only under "impersonator"
# FILL IN: test_administrative_credentials — issuing with: the actor's bearer 200; the actor's cookie + CSRF 200 and
#   without CSRF 403; an API key of the actor 200 only if spec §3 M4 lists it as eligible, else 403; a TrocToken
#   session, an impersonation session and the dedicated JWT itself 403; an OAuth2 or resource token 403
# FILL IN: test_custom_issuer_groups — env.admin (security_admin only) may issue; with
#   conf.AUTH_IMPERSONATION_GROUPS patched to ["superuser"] the same user gets 403 and the superuser still 200;
#   a target who is in any issuer group is refused (AC2, AC3)
# FILL IN: test_jwt_stores_nothing — Redis key set, auth session rows, refresh bindings and token index are
#   identical before issue, after issue and after three authenticated requests (AC6)
# FILL IN: test_jwt_beside_admin_cookie — a request carrying the actor's cookie AND the JWT acts as the target and
#   leaves the actor's stored session and cookie byte-identical
# FILL IN: test_jwt_is_refused_where_ticket_sessions_are — the routes FEAT-146 refuses for an impersonation session
#   (in_session writes of reserved keys, check_credentials, OAuth2 grants, session revoke, gen_token) refuse the JWT
# FILL IN: test_jwt_on_excluded_route — an excluded route sees the target when the JWT is live, an anonymous
#   request after the row ended, and 503 when the record store fails
# FILL IN: test_every_ending_works_for_both_kinds — parametrize kind x ending in (delete, logout_v1, logout_v2,
#   sessions_revoke_actor, sessions_revoke_target, expiry): the next request with the credential is 401, the row
#   has the expected end_reason and ended_by, one ImpersonationEnded was published, repeating the ending succeeds
#   (owner decision 2027-01-01, spec §3 M6 amendment: v2 logout is behind the auth gate, so REPEATING logout_v2 with
#   the now refused credential answers 401 and leaves the row unchanged; v1 logout and DELETE repeats succeed)
#   (corrected, owner approved 2027-01-02, spec §2: natural expiry is NOT an ending. For the expiry case assert only
#   that the credential answers 401, ended_at / ended_by / end_reason stay null and no ImpersonationEnded is
#   published, for both kinds; the end_reason, one-event and repeat assertions above apply to the other endings)
# FILL IN: test_logout_keeps_the_users_session — the target is logged in on their own; logging the impersonation
#   out (both kinds, with and without end_session=true) leaves the target's and the actor's cookie, bearer and
#   refresh binding working
# FILL IN: test_partial_end_retry — make the Redis delete fail once (monkeypatch the revoker's
#   _delete_session_row): DELETE answers 503, the row is already ended and denies requests, a retry answers 200
#   and the session key is gone; end_reason and ended_by are those of the first attempt (AC8)
# FILL IN: test_transition_revocation — a password reset and an invitation acceptance of the actor or the target
#   end their impersonations in the same transaction: both kinds refused afterwards, reason from the transition
# FILL IN: test_unknown_issuer_is_still_401 — a JWT signed with the right key and iss "urn:other" is 401 and
#   performs no record lookup
```
**Why**: The file already owns every helper needed to log in, issue and redeem. Keep the new tests after the FEAT-146 ones so their line anchors, used by earlier tasks, stay valid.

### `tests/test_impersonation_tokens.py` (MODIFY)
```python
# AFTER — append at the end of the file (it was created by TASK-427 and extended by TASK-428, 429, 434, 435)
# occurrences: 1 (verify: grep -cF 'def _auth(monkeypatch, **overrides)' tests/test_impersonation_tokens.py)
# FILL IN: test_record_migration — on the real database: ensure_security_state_tables() run twice creates
#   auth.impersonations once; both CHECK constraints refuse a bad kind and an ended row without a reason;
#   security_state_tables_present() is False while the table is missing (use a transaction that is rolled back)
# FILL IN: test_alternate_consumers — a dedicated JWT is refused by APIKeyAuth.check_credentials, by JWTStrategy
#   and by the OAuth2 userinfo/introspection paths, each with its normal "invalid token" answer and without a
#   record lookup (AC7)
# FILL IN: test_attach_bus_ids_only — AuthEvents().attach_bus(bus) with `bus.emit = AsyncMock()`: after a start and
#   an end, emit was awaited once per event with exactly the allow-listed keys (ids, kind, timestamps, reason);
#   no username, email, token or claim value appears in any payload; a raising bus does not fail the request (AC11)
# FILL IN: test_audit_listener — with ENABLE_AUDIT_LOG on and AuditLog.log patched: one audit entry per started
#   and per ended event, carrying actor, target and impersonation id; with it off: none (AC10)
```
**Why**: These need a database or a dispatcher, not the TrocToken key ring, so they stay with the record tests. Reuse the `_auth`, `_dedicated` and `store` helpers already in this file.

### FILL IN checklist
- [ ] `live` fixture — third user, group membership, cleanup, `_jwt` helper
- [ ] `test_troctoken_impersonation.py` — twelve live tests
- [ ] `test_impersonation_tokens.py` — four integration tests

---

## Acceptance Criteria

- [ ] Every integration test named in spec §4 exists and passes, or its failure is reported with the criterion and the task it belongs to
- [ ] The fixture leaves no user, group membership, impersonation row or Redis key behind
- [ ] Under `navigator_auth/` only the three files of the scope addition change, each fix with its test
- [ ] The FEAT-146 tests of `tests/test_troctoken_impersonation.py` pass unchanged
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `pytest tests/test_troctoken_impersonation.py -q`
- `pytest tests/test_impersonation_tokens.py -q`
- `pytest tests/test_session_invalidation.py -q`
- `pytest tests/test_jwt_issuer.py -q`
- `pytest tests/test_apikey_authenticate_bearer.py -q`

---

## Test Specification

Spec §4 names, by file.
`tests/test_troctoken_impersonation.py`: test_jwt_sees_what_the_user_sees, test_administrative_credentials,
test_custom_issuer_groups, test_jwt_stores_nothing, test_jwt_beside_admin_cookie,
test_jwt_is_refused_where_ticket_sessions_are, test_jwt_on_excluded_route, test_every_ending_works_for_both_kinds,
test_logout_keeps_the_users_session, test_partial_end_retry, test_transition_revocation, test_unknown_issuer_is_still_401.
`tests/test_impersonation_tokens.py`: test_record_migration, test_alternate_consumers, test_attach_bus_ids_only,
test_audit_listener.
Already written by earlier tasks: test_end_during_redemption, test_failed_ticket_finalization (TASK-437),
test_request_revalidation (TASK-439).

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
9. **Close the task** with `parrot sdd task close TASK-440 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-440
- Feature: short-lived-tokens
- Implementation SHA: f87ddc422e86e0a880791848ae0a515364fe72eb
- Closed at (UTC): 2027-01-02T02:03:36+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 3 (final execution) · Duration: 2042s · Tokens: 702157 total |
