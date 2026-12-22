# TASK-261: Anonymous invitation password page

**Feature**: FEAT-125 — Auth Event Bus, Welcome Email and First-Access Invitation
**Spec**: `sdd/specs/auth-event-bus.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M
**Depends-on**: TASK-259, TASK-260
**Assigned-to**: unassigned

---

## Context

Implement module M6 of the approved FEAT-125 spec. Consumes invitation_user and consume_invitation and extends tests/test_invitations.py from TASK-259; consumes template_parser from TASK-260.

## Scope

**Ladder**: R7 · reuses recovery step 3 — verified: `handlers/recovery/handler.py:287-366`; `PasswordPolicy` — `handlers/recovery/policy.py:16`; `security_transition` — `mfa/events.py:35`; `increment_generation` — `security_state/store.py:64`; `set_basic_password` — `handlers/users/passwd.py:12`; `session_revoker` — `handlers/recovery/handler.py:175`; exclude-list append — `backends/external.py:191`. Nothing serves an HTML set-password form: Does NOT Exist `/auth/welcome` route (query: `rg -n "welcome" navigator_auth`) · est. ~140 LOC

- `InvitationHandler` GET/POST.
  - Register the route and `/auth/welcome/*` in `app[AUTH_EXCLUDE_LIST_KEY]`.
  - Add `"invitation_completion"` to `SECURITY_EVENTS`.

Execute only the declared paths. The other modules own their respective delivery, including recovery compatibility and integration wiring.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/invitations/handler.py` | CREATE | Module deliverable |
| `navigator_auth/assets/templates/welcome/set_password.html` | CREATE | Module deliverable |
| `navigator_auth/handlers/__init__.py` | MODIFY | Module deliverable |
| `navigator_auth/mfa/events.py` | MODIFY | Module deliverable |
| `tests/test_invitations.py` | MODIFY | Task regression coverage |
| `tests/test_mfa_security_transitions.py` | MODIFY | Task regression coverage |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Existing imports are verified against §6 and the current checkout; new feature imports must be available from the dependency tasks before implementation. Standard-library imports are part of the Python floor.

```python
from aiohttp import web
from navigator.views import BaseView
from asyncdb.exceptions import NoDataFound
from navigator_auth.models import User
from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE, AUTH_EXCLUDE_LIST_KEY, AUTH_FAILED_REDIRECT_URI, AUTH_RECOVERY_PWD_MIN_LENGTH, AUTH_RECOVERY_PWD_REQUIRE_LETTER, AUTH_RECOVERY_PWD_REQUIRE_DIGIT
from navigator_auth.handlers.recovery.policy import PasswordPolicy
from navigator_auth.handlers.recovery.handler import PasswordRecoveryHandler
from navigator_auth.handlers.recovery.revoke import RevocationError
from navigator_auth.handlers.users.passwd import set_basic_password
from navigator_auth.mfa.events import TransitionAborted, security_transition
from navigator_auth.mfa.exceptions import MfaStorageError, MfaUnavailable
from navigator_auth.security_state.store import SecurityStateError, increment_generation
from navigator_auth.invitations.store import invitation_user, consume_invitation
from navigator_auth.invitations.mail import template_parser
from navigator_auth.invitations.handler import InvitationHandler
import pytest
```

### Existing Signatures to Use

- `navigator_auth/handlers/recovery/handler.py:287 — async def _step3_confirm(self):`
- `navigator_auth/handlers/recovery/handler.py:175 — def session_revoker(cls) -> SessionRevoker:`
- `navigator_auth/handlers/recovery/policy.py:16 — class PasswordPolicy:`
- `navigator_auth/handlers/recovery/policy.py:35 — def validate( self, password: str, current_hash: str = None ) -> list[PolicyViolation]:`
- `navigator_auth/mfa/events.py:35 — async def security_transition( app: Any, user_id: int, event: str, *, actor_user_id: Optional[int] = None, revoke_devices: bool = True, detail: Optional[dict] = None, request_id: Optional[str] = None, ) -> AsyncIterator[Any]:`
- `navigator_auth/mfa/events.py:26 — class TransitionAborted(Exception):`
- `navigator_auth/security_state/store.py:64 — async def increment_generation(conn: Any, user_id: int) -> int:`
- `navigator_auth/handlers/users/passwd.py:12 — def set_basic_password( password: str, token_num: int = 6, iterations: int = 80000, salt: str = None ):`
- `navigator_auth/handlers/recovery/revoke.py:55 — async def revoke_user(self, request, user, *, strict: bool = False) -> int:`
- `navigator_auth/handlers/__init__.py:26 — def setup_handlers(app: web.Application, router: web.RouteDef) -> None: ### Model permissions:`

### Does NOT Exist

- No /auth/welcome route or invitation_completion security event; no existing HTML set-password page.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/invitations/handler.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/assets/templates/welcome/set_password.html",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/handlers/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/mfa/events.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_invitations.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_mfa_security_transitions.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/recovery/handler.py#PasswordRecoveryHandler._step3_confirm",
    "sym:navigator_auth/handlers/recovery/handler.py#PasswordRecoveryHandler.session_revoker",
    "sym:navigator_auth/handlers/recovery/policy.py#PasswordPolicy",
    "sym:navigator_auth/handlers/recovery/policy.py#PasswordPolicy.validate",
    "sym:navigator_auth/mfa/events.py#security_transition",
    "sym:navigator_auth/mfa/events.py#TransitionAborted",
    "sym:navigator_auth/security_state/store.py#increment_generation",
    "sym:navigator_auth/handlers/users/passwd.py#set_basic_password",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker.revoke_user",
    "sym:navigator_auth/handlers/__init__.py#setup_handlers"
  ]
}
```

## Implementation Notes

Use the recovery transition pattern from §7. Guard all responses and exceptions with the two required headers, and avoid raw URL or token logging. Import the invitation handler inside setup_handlers, since invitation storage reuses handlers.recovery.store. Consumes invitation_user and consume_invitation and extends tests/test_invitations.py from TASK-259; consumes template_parser from TASK-260.

## Implementation Blueprint

### Steps (in order)

1. Verify current anchors and prerequisite artifacts — because the spec fixes the interface and shared writers may have shifted line numbers.
2. Implement declared production files in the order shown — because each block describes the local API and its caller wiring.
3. Complete the task tests — because the acceptance criteria must be observable at normal entry points.
4. Run the validation commands and verify the full scope — because downstream tasks consume the resulting contract.

### `navigator_auth/invitations/handler.py` (CREATE)
```python
"""Anonymous single-use invitation password page."""
from aiohttp import web
from navigator.views import BaseView
from asyncdb.exceptions import NoDataFound
from navigator_auth.models import User
from navigator_auth.conf import (AUTH_DB_SCHEMA, AUTH_USERS_TABLE, AUTH_FAILED_REDIRECT_URI, AUTH_RECOVERY_PWD_MIN_LENGTH, AUTH_RECOVERY_PWD_REQUIRE_LETTER, AUTH_RECOVERY_PWD_REQUIRE_DIGIT)
from navigator_auth.handlers.recovery.policy import PasswordPolicy
from navigator_auth.handlers.recovery.handler import PasswordRecoveryHandler
from navigator_auth.handlers.recovery.revoke import RevocationError
from navigator_auth.handlers.users.passwd import set_basic_password
from navigator_auth.mfa.events import TransitionAborted, security_transition
from navigator_auth.mfa.exceptions import MfaStorageError, MfaUnavailable
from navigator_auth.security_state.store import SecurityStateError, increment_generation
from navigator_auth.invitations.store import invitation_user, consume_invitation
from navigator_auth.invitations.mail import template_parser

class InvitationHandler(BaseView):
    """Render and complete an anonymous invitation without logging the token."""

    async def get(self) -> web.Response:
        """Peek at the invitation and render a form or uniform 410 page."""
        token = self.request.match_info["token"]
        async with await self.request.app["authdb"].acquire() as conn:
            user_id = await invitation_user(conn, token)
        response = await template_parser().view("welcome/set_password.html", {"valid": user_id is not None, "violations": []}, status=200 if user_id is not None else 410)
        response.headers.update({"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        return response
        # FILL IN: map unavailable storage/template failure to safe error response with same headers (AC16, AC23).

    async def post(self) -> web.Response:
        """Validate password before consuming the token in a credential transition."""
        token = self.request.match_info["token"]
        data = await self.request.post()
        password = data.get("password")
        confirm_password = data.get("confirm_password")
        policy = PasswordPolicy(min_length=AUTH_RECOVERY_PWD_MIN_LENGTH, require_letter=AUTH_RECOVERY_PWD_REQUIRE_LETTER, require_digit=AUTH_RECOVERY_PWD_REQUIRE_DIGIT)
        # FILL IN: phase 1 peek on pooled connection, obtain User row/current hash; release before lock; uniform invalid 410. Reject empty, mismatched, non-string or policy-invalid with 422 and no consume (AC16, AC18).
        new_hash = set_basic_password(password)
        revoker = PasswordRecoveryHandler.session_revoker()
        try:
            async with security_transition(self.request.app, user_id, "invitation_completion", actor_user_id=user_id) as conn:
                # FILL IN: recheck locked current hash against phase 1, use same recovery pattern (AC17, AC18).
                if await consume_invitation(conn, token) != user_id:
                    raise TransitionAborted("invalid_invitation")
                updated = await conn.fetchval(f"UPDATE {AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE} SET password = $2, is_new = false WHERE user_id = $1 RETURNING user_id", user_id, new_hash)
                if updated is None:
                    raise TransitionAborted("credentials_changed")
                await increment_generation(conn, user_id)
                await revoker.revoke_user(self.request, user, strict=True)
        except TransitionAborted:
            # FILL IN: uniform 410 for invalid token; handle credential race without consuming; headers on all paths.
        except (MfaUnavailable, MfaStorageError, RevocationError, SecurityStateError):
            # FILL IN: return 503 page after rollback, with safe headers and no token.
        # FILL IN: map DB/runtime errors safely and redact token-bearing details, even for malformed request forms.
        return web.HTTPSeeOther(location=AUTH_FAILED_REDIRECT_URI, headers={"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
```
**Why** — The form action remains implicit so the token is not echoed. Validate the password before consuming and acquire the existing per-user transition lock only after releasing the read connection. Consumption and password update must roll back together.

### `navigator_auth/assets/templates/welcome/set_password.html` (CREATE)
```html
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Set your password</title></head>
<body>
{% if valid %}
<form method="post">
<label>Password <input type="password" name="password" required autocomplete="new-password"></label>
<label>Confirm password <input type="password" name="confirm_password" required autocomplete="new-password"></label>
<button type="submit">Set password</button>
</form>
{% else %}<p>This invitation is invalid or expired.</p>{% endif %}
{% for violation in violations %}<p>{{ violation.message }}</p>{% endfor %}
</body></html>
```
**Why** — Establish the interface and constraints for this declared deliverable. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/handlers/__init__.py` (MODIFY)
```python
# Anchor `    router.add_view(r"/api/v1/reset-password", PasswordRecoveryHandler, name="api_reset_password")` (verified: navigator_auth/handlers/__init__.py:105; occurrences: 1)
# Inside setup_handlers after the existing recovery route (local import avoids cycles via recovery.store):
from navigator_auth.invitations.handler import InvitationHandler
from navigator_auth.conf import AUTH_EXCLUDE_LIST_KEY
router.add_view(r"/auth/welcome/{token}", InvitationHandler, name="auth_welcome")
app[AUTH_EXCLUDE_LIST_KEY].append("/auth/welcome/*")
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/mfa/events.py` (MODIFY)
```python
# Anchor `        "recovery_completion",` (verified: navigator_auth/mfa/events.py:18; occurrences: 1)
        "invitation_completion",
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `tests/test_invitations.py` (MODIFY)
```python
# AFTER — append after TestInvitationStore class (created by prerequisite task; verify occurrence once dependency lands).
class TestInvitationPage:
    """Live integration coverage for this task; skip if disposable PostgreSQL is unavailable."""
    @pytest.mark.asyncio
    async def test_get_non_consuming_and_headers(self):
        """Get non consuming and headers."""
        # FILL IN: arrange DB/HTTP fixture, execute and assert outcomes for AC16, AC17, AC18, AC23.

    @pytest.mark.asyncio
    async def test_post_success_transition(self):
        """Post success transition."""
        # FILL IN: arrange DB/HTTP fixture, execute and assert outcomes for AC16, AC17, AC18, AC23.

    @pytest.mark.asyncio
    async def test_policy_and_rollback(self):
        """Policy and rollback."""
        # FILL IN: arrange DB/HTTP fixture, execute and assert outcomes for AC16, AC17, AC18, AC23.

# Coverage: AC14–AC18, AC22, AC23: hash-only storage, one active invitation, single-use and concurrent consumption, expiry, GET without consuming, POST success path and its side effects (password, `is_new = false`, generation, revocation, 303), 422 without consuming, rollback on a revocation failure, link mode end to end with actor = the user, raw token absent from captured logs
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Assert the task-specific behavior and preserve existing regressions.

### `tests/test_mfa_security_transitions.py` (MODIFY)
```python
# Anchor `async def test_passkey_flows_single_connection():` (verified: tests/test_mfa_security_transitions.py:230; occurrences: 1)
# FILL IN: extend test_security_events_are_complete at line 119 (add invitation_completion to exact expected set); parameterize success audit with this event and assert actor equals target. AC17.
# Preserve existing cases; extend exact expected lists/sets where the new entry changes them.
# Coverage: AC17: `invitation_completion` is accepted by `security_transition`
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Assert the task-specific behavior and preserve existing regressions.

### FILL IN checklist

- [ ] `navigator_auth/invitations/handler.py` — Complete bounded edits and verify against the module skeleton (AC16, AC17, AC18, AC23).
- [ ] `navigator_auth/assets/templates/welcome/set_password.html` — Complete bounded edits and verify against the module skeleton (AC16, AC17, AC18, AC23).
- [ ] `navigator_auth/handlers/__init__.py` — Complete bounded edits and verify against the module skeleton (AC16, AC17, AC18, AC23).
- [ ] `navigator_auth/mfa/events.py` — Complete bounded edits and verify against the module skeleton (AC16, AC17, AC18, AC23).
- [ ] `tests/test_invitations.py` — Complete the test observations and fixtures (AC16, AC17, AC18, AC23).
- [ ] `tests/test_mfa_security_transitions.py` — Complete the test observations and fixtures (AC16, AC17, AC18, AC23).

## Acceptance Criteria

- [ ] **AC16** — `GET /auth/welcome/{token}` works without a session, never consumes the token, answers 410 with the same page for any invalid token, and every response sets `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
- [ ] **AC17** — A valid `POST` sets the password (verifiable with `check_password`), sets `is_new = false`, marks the invitation used, increments the security generation, revokes the user's sessions, records the `invitation_completion` transition with actor = the user, and redirects (303) to `AUTH_FAILED_REDIRECT_URI` without logging the user in.
- [ ] **AC18** — A policy violation or mismatched confirmation answers 422 and leaves the token valid and the password unchanged. A failure inside the transition rolls back: the token stays unused and the password unchanged (503).
- [ ] **AC23** — The raw invitation token appears only in the mail body. It never appears in logs, events, database rows or HTTP responses.
- [ ] Task-specific validation commands pass; existing behavior remains supported.

## Validation Commands

- `pytest tests/test_invitations.py::TestInvitationPage -q`
- `pytest tests/test_mfa_security_transitions.py -q`

## Test Specification

- `tests/test_invitations.py::TestInvitationPage` — AC14–AC18, AC22, AC23: hash-only storage, one active invitation, single-use and concurrent consumption, expiry, GET without consuming, POST success path and its side effects (password, `is_new = false`, generation, revocation, 303), 422 without consuming, rollback on a revocation failure, link mode end to end with actor = the user, raw token absent from captured logs
- `tests/test_mfa_security_transitions.py` — AC17: `invitation_completion` is accepted by `security_transition`

## Agent Instructions

1. Work in the feature worktree provisioned by sdd-start. Read the spec completely.
2. Confirm dependencies are done in `sdd/tasks/index/auth-event-bus.json` and re-verify the Codebase Contract and anchor counts.
3. Mark this task in progress through the SDD workflow. Implement the declared files and complete every FILL IN marker.
4. Run the Validation Commands and record test logs under artifacts/logs/. Stage only declared files and commit.
5. Finalize using `parrot sdd task finalize` with actual implementation HEAD and completion evidence.

## Completion Note

**Done with issues (verification: partial).** Merged by the engine; review fix `5a7195f`.

- `/auth/welcome/{token}` handler, page, route, exclude entry and `invitation_completion` event delivered.
- Deviations kept: headers re-applied in `on_response_prepare` (security middleware overrode `Referrer-Policy`);
  `app.setdefault` for the exclude list; 409 on a concurrent credential change.
- Review fix: `tests/test_mfa_verify.py` now expects `/auth/welcome/*` in the exclude list (12 passed).
- Merge-tier validation green (only baseline reds). The live page test and the store tests SKIPPED
  (no PostgreSQL): real SQL, row lock and rollback are unverified.
- The token is in the URL path, so proxy access logs can record it (spec: operator documentation).
- Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1
