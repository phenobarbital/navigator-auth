# TASK-262: Password reset link mode and invitation resend

**Feature**: FEAT-125 — Auth Event Bus, Welcome Email and First-Access Invitation
**Spec**: `sdd/specs/auth-event-bus.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M
**Depends-on**: TASK-258, TASK-259, TASK-260, TASK-261
**Assigned-to**: unassigned

---

## Context

Implement module M7 of the approved FEAT-125 spec. Consumes AuthHandler.events from TASK-258, issue_invitation from TASK-259, InvitationMailer from TASK-260, and serializes handlers/__init__.py and tests/test_invitations.py after TASK-261.

## Scope

**Ladder**: R6 · reuses `password_reset` and its transition — verified: `handlers/users/session.py:173`, `:204-221`; `AuthHandler.setup` — `auth.py:728`; NULL password fails closed — `backends/idp/__init__.py:222-223`; `allowed_groups` — `decorators.py:443`; route list — `handlers/__init__.py:91` · est. ~110 LOC

- Add link mode to `password_reset`.
  - Add the re-send endpoint: `UserSession.invitation_resend` and its route
    `POST /api/v2/user/invitation/{userid:\d+}`, registered next to `password_reset`.
  - `AuthHandler.setup()` builds `self.invitations: Optional[InvitationMailer]` when
    `AUTH_MAIL_FROM` and `AUTH_WELCOME_URL_TEMPLATE` are set, and logs a warning that names
    the missing key otherwise.
  - With `AUTH_WELCOME_MAIL_ENABLED`, setup subscribes `on_user_created` to `UserCreated`.

Execute only the declared paths. The other modules own their respective delivery, including recovery compatibility and integration wiring.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/users/session.py` | MODIFY | Module deliverable |
| `navigator_auth/auth.py` | MODIFY | Module deliverable |
| `navigator_auth/handlers/__init__.py` | MODIFY | Module deliverable |
| `tests/test_invitations.py` | MODIFY | Task regression coverage |
| `tests/test_password_reset_status_codes.py` | MODIFY | Task regression coverage |
| `tests/unit/handlers/test_invitation_resend.py` | CREATE | Task regression coverage |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Existing imports are verified against §6 and the current checkout; new feature imports must be available from the dependency tasks before implementation. Standard-library imports are part of the Python floor.

```python
from aiohttp import web
from typing import Optional
from navigator_auth.decorators import allowed_groups
from navigator_auth.events import UserCreated
from navigator_auth.events.types import user_fields
from navigator_auth.invitations.mail import InvitationMailer
from navigator_auth.invitations.store import issue_invitation  # local import in reset branch to avoid package initialization cycle
from navigator_auth.conf import AUTH_MAIL_FROM, AUTH_WELCOME_URL_TEMPLATE, AUTH_INVITATION_TTL, AUTH_WELCOME_MAIL_ENABLED
from navigator_auth.mfa.exceptions import MfaStorageError, MfaUnavailable
from navigator_auth.mfa.events import TransitionAborted, security_transition
from navigator_auth.security_state.store import SecurityStateError, increment_generation
from navigator_auth.handlers.recovery.handler import PasswordRecoveryHandler
from navigator_auth.handlers.recovery.revoke import RevocationError
from navigator_session import AUTH_SESSION_OBJECT
import pytest
```

### Existing Signatures to Use

- `navigator_auth/handlers/users/session.py:173 — async def password_reset(self, request: web.Request):`
- `navigator_auth/handlers/users/session.py:24 — async def session(self, request):`
- `navigator_auth/auth.py:695 — def setup(self, app: web.Application) -> web.Application:`
- `navigator_auth/decorators.py:443 — def allowed_groups(groups: list, content_type: str = "application/json") -> Callable:`
- `navigator_auth/mfa/events.py:35 — async def security_transition( app: Any, user_id: int, event: str, *, actor_user_id: Optional[int] = None, revoke_devices: bool = True, detail: Optional[dict] = None, request_id: Optional[str] = None, ) -> AsyncIterator[Any]:`
- `navigator_auth/mfa/events.py:26 — class TransitionAborted(Exception):`
- `navigator_auth/security_state/store.py:64 — async def increment_generation(conn: Any, user_id: int) -> int:`
- `navigator_auth/handlers/recovery/handler.py:175 — def session_revoker(cls) -> SessionRevoker:`
- `navigator_auth/handlers/recovery/revoke.py:55 — async def revoke_user(self, request, user, *, strict: bool = False) -> int:`
- `navigator_auth/handlers/__init__.py:26 — def setup_handlers(app: web.Application, router: web.RouteDef) -> None: ### Model permissions:`

### Does NOT Exist

- No AuthHandler.invitations, invitation_resend or password_reset link branch; no User.created_by column.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/users/session.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_invitations.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_password_reset_status_codes.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_invitation_resend.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/users/session.py#UserSession.password_reset",
    "sym:navigator_auth/handlers/users/session.py#UserSession.session",
    "sym:navigator_auth/auth.py#AuthHandler.setup",
    "sym:navigator_auth/decorators.py#allowed_groups",
    "sym:navigator_auth/mfa/events.py#security_transition",
    "sym:navigator_auth/mfa/events.py#TransitionAborted",
    "sym:navigator_auth/security_state/store.py#increment_generation",
    "sym:navigator_auth/handlers/recovery/handler.py#PasswordRecoveryHandler.session_revoker",
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker.revoke_user",
    "sym:navigator_auth/handlers/__init__.py#setup_handlers"
  ]
}
```

## Implementation Notes

Follow §7 of the spec, including no secret-bearing logs, the explicit error mapping, and existing async patterns where relevant. Consumes AuthHandler.events from TASK-258, issue_invitation from TASK-259, InvitationMailer from TASK-260, and serializes handlers/__init__.py and tests/test_invitations.py after TASK-261.

## Implementation Blueprint

### Steps (in order)

1. Verify current anchors and prerequisite artifacts — because the spec fixes the interface and shared writers may have shifted line numbers.
2. Implement declared production files in the order shown — because each block describes the local API and its caller wiring.
3. Complete the task tests — because the acceptance criteria must be observable at normal entry points.
4. Run the validation commands and verify the full scope — because downstream tasks consume the resulting contract.

### `navigator_auth/handlers/users/session.py` (MODIFY)
```python
# Anchor `    async def password_reset(self, request: web.Request):` (verified: navigator_auth/handlers/users/session.py:173; occurrences: 1)
# Anchor `            new_password = data["password"]` (verified inside password_reset: navigator_auth/handlers/users/session.py:183; occurrences: 2)
# Context: data = await self.get_json(request) | new_password = data["password"] | old_password = data["old_password"] | except (TypeError, ValueError, AuthException):
# Context: data = await self.json_data(request) | new_password = data["password"] | except (TypeError, ValueError, AuthException): | return self.error(reason="Invalid User", status=406)
# Anchor `from ..recovery.revoke import RevocationError` (verified: navigator_auth/handlers/users/session.py:18; occurrences: 1)
# Anchor `    async def user_session(self, request: web.Request):` (verified: navigator_auth/handlers/users/session.py:246; occurrences: 1)
async def password_reset(self, request: web.Request):
    """Reset a user's password (superuser only).

    Body with "password": unchanged (admin-chosen password, is_new = true).
    Body without "password" selects link mode:
      - 403 when the caller is not a superuser; 404 when the user does not exist.
      - 409 {"error": "user_has_no_email"}.
      - 503 {"error": "mail_unavailable"} when request.app["auth"].invitations is None.
      - Otherwise, inside security_transition(app, user_id, "password_reset",
        actor_user_id=superuser id) (session.py:204 pattern): UPDATE password = NULL … RETURNING
        user_id, issue_invitation(conn, user_id, created_by=superuser id, ttl=AUTH_INVITATION_TTL),
        increment_generation, SessionRevoker.revoke_user(strict=True).
      - 503 {"error": "temporarily_unavailable"} on MfaStorageError, RevocationError or
        SecurityStateError, or when the invitation cannot be stored (all rolled back).
      - After the commit: events.spawn(mailer.send(user, kind="reset", token=...)) and
        202 {"status": "link_sent", "user": user_id}.
    The old password stops working at once (§8 Q1); the user sets the new one through the link.
    """

@allowed_groups(groups=["superuser"])   # verified: decorators.py:443; 401 without a session or outside the group (:459-495)
async def invitation_resend(self, request: web.Request) -> web.Response:
    """Send a new first-access link to a user who has no password yet.

    Only members of the "superuser" group (allowed_groups); the is_superuser flag alone does not pass.
      - 404 when the user does not exist.
      - 409 {"error": "user_has_password"} when the user already has a password (use
        password_reset link mode); 409 {"error": "user_has_no_email"}.
      - 503 {"error": "mail_unavailable"} when request.app["auth"].invitations is None;
        503 {"error": "temporarily_unavailable"} when the invitation cannot be stored.
      - Otherwise: mailer.issue(user_id, created_by=caller user_id) (revokes the previous
        invitation), events.spawn(mailer.send(user, kind="resend", token=...)) and
        202 {"status": "invitation_sent", "user": user_id}.
    Never touches the password, is_new or the user's sessions, and writes no security transition.
    """
# FILL IN: within existing password_reset parse `data` and branch using `"password" in data` (including explicit null on old path); leave 403/404 checks and current password path intact.
# Link branch after user lookup, before hash generation: refuse missing email or mailer; use user_fields for mail payload; retain existing captured-hash comparison inside security_transition.
# Use a local import of issue_invitation so handlers/users/session.py does not create an illegal recursive import through invitations/store.py -> recovery/store.py.
# UPDATE password = NULL RETURNING user_id (check result), issue on same conn, increment generation, revoke strict. Schedule only after context commits, with name to events.spawn; map any storage failure to 503 with sanitized log.
# Resend: decorator authorizes group membership, read actor from existing session contract; preflight user/password/email/mailer, issue in own transaction, then spawn send(kind="resend"). Preserve is_new, password and sessions (AC20, AC22, AC26).
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/auth.py` (MODIFY)
```python
# Anchor `        self.app[self.name] = self` (verified: navigator_auth/auth.py:728; occurrences: 1)
# In setup after the dispatcher configuration inserted by TASK-258:
from navigator_auth.invitations.mail import InvitationMailer
from navigator_auth.events import UserCreated
self.invitations: Optional[InvitationMailer] = None
if AUTH_MAIL_FROM and AUTH_WELCOME_URL_TEMPLATE:
    self.invitations = InvitationMailer(self.app, url_template=AUTH_WELCOME_URL_TEMPLATE, ttl=AUTH_INVITATION_TTL)
    if AUTH_WELCOME_MAIL_ENABLED:
        self.events.subscribe(UserCreated, self.invitations.on_user_created)
else:
    # FILL IN: warn with the missing configuration key(s), never credentials (AC20).
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/handlers/__init__.py` (MODIFY)
```python
# Anchor `    router.add_post("/api/v2/user/password_reset/{userid:.*}", usr.password_reset)` (verified: navigator_auth/handlers/__init__.py:91; occurrences: 1)
# After existing password_reset route:
router.add_post(r"/api/v2/user/invitation/{userid:\d+}", usr.invitation_resend)
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `tests/test_invitations.py` (MODIFY)
```python
# AFTER — append after TestInvitationPage class (created by prerequisite task; verify occurrence once dependency lands).
class TestInvitationAdmin:
    """Live integration coverage for this task; skip if disposable PostgreSQL is unavailable."""
    @pytest.mark.asyncio
    async def test_reset_link_mode_end_to_end(self):
        """Reset link mode end to end."""
        # FILL IN: arrange DB/HTTP fixture, execute and assert outcomes for AC20, AC22, AC26.

    @pytest.mark.asyncio
    async def test_reset_transaction_rollback(self):
        """Reset transaction rollback."""
        # FILL IN: arrange DB/HTTP fixture, execute and assert outcomes for AC20, AC22, AC26.

    @pytest.mark.asyncio
    async def test_resend_preserves_password_and_sessions(self):
        """Resend preserves password and sessions."""
        # FILL IN: arrange DB/HTTP fixture, execute and assert outcomes for AC20, AC22, AC26.

# Coverage: AC14–AC18, AC22, AC23: hash-only storage, one active invitation, single-use and concurrent consumption, expiry, GET without consuming, POST success path and its side effects (password, `is_new = false`, generation, revocation, 303), 422 without consuming, rollback on a revocation failure, link mode end to end with actor = the user, raw token absent from captured logs
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Assert the task-specific behavior and preserve existing regressions.

### `tests/test_password_reset_status_codes.py` (MODIFY)
```python
# Anchor `async def test_reset_by_non_superuser_is_403_permission_refusal():` (verified: tests/test_password_reset_status_codes.py:101; occurrences: 1)
# FILL IN: extend existing tests using established fixtures. AC22: link-mode status codes 403/404/409/503/202; password mode unchanged
# Preserve existing cases; extend exact expected lists/sets where the new entry changes them.
# Coverage: AC22: link-mode status codes 403/404/409/503/202; password mode unchanged
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Assert the task-specific behavior and preserve existing regressions.

### `tests/unit/handlers/test_invitation_resend.py` (CREATE)
```python
import pytest

@pytest.mark.asyncio
async def test_group_gate():
    """Group gate."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC20, AC22, AC26.

@pytest.mark.asyncio
async def test_resend_errors():
    """Resend errors."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC20, AC22, AC26.

@pytest.mark.asyncio
async def test_resend_success():
    """Resend success."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC20, AC22, AC26.

# Coverage: AC26: 401 without a session and for a caller outside the `superuser` group (the flag alone does not pass), 404, 409 `user_has_password` / `user_has_no_email`, 503 `mail_unavailable` / `temporarily_unavailable`, 202 with `issue(created_by=caller)` and a `kind="resend"` send scheduled
```
**Why** — Establish the interface and constraints for this declared deliverable. Assert the task-specific behavior and preserve existing regressions.

### FILL IN checklist

- [ ] `navigator_auth/handlers/users/session.py` — Complete bounded edits and verify against the module skeleton (AC20, AC22, AC26).
- [ ] `navigator_auth/auth.py` — Complete bounded edits and verify against the module skeleton (AC20, AC22, AC26).
- [ ] `navigator_auth/handlers/__init__.py` — Complete bounded edits and verify against the module skeleton (AC20, AC22, AC26).
- [ ] `tests/test_invitations.py` — Complete the test observations and fixtures (AC20, AC22, AC26).
- [ ] `tests/test_password_reset_status_codes.py` — Complete the test observations and fixtures (AC20, AC22, AC26).
- [ ] `tests/unit/handlers/test_invitation_resend.py` — Complete the test observations and fixtures (AC20, AC22, AC26).

## Acceptance Criteria

- [ ] **AC20** — Without `AUTH_MAIL_FROM` or `AUTH_WELCOME_URL_TEMPLATE` the mailer is not built (`auth.invitations is None`) and startup logs a warning naming the missing key. With the flag off, no subscriber is registered.
- [ ] **AC22** — `password_reset` with a `password` behaves as today. Without one, it answers 403/404/409/503/202 as §3 Module 7 specifies. On 202 the old password no longer authenticates, the user's sessions are revoked, the security generation is incremented, the `password_reset` transition is recorded with actor = the superuser, an invitation exists with `created_by` = the superuser, and the mail is scheduled. A failure inside that transaction changes nothing. Completing the link sets the new password and `is_new = false` with actor = the user, never the superuser.
- [ ] **AC26** — `POST /api/v2/user/invitation/{userid}` answers:
  - 401 without a session or for a caller outside the `superuser` group;
  - 404 for an unknown user;
  - 409 `user_has_password` or `user_has_no_email`;
  - 503 `mail_unavailable` or `temporarily_unavailable`;
  - 202 otherwise. Then the previous invitation is revoked, a new one exists with `created_by` = the caller, and a "resend" mail is scheduled. The password, `is_new` and the user's sessions are unchanged.
- [ ] Task-specific validation commands pass; existing behavior remains supported.

## Validation Commands

- `pytest tests/test_invitations.py::TestInvitationAdmin -q`
- `pytest tests/test_password_reset_status_codes.py -q`
- `pytest tests/unit/handlers/test_invitation_resend.py -q`

## Test Specification

- `tests/test_invitations.py::TestInvitationAdmin` — AC14–AC18, AC22, AC23: hash-only storage, one active invitation, single-use and concurrent consumption, expiry, GET without consuming, POST success path and its side effects (password, `is_new = false`, generation, revocation, 303), 422 without consuming, rollback on a revocation failure, link mode end to end with actor = the user, raw token absent from captured logs
- `tests/test_password_reset_status_codes.py` — AC22: link-mode status codes 403/404/409/503/202; password mode unchanged
- `tests/unit/handlers/test_invitation_resend.py` — AC26: 401 without a session and for a caller outside the `superuser` group (the flag alone does not pass), 404, 409 `user_has_password` / `user_has_no_email`, 503 `mail_unavailable` / `temporarily_unavailable`, 202 with `issue(created_by=caller)` and a `kind="resend"` send scheduled

## Agent Instructions

1. Work in the feature worktree provisioned by sdd-start. Read the spec completely.
2. Confirm dependencies are done in `sdd/tasks/index/auth-event-bus.json` and re-verify the Codebase Contract and anchor counts.
3. Mark this task in progress through the SDD workflow. Implement the declared files and complete every FILL IN marker.
4. Run the Validation Commands and record test logs under artifacts/logs/. Stage only declared files and commit.
5. Finalize using `parrot sdd task finalize` with actual implementation HEAD and completion evidence.

## Completion Note

**Done with issues (verification: partial).** Merged by the engine; lint commit `28f71c1`, review fix `2bd4815`.

- Link mode, `invitation_resend` and route, mailer construction and `UserCreated` subscription delivered.
- Review fix: a non-object JSON body selected link mode and invalidated the password; now 406.
  Feedback recorded: `absent-key-selects-destructive-mode`.
- Merge-tier validation green before the fix (only baseline reds); affected files 33 passed after it.
- Live PostgreSQL tests skipped: link-mode SQL and rollback are unverified.
- Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 418s
- Code review fix `ca0f65f`: lookup failure in `invitation_resend` answers 503. Feedback `coder-feedback:648d954fdfd1457fb85d934d`, `coder-feedback:713c3744753620f819c1c660`.
