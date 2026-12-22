# TASK-263: Documentation — auth events and first-access invitation

**Feature**: FEAT-125 — Auth Event Bus, Welcome Email and First-Access Invitation
**Spec**: `sdd/specs/auth-event-bus.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M
**Depends-on**: TASK-257, TASK-258, TASK-259, TASK-260, TASK-261, TASK-262
**Assigned-to**: unassigned

---

## Context

Implement module M8 of the approved FEAT-125 spec. Documents event classes from TASK-257, emission sites from TASK-258, migration and store from TASK-259, mailer and config from TASK-260, welcome page from TASK-261 and admin endpoints from TASK-262.

## Scope

**Ladder**: R7 · reuses edits at `docs/password_recovery.rst:9`, `:134`; `docs/password_recovery_endpoints.md:7`, `CHANGELOG.md:1`. No page covers auth events or invitations: Does NOT Exist `wiki/events/`, `wiki/users/` (query: `ls -R wiki` → only `wiki/oauth2/`) · est. 0 code LOC

- Qualify "navigator-auth never sends e-mail". Recovery and OTP mail are still the
    integrator's callbacks; welcome and set-password mail is sent by navigator-auth.
  - Document the events, the config keys, the invitation flow and link mode.
  - Record the Python 3.11 minimum in the changelog.

Execute only the declared paths. The other modules own their respective delivery, including recovery compatibility and integration wiring.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/events/auth-events.md` | CREATE | Module deliverable |
| `wiki/users/first-access-invitation.md` | CREATE | Module deliverable |
| `docs/password_recovery.rst` | MODIFY | Module deliverable |
| `docs/password_recovery_endpoints.md` | MODIFY | Module deliverable |
| `CHANGELOG.md` | MODIFY | Module deliverable |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Existing imports are verified against §6 and the current checkout; new feature imports must be available from the dependency tasks before implementation. Standard-library imports are part of the Python floor.

```python
# Documentation uses the public imports introduced by the preceding tasks.
from navigator_auth.events import AuthEvents, UserCreated, ExternalUserCreated, UserLoggedIn, UserUpdated, ProfileUpdated, publish
from navigator_auth.invitations.store import issue_invitation, invitation_user, consume_invitation
```

### Existing Signatures to Use

- `sdd/templates/techwiki-page.md` — the verified chapter structure and reference-link conventions.

### Does NOT Exist

- No existing wiki/events or wiki/users chapters.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/events/auth-events.md",
      "action": "CREATE"
    },
    {
      "path": "wiki/users/first-access-invitation.md",
      "action": "CREATE"
    },
    {
      "path": "docs/password_recovery.rst",
      "action": "MODIFY"
    },
    {
      "path": "docs/password_recovery_endpoints.md",
      "action": "MODIFY"
    },
    {
      "path": "CHANGELOG.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

## Implementation Notes

Start the two wiki pages from `sdd/templates/techwiki-page.md` and verify their reference targets against the implemented APIs. Do not reproduce real invitation tokens. Documents event classes from TASK-257, emission sites from TASK-258, migration and store from TASK-259, mailer and config from TASK-260, welcome page from TASK-261 and admin endpoints from TASK-262.

## Implementation Blueprint

### Steps (in order)

1. Verify current anchors and prerequisite artifacts — because the spec fixes the interface and shared writers may have shifted line numbers.
2. Implement declared production files in the order shown — because each block describes the local API and its caller wiring.
3. Complete the task tests — because the acceptance criteria must be observable at normal entry points.
4. Run the validation commands and verify the full scope — because downstream tasks consume the resulting contract.

### `wiki/events/auth-events.md` (CREATE)
```text
---
title: Auth lifecycle events
summary: Subscribe to typed authentication lifecycle events.
---
# Auth lifecycle events
## Purpose
<!-- FILL IN: five events, payload fields, inheritance, emission points (AC2–AC11). -->
## Public API
- [`AuthEvents`](ref:navigator_auth.events.dispatcher)
- [`UserCreated`](ref:navigator_auth.events.types)
## Configuration & Parameters
<!-- FILL IN: AUTH_EVENT_SUBSCRIBERS JSON and validation. -->
## Usage Examples
<!-- FILL IN: working async subscriber and programmatic/YAML-shaped configuration examples. -->
## Gotchas
<!-- FILL IN: at-most-once, no sensitive fields, bounded cleanup, no per-request login. -->
## Related
- [First-access invitations](../users/first-access-invitation.md)
```
**Why** — Establish the interface and constraints for this declared deliverable. Follow the corresponding module skeleton and acceptance criteria.

### `wiki/users/first-access-invitation.md` (CREATE)
```text
---
title: First-access invitations
summary: Configure welcome mail and single-use password links.
---
# First-access invitations
## Purpose
<!-- FILL IN: first access, reset, resend and SSO behavior (AC19–AC26). -->
## Public API
- [`InvitationMailer`](ref:navigator_auth.invitations.mail)
- [`InvitationHandler`](ref:navigator_auth.invitations.handler)
## Configuration & Parameters
<!-- FILL IN: SMTP, sender, URL template, flag, TTL, template overrides. -->
## Usage Examples
<!-- FILL IN: configuration and example HTTP calls, status codes and migration procedure. -->
## Gotchas
<!-- FILL IN: hash-only storage, expiry, no clear-text password, proxy logs, lost-mail behavior. -->
## Related
- [Auth lifecycle events](../events/auth-events.md)
```
**Why** — Establish the interface and constraints for this declared deliverable. Follow the corresponding module skeleton and acceptance criteria.

### `docs/password_recovery.rst` (MODIFY)
```text
# Anchor `**navigator-auth never sends e-mail.** Step 1 hands a mail-ready payload to` (verified: docs/password_recovery.rst:9; occurrences: 1)
# Anchor `navigator-auth never sends e-mail. Configure ``AUTH_RECOVERY_CALLBACK`` with` (verified: docs/password_recovery.rst:134; occurrences: 1)
Replace both broad no-email claims with recovery-specific language. Recovery delivers a mail-ready payload through AUTH_RECOVERY_CALLBACK. Welcome and invitation emails are sent by navigator-auth when configured.
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `docs/password_recovery_endpoints.md` (MODIFY)
```text
# Anchor `navigator-auth **no envía correos**: el paso 1 entrega un payload listo para` (verified: docs/password_recovery_endpoints.md:7; occurrences: 1)
El flujo de recuperación de contraseña no envía correos directamente. El paso 1 entrega un payload listo para el callback. Los correos de bienvenida e invitación sí los puede enviar navigator-auth.
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `CHANGELOG.md` (MODIFY)
```text
# Anchor `# Unreleased` (verified: CHANGELOG.md:1; occurrences: 1)
- **Python compatibility:** navigator-auth 0.30.0 requires Python 3.11 or newer. The auth lifecycle bus and welcome/invitation mail introduce navigator-eventbus and aiosmtplib.
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### FILL IN checklist

- [ ] `wiki/events/auth-events.md` — Complete bounded edits and verify against the module skeleton (AC25).
- [ ] `wiki/users/first-access-invitation.md` — Complete bounded edits and verify against the module skeleton (AC25).
- [ ] `docs/password_recovery.rst` — Complete bounded edits and verify against the module skeleton (AC25).
- [ ] `docs/password_recovery_endpoints.md` — Complete bounded edits and verify against the module skeleton (AC25).
- [ ] `CHANGELOG.md` — Complete bounded edits and verify against the module skeleton (AC25).

## Acceptance Criteria

- [ ] **AC25** — `docs/password_recovery.rst` and `docs/password_recovery_endpoints.md` no longer state an unqualified "navigator-auth never sends e-mail"; the two wiki pages of §10 exist. The changelog records the Python 3.11 minimum.
- [ ] Task-specific validation commands pass; existing behavior remains supported.

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/auth-event-bus.spec.md --root .`

## Test Specification


## Agent Instructions

1. Work in the feature worktree provisioned by sdd-start. Read the spec completely.
2. Confirm dependencies are done in `sdd/tasks/index/auth-event-bus.json` and re-verify the Codebase Contract and anchor counts.
3. Mark this task in progress through the SDD workflow. Implement the declared files and complete every FILL IN marker.
4. Run the Validation Commands and record test logs under artifacts/logs/. Stage only declared files and commit.
5. Finalize using `parrot sdd task finalize` with actual implementation HEAD and completion evidence.

## Completion Note

**Done.** Merged by the engine; review fix `5367ba6` (role-change events carry only `user_id`).

- Both wiki pages, the three corrected sentences and the changelog note delivered; diff reviewed.
- Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 215s
- Feedback `coder-feedback:822e5ac16b658241b3d79802`.
