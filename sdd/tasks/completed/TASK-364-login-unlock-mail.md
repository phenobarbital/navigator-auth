# TASK-364: Render and deliver the unlock email

**Feature**: FEAT-140 - Login brute-force protection — device cookie, proof-of-work challenge and e-mail unlock
**Spec**: `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

§3 M5. The owner needs the code and an explanation of what a correct password on an unfamiliar device means.

## Scope

**Ladder**: R7 · reuses `send_mail` — verified: `navigator_auth/invitations/mail.py:49`; `template_parser` and the render-and-send shape of `send_sessions_revoked` — verified: `navigator_auth/invitations/mail.py:78`. No unlock message exists: Does NOT Exist `navigator_auth.invitations.mail.send_login_unlock` (query: `grep -rn "login_unlock|send_login_unlock" navigator_auth/`) · est. ~45 LOC

- Render the subject and both message bodies with user, code and minutes.
- Propagate a generic RuntimeError for rendering or delivery failure, with only the exception type logged.

**NOT in scope**: Code generation, delivery scheduling, rate limiting, links or SMTP configuration.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/invitations/mail.py` | MODIFY | Add the asynchronous sender after send_sessions_revoked |
| `navigator_auth/assets/templates/email/login_unlock.subject.txt` | CREATE | Plain subject |
| `navigator_auth/assets/templates/email/login_unlock.html` | CREATE | HTML notification |
| `navigator_auth/assets/templates/email/login_unlock.txt` | CREATE | Plain text alternative |
| `tests/test_login_device_mode.py` | CREATE | Render the real device-mode mail and simulate failed delivery |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
import pytest
from unittest.mock import AsyncMock
from navigator_auth.invitations import mail
from collections.abc import Mapping
from typing import Any
```

Reuse the imports above in their existing modules.

### Existing Signatures to Use

Verified against `5cde441`.

`navigator_auth/invitations/mail.py:35,49,78` defines `template_parser() -> TemplateParser`, `async send_mail(to: str, subject: str, html: str, text: str) -> None` and `async send_sessions_revoked(user: Mapping[str, Any]) -> None`. `navigator_auth/templates.py:126` defines `async render_async(self, filename: str, params: Optional[dict] = None) -> str`.

### Does NOT Exist

- No send_login_unlock, email/login_unlock.* or unlock link template exists.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/invitations/mail.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/assets/templates/email/login_unlock.subject.txt",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/assets/templates/email/login_unlock.html",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/assets/templates/email/login_unlock.txt",
      "action": "CREATE"
    },
    {
      "path": "tests/test_login_device_mode.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/invitations/mail.py#template_parser",
    "sym:navigator_auth/invitations/mail.py#send_mail",
    "sym:navigator_auth/invitations/mail.py#send_sessions_revoked",
    "sym:navigator_auth/templates.py#TemplateParser.render_async"
  ]
}
```

## Implementation Notes

Uses the existing mail transport and template parser. No guard import or new configuration is needed.

Use the module logger and existing HTML autoescape. The device-mode test module owns the direct rendering case. The guard tests exercise delivery scheduling separately.

## Implementation Blueprint

### Steps (in order)

1. Insert the sibling sender after send_sessions_revoked to inherit deployment template overrides.
2. Put the code and lifetime in both bodies, keeping the subject free of secrets because notifications expose it.
3. Stub send_mail and exercise both success and failure locally to verify redaction without sending anything.

### `navigator_auth/invitations/mail.py` (MODIFY)

```python
# occurrences: 1 (grep -Fc, navigator_auth/invitations/mail.py:78) async def send_sessions_revoked(user: Mapping[str, Any]) -> None:
async def send_login_unlock(user: Mapping[str, Any], code: str, minutes: int) -> None:
    """Render email/login_unlock.* with `{"user", "code", "minutes"}` and send it to `user["email"]`.

    Raises:
        RuntimeError: rendering or delivery failed. The log names the exception type only,
            never the code.
    """
    try:
        parser = template_parser()
        params = {"user": user, "code": code, "minutes": minutes}
        # FILL IN: Render the three paths below via parser.render_async (§3 M5).
        await send_mail(user["email"], subject, html, text)
    except Exception as exc:
        logger.error("Login unlock delivery failed: %s", type(exc).__name__)
        raise RuntimeError("Unable to send login unlock message") from None
```

**Why**: Reuse the configured multipart transport and suppress exception strings that could contain the code.

### `navigator_auth/assets/templates/email/login_unlock.subject.txt` (CREATE)

```text
Sign-in from an unrecognized device
```

**Why**: A plain subject keeps the code out of notification titles.

### `navigator_auth/assets/templates/email/login_unlock.html` (CREATE)

```html
<p>Someone entered your correct password on a device we don’t recognize.</p>
<p>Enter <strong>{{ code }}</strong> within {{ minutes }} minutes to continue signing in.</p>
<p>If this wasn’t you, change your password now.</p>
```

**Why**: Autoescape applies to this template.

### `navigator_auth/assets/templates/email/login_unlock.txt` (CREATE)

```text
Someone entered your correct password on a device we don’t recognize.
Enter {{ code }} within {{ minutes }} minutes to continue signing in.
If this wasn’t you, change your password now.
```

**Why**: Text-only readers need the same warning and lifetime.

### `tests/test_login_device_mode.py` (CREATE)

```python
"""Device-mode unlock notifications with no network delivery."""
from unittest.mock import AsyncMock
import pytest
from navigator_auth.invitations import mail

@pytest.mark.asyncio
async def test_send_login_unlock_renders_and_sends(monkeypatch, caplog) -> None:
    """Check all three renders, recipient, lifetime, warning and redacted errors."""
    delivery = AsyncMock()
    monkeypatch.setattr(mail, "send_mail", delivery)
    user = {"email": "owner@example.test"}
    code = "example_code"
    await mail.send_login_unlock(user, code, 15)
    # FILL IN: inspect all arguments, then simulate render and SMTP exceptions
    # containing the code. Require safe RuntimeError and redacted logs (§3 M5).
```

**Why**: Patch transport only so the actual packaged templates and escaping are exercised.

### FILL IN checklist

- [ ] Render email/login_unlock.subject.txt, email/login_unlock.html and email/login_unlock.txt into subject, html and text in that order.
- [ ] Confirm that neither log nor raised message includes the code.

## Acceptance Criteria

- [ ] The M5 sender accepts the exact signature above. Both bodies contain the supplied code, lifetime and password-change advice.
- [ ] A simulated SMTP or render failure raises RuntimeError without exposing the code.
- [ ] AC 38 — Stay within the declared targets and interfaces. The owner authorized §4 test files as edit sites. Add no dependencies.

## Validation Commands

- `pytest tests/test_login_device_mode.py -q`

## Test Specification

Mock the final delivery call only for the rendering test. Simulate an independent parser failure for the error path.

- `test_send_login_unlock_renders_and_sends` — the three templates render with the code; a failing SMTP raises `RuntimeError` and the log has no code

## Agent Instructions

1. Use the FEAT-140 feature worktree. Read `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md` and verify dependencies in `sdd/tasks/index/login-bruteforce-device-cookie-challenge.json`.
2. Recheck anchors, signatures and imports after dependencies land. Follow the SDD start procedure and record in-progress status before edits.
3. Complete the blueprint and remove all planning markers. Run each validation command separately. Save logs under `artifacts/logs/`.
4. Commit only declared files. Use `parrot sdd task finalize` with the implementation HEAD and actual completion evidence. Let it record the completion note and move the task.

## Completion Note


- Task: TASK-364
- Feature: login-bruteforce-device-cookie-challenge
- Implementation SHA: 946954abd9437ddb707d1cb88339dc7202409eda
- Closed at (UTC): 2026-12-27T10:20:43+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 186s · Tokens: n/a |
