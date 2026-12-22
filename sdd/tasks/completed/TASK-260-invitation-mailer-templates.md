# TASK-260: Invitation mailer and templates

**Feature**: FEAT-125 — Auth Event Bus, Welcome Email and First-Access Invitation
**Spec**: `sdd/specs/auth-event-bus.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M
**Depends-on**: TASK-258, TASK-259
**Assigned-to**: unassigned

---

## Context

Implement module M5 of the approved FEAT-125 spec. Serializes conf.py edits after TASK-258 and consumes issue_invitation from TASK-259. Auth event types arrive transitively via TASK-257.

## Scope

**Ladder**: R7 · reuses `TemplateParser` — verified: `templates.py:14` (R6: `search_path` at `:45`); stdlib `email.message.EmailMessage` (R3) for the MIME message. Transport: stdlib `smtplib` fails R3 (blocking in the event loop); async-notify fails R5 (not declared, and it renders one body only, §7), so `aiosmtplib.send` 5.1.3 is declared by M1. Nothing sends mail: Does NOT Exist SMTP code (query: `rg -n "aiosmtplib\|smtplib\|EmailMessage\|EMAIL_SMTP" navigator_auth`) · est. ~150 LOC

- Render navigator-auth's mail and send it.
  - `InvitationMailer.on_user_created` is the built-in `UserCreated` subscriber.
  - Add the mail config keys.
  - Add the template search path to `TemplateParser`.

Execute only the declared paths. The other modules own their respective delivery, including recovery compatibility and integration wiring.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/invitations/mail.py` | CREATE | Module deliverable |
| `navigator_auth/templates.py` | MODIFY | Module deliverable |
| `navigator_auth/conf.py` | MODIFY | Module deliverable |
| `navigator_auth/assets/templates/email/invitation.subject.txt` | CREATE | Module deliverable |
| `navigator_auth/assets/templates/email/invitation.html` | CREATE | Module deliverable |
| `navigator_auth/assets/templates/email/invitation.txt` | CREATE | Module deliverable |
| `tests/unit/invitations/test_mail.py` | CREATE | Task regression coverage |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

Existing imports are verified against §6 and the current checkout; new feature imports must be available from the dependency tasks before implementation. Standard-library imports are part of the Python floor.

```python
from pathlib import Path
from typing import Any, Optional
from collections.abc import Mapping
from functools import lru_cache
from email.message import EmailMessage
import logging
import aiosmtplib
from navconfig import BASE_DIR, config
from jinja2 import select_autoescape
from navigator_auth.templates import TemplateParser
from navigator_auth.events import UserCreated, ExternalUserCreated
from navigator_auth.events.types import user_fields
from navigator_auth.invitations.store import issue_invitation
from navigator_auth.conf import AUTH_MAIL_FROM, AUTH_INVITATION_TTL, AUTH_WELCOME_MAIL_ENABLED, AUTH_WELCOME_URL_TEMPLATE
import pytest
```

### Existing Signatures to Use

- `navigator_auth/templates.py:14 — class TemplateParser:`
- `navigator_auth/templates.py:118 — async def render_async(self, filename: str, params: Optional[dict] = None) -> str:`
- `navigator_auth/handlers/recovery/store.py:38 — def _hash_token(token: str) -> str:`

- `MANIFEST.in:6` — `graft navigator_auth`; `pyproject.toml` discovers `navigator_auth*` packages and does not exclude HTML/TXT package assets. Verify importlib.resources against an actual built distribution (AC24).

### Does NOT Exist

- No SMTP implementation or multi-directory TemplateParser; no async-notify dependency.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/invitations/mail.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/templates.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/assets/templates/email/invitation.subject.txt",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/assets/templates/email/invitation.html",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/assets/templates/email/invitation.txt",
      "action": "CREATE"
    },
    {
      "path": "tests/unit/invitations/test_mail.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/templates.py#TemplateParser",
    "sym:navigator_auth/templates.py#TemplateParser.render_async",
    "sym:navigator_auth/handlers/recovery/store.py#_hash_token"
  ]
}
```

## Implementation Notes

Follow §7 of the spec, including no secret-bearing logs, the explicit error mapping, and existing async patterns where relevant. Serializes conf.py edits after TASK-258 and consumes issue_invitation from TASK-259. Auth event types arrive transitively via TASK-257.

## Implementation Blueprint

### Steps (in order)

1. Verify current anchors and prerequisite artifacts — because the spec fixes the interface and shared writers may have shifted line numbers.
2. Implement declared production files in the order shown — because each block describes the local API and its caller wiring.
3. Complete the task tests — because the acceptance criteria must be observable at normal entry points.
4. Run the validation commands and verify the full scope — because downstream tasks consume the resulting contract.

### `navigator_auth/invitations/mail.py` (CREATE)
```python
"""Render welcome and invitation messages and deliver through SMTP."""
from pathlib import Path
from typing import Any, Optional
from collections.abc import Mapping
from functools import lru_cache
from email.message import EmailMessage
import logging
import aiosmtplib
from navconfig import BASE_DIR, config
from jinja2 import select_autoescape
from navigator_auth.templates import TemplateParser
from navigator_auth.events import UserCreated, ExternalUserCreated
from navigator_auth.events.types import user_fields
from navigator_auth.invitations.store import issue_invitation
from navigator_auth.conf import AUTH_MAIL_FROM

TEMPLATES_DIR = Path(__file__).parent.parent / "assets" / "templates"
logger = logging.getLogger("navigator.invitations")

@lru_cache(maxsize=1)
def template_parser() -> TemplateParser:
    """Use deployment overrides before package templates; autoescape HTML."""
    return TemplateParser(BASE_DIR / "templates", search_path=[TEMPLATES_DIR], config={"autoescape": select_autoescape(["html"], default_for_string=False)})

async def send_mail(to: str, subject: str, html: str, text: str) -> None:
    """Send multipart/alternative over configured SMTP; propagate safe failure."""
    message = EmailMessage()
    message["Subject"] = subject.replace("\r", "").replace("\n", "")
    message["To"] = to.replace("\r", "").replace("\n", "")
    # FILL IN: sanitize sender; set_content(text) then add_alternative(html, subtype="html").
    # FILL IN: read EMAIL_SMTP_HOST, PORT, USERNAME, PASSWORD using navconfig; port 465 use_tls=True, otherwise allow STARTTLS; await aiosmtplib.send; never propagate sensitive exception details (AC19, AC23).

class InvitationMailer:
    """Issue and send first-access and password-reset links."""

    def __init__(self, app: Any, *, url_template: str, ttl: int) -> None:
        self._app = app
        self._url_template = url_template
        self._ttl = ttl

    async def issue(self, user_id: int, *, created_by: Optional[int]) -> str:
        """Issue and commit one invitation, then return its raw token."""
        # FILL IN: use app["authdb"] acquired connection; start/commit/rollback transaction (including cancellation) like role.py; call issue_invitation with creator and ttl (AC14, AC19).

    async def send(self, user: Mapping[str, Any], *, kind: str, token: Optional[str]) -> None:
        """Render and send a welcome, reset or resend message."""
        link = self._url_template.format(token=token) if token is not None else None
        params = {"user": user, "kind": kind, "link": link}
        parser = template_parser()
        subject = await parser.render_async("email/invitation.subject.txt", params)
        html = await parser.render_async("email/invitation.html", params)
        text = await parser.render_async("email/invitation.txt", params)
        await send_mail(user["email"], subject, html, text)
        # FILL IN: handle template/SMTP errors with sanitized exceptions so the registry cannot log token-bearing messages (AC23).

    async def on_user_created(self, event: UserCreated) -> None:
        """Welcome the user, issuing a link only for local accounts."""
        # FILL IN: skip/log missing email by user ID; get allow-listed snapshot; external event sends link=None, local calls issue(created_by=event.created_by) then send(kind="welcome") (AC19).
```
**Why** — Render each MIME part once, using a distinct HTML-autoescaping parser. Send only after issue commits. Sanitize failures since the registry logs subscriber exceptions, and avoid passing token-bearing values to logging.

### `navigator_auth/templates.py` (MODIFY)
```python
# Anchor `    def __init__(` (verified: navigator_auth/templates.py:21; occurrences: 1)
# Anchor `            searchpath=[str(self.path)]` (verified: navigator_auth/templates.py:45; occurrences: 1)
# Extend existing __init__ signature, keeping its body:
def __init__(self, directory: Path, filters: Optional[list] = None, *, search_path: Optional[list[Path]] = None, **kwargs):
    """Load templates from directory followed by optional fallback directories."""
    # FILL IN: retain existing initialization and config; permit a missing primary directory only when a valid fallback is supplied (AC21); existing callers without search_path retain their original missing-directory error. Avoid mutating shared jinja_config lists.
    # Replace FileSystemLoader searchpath argument:
    searchpath=[str(self.path), *(str(path.resolve()) for path in (search_path or []))]
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/conf.py` (MODIFY)
```python
# Anchor `AUTH_MFA_NOTIFY_CALLBACK = config.get("AUTH_MFA_NOTIFY_CALLBACK")` (verified: navigator_auth/conf.py:718; occurrences: 1)
AUTH_WELCOME_MAIL_ENABLED = config.getboolean("AUTH_WELCOME_MAIL_ENABLED", fallback=False)
AUTH_WELCOME_URL_TEMPLATE = config.get("AUTH_WELCOME_URL_TEMPLATE")
AUTH_INVITATION_TTL = config.getint("AUTH_INVITATION_TTL", fallback=259200)
AUTH_MAIL_FROM = config.get("AUTH_MAIL_FROM")
```
**Why** — Keep the existing behavior and attach the specified edit at the verified site. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/assets/templates/email/invitation.subject.txt` (CREATE)
```text
{% if kind == "welcome" %}Welcome{% else %}Set your password{% endif %}
```
**Why** — Establish the interface and constraints for this declared deliverable. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/assets/templates/email/invitation.html` (CREATE)
```html
<!doctype html>
<html lang="en"><body>
<p>Hello {{ user.first_name or user.username }},</p>
{% if kind == "welcome" %}<p>Welcome to your account.</p>{% endif %}
{% if link %}<p><a href="{{ link }}">Set your password</a></p>{% endif %}
</body></html>
```
**Why** — Establish the interface and constraints for this declared deliverable. Follow the corresponding module skeleton and acceptance criteria.

### `navigator_auth/assets/templates/email/invitation.txt` (CREATE)
```text
Hello {{ user.first_name or user.username }},
{% if kind == "welcome" %}Welcome to your account.{% endif %}
{% if link %}Set your password: {{ link }}{% endif %}
```
**Why** — Establish the interface and constraints for this declared deliverable. Follow the corresponding module skeleton and acceptance criteria.

### `tests/unit/invitations/test_mail.py` (CREATE)
```python
import pytest

@pytest.mark.asyncio
async def test_multipart_and_escape():
    """Multipart and escape."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC19, AC21, AC23, AC24.

@pytest.mark.asyncio
async def test_external_and_missing_email():
    """External and missing email."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC19, AC21, AC23, AC24.

@pytest.mark.asyncio
async def test_template_override_and_packaged():
    """Template override and packaged."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC19, AC21, AC23, AC24.

@pytest.mark.asyncio
async def test_smtp_error_and_header_sanitization():
    """Smtp error and header sanitization."""
    # FILL IN: use pytest.mark.asyncio for coroutine tests; arrange mocks and assert AC19, AC21, AC23, AC24.

# Coverage: AC19–AC21, AC24: `aiosmtplib.send` patched; multipart text+html, link from the template, `<script>` in `first_name` escaped in HTML and kept verbatim in text, CR/LF stripped from headers, external user → no link and no `issue`, no e-mail → no send, SMTP error → raised to the caller (the background task logs it), app override wins over the package template, package templates resolvable through `importlib.resources`
```
**Why** — Establish the interface and constraints for this declared deliverable. Assert the task-specific behavior and preserve existing regressions.

### FILL IN checklist

- [ ] `navigator_auth/invitations/mail.py` — Complete bounded edits and verify against the module skeleton (AC19, AC21, AC23, AC24).
- [ ] `navigator_auth/templates.py` — Complete bounded edits and verify against the module skeleton (AC19, AC21, AC23, AC24).
- [ ] `navigator_auth/conf.py` — Complete bounded edits and verify against the module skeleton (AC19, AC21, AC23, AC24).
- [ ] `navigator_auth/assets/templates/email/invitation.subject.txt` — Complete bounded edits and verify against the module skeleton (AC19, AC21, AC23, AC24).
- [ ] `navigator_auth/assets/templates/email/invitation.html` — Complete bounded edits and verify against the module skeleton (AC19, AC21, AC23, AC24).
- [ ] `navigator_auth/assets/templates/email/invitation.txt` — Complete bounded edits and verify against the module skeleton (AC19, AC21, AC23, AC24).
- [ ] `tests/unit/invitations/test_mail.py` — Complete the test observations and fixtures (AC19, AC21, AC23, AC24).

## Acceptance Criteria

- [ ] **AC19 (mailer portion)** — When subscribed, a `UserCreated` for a user with an e-mail sends one multipart (text + HTML) mail containing the configured link; link completion is exercised by TASK-261 and subscription wiring by TASK-262. An `ExternalUserCreated` sends a welcome without a link and creates no invitation. A user without an e-mail gets no mail. User-supplied values are HTML-escaped in the HTML part.
- [ ] **AC21** — A template at the same relative path under the app's `BASE_DIR/templates` overrides the package default.
- [ ] **AC23** — The raw invitation token appears only in the mail body. It never appears in logs, events, database rows or HTTP responses.
- [ ] **AC24** — The package templates ship with the distribution (`navigator_auth/assets/templates/...` resolvable through `importlib.resources`).
- [ ] Task-specific validation commands pass; existing behavior remains supported.

## Validation Commands

- `pytest tests/unit/invitations/test_mail.py -q`

## Test Specification

- `tests/unit/invitations/test_mail.py` — AC19–AC21, AC24: `aiosmtplib.send` patched; multipart text+html, link from the template, `<script>` in `first_name` escaped in HTML and kept verbatim in text, CR/LF stripped from headers, external user → no link and no `issue`, no e-mail → no send, SMTP error → raised to the caller (the background task logs it), app override wins over the package template, package templates resolvable through `importlib.resources`

## Agent Instructions

1. Work in the feature worktree provisioned by sdd-start. Read the spec completely.
2. Confirm dependencies are done in `sdd/tasks/index/auth-event-bus.json` and re-verify the Codebase Contract and anchor counts.
3. Mark this task in progress through the SDD workflow. Implement the declared files and complete every FILL IN marker.
4. Run the Validation Commands and record test logs under artifacts/logs/. Stage only declared files and commit.
5. Finalize using `parrot sdd task finalize` with actual implementation HEAD and completion evidence.

## Completion Note

**Done with issues (verification: partial).** Merged by the engine.

- Mailer, templates, mail config keys and `TemplateParser` search path delivered; diff reviewed, no fixes.
- Contract targets without `tests/test_basic_auth.py`: 87 passed, 4 skipped (PostgreSQL).
- Merge-tier validation RED: database errors plus the leaked-`ClientSession` warning (see TASK-257).
- SMTP is mocked and invitation issue runs against a fake pool; no real server was exercised.
- Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 283s
- Code review fix `b43749e`: mail failures now log type, SMTP code, user and task name. Feedback `coder-feedback:863f4190daf5d25920ee9947`.
