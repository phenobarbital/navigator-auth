"""Invitation mail rendering and delivery tests."""

from importlib import resources
from unittest.mock import AsyncMock

import pytest

from navigator_auth.events import ExternalUserCreated, UserCreated
from navigator_auth.invitations import mail
from navigator_auth.templates import TemplateParser


class _Config:
    """Minimal SMTP configuration used by delivery tests."""

    values = {
        "EMAIL_SMTP_HOST": "smtp.example.test",
        "EMAIL_SMTP_USERNAME": "mailer",
        "EMAIL_SMTP_PASSWORD": "secret",
    }

    def get(self, key: str, fallback=None):
        """Return a configured value or its fallback."""
        return self.values.get(key, fallback)

    def getint(self, key: str, fallback=None) -> int:
        """Return the configured SMTP port."""
        if key == "EMAIL_SMTP_PORT":
            return 587
        return fallback


class _Acquire:
    """Async context manager returning a fake database connection."""

    def __init__(self, conn) -> None:
        self.conn = conn

    async def __aenter__(self):
        return self.conn

    async def __aexit__(self, exc_type, exc, traceback) -> None:
        return None


class _Pool:
    """Pool exposing asyncdb's awaited acquire shape."""

    def __init__(self, conn) -> None:
        self.conn = conn

    async def acquire(self) -> _Acquire:
        return _Acquire(self.conn)


@pytest.fixture(autouse=True)
def clear_template_parser() -> None:
    """Keep the process-wide parser isolated across tests."""
    mail.template_parser.cache_clear()
    yield
    mail.template_parser.cache_clear()


@pytest.mark.asyncio
async def test_multipart_and_escape(monkeypatch, tmp_path):
    """Multipart mail escapes HTML values while preserving plain text."""
    smtp_send = AsyncMock()
    monkeypatch.setattr(mail.aiosmtplib, "send", smtp_send)
    monkeypatch.setattr(mail, "config", _Config())
    monkeypatch.setattr(mail, "AUTH_MAIL_FROM", "auth@example.test")
    monkeypatch.setattr(mail, "BASE_DIR", tmp_path)

    mailer = mail.InvitationMailer({}, url_template="https://app.test/welcome/{token}", ttl=60)
    await mailer.send(
        {
            "user_id": 7,
            "username": "alice",
            "email": "alice@example.test",
            "first_name": "<script>alert(1)</script>",
        },
        kind="welcome",
        token="raw-token",
    )

    message = smtp_send.await_args.args[0]
    assert message.get_content_type() == "multipart/alternative"
    assert message["Subject"] == "Welcome"
    assert message["From"] == "auth@example.test"
    assert message["To"] == "alice@example.test"
    text = message.get_body(preferencelist=("plain",)).get_content()
    html = message.get_body(preferencelist=("html",)).get_content()
    assert "https://app.test/welcome/raw-token" in text
    assert "https://app.test/welcome/raw-token" in html
    assert "<script>alert(1)</script>" in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert smtp_send.await_args.kwargs["start_tls"] is None


@pytest.mark.asyncio
async def test_external_and_missing_email(monkeypatch):
    """External and email-less users do not receive invitation tokens."""
    conn = AsyncMock()
    app = {"authdb": _Pool(conn)}
    mailer = mail.InvitationMailer(app, url_template="https://app.test/{token}", ttl=120)
    issue = AsyncMock(return_value="local-token")
    send = AsyncMock()
    monkeypatch.setattr(mail, "issue_invitation", issue)
    monkeypatch.setattr(mailer, "send", send)

    local = UserCreated(
        trace_context=object(),
        user_id=4,
        username="local",
        email="local@example.test",
        created_by=9,
    )
    await mailer.on_user_created(local)
    issue.assert_awaited_once_with(conn, 4, created_by=9, ttl=120)
    conn.transaction.assert_awaited_once()
    conn.commit.assert_awaited_once()
    conn.rollback.assert_not_awaited()
    send.assert_awaited_once()
    assert send.await_args.kwargs == {"kind": "welcome", "token": "local-token"}

    issue.reset_mock()
    send.reset_mock()
    external = ExternalUserCreated(
        trace_context=object(),
        user_id=5,
        username="external",
        email="external@example.test",
        provider="oidc",
    )
    await mailer.on_user_created(external)
    issue.assert_not_awaited()
    send.assert_awaited_once()
    assert send.await_args.kwargs == {"kind": "welcome", "token": None}

    send.reset_mock()
    missing = UserCreated(trace_context=object(), user_id=6, username="missing", email=None)
    await mailer.on_user_created(missing)
    send.assert_not_awaited()


@pytest.mark.asyncio
async def test_template_override_and_packaged(monkeypatch, tmp_path):
    """Application templates override package templates and packaged files resolve."""
    override = tmp_path / "templates" / "email"
    override.mkdir(parents=True)
    (override / "invitation.subject.txt").write_text("Overridden {{ user.username }}", encoding="utf-8")
    monkeypatch.setattr(mail, "BASE_DIR", tmp_path)

    parser = mail.template_parser()
    subject = await parser.render_async("email/invitation.subject.txt", {"user": {"username": "alice"}})
    html = await parser.render_async(
        "email/invitation.html",
        {"user": {"first_name": "Alice", "username": "alice"}, "kind": "welcome", "link": None},
    )
    assert subject == "Overridden alice"
    assert "Welcome to your account" in html

    missing_primary = TemplateParser(tmp_path / "absent", search_path=[mail.TEMPLATES_DIR])
    assert await missing_primary.render_async(
        "email/invitation.txt",
        {"user": {"first_name": "Alice", "username": "alice"}, "kind": "welcome", "link": None},
    )
    package = resources.files("navigator_auth")
    assert package.joinpath("assets/templates/email/invitation.subject.txt").is_file()
    assert package.joinpath("assets/templates/email/invitation.html").is_file()
    assert package.joinpath("assets/templates/email/invitation.txt").is_file()


@pytest.mark.asyncio
async def test_smtp_error_and_header_sanitization(monkeypatch):
    """SMTP errors are sanitized and CR/LF cannot inject message headers."""
    smtp_send = AsyncMock()
    monkeypatch.setattr(mail.aiosmtplib, "send", smtp_send)
    monkeypatch.setattr(mail, "config", _Config())
    monkeypatch.setattr(mail, "AUTH_MAIL_FROM", "auth@example.test\r\nBcc: sender@example.test")
    await mail.send_mail(
        "user@example.test\r\nBcc: target@example.test",
        "Welcome\r\nBcc: copy@example.test",
        "<p>Hello</p>",
        "Hello",
    )
    message = smtp_send.await_args.args[0]
    assert "\r" not in str(message["Subject"])
    assert "\n" not in str(message["Subject"])
    assert message["Subject"] == "WelcomeBcc: copy@example.test"
    assert str(message["To"]).startswith("user@example.testBcc")
    assert str(message["From"]).startswith("auth@example.testBcc")
    assert message["Bcc"] is None

    smtp_send.side_effect = ValueError("smtp rejected https://app.test/raw-secret-token")
    with pytest.raises(RuntimeError, match="Unable to send invitation mail") as exc_info:
        await mail.send_mail("user@example.test", "Welcome", "<p>Hello</p>", "Hello")
    assert "raw-secret-token" not in str(exc_info.value)


@pytest.mark.asyncio
async def test_delivery_failure_is_diagnosable(monkeypatch, caplog):
    """A failed delivery logs the cause type and user, never the link."""

    class SMTPRejected(Exception):
        code = 535

    monkeypatch.setattr(mail.aiosmtplib, "send", AsyncMock(side_effect=SMTPRejected("see raw-secret-token")))
    monkeypatch.setattr(mail, "config", _Config())
    mailer = mail.InvitationMailer({}, url_template="https://app.test/{token}", ttl=60)
    with pytest.raises(RuntimeError):
        await mailer.send(
            {"user_id": 7, "username": "alice", "email": "alice@example.test"},
            kind="reset",
            token="raw-secret-token",
        )
    assert "SMTPRejected (code 535)" in caplog.text
    assert "for user 7" in caplog.text
    assert "raw-secret-token" not in caplog.text

