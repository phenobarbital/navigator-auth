"""Device-mode unlock notifications with no network delivery."""

from unittest.mock import AsyncMock

import pytest

from navigator_auth.invitations import mail


@pytest.mark.asyncio
async def test_send_login_unlock_renders_and_sends(monkeypatch, caplog) -> None:
    """Render all message parts and redact delivery and rendering failures."""
    delivery = AsyncMock()
    monkeypatch.setattr(mail, "send_mail", delivery)
    user = {"email": "owner@example.test"}
    code = "example_code"

    await mail.send_login_unlock(user, code, 15)

    delivery.assert_awaited_once()
    to, subject, html, text = delivery.await_args.args
    assert to == user["email"]
    assert subject == "Sign-in from an unrecognized device"
    assert code in html
    assert "15 minutes" in html
    assert "change your password" in html
    assert code in text
    assert "15 minutes" in text
    assert "change your password" in text

    caplog.clear()
    delivery.side_effect = RuntimeError(f"SMTP rejected {code}")
    with pytest.raises(RuntimeError, match="Unable to send login unlock message") as delivery_error:
        await mail.send_login_unlock(user, code, 15)
    assert code not in str(delivery_error.value)
    assert code not in caplog.text
    assert "RuntimeError" in caplog.text

    class FailingParser:
        """Raise a secret-bearing rendering error for the redaction check."""

        async def render_async(self, filename, params=None):
            raise ValueError(f"render failed for {code}")

    monkeypatch.setattr(mail, "template_parser", lambda: FailingParser())
    caplog.clear()
    with pytest.raises(RuntimeError, match="Unable to send login unlock message") as render_error:
        await mail.send_login_unlock(user, code, 15)
    assert code not in str(render_error.value)
    assert code not in caplog.text
    assert "ValueError" in caplog.text
    assert delivery.await_count == 2
