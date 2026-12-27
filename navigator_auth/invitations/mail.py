"""Render welcome and invitation messages and deliver through SMTP."""

import asyncio
import logging
from collections.abc import Mapping
from email.message import EmailMessage
from functools import lru_cache
from typing import Any, Optional

import aiosmtplib
from jinja2 import select_autoescape
from navconfig import BASE_DIR, config

from navigator_auth.conf import AUTH_MAIL_FROM
from navigator_auth.events import ExternalUserCreated, UserCreated
from navigator_auth.events.types import user_fields
from navigator_auth.invitations.store import issue_invitation
from navigator_auth.templates import TEMPLATES_DIR, TemplateParser

logger = logging.getLogger("navigator.invitations")
# Bound on simultaneous database issues and SMTP deliveries (bulk user creation).
MAX_CONCURRENT_MAIL = 8


def valid_url_template(template: str) -> bool:
    """Return True when ``template`` renders the token and needs nothing else."""
    probe = "token-probe"
    try:
        return probe in template.format(token=probe)
    except (AttributeError, IndexError, KeyError, ValueError):
        return False


@lru_cache(maxsize=1)
def template_parser() -> TemplateParser:
    """Use deployment overrides before package templates; autoescape HTML."""
    return TemplateParser(
        BASE_DIR / "templates",
        search_path=[TEMPLATES_DIR],
        config={"autoescape": select_autoescape(["html"], default_for_string=False)},
    )


def _safe_header(value: Any) -> str:
    """Return a string with header-injection delimiters removed."""
    return str(value or "").replace("\r", "").replace("\n", "")


async def send_mail(to: str, subject: str, html: str, text: str) -> None:
    """Send multipart/alternative over configured SMTP; propagate safe failure."""
    message = EmailMessage()
    message["Subject"] = _safe_header(subject)
    message["To"] = _safe_header(to)
    message["From"] = _safe_header(AUTH_MAIL_FROM)
    message.set_content(text)
    message.add_alternative(html, subtype="html")

    host = config.get("EMAIL_SMTP_HOST", fallback="localhost")
    port = config.getint("EMAIL_SMTP_PORT", fallback=25)
    username = config.get("EMAIL_SMTP_USERNAME")
    password = config.get("EMAIL_SMTP_PASSWORD")
    try:
        await aiosmtplib.send(
            message,
            hostname=host,
            port=port,
            username=username,
            password=password,
            use_tls=port == 465,
            start_tls=None if port != 465 else False,
        )
    except Exception as exc:
        # Type and SMTP reply code only: the message text may carry the link.
        logger.error("SMTP delivery failed: %s (code %s)", type(exc).__name__, getattr(exc, "code", None))
        raise RuntimeError("Unable to send invitation mail") from None


async def send_sessions_revoked(user: Mapping[str, Any]) -> None:
    """Render email/sessions_revoked.* and send it; raises RuntimeError on failure."""
    try:
        parser = template_parser()
        params = {"user": user}
        subject = await parser.render_async("email/sessions_revoked.subject.txt", params)
        html = await parser.render_async("email/sessions_revoked.html", params)
        text = await parser.render_async("email/sessions_revoked.txt", params)
        await send_mail(user["email"], subject, html, text)
    except Exception as exc:
        logger.error(
            "Session notice failed for user %s: %s (code %s)",
            user.get("user_id"),
            type(exc).__name__,
            getattr(exc, "code", None),
        )
        raise RuntimeError("Unable to render or send session notice") from None


async def send_login_unlock(user: Mapping[str, Any], code: str, minutes: int) -> None:
    """Render and send the login unlock code notification.

    Raises:
        RuntimeError: Rendering or delivery failed. The log names only the
            exception type and never includes the unlock code.
    """
    try:
        parser = template_parser()
        params = {"user": user, "code": code, "minutes": minutes}
        subject = await parser.render_async("email/login_unlock.subject.txt", params)
        html = await parser.render_async("email/login_unlock.html", params)
        text = await parser.render_async("email/login_unlock.txt", params)
        await send_mail(user["email"], subject, html, text)
    except Exception as exc:
        logger.error("Login unlock delivery failed: %s", type(exc).__name__)
        raise RuntimeError("Unable to send login unlock message") from None


class InvitationMailer:
    """Issue and send first-access and password-reset links."""

    def __init__(self, app: Any, *, url_template: str, ttl: int) -> None:
        """Keep the application, public URL template, and token lifetime."""
        self._app = app
        self._url_template = url_template
        self._ttl = ttl
        self._issue_slots = asyncio.Semaphore(MAX_CONCURRENT_MAIL)
        self._send_slots = asyncio.Semaphore(MAX_CONCURRENT_MAIL)

    async def issue(self, user_id: int, *, created_by: Optional[int]) -> str:
        """Issue and commit one invitation, then return its raw token."""
        async with self._issue_slots:
            async with await self._app["authdb"].acquire() as conn:
                await conn.transaction()
                try:
                    token = await issue_invitation(conn, user_id, created_by=created_by, ttl=self._ttl)
                    await conn.commit()
                except BaseException:
                    await conn.rollback()
                    raise
        return token

    async def send(self, user: Mapping[str, Any], *, kind: str, token: Optional[str]) -> None:
        """Render and send a welcome, reset, or resend message."""
        try:
            link = self._url_template.format(token=token) if token is not None else None
            params = {"user": user, "kind": kind, "link": link}
            parser = template_parser()
            subject = await parser.render_async("email/invitation.subject.txt", params)
            html = await parser.render_async("email/invitation.html", params)
            text = await parser.render_async("email/invitation.txt", params)
            async with self._send_slots:
                await send_mail(user["email"], subject, html, text)
        except Exception as exc:
            logger.error("Invitation mail (%s) failed for user %s: %s", kind, user.get("user_id"), type(exc).__name__)
            raise RuntimeError("Unable to render or send invitation mail") from None

    async def on_user_created(self, event: UserCreated) -> None:
        """Welcome the user, issuing a link only for local accounts."""
        user = user_fields(event)
        if user is None:
            logger.warning("Skipping welcome mail for event without a valid user ID")
            return
        if not user.get("email"):
            logger.info("Skipping welcome mail for user %s without an email address", event.user_id)
            return
        if isinstance(event, ExternalUserCreated):
            token = None
        else:
            token = await self.issue(event.user_id, created_by=event.created_by)
        await self.send(user, kind="welcome", token=token)
