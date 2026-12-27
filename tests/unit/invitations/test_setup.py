"""AuthHandler.setup mailer gating, URL validation, shutdown order and mail bound."""

import asyncio
import warnings
from unittest.mock import AsyncMock

import pytest
from aiohttp import web

from navigator_auth import AuthHandler
from navigator_auth import auth as auth_module
from navigator_auth.events import UserCreated
from navigator_auth.invitations import mail

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")

URL = "https://app.test/welcome/{token}"


def _setup(monkeypatch, *, sender="no-reply@app.test", url=URL, enabled=True):
    monkeypatch.setattr(auth_module, "AUTH_MAIL_FROM", sender)
    monkeypatch.setattr(auth_module, "AUTH_WELCOME_URL_TEMPLATE", url)
    monkeypatch.setattr(auth_module, "AUTH_WELCOME_MAIL_ENABLED", enabled)
    app = web.Application()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(secure_cookies=False)
        auth.setup(app)
    return app, auth


def test_mailer_built_and_subscribed(monkeypatch):
    _, auth = _setup(monkeypatch)
    assert auth.invitations is not None
    assert auth.events.events.has_subscribers(UserCreated)


def test_flag_off_has_no_subscriber(monkeypatch):
    _, auth = _setup(monkeypatch, enabled=False)
    assert auth.invitations is not None
    assert not auth.events.events.has_subscribers(UserCreated)


@pytest.mark.parametrize(
    "options",
    [
        {"sender": None},
        {"url": None},
        {"url": "https://app.test/welcome"},
        {"url": "https://app.test/{{token}}"},
        {"url": "https://app.test/{token}/{tenant}"},
    ],
)
def test_bad_configuration_leaves_mailer_unbuilt(monkeypatch, options):
    _, auth = _setup(monkeypatch, **options)
    assert auth.invitations is None
    assert not auth.events.events.has_subscribers(UserCreated)


@pytest.mark.parametrize(
    ("device_cookie", "max_attempts", "sender", "warned"),
    [
        (True, 10, None, True),
        (True, 10, "no-reply@app.test", False),
        (False, 10, None, False),
        (True, 0, None, False),
    ],
)
def test_device_mode_without_sender_warns(monkeypatch, caplog, device_cookie, max_attempts, sender, warned):
    monkeypatch.setattr(auth_module, "AUTH_LOGIN_DEVICE_COOKIE", device_cookie)
    monkeypatch.setattr(auth_module, "AUTH_LOGIN_MAX_ATTEMPTS", max_attempts)
    _setup(monkeypatch, sender=sender)
    assert ("cannot receive unlock codes" in caplog.text) is warned


def test_events_drain_before_storage_closes(monkeypatch):
    app, auth = _setup(monkeypatch)
    owners = [getattr(hook, "__self__", None) for hook in app.on_shutdown]
    drain = list(app.on_shutdown).index(auth.drain_events)
    storages = [i for i, owner in enumerate(owners) if type(owner).__name__.endswith("Storage")]
    assert storages
    assert drain < min(storages)


@pytest.mark.asyncio
async def test_concurrent_deliveries_are_bounded(monkeypatch):
    running = 0
    peak = 0

    async def slow_send(*args):
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0.01)
        running -= 1

    parser = AsyncMock()
    parser.render_async.return_value = "body"
    monkeypatch.setattr(mail, "send_mail", slow_send)
    monkeypatch.setattr(mail, "template_parser", lambda: parser)
    mailer = mail.InvitationMailer({}, url_template=URL, ttl=60)
    user = {"user_id": 1, "email": "a@example.test"}
    await asyncio.gather(*(mailer.send(user, kind="reset", token="t") for _ in range(30)))
    assert peak == mail.MAX_CONCURRENT_MAIL
