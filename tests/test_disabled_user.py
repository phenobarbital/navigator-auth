"""A disabled user (``is_active = false``) loses access even with a valid token."""

import warnings
from types import SimpleNamespace

import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from navigator_auth.backends.abstract import BaseAuthBackend
from navigator_auth.exceptions import FailedAuth, IdentityStoreUnavailable, UserNotFound
from navigator_auth.security_state.active import forget_user, is_user_enabled, setup_active_cache

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.filterwarnings("ignore::FutureWarning"),
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
    pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
]


class FakeIdP:
    """Identity provider with a mutable ``is_active`` flag per user id."""

    def __init__(self, users: dict):
        self.users = users
        self.error = None

    async def user_from_id(self, uid: int):
        if self.error:
            raise self.error
        if uid not in self.users:
            raise UserNotFound("missing")
        return SimpleNamespace(user_id=uid, is_active=self.users[uid])


async def test_disabled_user_is_refused_after_cache_reset():
    app, idp = {}, FakeIdP({7: True})
    setup_active_cache(app)
    assert await is_user_enabled(app, idp, 7)
    idp.users[7] = False
    assert await is_user_enabled(app, idp, 7)  # cached
    forget_user(app, 7)
    assert not await is_user_enabled(app, idp, "7")


async def test_a_started_app_is_never_modified(monkeypatch):
    """Changing the keys of a running aiohttp app is deprecated: the cache is filled in place."""
    monkeypatch.setattr("navigator_auth.security_state.active._MAX_ENTRIES", 2)
    idp = FakeIdP({uid: True for uid in range(1, 6)})
    for prepared in (True, False):
        app = web.Application()
        if prepared:
            setup_active_cache(app)
        app.freeze()
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            for uid in idp.users:
                assert await is_user_enabled(app, idp, uid)
        assert len(app.get("auth_user_active_cache", ())) == (1 if prepared else 0)


async def test_unknown_and_non_numeric_ids_are_not_judged():
    idp = FakeIdP({})
    assert await is_user_enabled({}, idp, 99)
    assert await is_user_enabled({}, idp, "partner-abc")


@pytest.mark.parametrize("error", [IdentityStoreUnavailable(), RuntimeError("boom")])
async def test_store_failure_fails_closed(error):
    idp = FakeIdP({7: True})
    idp.error = error
    with pytest.raises(IdentityStoreUnavailable):
        await is_user_enabled({}, idp, 7)


async def test_session_creation_refuses_a_disabled_user():
    backend = SimpleNamespace(_idp=FakeIdP({7: False}), logger=SimpleNamespace(warning=lambda *a: None))
    request = SimpleNamespace(app={"authdb": object()})
    with pytest.raises(FailedAuth):
        await BaseAuthBackend._reject_disabled(backend, request, {"user_id": 7}, None)


@pytest_asyncio.fixture
async def bearer_app():
    """A real ``AuthHandler`` app with a protected route and a fake IdP (needs Redis)."""
    from navigator_auth import AuthHandler

    app = web.Application()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(secure_cookies=False, enable_authdb=False, backends=("navigator_auth.backends.NoAuth",))
        auth.setup(app)
    idp = FakeIdP({4242: True})

    async def get_user(login):
        return SimpleNamespace(user_id=4242, username=login, is_active=idp.users[4242])

    real = auth._idp
    real.user_from_id = idp.user_from_id
    real.get_user = get_user

    async def _whoami(request: web.Request):
        return web.json_response({"ok": True})

    app.router.add_get("/_test/whoami", _whoami)
    async with TestClient(TestServer(app)) as client:
        app_ = client.server.app
        yield client, app_, idp, real


async def test_valid_bearer_token_stops_working_when_user_is_disabled(bearer_app):
    client, app, idp, real = bearer_app
    app["authdb"] = object()  # the user store is the fake IdP
    token, *_ = real.create_token(data={"user_id": 4242, "username": "disabled_user_test"})
    headers = {"Authorization": f"Bearer {token}"}
    try:
        assert (await client.get("/_test/whoami", headers=headers)).status == 200
        idp.users[4242] = False
        forget_user(app, 4242)
        resp = await client.get("/_test/whoami", headers=headers)
        assert resp.status == 401
        assert (await resp.json())["code"] == "user_disabled"
        assert resp.headers["X-AUTH-CODE"] == "user_disabled"
    finally:
        app.pop("authdb", None)


async def test_disabling_a_user_from_crud_revokes_credentials(monkeypatch):
    from unittest.mock import AsyncMock, MagicMock

    from navigator_auth.handlers.users import user as module

    revoker = SimpleNamespace(revoke_user=AsyncMock())
    increment = AsyncMock()
    monkeypatch.setattr(module.PasswordRecoveryHandler, "session_revoker", classmethod(lambda cls: revoker))
    monkeypatch.setattr(module, "increment_generation", increment)
    fields = {"user_id": 7, "username": "bob", "is_active": False}
    monkeypatch.setattr(module, "user_fields", lambda row: fields)
    view = SimpleNamespace(
        _guard_write_keys={"is_active"},
        _event_rows=lambda result: [result],
        request=SimpleNamespace(app={"authdb": MagicMock(acquire=AsyncMock(return_value=MagicMock()))}),
        logger=MagicMock(),
    )
    await module.UserManager._revoke_if_disabled(view, fields)
    increment.assert_awaited_once()
    revoker.revoke_user.assert_awaited_once_with(view.request, fields, strict=True)

    revoker.revoke_user.reset_mock()
    fields["is_active"] = True
    await module.UserManager._revoke_if_disabled(view, fields)
    revoker.revoke_user.assert_not_awaited()
    view.logger.error.assert_not_called()
