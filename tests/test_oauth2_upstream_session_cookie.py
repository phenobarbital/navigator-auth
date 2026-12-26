"""An upstream login must hand its session cookie to the OAuth2 page it returns to."""

from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from navigator_session import get_session
from navigator_session.middleware import session_middleware
from navigator_session.storages.redis import RedisStorage

from navigator_auth.backends.abstract import BaseAuthBackend
from navigator_auth.backends.external import ExternalAuth
from navigator_auth.responses import RedirectResponse


class _FakeRedis:
    """The few Redis calls the session storage makes, in memory."""

    def __init__(self):
        self.data = {}

    @asynccontextmanager
    async def pipeline(self):
        """Single-writer session save with WATCH, MULTI and EXEC."""
        pending = {}
        pipe = MagicMock()
        pipe.watch = AsyncMock()
        pipe.get = self.get
        pipe.set.side_effect = lambda key, value, **_: pending.update({key: value})
        pipe.execute = AsyncMock(side_effect=lambda: self.data.update(pending))
        yield pipe

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, *_args, **_kwargs):
        self.data[key] = value

    async def delete(self, *keys):
        for key in keys:
            self.data.pop(key, None)


def _backend():
    backend = SimpleNamespace(
        _service_name="azure",
        logger=MagicMock(),
        session_key_property="id",
        session_id_property="session_id",
        get_domain=lambda _request: "",
        _vault_upstream_token=AsyncMock(return_value=False),
    )
    for owner, name in (
        (BaseAuthBackend, "_reject_disabled"),
        (BaseAuthBackend, "remember"),
        (ExternalAuth, "_finish_device_resume"),
        (ExternalAuth, "_resume_oauth2_authorize"),
    ):
        setattr(backend, name, getattr(owner, name).__get__(backend))
    return backend


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["device", "authorize"])
async def test_upstream_return_carries_the_session_cookie(monkeypatch, path):
    """The page after the redirect must read the user from the cookie alone."""
    redis = _FakeRedis()
    monkeypatch.setattr("navigator_session.storages.redis.aioredis.Redis", lambda **_kwargs: redis)
    storage = RedisStorage(use_cookies=True, secure=True)
    storage._redis = None
    backend = _backend()

    async def callback(request):
        user = SimpleNamespace(user_id=7, is_authenticated=False)
        await backend.remember(request, "someone", {"user_id": 7}, user)
        if path == "authorize":
            return await backend._resume_oauth2_authorize(request, "flow-1", RedirectResponse("/home"))
        request["_nav_device_resume"] = {"provider": "azure", "user_code": "BCDFBCDF"}
        request["_nav_device_resume_handle"] = "handle-1"
        return await backend._finish_device_resume(request, {})

    async def page(request):
        session = await get_session(request, None, new=False, ignore_cookie=False)
        return web.json_response({"user": bool(session and "user" in session)})

    app = web.Application()
    app.middlewares.append(session_middleware(app, storage))
    app.router.add_get("/callback", callback)
    app.router.add_get("/oauth2/device", page, name="nav_oauth2_device")
    app.router.add_get("/oauth2/authorize", page)

    async with TestClient(TestServer(app)) as client:
        response = await client.get("/callback", allow_redirects=False)
        assert response.status in (302, 303)
        assert response.headers["Location"].startswith(f"/oauth2/{path}?")
        assert storage.__name__ in response.cookies
        # The cookie is Secure and the test server is plain HTTP: send it by hand.
        value = response.cookies[storage.__name__].coded_value
        page_response = await client.get(
            response.headers["Location"], headers={"Cookie": f"{storage.__name__}={value}"}
        )
        assert await page_response.json() == {"user": True}
