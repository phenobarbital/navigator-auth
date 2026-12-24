"""TrocToken single use at login: the ``jti`` claim and ``TROCTOKEN_REQUIRE_JTI``.

The replay tests run on the live Redis at ``REDIS_AUTH_URL``.
"""
import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from navigator_session import AUTH_SESSION_OBJECT

from navigator_auth.auth import AuthHandler
from navigator_auth.backends import troc
from navigator_auth.backends.troc import TrocToken
from navigator_auth.conf import REDIS_AUTH_URL
from navigator_auth.exceptions import InvalidAuth, UserNotFound
from navigator_auth.handlers.users import session as user_session
from navigator_auth.libs.cipher import Cipher
from navigator_auth.libs.token_replay import JTI_MAX_LENGTH, JTI_TTL_MARGIN, claim_jti, get_jti

KEY = "partner-key-for-troctoken-tests-0123456789"
EMAIL = "user@example.com"


@pytest_asyncio.fixture
async def pool():
    """A pool on the live Redis; the keys created by the test are removed."""
    pool = aioredis.ConnectionPool.from_url(REDIS_AUTH_URL, decode_responses=True, encoding="utf-8")
    created: set = set()
    original = aioredis.Redis.set

    async def tracking(self, name, *args, **kwargs):
        created.add(name)
        return await original(self, name, *args, **kwargs)

    aioredis.Redis.set = tracking
    try:
        yield pool
    finally:
        aioredis.Redis.set = original
        async with aioredis.Redis(connection_pool=pool) as redis:
            if created:
                await redis.delete(*created)
        await pool.disconnect()


@pytest.fixture
def backend(pool):
    """A TrocToken backend with real cipher and Redis; user and session are stubs."""
    obj = TrocToken.__new__(TrocToken)
    obj.logger = logging.getLogger(__name__)
    obj.username_attribute = "email"
    obj.userid_attribute = "user_id"
    obj.user_property = "user"
    obj.session_key_property = "id"
    obj.session_id_property = "session_id"
    obj.cypher = Cipher(KEY, type="RNC")
    obj._pool = pool
    obj._callbacks = None
    obj.validate_user = AsyncMock(return_value={"email": EMAIL, "user_id": 42})
    obj.get_userdata = lambda user: {AUTH_SESSION_OBJECT: {"email": EMAIL}}
    obj.create_user = AsyncMock(return_value=MagicMock())
    obj.remember = AsyncMock(return_value=SimpleNamespace(session_id="sid"))
    obj._idp = SimpleNamespace(
        create_token=lambda data: ("jwt", "refresh", int(time.time()) + 60, "Bearer"),
        index_token=AsyncMock(),
    )
    return obj


def _request(backend, **claims) -> web.Request:
    claims = {"email": EMAIL, "iat": int(time.time()), **claims}
    return make_mocked_request("GET", f"/api/v1/login?auth={backend.cypher.encode(json.dumps(claims))}")


class TestGetJti:
    def test_returned(self):
        assert get_jti({"jti": "abc"}) == "abc"

    def test_absent_is_optional(self):
        assert get_jti({}) is None

    def test_absent_but_required(self):
        with pytest.raises(InvalidAuth):
            get_jti({}, required=True)

    @pytest.mark.parametrize("bad", [None, "", "  ", 7, True, ["a"], "x" * (JTI_MAX_LENGTH + 1)])
    def test_malformed_always_rejected(self, bad):
        with pytest.raises(InvalidAuth):
            get_jti({"jti": bad})


@pytest.mark.asyncio
async def test_record_outlives_the_token(pool):
    jti, now = uuid4().hex, time.time()
    assert await claim_jti(pool, jti, now - 40, 100, now=now) is True
    async with aioredis.Redis(connection_pool=pool) as redis:
        keys = [key async for key in redis.scan_iter("auth:troctoken:jti:*")]
        ttls = [await redis.ttl(key) for key in keys]
    assert not any(jti in key for key in keys)
    assert any(60 < ttl <= 60 + JTI_TTL_MARGIN for ttl in ttls)


class TestLogin:
    @pytest.mark.asyncio
    async def test_second_use_rejected(self, backend):
        request = _request(backend, jti=uuid4().hex)
        assert (await backend.authenticate(request))["token"] == "jwt"
        with pytest.raises(InvalidAuth, match="already used"):
            await backend.authenticate(request)
        backend.remember.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_same_jti_in_another_token_rejected(self, backend):
        jti = uuid4().hex
        await backend.authenticate(_request(backend, jti=jti))
        with pytest.raises(InvalidAuth):
            await backend.authenticate(_request(backend, jti=jti))

    @pytest.mark.asyncio
    async def test_concurrent_uses_open_one_session(self, backend):
        request = _request(backend, jti=uuid4().hex)
        results = await asyncio.gather(*(backend.authenticate(request) for _ in range(8)), return_exceptions=True)
        assert sum(isinstance(r, dict) for r in results) == 1
        assert sum(isinstance(r, InvalidAuth) for r in results) == 7

    @pytest.mark.asyncio
    async def test_jti_not_stored_in_session(self, backend):
        userdata = await backend.authenticate(_request(backend, jti=uuid4().hex))
        assert "jti" not in userdata[AUTH_SESSION_OBJECT]

    @pytest.mark.asyncio
    async def test_unknown_user_does_not_spend_token(self, backend):
        request = _request(backend, jti=uuid4().hex)
        backend.validate_user.side_effect = UserNotFound()
        with pytest.raises(UserNotFound):
            await backend.authenticate(request)
        backend.validate_user.side_effect = None
        assert await backend.authenticate(request)

    @pytest.mark.asyncio
    async def test_without_jti_reusable_by_default(self, backend):
        request = _request(backend)
        assert await backend.authenticate(request)
        assert await backend.authenticate(request)

    @pytest.mark.asyncio
    async def test_without_jti_rejected_when_required(self, backend, monkeypatch):
        monkeypatch.setattr(troc, "TROCTOKEN_REQUIRE_JTI", True)
        with pytest.raises(InvalidAuth, match="missing"):
            await backend.authenticate(_request(backend))

    @pytest.mark.asyncio
    async def test_redis_down_fails_closed(self, backend):
        """The 503 also survives the login handler."""
        backend._pool = aioredis.ConnectionPool.from_url("redis://127.0.0.1:1/0")
        auth = AuthHandler.__new__(AuthHandler)
        auth.logger = logging.getLogger(__name__)
        auth.backends = {"TrocToken": backend}
        with pytest.raises(web.HTTPServiceUnavailable):
            await auth._login_token(_request(backend, jti=uuid4().hex))
        backend.remember.assert_not_awaited()


@pytest.mark.asyncio
async def test_middleware_does_not_spend_token(backend):
    """The same token authenticates several requests and can still log in."""
    backend.verify_exceptions = AsyncMock(return_value=False)
    backend._set_user_request = MagicMock()
    backend.sanitize = lambda request: request
    request = _request(backend, jti=uuid4().hex)
    handler = AsyncMock(return_value=web.Response())
    for _ in range(2):
        await backend.auth_middleware(request, handler)
    assert backend._set_user_request.call_count == 2
    assert "jti" not in backend.create_user.await_args.args[0]
    assert await backend.authenticate(request)


@pytest.mark.asyncio
async def test_gen_token_is_accepted_once(backend, monkeypatch):
    """The token our own endpoint issues opens exactly one session."""

    @asynccontextmanager
    async def connection():
        yield MagicMock()

    async def acquire():
        return connection()

    user = SimpleNamespace(first_name="A", last_name="B", email=EMAIL, username="ab")
    monkeypatch.setattr(user_session, "PARTNER_KEY", KEY)
    monkeypatch.setattr(user_session.User, "get", AsyncMock(return_value=user))
    view = user_session.UserSession.__new__(user_session.UserSession)
    view.logger = logging.getLogger(__name__)
    view._json = json
    view.session = AsyncMock(return_value={AUTH_SESSION_OBJECT: {"superuser": True}})
    view.match_parameters = lambda request: {"userid": 42}
    view.json_response = lambda response, headers: response
    request = MagicMock(url="http://localhost/api/v2/user/gen_token/42")
    request.app = {"authdb": SimpleNamespace(acquire=acquire)}
    token = (await view.gen_token(request))["token"]

    login = make_mocked_request("GET", f"/api/v1/login?auth={token}")
    assert (await backend.authenticate(login))["token"] == "jwt"
    with pytest.raises(InvalidAuth, match="already used"):
        await backend.authenticate(login)
