"""Live end-to-end test of BasicAuth session renewal against a running server.

Nothing is mocked. The tests sign in through ``POST /api/v1/login`` as a real
user, call the two endpoints that keep a session alive, and read the session
straight from Redis to prove its lifetime really moved:

* ``POST /api/v1/auth/token`` — exchange a refresh token: new access token,
  rotated refresh token, session deadline pushed forward.
* ``POST /api/v1/token/create`` — short-lived token for an authenticated
  request (bearer or session cookie + CSRF); slides the same session and
  leaves the refresh token alone.

Configuration (environment, or the navconfig ``env/.env`` file):

==========================  ==================================================
``MY_USERNAME``             Login of the user (required).
``MY_PASSWORD``             Password of the user (required).
``SESSION_E2E_BASE_URL``    Server under test. Default ``http://localhost:5000``.
``SESSION_E2E_REDIS_URL``   Redis holding the server's sessions. Defaults to
                            navigator-session's ``SESSION_URL``.
==========================  ==================================================

The module is skipped when the server or Redis is unreachable or the
credentials are missing. Signing in replaces any other live session of that
user, and every test logs its own session out.

Run it with::

    pytest tests/e2e/test_session_renewal_live.py
"""

import asyncio
import base64
import json
import os
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, AsyncGenerator, Optional
from urllib.parse import urlsplit

import aiohttp
import pytest
from yarl import URL

pytestmark = [pytest.mark.e2e, pytest.mark.asyncio]

HTTP_TIMEOUT = aiohttp.ClientTimeout(total=30)
#: Let the Redis TTL visibly decay before renewing, so an extension is unmistakable.
DECAY_SECONDS = 2.5
#: A renewal must win back at least this much of the decayed lifetime (the
#: server truncates the new TTL to whole seconds, so up to one second is lost).
MIN_GAIN_MS = 1000


def _setting(name: str, default: str = "") -> str:
    """Read a setting from the environment, falling back to navconfig."""
    value = os.environ.get(name)
    if value:
        return value
    try:
        from navconfig import config  # pylint: disable=C0415

        value = config.get(name)
    except Exception:  # noqa: BLE001 - navconfig is optional for a remote target
        value = None
    return str(value) if value else default


BASE_URL = _setting("SESSION_E2E_BASE_URL", "http://localhost:5000").rstrip("/")
LOGIN = "/api/v1/login"
LOGOUT = "/api/v1/logout"
REFRESH = "/api/v1/auth/token"
CREATE = "/api/v1/token/create"
WHOAMI = "/api/v1/user/session"
REFRESH_URL = f"{BASE_URL}{REFRESH}"


def _redis_url() -> str:
    """Return the Redis URL the server keeps its sessions in."""
    explicit = _setting("SESSION_E2E_REDIS_URL")
    if explicit:
        return explicit
    from navigator_session import conf  # pylint: disable=C0415

    return conf.SESSION_URL


def _bearer(token: str) -> dict:
    """Authorization header for an access token."""
    return {"Authorization": f"Bearer {token}"}


def jwt_claims(token: str) -> dict:
    """Decode a JWT payload without verifying it (the server verifies; we only read)."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


@dataclass
class Lifetime:
    """How long Redis will still keep one session, in milliseconds."""

    session_ms: int
    index_ms: int
    #: The deadline recorded in the stored session; None until its first renewal.
    deadline: Optional[float] = None

    @property
    def alive(self) -> bool:
        """True while both the session and its user index exist."""
        return self.session_ms > 0 and self.index_ms > 0


@dataclass
class LiveSession:
    """A signed-in BasicAuth session and the HTTP client that owns its cookie."""

    base: str
    http: aiohttp.ClientSession
    redis: Any
    session_id: str
    identity: str
    token: str
    refresh_token: str = field(repr=False)

    async def lifetime(self) -> Lifetime:
        """Read the remaining Redis lifetime of the session and its user index."""
        raw = await self.redis.get(f"session:{self.session_id}")
        stored = json.loads(raw) if raw else {}
        return Lifetime(
            session_ms=await self.redis.pttl(f"session:{self.session_id}"),
            index_ms=await self.redis.pttl(f"user:{self.identity}"),
            deadline=stored.get("renewal_expires_at"),
        )

    async def decayed_lifetime(self) -> Lifetime:
        """Wait for the TTL to drop, then read it: the baseline a renewal must beat."""
        await asyncio.sleep(DECAY_SECONDS)
        return await self.lifetime()

    async def get(self, path: str, **kwargs: Any) -> tuple:
        """GET with the client that holds the session cookie."""
        return await _call(self.http, "GET", f"{self.base}{path}", **kwargs)

    async def post(self, path: str, *, cookies: bool = False, **kwargs: Any) -> tuple:
        """POST and return ``(status, JSON body or {}, response headers)``.

        Without ``cookies`` the call is made by a separate cookie-less client,
        the way an API consumer holding only tokens would.
        """
        url = f"{self.base}{path}"
        if cookies:
            return await _call(self.http, "POST", url, **kwargs)
        async with aiohttp.ClientSession(timeout=HTTP_TIMEOUT) as headless:
            return await _call(headless, "POST", url, **kwargs)


async def _call(http: aiohttp.ClientSession, method: str, url: str, **kwargs: Any) -> tuple:
    """Make one request; return ``(status, JSON body or {}, headers)``."""
    async with http.request(method, url, **kwargs) as response:
        text = await response.text()
        try:
            body = json.loads(text) if text else {}
        except ValueError:
            body = {}
        return response.status, body if isinstance(body, dict) else {}, response.headers


def assert_extended(before: Lifetime, after: Lifetime) -> None:
    """The session, its user index and the recorded deadline must all have moved forward."""
    assert after.alive, "the session is gone from Redis after a successful renewal"
    assert (
        after.session_ms >= before.session_ms + MIN_GAIN_MS
    ), f"session TTL was not extended: {before.session_ms} ms -> {after.session_ms} ms"
    assert (
        after.index_ms >= before.index_ms + MIN_GAIN_MS
    ), f"user index TTL was not extended: {before.index_ms} ms -> {after.index_ms} ms"
    assert after.deadline is not None, "the renewal recorded no deadline in the session"
    assert before.deadline is None or after.deadline > before.deadline, "the recorded deadline did not advance"
    remaining_ms = (after.deadline - time.time()) * 1000
    assert abs(remaining_ms - after.session_ms) < 3000, "recorded deadline and Redis TTL disagree"


def assert_not_extended(before: Lifetime, after: Lifetime) -> None:
    """A rejected renewal must not move the session deadline.

    The deadline is what the user index TTL and the recorded value hold. The
    TTL of the session key itself is not compared: until a session is first
    renewed, navigator-session rewrites that key with a full TTL whenever a
    request carrying the session is saved, renewal or not.
    """
    assert after.index_ms <= before.index_ms, "a rejected request extended the user index TTL"
    assert after.deadline == before.deadline, "a rejected request changed the recorded session deadline"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


async def _probe() -> Optional[str]:
    """Return why the live environment is unusable, or None when it is ready."""
    import redis.asyncio as aioredis  # pylint: disable=C0415

    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as http:
            async with http.get(BASE_URL):
                pass
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
        return f"No navigator-auth server at {BASE_URL} ({type(exc).__name__})."
    conn = aioredis.from_url(_redis_url(), decode_responses=True)
    try:
        await conn.ping()
    except Exception as exc:  # noqa: BLE001 - any Redis problem means the TTL cannot be observed
        return f"Session Redis is unreachable ({type(exc).__name__})."
    finally:
        await conn.aclose()
    return None


@pytest.fixture(scope="module")
def credentials() -> tuple:
    """``(username, password)`` of the user; skips when the environment is not live."""
    username, password = _setting("MY_USERNAME"), _setting("MY_PASSWORD")
    if not username or not password:
        pytest.skip("MY_USERNAME / MY_PASSWORD are not set.")
    reason = asyncio.run(_probe())
    if reason:
        pytest.skip(reason)
    return username, password


@asynccontextmanager
async def signed_in(
    credentials: tuple, base: str = BASE_URL  # pylint: disable=W0621
) -> AsyncGenerator[LiveSession, None]:
    """Sign in with BasicAuth, yield the live session, and log it out afterwards."""
    import redis.asyncio as aioredis  # pylint: disable=C0415

    # The session cookie is Secure; a browser treats loopback http as a secure
    # origin, so the jar is told to do the same.
    jar = aiohttp.CookieJar(unsafe=True, treat_as_secure_origin=[URL(base)])
    conn = aioredis.from_url(_redis_url(), decode_responses=True)
    async with aiohttp.ClientSession(cookie_jar=jar, timeout=HTTP_TIMEOUT) as http:
        status, body, _ = await _call(
            http,
            "POST",
            f"{base}{LOGIN}",
            json={"username": credentials[0], "password": credentials[1]},
            headers={"X-Auth-Method": "BasicAuth"},
        )
        assert status == 200, f"login failed: HTTP {status}"
        for key in ("token", "refresh_token", "session_id", "id"):
            assert body.get(key), f"the login response has no {key}"
        live = LiveSession(
            base=base,
            http=http,
            redis=conn,
            session_id=body["session_id"],
            identity=str(body["id"]),
            token=body["token"],
            refresh_token=body["refresh_token"],
        )
        try:
            assert (await live.lifetime()).alive, "the login created no session in Redis"
            yield live
        finally:
            await live.get(LOGOUT, headers=_bearer(live.token))
            await conn.aclose()


# ---------------------------------------------------------------------------
# POST /api/v1/auth/token — refresh token exchange
# ---------------------------------------------------------------------------


async def test_refresh_exchange_extends_the_session(credentials: tuple) -> None:  # pylint: disable=W0621
    """A refresh exchange rotates the credential and pushes the Redis deadline forward."""
    async with signed_in(credentials) as live:
        before = await live.decayed_lifetime()
        called_at = time.time()
        status, body, _ = await live.post(REFRESH, json={"refresh_token": live.refresh_token})
        assert status == 200, f"refresh exchange failed: HTTP {status}"
        assert body.get("token") and body["token"] != live.token, "no new access token"
        assert body.get("refresh_token") and body["refresh_token"] != live.refresh_token, "refresh token not rotated"
        assert body.get("token_type") == "Bearer"
        assert int(body.get("expires_at", 0)) > called_at and int(body.get("expires_in", 0)) > 0

        after = await live.lifetime()
        assert_extended(before, after)

        # Same session, same user: nothing was recreated.
        claims = jwt_claims(body["token"])
        assert claims.get("session_id") == live.session_id, "the renewed token belongs to another session"
        assert jwt_claims(live.token).get("user_id") == claims.get("user_id")
        status, _, _ = await live.get(WHOAMI, headers=_bearer(body["token"]))
        assert status == 200, f"the renewed access token is not accepted: HTTP {status}"
        live.token = body["token"]

        # The spent refresh token is dead and cannot move the deadline.
        before = await live.decayed_lifetime()
        status, _, _ = await live.post(REFRESH, json={"refresh_token": live.refresh_token})
        assert status == 401, f"a spent refresh token was accepted: HTTP {status}"
        assert_not_extended(before, await live.lifetime())

        # Its successor keeps the chain going.
        status, again, _ = await live.post(REFRESH, json={"refresh_token": body["refresh_token"]})
        assert status == 200, f"the rotated refresh token failed: HTTP {status}"
        assert_extended(before, await live.lifetime())
        live.token, live.refresh_token = again["token"], again["refresh_token"]


async def test_logout_ends_the_renewal_chain(credentials: tuple) -> None:  # pylint: disable=W0621
    """After a bearer logout neither the access token nor the refresh token renews anything."""
    async with signed_in(credentials) as live:
        status, _, _ = await live.get(LOGOUT, headers=_bearer(live.token))
        assert status < 400, f"logout failed: HTTP {status}"

        # A bearer logout revokes this token and its refresh binding; the session
        # row itself is shared with other devices and is deliberately kept.
        before = await live.decayed_lifetime()
        status, _, _ = await live.post(REFRESH, json={"refresh_token": live.refresh_token})
        assert status == 401, f"a refresh token survived logout: HTTP {status}"
        status, _, _ = await live.post(CREATE, headers=_bearer(live.token))
        assert status == 401, f"a logged-out access token created a new token: HTTP {status}"
        assert_not_extended(before, await live.lifetime())


@pytest.mark.parametrize("how", ["query", "body"])
async def test_logout_with_end_session_deletes_the_session(
    credentials: tuple, how: str
) -> None:  # pylint: disable=W0621
    """With end_session a bearer logout also removes the session and its index from Redis."""
    async with signed_in(credentials) as live:
        if how == "query":
            status, _, _ = await live.get(f"{LOGOUT}?end_session=true", headers=_bearer(live.token))
        else:
            status, _, _ = await live.post(LOGOUT, json={"end_session": True}, headers=_bearer(live.token))
        assert status < 400, f"logout failed: HTTP {status}"
        assert await live.redis.exists(f"session:{live.session_id}") == 0, "end_session left the session in Redis"
        assert await live.redis.get(f"user:{live.identity}") != live.session_id, "the user index still points to it"

        status, _, _ = await live.post(REFRESH, json={"refresh_token": live.refresh_token})
        assert status == 401, f"a refresh token survived logout: HTTP {status}"
        assert await live.redis.exists(f"session:{live.session_id}") == 0, "the session was recreated"


@pytest.mark.parametrize("payload", [{}, {"refresh_token": ""}, {"refresh_token": 42}, ["not", "an", "object"]])
async def test_refresh_exchange_rejects_malformed_bodies(
    credentials: tuple, payload: Any
) -> None:  # pylint: disable=W0621,W0613
    """A body without a usable refresh_token is a client error, not a server error."""
    async with aiohttp.ClientSession(timeout=HTTP_TIMEOUT) as http:
        status, _, _ = await _call(http, "POST", REFRESH_URL, json=payload)
    assert status == 400, f"expected 400 for {payload!r}, got HTTP {status}"


async def test_refresh_exchange_rejects_an_unknown_token(credentials: tuple) -> None:  # pylint: disable=W0621,W0613
    """A refresh token the server never issued is refused."""
    async with aiohttp.ClientSession(timeout=HTTP_TIMEOUT) as http:
        status, _, _ = await _call(http, "POST", REFRESH_URL, json={"refresh_token": "never-issued-" + "x" * 32})
    assert status == 401, f"expected 401, got HTTP {status}"


# ---------------------------------------------------------------------------
# POST /api/v1/token/create — sliding renewal
# ---------------------------------------------------------------------------


async def test_token_create_with_bearer_extends_the_session(credentials: tuple) -> None:  # pylint: disable=W0621
    """A bearer-authenticated token creation slides the session and keeps the refresh token."""
    async with signed_in(credentials) as live:
        before = await live.decayed_lifetime()
        status, body, _ = await live.post(CREATE, headers=_bearer(live.token))
        assert status == 200, f"token creation failed: HTTP {status}"
        assert body.get("token") and body["token"] != live.token
        assert 0 < int(body.get("expires_in", 0)) <= 1800, "the created token is not short-lived"
        assert "refresh_token" not in body, "token creation must not rotate the refresh token"
        assert_extended(before, await live.lifetime())
        assert jwt_claims(body["token"]).get("session_id") == live.session_id

        status, _, _ = await live.get(WHOAMI, headers=_bearer(body["token"]))
        assert status == 200, f"the created token is not accepted: HTTP {status}"

        # The refresh token issued at login was left untouched and still works.
        status, exchanged, _ = await live.post(REFRESH, json={"refresh_token": live.refresh_token})
        assert status == 200, f"the original refresh token no longer works: HTTP {status}"
        live.token = exchanged["token"]


def _cookie_bases() -> list:
    """Base URLs to try for cookie authentication.

    A server whose host-based authorization backend (``allow_hosts``) matches the
    request never reaches the session-cookie check. Local setups allow
    ``localhost``, so the same server is also tried by loopback address.
    """
    bases = [BASE_URL]
    parts = urlsplit(BASE_URL)
    if parts.hostname == "localhost":
        bases.append(f"{parts.scheme}://127.0.0.1:{parts.port}" if parts.port else f"{parts.scheme}://127.0.0.1")
    return bases


async def test_token_create_with_cookie_needs_csrf(credentials: tuple) -> None:  # pylint: disable=W0621
    """A cookie session renews only with a valid CSRF token, and gets its cookie back."""
    for base in _cookie_bases():
        async with signed_in(credentials, base) as live:
            before = await live.decayed_lifetime()
            status, _, _ = await live.post(CREATE, cookies=True)
            if status == 401:
                continue  # this Host is authorized before the cookie is ever read
            assert status == 403, f"a cookie request without a CSRF token was accepted: HTTP {status}"
            assert_not_extended(before, await live.lifetime())

            # Any cookie-authenticated request hands out the CSRF cookie.
            status, _, _ = await live.get(WHOAMI)
            assert status == 200, f"the session cookie is not accepted: HTTP {status}"
            csrf = live.http.cookie_jar.filter_cookies(URL(base)).get("csrf_token")
            assert csrf is not None, "a cookie session received no CSRF cookie"

            status, _, _ = await live.post(CREATE, cookies=True, headers={"X-CSRF-Token": "forged." + "x" * 43})
            assert status == 403, f"a forged CSRF token was accepted: HTTP {status}"

            status, body, headers = await live.post(CREATE, cookies=True, headers={"X-CSRF-Token": csrf.value})
            assert status == 200, f"cookie token creation failed: HTTP {status}"
            assert body.get("token") and 0 < int(body.get("expires_in", 0)) <= 1800
            assert_extended(before, await live.lifetime())
            reissued = [v for v in headers.getall("Set-Cookie", []) if live.session_id in v]
            assert (
                reissued and "max-age" in reissued[0].lower()
            ), "the session cookie was not sent back with its new lifetime"
            return
    pytest.skip(
        "The server authorizes these hosts before reading the session cookie (allow_hosts); "
        "point SESSION_E2E_BASE_URL at a host outside ALLOWED_HOSTS to test cookie renewal."
    )
