"""Live end-to-end test of the BasicAuth brute-force protection (FEAT-140).

Nothing is mocked. The module starts its own test server
(``login_protection_server.py``, device mode on) and a local SMTP sink, then
signs in through ``POST /api/v1/login`` as a real user, against the configured
PostgreSQL and Redis.

Configuration (environment, or the navconfig ``env/.env`` file):

===============  ====================================================
``LOGIN_E2E``    Set to ``1`` to run; the test locks the user on purpose.
``MY_USERNAME``  Login of the test user (required, without MFA).
``MY_PASSWORD``  Password of the test user (required).
===============  ====================================================

Every ``auth:login:*`` Redis key the run creates is removed after each test.
Signing in replaces any other live session of that user.

Run it with::

    LOGIN_E2E=1 pytest tests/e2e/test_login_protection_live.py
"""

import asyncio
import email
import email.policy
import hashlib
import itertools
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Iterator, Optional

import aiohttp
import pytest
import pytest_asyncio
from yarl import URL

pytestmark = [pytest.mark.e2e, pytest.mark.asyncio]

HTTP_TIMEOUT = aiohttp.ClientTimeout(total=30)
LOGIN = "/api/v1/login"
COOKIE = "nav_login_device"
CHALLENGE_AFTER = 5
LOCK_AFTER = 10
KEYS = "auth:login:*"


def _setting(name: str) -> str:
    """Read a setting from the environment, falling back to navconfig."""
    value = os.environ.get(name)
    if value:
        return value
    try:
        from navconfig import config  # pylint: disable=C0415

        value = config.get(name)
    except Exception:  # noqa: BLE001 - navconfig is optional
        value = None
    return str(value) if value else ""


class MailSink:
    """A minimal SMTP server on loopback that keeps what it receives."""

    def __init__(self) -> None:
        self.messages: list = []
        self.port = 0
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        server = self._loop.run_until_complete(asyncio.start_server(self._client, "127.0.0.1", 0))
        self.port = server.sockets[0].getsockname()[1]
        self._ready.set()
        self._loop.run_forever()
        server.close()

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"220 sink\r\n")
        while line := await reader.readline():
            command = line[:4].upper()
            if command == b"DATA":
                writer.write(b"354 go\r\n")
                data = []
                while (part := await reader.readline()) not in (b".\r\n", b""):
                    data.append(part[1:] if part.startswith(b"..") else part)
                self.messages.append(email.message_from_bytes(b"".join(data), policy=email.policy.default))
                writer.write(b"250 ok\r\n")
            elif command == b"QUIT":
                writer.write(b"221 bye\r\n")
                break
            else:
                writer.write(b"250 ok\r\n")
            await writer.drain()
        writer.close()

    def start(self) -> None:
        self._thread.start()
        assert self._ready.wait(5), "the mail sink did not start"

    def stop(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(5)

    async def unlock_code(self, after: int) -> str:
        """Wait for message number ``after + 1`` and return the code in it."""
        deadline = time.monotonic() + 15
        while len(self.messages) <= after:
            assert time.monotonic() < deadline, "no unlock e-mail arrived"
            await asyncio.sleep(0.1)
        text = self.messages[after].get_body(preferencelist=("plain",)).get_content()
        found = re.search(r"Enter (\S{12}) within", text)
        assert found, "the e-mail has no unlock code"
        return found.group(1)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="module")
def credentials() -> tuple:
    """``(username, password)`` of the test user; skips unless the run was asked for."""
    if _setting("LOGIN_E2E") != "1":
        pytest.skip("Set LOGIN_E2E=1 to run the live login-protection tests.")
    username, password = _setting("MY_USERNAME"), _setting("MY_PASSWORD")
    if not username or not password:
        pytest.skip("MY_USERNAME / MY_PASSWORD are not set.")
    return username, password


@pytest.fixture(scope="module")
def server(credentials: tuple) -> Iterator[tuple]:  # pylint: disable=W0621,W0613
    """Start the mail sink and the test server; yield ``(base_url, sink)``."""
    sink = MailSink()
    sink.start()
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    env = dict(
        os.environ,
        AUTH_LOGIN_DEVICE_COOKIE="true",
        AUTH_LOGIN_POW_BITS="8",
        EMAIL_SMTP_HOST="127.0.0.1",
        EMAIL_SMTP_PORT=str(sink.port),
        AUTH_MAIL_FROM="login-e2e@localhost",  # without a sender no unlock code can be mailed
    )
    log = tempfile.NamedTemporaryFile(prefix="login-e2e-", suffix=".log", delete=False)
    process = subprocess.Popen(  # noqa: S603 - fixed command
        [sys.executable, str(Path(__file__).with_name("login_protection_server.py")), "--port", str(port)],
        cwd=Path(__file__).parents[2],
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.monotonic() + 60
        while True:
            assert process.poll() is None, f"the test server exited, see {log.name}"
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                assert time.monotonic() < deadline, f"the test server did not listen, see {log.name}"
                time.sleep(0.2)
        yield base, sink
    finally:
        process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()
        log.close()
        sink.stop()


@pytest_asyncio.fixture(autouse=True)
async def clean_counters(credentials: tuple):  # pylint: disable=W0621
    """Start with no lock on the test user and remove every key the test creates."""
    import redis.asyncio as aioredis  # pylint: disable=C0415

    from navigator_auth import conf  # pylint: disable=C0415

    conn = aioredis.from_url(conf.REDIS_AUTH_URL, decode_responses=True)
    digest = hashlib.sha256(credentials[0].strip().lower().encode("utf-8")).hexdigest()
    before = {key async for key in conn.scan_iter(KEYS)}
    own = [key for key in before if digest in key]
    if own:
        await conn.delete(*own)
    try:
        yield conn
    finally:
        created = [key async for key in conn.scan_iter(KEYS) if key not in before]
        if created:
            await conn.delete(*created)
        await conn.aclose()


class Client:
    """One browser: it keeps its cookies, so it can become a trusted device."""

    def __init__(self, base: str, username: str) -> None:
        self.base = base
        self.username = username
        jar = aiohttp.CookieJar(unsafe=True, treat_as_secure_origin=[URL(base)])
        self.http = aiohttp.ClientSession(cookie_jar=jar, timeout=HTTP_TIMEOUT)

    async def __aenter__(self) -> "Client":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.http.close()

    async def login(self, password: str, *, username: Optional[str] = None, **extra) -> tuple:
        """``(status, body, headers)`` of one password login."""
        payload = {"username": username or self.username, "password": password, **extra}
        async with self.http.post(
            f"{self.base}{LOGIN}", json=payload, headers={"X-Auth-Method": "BasicAuth"}
        ) as response:
            try:
                body = await response.json(content_type=None)
            except ValueError:
                body = None
            return response.status, body if isinstance(body, dict) else {}, response.headers

    async def login_solving(self, password: str, **extra) -> tuple:
        """Log in, and when a proof of work is asked for, solve it and repeat once."""
        status, body, headers = await self.login(password, **extra)
        if body.get("code") != "challenge_required":
            return status, body, headers
        return await self.login(password, pow=solve(body), **extra)


def solve(challenge: dict) -> str:
    """Brute-force the counter of a proof-of-work challenge."""
    bits = challenge["bits"]
    candidates = (f"{challenge['challenge']}.{counter}" for counter in itertools.count())
    return next(
        candidate
        for candidate in candidates
        if int.from_bytes(hashlib.sha256(candidate.encode("ascii")).digest(), "big") >> (256 - bits) == 0
    )


def _wrong() -> str:
    return f"wrong-{secrets.token_hex(8)}"


def _device_cookie(headers) -> str:
    """The ``Set-Cookie`` line of the device cookie, or an empty string."""
    return next((value for value in headers.getall("Set-Cookie", []) if value.startswith(f"{COOKIE}=")), "")


def _assert_logged_in(status: int, body: dict) -> None:
    assert status == 200, f"login failed: HTTP {status} {body.get('code')}"
    assert body.get("token") or body.get("session_id"), "no session in the answer (does the user have MFA?)"


async def _fail(client: Client, times: int) -> None:
    """Spend ``times`` counted failures, solving the challenges on the way."""
    for _ in range(times):
        status, body, _ = await client.login_solving(_wrong())
        assert status in (401, 403), f"a wrong password answered HTTP {status}"
        assert body.get("code") != "challenge_required", "the solved challenge was not accepted"


async def test_challenge_after_five_failures(server: tuple, credentials: tuple) -> None:  # pylint: disable=W0621
    """The sixth attempt needs a proof of work, which is good once."""
    base, _ = server
    async with Client(base, credentials[0]) as stranger:
        for _ in range(CHALLENGE_AFTER):
            status, body, _ = await stranger.login(_wrong())
            assert status in (401, 403) and body.get("code") != "challenge_required"

        status, body, headers = await stranger.login(credentials[1])
        assert status == 401 and body.get("code") == "challenge_required"
        assert headers.get("X-AUTH-CODE") == "challenge_required"
        assert "no-store" in headers.get("Cache-Control", "")
        assert not _device_cookie(headers)

        proof = solve(body)
        status, body, headers = await stranger.login(credentials[1], pow=proof)
        _assert_logged_in(status, body)
        cookie = _device_cookie(headers)
        for attribute in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age="):
            assert attribute in cookie, f"the device cookie lacks {attribute}"

    async with Client(base, credentials[0]) as replay:
        status, body, _ = await replay.login(credentials[1], pow=proof)
        assert status == 401 and body.get("code") == "challenge_required", "a proof was accepted twice"


async def test_lock_and_email_unlock(server: tuple, credentials: tuple) -> None:  # pylint: disable=W0621
    """Ten failures lock strangers; the mailed code lets the owner back in, once."""
    base, sink = server
    mails = len(sink.messages)
    async with Client(base, credentials[0]) as stranger:
        await _fail(stranger, LOCK_AFTER)

        status, body, headers = await stranger.login_solving(_wrong())
        assert status == 429 and body.get("unlock") == "email"
        assert int(headers.get("Retry-After", 0)) > 0
        await asyncio.sleep(1)
        assert len(sink.messages) == mails, "a wrong password mailed a code"

        status, body, headers = await stranger.login_solving(credentials[1])
        assert status == 429 and body.get("unlock") == "email", "the lock revealed the right password"
        assert not _device_cookie(headers)
        code = await sink.unlock_code(mails)
        status, _, _ = await stranger.login_solving(credentials[1])
        assert status == 429
        await asyncio.sleep(1)
        assert len(sink.messages) == mails + 1, "a second code was mailed"

        status, body, headers = await stranger.login(credentials[1], unlock_code=code)
        _assert_logged_in(status, body)
        assert _device_cookie(headers), "the unlocked login set no device cookie"

    async with Client(base, credentials[0]) as another:
        status, _, _ = await another.login(credentials[1], unlock_code=code)
        assert status != 200, "the unlock code worked twice"


async def test_owner_device_is_not_locked_out(server: tuple, credentials: tuple) -> None:  # pylint: disable=W0621
    """A lock on strangers does not touch the browser that already logged in."""
    base, _ = server
    async with Client(base, credentials[0]) as owner, Client(base, credentials[0]) as stranger:
        status, body, _ = await owner.login(credentials[1])
        _assert_logged_in(status, body)
        await _fail(stranger, LOCK_AFTER)
        status, _, _ = await stranger.login_solving(credentials[1])
        assert status == 429

        status, body, _ = await owner.login(credentials[1])
        _assert_logged_in(status, body)

        # The trusted device has a lock of its own.
        for _ in range(LOCK_AFTER):
            status, body, _ = await owner.login(_wrong())
            assert status in (401, 403, 429) and body.get("code") != "challenge_required"
        status, _, _ = await owner.login(credentials[1])
        assert status == 429, "the trusted device was not locked after ten failures"


async def test_unknown_usernames_revoke_the_cookie(server: tuple, credentials: tuple) -> None:  # pylint: disable=W0621
    """A cookie used to try five accounts that do not exist stops being trusted."""
    base, _ = server
    async with Client(base, credentials[0]) as owner, Client(base, credentials[0]) as stranger:
        status, body, _ = await owner.login(credentials[1])
        _assert_logged_in(status, body)
        for _ in range(5):
            status, _, _ = await owner.login(_wrong(), username=f"nobody-{secrets.token_hex(6)}")
            assert status in (401, 403, 404), f"an unknown user answered HTTP {status}"
        await _fail(stranger, CHALLENGE_AFTER)
        status, body, _ = await owner.login(credentials[1])
        assert status == 401 and body.get("code") == "challenge_required", "the revoked cookie is still trusted"
