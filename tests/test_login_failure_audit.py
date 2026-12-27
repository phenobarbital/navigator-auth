"""Audit terminal login outcomes with fake backends and local transports.

Redis-independent: the handler is built with ``AuthHandler.setup`` (no
application startup, no storage connection), backends are local fakes, the
SQL primary is a capture driver and the OTLP receiver is a loopback aiohttp
server. Only sanitized values are compared; sentinel credentials must never
appear in any captured output.
"""

import asyncio
import queue
import re
import warnings
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request  # noqa: F401 - contract import
from aiohttp.web_urldispatcher import UrlMappingMatchInfo

import navigator_auth.auth as auth_module
from navigator_auth.handlers import mfa as mfa_handlers
from navigator_auth.mfa.services import MFA_APP_KEY, MfaServicesSlot
from tests.test_mfa_verify import client as _mfa_fixture
from navigator_auth import AuthHandler
from navigator_auth import conf
from navigator_auth.abac.audit import AuditLog
from navigator_auth.exceptions import AuthException, InvalidAuth, MFARefused, MFARequired, TooManyAttempts

pytestmark = [
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
    pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
]

OK = "auth.login.succeeded"
FAIL = "auth.login.failed"
SENTINEL_METHOD = "SENTINEL-METHOD-4d1c"
SENTINEL_USER = "SENTINEL-USER-91ae"
SENTINEL_PASSWORD = "SENTINEL-PASSWORD-0b7e"
CHALLENGE = MFARequired(challenge="opaque-challenge", providers=["email"], preferred="email", expires_in=300)
MFA_PATH = "/auth/mfa/verify"
LOGIN_PATH = "/api/v1/login"


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class Fake:
    """Backend whose ``authenticate`` returns or raises a fixed outcome."""

    def __init__(self, outcome, cleanup_error=None):
        self.outcome = outcome
        self.on_startup = AsyncMock()
        self.on_cleanup = AsyncMock(side_effect=cleanup_error)

    async def authenticate(self, request):
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        if isinstance(self.outcome, dict):
            return dict(self.outcome)
        return self.outcome


class Gate(Fake):
    """Backend that holds ``n`` concurrent requests at a barrier, then rejects them."""

    def __init__(self, n: int):
        super().__init__(InvalidAuth("rejected"))
        self.expected = n
        self.waiting = 0
        self.release = asyncio.Event()

    async def authenticate(self, request):
        self.waiting += 1
        if self.waiting == self.expected:
            self.release.set()
        await asyncio.wait_for(self.release.wait(), 2)
        raise InvalidAuth("rejected")


class CaptureConn:
    def __init__(self, driver):
        self._driver = driver

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def execute(self, sql, *values):
        self._driver.attempts += 1
        if self._driver.delay:
            await asyncio.sleep(self._driver.delay)
        if self._driver.error is not None:
            raise self._driver.error
        self._driver.statements.append((sql, list(values)))


class CaptureDriver:
    """Fake SQL driver: records every INSERT as (sql, values)."""

    def __init__(self, *, delay: float = 0.0, error: Exception | None = None):
        self.delay = delay
        self.error = error
        self.attempts = 0
        self.statements = []

    async def connection(self):
        return CaptureConn(self)

    def rows(self):
        """Decode each INSERT into a column-name keyed dict."""
        decoded = []
        for sql, values in self.statements:
            columns = re.search(r"\((.*?)\) VALUES", sql).group(1).split(", ")
            decoded.append(dict(zip(columns, values)))
        return decoded


def _audit(driver, otel=None) -> AuditLog:
    """Build the real AuditLog around a fake SQL driver, without conf-driven __init__."""
    audit = AuditLog.__new__(AuditLog)
    audit.host = "127.0.0.1"
    audit._backend = "pg"
    audit._family = "sql"
    audit._paramstyle = "numeric"
    audit._driver = driver
    audit._login_primary = audit  # one fake driver captures the login writes
    audit._otel = otel
    audit._owns_sink = False
    audit._login_failures = True
    audit._login_successes = True
    return audit


def _auth(monkeypatch, backends) -> tuple[web.Application, AuthHandler]:
    """Build the real handler and app with ``setup`` only; no startup hooks run."""
    monkeypatch.setattr(conf, "AUTHENTICATION_BACKENDS", ("navigator_auth.backends.BasicAuth",))
    app = web.Application()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(secure_cookies=False)
        auth.setup(app)
    auth._session.storage.load_session = AsyncMock()
    auth.backends = backends
    return app, auth


def _routed(request, info):
    """Attach match info; ``make_mocked_request`` ignores its own ``match_info`` argument."""
    request._match_info = info
    return request


async def _request(app, method: str, path: str = LOGIN_PATH, headers: dict | None = None):
    """Build a request whose match_info comes from the real router."""
    probe = make_mocked_request(method, path, headers=headers or {}, app=app)
    info = await app.router.resolve(probe)
    return _routed(make_mocked_request(method, path, headers=headers or {}, app=app), info)


def _verify_request(app, method: str = "POST"):
    """Build a request routed as the second-factor verify endpoint."""
    info = UrlMappingMatchInfo({}, SimpleNamespace(name="mfa_verify"))
    info.add_app(app)  # ``request.app`` is resolved through the match info
    info.current_app = app
    return _routed(make_mocked_request(method, MFA_PATH, headers={}, app=app), info)


async def _outcome(auth, request):
    """Return the response, or the HTTP error the handler raised."""
    try:
        return await auth.api_login(request)
    except web.HTTPException as err:
        return err


def redirect() -> web.Response:
    """Backend answer that redirects: returned (not raised), as the TROC flow does."""
    return web.Response(status=302, headers={"Location": "/next"})


# ---------------------------------------------------------------------------
# Matrix
# ---------------------------------------------------------------------------


def _leaves_session_material(auth) -> None:
    """Make the next session creation fail with a 401-producing AuthException."""
    auth._session.storage.load_session = AsyncMock(side_effect=AuthException("session store refused"))


def _binding_outage(auth) -> None:
    """Make the mandatory refresh-binding write fail."""

    def unavailable():
        raise RuntimeError("redis unavailable")

    auth._session_redis_client = unavailable


BOUND_USER = {
    "user_id": 1,
    "username": "alice",
    "token": "minted",
    "refresh_token": "refresh-" + SENTINEL_PASSWORD,
    "login_generation": 3,
}

EXPECTED_HEADERS = {
    "mfa_challenge": {"Cache-Control": "no-store"},
    "locked": {"Cache-Control": "no-store", "Retry-After": "30", "X-AUTH-CODE": "too_many_attempts"},
}


def _matrix():
    """Yield (name, method, headers, path, backends, prepare, status, rule, kind, header_key)."""
    unknown_headers = {"X-Auth-Method": SENTINEL_METHOD}
    return [
        (
            "get_success",
            "GET",
            {},
            LOGIN_PATH,
            {"A": Fake({"user_id": 1, "username": "alice"})},
            None,
            200,
            OK,
            None,
            None,
        ),
        ("post_success", "POST", {}, LOGIN_PATH, {"A": Fake({"user_id": 1})}, None, 200, OK, None, None),
        (
            "explicit_success",
            "POST",
            {"X-Auth-Method": "A"},
            LOGIN_PATH,
            {"A": Fake({"user_id": 1}), "B": Fake(InvalidAuth())},
            None,
            200,
            OK,
            None,
            None,
        ),
        (
            "fallback_success",
            "GET",
            {},
            LOGIN_PATH,
            {"A": Fake(InvalidAuth()), "B": Fake({"user_id": 2})},
            None,
            200,
            OK,
            None,
            None,
        ),
        (
            "fallback_exhausted",
            "POST",
            {},
            LOGIN_PATH,
            {"A": Fake(InvalidAuth()), "B": Fake(InvalidAuth())},
            None,
            403,
            FAIL,
            "rejected",
            None,
        ),
        (
            "explicit_invalid_auth",
            "POST",
            {"X-Auth-Method": "A"},
            LOGIN_PATH,
            {"A": Fake(InvalidAuth())},
            None,
            401,
            FAIL,
            "rejected",
            None,
        ),
        (
            "unknown_method",
            "GET",
            unknown_headers,
            f"{LOGIN_PATH}?username={SENTINEL_USER}",
            {"A": Fake({"user_id": 1})},
            None,
            401,
            FAIL,
            "invalid_request",
            None,
        ),
        (
            "troc_query_success",
            "GET",
            {},
            f"{LOGIN_PATH}?auth=1",
            {"TrocToken": Fake({"user_id": 1})},
            None,
            200,
            OK,
            None,
            None,
        ),
        (
            "troc_query_redirect",
            "GET",
            {},
            f"{LOGIN_PATH}?auth=1&redirect_uri=/next",
            {"TrocToken": Fake(redirect())},
            None,
            302,
            None,
            None,
            None,
        ),
        (
            "troc_query_rejected",
            "GET",
            {},
            f"{LOGIN_PATH}?auth=1",
            {"TrocToken": Fake(InvalidAuth()), "B": Fake({"user_id": 2})},
            None,
            401,
            FAIL,
            "rejected",
            None,
        ),
        (
            "troc_query_without_backend",
            "GET",
            {},
            f"{LOGIN_PATH}?auth=1",
            {"B": Fake({"user_id": 2})},
            None,
            403,
            FAIL,
            "rejected",
            None,
        ),
        (
            "troc_two_transports",
            "POST",
            {"Authorization": "TrocToken synthetic"},
            f"{LOGIN_PATH}?auth=1",
            {"TrocToken": Fake({"user_id": 1})},
            None,
            403,
            FAIL,
            "rejected",
            None,
        ),
        (
            "troc_header_success",
            "POST",
            {"Authorization": "TrocToken synthetic"},
            LOGIN_PATH,
            {"TrocToken": Fake({"user_id": 1})},
            None,
            200,
            OK,
            None,
            None,
        ),
        (
            "troc_header_rejected",
            "POST",
            {"Authorization": "TrocToken synthetic"},
            LOGIN_PATH,
            {"TrocToken": Fake(InvalidAuth()), "B": Fake({"user_id": 2})},
            None,
            401,
            FAIL,
            "rejected",
            None,
        ),
        (
            "troc_header_unavailable",
            "POST",
            {"Authorization": "TrocToken synthetic"},
            LOGIN_PATH,
            {"TrocToken": Fake(RuntimeError("boom"))},
            None,
            503,
            FAIL,
            "service_error",
            None,
        ),
        (
            "troc_conflicting_selector",
            "POST",
            {"Authorization": "TrocToken synthetic", "X-Auth-Method": "A"},
            LOGIN_PATH,
            {"A": Fake({"user_id": 1}), "TrocToken": Fake({"user_id": 1})},
            None,
            403,
            FAIL,
            "rejected",
            None,
        ),
        (
            "troc_skipped_in_loop",
            "POST",
            {},
            LOGIN_PATH,
            {"TrocToken": Fake({"user_id": 1})},
            None,
            403,
            FAIL,
            "rejected",
            None,
        ),
        (
            "runtime_loop",
            "GET",
            {},
            LOGIN_PATH,
            {"A": Fake(RuntimeError("boom"))},
            None,
            400,
            FAIL,
            "service_error",
            None,
        ),
        (
            "runtime_explicit",
            "POST",
            {"X-Auth-Method": "A"},
            LOGIN_PATH,
            {"A": Fake(RuntimeError("boom"))},
            None,
            400,
            FAIL,
            "service_error",
            None,
        ),
        ("mfa_challenge", "POST", {}, LOGIN_PATH, {"A": Fake(CHALLENGE)}, None, 401, None, None, "mfa_challenge"),
        (
            "mfa_refused",
            "POST",
            {},
            LOGIN_PATH,
            {"A": Fake(MFARefused(MFARefused.STRONG_FACTOR_REQUIRED, status=403))},
            None,
            403,
            FAIL,
            "mfa_refused",
            None,
        ),
        (
            "locked",
            "GET",
            {},
            LOGIN_PATH,
            {"A": Fake(TooManyAttempts("locked", retry_after=30))},
            None,
            429,
            FAIL,
            "rate_limited",
            "locked",
        ),
        ("redirect", "GET", {}, LOGIN_PATH, {"A": Fake(redirect())}, None, 302, None, None, None),
        (
            "unavailable_backend",
            "POST",
            {},
            LOGIN_PATH,
            {"A": Fake(web.HTTPServiceUnavailable())},
            None,
            503,
            FAIL,
            "service_error",
            None,
        ),
        (
            "session_401",
            "POST",
            {},
            LOGIN_PATH,
            {"A": Fake({"user_id": 1})},
            _leaves_session_material,
            401,
            FAIL,
            "service_error",
            None,
        ),
        (
            "binding_outage",
            "POST",
            {},
            LOGIN_PATH,
            {"A": Fake(dict(BOUND_USER))},
            _binding_outage,
            503,
            FAIL,
            "service_error",
            None,
        ),
    ]


@pytest.mark.asyncio
async def test_login_outcomes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify login outcomes: status, headers, body, cookies and one audit row per terminal failure."""
    for name, method, headers, path, backends, prepare, status, rule, kind, header_key in _matrix():
        app, auth = _auth(monkeypatch, backends)
        driver = CaptureDriver()
        auth._auditlog = _audit(driver)
        if prepare is not None:
            prepare(auth)
        request = await _request(app, method, path, headers)
        outcome = await _outcome(auth, request)
        assert outcome.status == status, name
        assert "Set-Cookie" not in outcome.headers or status == 200, name
        for header, value in EXPECTED_HEADERS.get(header_key, {}).items():
            assert outcome.headers.get(header) == value, (name, header)
        if rule is None:
            assert driver.rows() == [], name
            continue
        rows = driver.rows()
        assert len(rows) == 1, name
        row = rows[0]
        assert row["rule"] == rule, name
        assert row["tenant"] is None and row["user_id"] is None, name
        if rule == FAIL:
            assert row["status"] == "DENY" and row["username"] == "anonymous", name
            assert row["message"] == f"Login failed {method} {LOGIN_PATH} {status} {kind}", name
        else:
            assert row["status"] == "ALLOW" and row["username"] == "authenticated", name
            assert row["message"] == f"Login succeeded {method} {LOGIN_PATH} 200", name

    # Caller cancellation propagates and writes nothing.
    app, auth = _auth(monkeypatch, {"A": Fake(asyncio.CancelledError())})
    driver = CaptureDriver()
    auth._auditlog = _audit(driver)
    with pytest.raises(asyncio.CancelledError):
        await auth.api_login(await _request(app, "GET"))
    assert driver.statements == []

    # A stalled primary is abandoned after the 250 ms bound; the 403 is unchanged.
    app, auth = _auth(monkeypatch, {"A": Fake(InvalidAuth())})
    stalled = CaptureDriver(delay=1.0)
    auth._auditlog = _audit(stalled)
    loop = asyncio.get_running_loop()
    started = loop.time()
    outcome = await _outcome(auth, await _request(app, "GET"))
    assert outcome.status == 403
    assert loop.time() - started < 0.9
    assert stalled.attempts == 1 and stalled.statements == []
    await auth._auditlog.aclose()  # the write outlives the request and is not lost
    assert len(stalled.statements) == 1

    # A failing primary is isolated from the response.
    app, auth = _auth(monkeypatch, {"A": Fake(InvalidAuth())})
    auth._auditlog = _audit(CaptureDriver(error=RuntimeError("driver down")))
    outcome = await _outcome(auth, await _request(app, "GET"))
    assert outcome.status == 403


@pytest.mark.asyncio
async def test_login_audit_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify login audit lifecycle: ownership, one initialization, bounded cleanup."""
    created = []

    class OwnedAudit:
        def __init__(self):
            created.append(self)
            self.aclose = AsyncMock()
            self.calls = []

        async def log_login_failure(self, **kwargs):
            self.calls.append(("failure", kwargs["kind"]))

        async def log_login_success(self, **kwargs):
            self.calls.append(("success", kwargs["route"]))

    monkeypatch.setattr(auth_module, "ENABLE_AUDIT_LOG", True)
    monkeypatch.setattr(auth_module, "AUDIT_LOGIN_FAILURES", True)
    monkeypatch.setattr(auth_module, "AUDIT_LOGIN_SUCCESSES", True)
    monkeypatch.setattr(auth_module, "AuditLog", OwnedAudit)

    # Auth-only app: no ABAC, so the handler owns and closes its audit log.
    app, auth = _auth(monkeypatch, {"A": Fake(InvalidAuth())})
    await auth.auth_startup(app)
    assert len(created) == 1 and auth._owns_auditlog and auth._auditlog is created[0]
    gate_app, gate_auth = _auth(monkeypatch, {"A": Gate(3)})
    gate_auth._auditlog = auth._auditlog
    requests = [await _request(gate_app, "GET") for _ in range(3)]
    outcomes = await asyncio.gather(*(_outcome(gate_auth, request) for request in requests))
    assert [outcome.status for outcome in outcomes] == [403, 403, 403]
    assert created[0].calls == [("failure", "rejected")] * 3
    assert len(created) == 1  # concurrent requests never create a driver
    await auth.on_cleanup(app)
    created[0].aclose.assert_awaited_once()

    # Borrowed PDP audit: the handler adopts it and never closes it.
    borrowed = OwnedAudit()
    before = len(created)
    borrowed_app, borrowed_auth = _auth(monkeypatch, {"A": Fake(InvalidAuth())})
    borrowed_app["abac"] = SimpleNamespace(_auditlog=borrowed)
    await borrowed_auth.auth_startup(borrowed_app)
    assert borrowed_auth._auditlog is borrowed and not borrowed_auth._owns_auditlog
    assert len(created) == before
    await borrowed_auth.on_cleanup(borrowed_app)
    borrowed.aclose.assert_not_awaited()

    # Backend cleanup failure still drains the owned log.
    failing_app, failing_auth = _auth(monkeypatch, {"A": Fake(InvalidAuth(), cleanup_error=AuthException("boom"))})
    await failing_auth.auth_startup(failing_app)
    owned = created[-1]
    with pytest.raises(AuthException):
        await failing_auth.on_cleanup(failing_app)
    owned.aclose.assert_awaited_once()

    # Disabled audit: no log is created and failures still answer normally.
    monkeypatch.setattr(auth_module, "ENABLE_AUDIT_LOG", False)
    count = len(created)
    disabled_app, disabled_auth = _auth(monkeypatch, {"A": Fake(InvalidAuth())})
    await disabled_auth.auth_startup(disabled_app)
    assert disabled_auth._auditlog is None and len(created) == count
    outcome = await _outcome(disabled_auth, await _request(disabled_app, "GET"))
    assert outcome.status == 403


@pytest.mark.asyncio
async def test_login_completed_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """A successful finalizer emits once; challenges, redirects and failed finalization never emit success."""
    app, auth = _auth(monkeypatch, {"A": Fake({"user_id": 1, "username": "alice"})})
    driver = CaptureDriver()
    auth._auditlog = _audit(driver)

    for method in ("GET", "POST"):
        before = len(driver.rows())
        assert (await _outcome(auth, await _request(app, method))).status == 200
        rows = driver.rows()[before:]
        assert [row["rule"] for row in rows] == [OK]
        assert rows[0]["message"] == f"Login succeeded {method} {LOGIN_PATH} 200"

    # MFA completion goes through MfaHandler.verify and the real finalizer.
    before = len(driver.rows())
    app[MFA_APP_KEY] = MfaServicesSlot(mfa_client().mfa_services)
    app["auth"] = auth
    body = {"challenge": "challenge", "provider": "email", "code": "correct"}
    monkeypatch.setattr(mfa_handlers, "_json_body", AsyncMock(return_value=body))
    response = await mfa_handlers.MfaHandler().verify(_verify_request(app))
    assert response.status == 200
    rows = driver.rows()[before:]
    assert [row["rule"] for row in rows] == [OK]
    assert rows[0]["message"] == f"Login succeeded POST {MFA_PATH} 200"
    assert rows[0]["tenant"] is None and rows[0]["user_id"] is None and rows[0]["username"] == "authenticated"

    # Session failure: one service_error failure, zero successes.
    before = len(driver.rows())
    _leaves_session_material(auth)
    outcome = await _outcome(auth, await _request(app, "POST"))
    assert outcome.status == 401
    assert [row["rule"] for row in driver.rows()[before:]] == [FAIL]
    assert driver.rows()[-1]["message"] == f"Login failed POST {LOGIN_PATH} 401 service_error"

    # Mandatory binding outage: 503 service_error, no success.
    app, auth = _auth(monkeypatch, {"A": Fake(dict(BOUND_USER))})
    driver = CaptureDriver()
    auth._auditlog = _audit(driver)
    _binding_outage(auth)
    outcome = await _outcome(auth, await _request(app, "POST"))
    assert outcome.status == 503
    assert [row["rule"] for row in driver.rows()] == [FAIL]

    # Redirect and challenge emit neither outcome.
    app, auth = _auth(monkeypatch, {"A": Fake(redirect())})
    driver = CaptureDriver()
    auth._auditlog = _audit(driver)
    assert (await _outcome(auth, await _request(app, "GET"))).status == 302
    auth.backends = {"A": Fake(CHALLENGE)}
    assert (await _outcome(auth, await _request(app, "POST"))).status == 401
    assert driver.rows() == []


def mfa_client():
    """The in-memory MFA collaborators of the verify handler tests."""
    return _mfa_fixture.__wrapped__()


def _full_sink():
    """A real sink whose queue is already full, so every offer is dropped."""
    from navigator_auth.abac.otel import _OtelAuditSink

    sink = _OtelAuditSink()
    sink._queue = queue.Queue(maxsize=1)
    sink._queue.put_nowait(object())
    return sink


class _BrokenSink:
    def offer(self, *_args):
        raise RuntimeError("sink down")

    def _reject(self):
        raise RuntimeError("sink down")


@pytest.mark.asyncio
async def test_login_response_unchanged_by_sink_faults(monkeypatch: pytest.MonkeyPatch) -> None:
    """A raising or full OTLP sink leaves status, headers, body, cookies and the raised error intact."""
    pytest.importorskip("opentelemetry.sdk")
    monkeypatch.setattr(conf, "AUDIT_OTEL_TARGET", "otlp")
    cases = (
        lambda: Fake(InvalidAuth()),
        lambda: Fake(TooManyAttempts("locked", retry_after=30)),
        lambda: Fake({"user_id": 1, "username": "alice"}),
    )

    async def answer(backend, audit):
        app, auth = _auth(monkeypatch, {"A": backend})
        auth._auditlog = audit
        outcome = await _outcome(auth, await _request(app, "GET"))
        cookies = {name: morsel.value for name, morsel in outcome.cookies.items()}
        return outcome.status, dict(outcome.headers), outcome.body, cookies

    for case in cases:
        baseline = await answer(case(), None)
        for sink in (_BrokenSink(), _full_sink()):
            driver = CaptureDriver()
            assert await answer(case(), _audit(driver, otel=sink)) == baseline
            assert len(driver.rows()) == 1  # the primary write still happens

    # An HTTP error raised by a backend reaches the caller as the same object.
    failure = web.HTTPServiceUnavailable()
    app, auth = _auth(monkeypatch, {"A": Fake(failure)})
    auth._auditlog = _audit(CaptureDriver(), otel=_BrokenSink())
    assert await _outcome(auth, await _request(app, "GET")) is failure


@pytest.mark.asyncio
async def test_login_outcome_wire(monkeypatch: pytest.MonkeyPatch) -> None:
    """Drive both verbs and MFA completion; compare decoded OTLP records with SQL rows."""
    pb2 = pytest.importorskip("opentelemetry.proto.collector.logs.v1.logs_service_pb2")
    from navigator_auth.abac.otel import _OtelAuditSink

    payloads = []

    async def receive(request):
        payloads.append(await request.read())
        return web.Response(status=200)

    receiver = web.Application()
    receiver.router.add_post("/v1/logs", receive)
    runner = web.AppRunner(receiver)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    try:
        for name in (
            "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
            "NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT",
            "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
            "NAVAUTH_OTEL_EXPORTER_OTLP_PROTOCOL",
            "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_HEADERS",
            "NAVAUTH_OTEL_EXPORTER_OTLP_HEADERS",
        ):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setattr(conf, "AUDIT_OTEL_TARGET", "otlp")
        monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", f"http://127.0.0.1:{port}/v1/logs")
        sink = _OtelAuditSink()

        driver = CaptureDriver()
        app, auth = _auth(monkeypatch, {"A": Fake(InvalidAuth())})
        auth._auditlog = _audit(driver, otel=sink)

        # Rejected GET with sentinel query and method header: one failure per sink.
        headers = {"X-Auth-Method": SENTINEL_METHOD}
        outcome = await _outcome(auth, await _request(app, "GET", f"{LOGIN_PATH}?username={SENTINEL_USER}", headers))
        assert outcome.status == 401

        # Completed POST login: one success per sink.
        auth.backends = {"A": Fake({"user_id": 1, "username": "alice"})}
        assert (await _outcome(auth, await _request(app, "POST"))).status == 200

        # MFA challenge: neither sink.
        auth.backends = {"A": Fake(CHALLENGE)}
        assert (await _outcome(auth, await _request(app, "POST"))).status == 401

        # MFA completion through the real finalizer.
        assert (await auth.finalize_login(_verify_request(app), {"user_id": 1, "username": "alice"})).status == 200

        # Failed primary: the response is intact and OTLP still receives the event.
        driver.error = RuntimeError("driver down")
        auth.backends = {"A": Fake(InvalidAuth())}
        outcome = await _outcome(auth, await _request(app, "POST"))
        assert outcome.status == 403

        await asyncio.to_thread(sink.close)
    finally:
        await runner.cleanup()

    records = []
    for payload in payloads:
        request = pb2.ExportLogsServiceRequest.FromString(payload)
        for resource in request.resource_logs:
            for scope in resource.scope_logs:
                for record in scope.log_records:
                    attributes = {kv.key: getattr(kv.value, kv.value.WhichOneof("value")) for kv in record.attributes}
                    records.append(
                        {"body": record.body.string_value, "severity": record.severity_number, "attrs": attributes}
                    )

    # The last event was offered to OTLP but its SQL write failed, so SQL holds three rows.
    rows = driver.rows()
    assert [row["rule"] for row in rows] == [FAIL, OK, OK]
    assert [record["body"] for record in records] == [
        "Login failed",
        "Login succeeded",
        "Login succeeded",
        "Login failed",
    ]
    assert [record["severity"] for record in records] == [13, 9, 9, 13]
    assert [row["status"] for row in rows] == ["DENY", "ALLOW", "ALLOW"]
    for record in records:
        attrs = record["attrs"]
        assert attrs["event.name"] in (FAIL, OK)
        assert attrs["auth.source"] == "login"
        assert attrs["http.route"] in (LOGIN_PATH, MFA_PATH)
        assert "auth.decision" not in attrs
        assert not any(key.startswith("policy") for key in attrs)
    failures = [record["attrs"] for record in records if record["body"] == "Login failed"]
    assert [attrs["auth.failure.kind"] for attrs in failures] == ["invalid_request", "rejected"]
    assert [attrs["http.response.status_code"] for attrs in failures] == [401, 403]
    assert records[2]["attrs"]["http.route"] == MFA_PATH

    # Sanitized output only: sentinels never appear in SQL or OTLP bytes.
    everything = repr(driver.statements) + repr(payloads)
    assert SENTINEL_METHOD not in everything
    assert SENTINEL_USER not in everything
    assert SENTINEL_PASSWORD not in everything
