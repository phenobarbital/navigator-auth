"""FEAT-152 audit regressions: redaction, switches, gate events, loss and drain."""

import asyncio
import inspect
import json
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth import auth as auth_module
from navigator_auth.abac import audit as audit_module
from navigator_auth.abac.audit import AuditLog
from navigator_auth.auth import AuthHandler
from navigator_auth.backends.oauth2.client_access import MemoryClientAccessStorage
from navigator_auth.events import dispatcher as dispatcher_module
from navigator_auth.events import types as types_module
from navigator_auth.events.dispatcher import AuthEvents
from navigator_auth.events.types import OAUTH_EVENT_FIELDS, OAuthAuditEvent, project_oauth_event
from navigator_auth.handlers import client_access as gate_module
from navigator_auth.handlers.client_access import ClientAccessHandler

# "!" fails every allowlist pattern, so the canary can only survive by not being filtered.
CANARY = "S3CRET!CANARY"
CLIENT_UID = "cli_gate_1"
USER_ID = 42
ADMIN_ID = 7
TENANT_ID = 3
BACKENDS = ("log", "sqlite", "mongo", "influx")


class _Recorder(logging.Handler):
    """Keep every formatted log line."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


@pytest.fixture
def logs(monkeypatch) -> list[str]:
    """Route the audit loggers to a private, unregistered logger."""
    handler = _Recorder()
    logger = logging.Logger("feat152.capture", logging.DEBUG)
    logger.addHandler(handler)
    monkeypatch.setattr(audit_module, "logger", logger)
    monkeypatch.setattr(gate_module, "logger", logger)
    monkeypatch.setattr(dispatcher_module, "logger", logger)
    monkeypatch.setattr(types_module, "_projection_logger", logger)
    monkeypatch.setattr(audit_module, "_DIAGNOSTICS", {})
    monkeypatch.setattr(types_module, "_projection_warned", {})
    monkeypatch.setattr(audit_module, "AUDIT_CREDENTIALS", {"bucket": "audit"})
    # Concurrent writes lease extra drivers; the clones keep the fake one.
    monkeypatch.setattr(AuditLog, "_init_primary", lambda self: None)
    return handler.lines


class _Driver:
    """Fake asyncdb driver and connection for the SQL, document and Influx writers."""

    def __init__(self, error: Exception = None, gate: asyncio.Event = None) -> None:
        self.writes: list = []
        self.error = error
        self.gate = gate

    async def connection(self):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def _store(self, *args, **kwargs):
        if self.gate is not None:
            await self.gate.wait()
        if self.error is not None:
            raise self.error
        self.writes.append((args, kwargs))

    execute = insert = write = _store


class _Otel:
    """Capture OTLP offers."""

    def __init__(self) -> None:
        self.offers: list = []

    def offer(self, body, severity, attributes) -> None:
        self.offers.append((body, severity, attributes))

    def close(self, timeout) -> None:
        return None


def _audit(backend: str = "sqlite", driver: _Driver = None, otel: _Otel = None) -> AuditLog:
    """Build an AuditLog around fake sinks, without settings or connections."""
    log = AuditLog.__new__(AuditLog)
    log._backend = backend
    log._family = AuditLog._resolve_family(backend)
    log._driver = driver
    log._paramstyle = "qmark"
    log._otel = otel
    log._owns_sink = False
    log._login_primary = log
    log.host = "localhost"
    return log


def _handler_stub(auditlog) -> SimpleNamespace:
    """The AuthHandler state that ``audit_oauth`` reads."""
    stub = SimpleNamespace(_auditlog=auditlog, logger=audit_module.logger)
    stub.audit_oauth = AuthHandler.audit_oauth.__get__(stub)
    return stub


def _dispatcher() -> tuple[AuthEvents, list]:
    """An isolated dispatcher collecting every OAuth event."""
    events, received = AuthEvents(), []

    async def _collect(event) -> None:
        received.append(event)

    events.subscribe(OAuthAuditEvent, _collect)
    return events, received


def _hostile_fields(event: str) -> dict:
    """Put a canary in every allowed key and add forbidden ones."""
    nested = {"client_secret": CANARY, "headers": {"Authorization": f"Bearer {CANARY}"}}
    redirect = f"https://user:{CANARY}@app.example/cb?code={CANARY}#{CANARY}"
    fields: dict = {
        "client_secret": CANARY,
        "authorization": f"Bearer {CANARY}",
        "error": RuntimeError(CANARY),
        "request": nested,
    }
    for index, key in enumerate(sorted(OAUTH_EVENT_FIELDS[event] - {"outcome"})):
        fields[key] = (CANARY, nested, [CANARY, nested], f"https://u:{CANARY}@h/?q={CANARY}")[index % 4]
    if "resource_fingerprint" in OAUTH_EVENT_FIELDS[event]:
        fields.pop("resource_fingerprint", None)
        fields.pop("resource_id", None)
        fields["resource"] = redirect
    if "redirect_fingerprints" in OAUTH_EVENT_FIELDS[event]:
        fields.pop("redirect_fingerprints", None)
        fields["redirect_uris"] = [redirect]
    fields["outcome"] = "refused"
    return fields


@pytest.mark.asyncio
@pytest.mark.parametrize("fingerprint_key", ["audit-key", None])
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("event_name", sorted(OAUTH_EVENT_FIELDS))
async def test_allowlist_across_sinks(logs, event_name, backend, fingerprint_key) -> None:
    """No hostile value reaches the dispatcher, logger, primary store or OTLP."""
    driver, otel = _Driver(), _Otel()
    log = _audit(backend, driver, otel)
    events, received = _dispatcher()
    record = project_oauth_event(event_name, TENANT_ID, _hostile_fields(event_name), fingerprint_key=fingerprint_key)

    await _handler_stub(log).audit_oauth({"auth_events": events}, record)
    await log.aclose()
    await events.drain()

    assert received == [record]
    assert len(otel.offers) == 1
    stored = driver.writes if backend != "log" else [line for line in logs if line.startswith("Access ")]
    assert len(stored) == 1
    captured = repr((received, otel.offers, driver.writes, logs))
    assert "S3CRET" not in captured and "CANARY" not in captured
    assert event_name in captured
    if fingerprint_key is None:
        assert "resource_fingerprint" not in dict(record.fields)
        assert dict(record.fields).get("redirect_fingerprints", "[]") == "[]"
    elif "resource_fingerprint" in OAUTH_EVENT_FIELDS[event_name]:
        assert len(dict(record.fields)["resource_fingerprint"]) == 64


def _provider(client=None):
    """A real provider with configurable revocation stores."""
    from navigator_auth.backends.oauth2.backend import Oauth2Provider

    provider = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider.grant_storage = MagicMock(revoke_grant=AsyncMock(return_value=True))
    provider.refresh_token_storage = MagicMock(list_tokens=AsyncMock(return_value=[]))
    provider.access_token_storage = None
    provider.client_storage = MagicMock(get_client=AsyncMock(return_value=client))
    return provider


class _Gate:
    """An isolated application around the access-gate view."""

    def __init__(self, provider, log: AuditLog) -> None:
        self.storage = MemoryClientAccessStorage()
        self.events, self.received = _dispatcher()
        auth = _handler_stub(log)
        auth.backends = {"oauth2": provider} if provider is not None else {}
        self.app = web.Application()
        self.app["auth"] = auth
        self.app["auth_events"] = self.events
        self.app["oauth2_client_access_storage"] = self.storage

    def view(
        self, method: str, path: str = "/access", superuser: bool = True, *, client_uid: str = CLIENT_UID
    ) -> ClientAccessHandler:
        request = make_mocked_request(method, path, app=self.app, match_info={"client_uid": client_uid})
        view = ClientAccessHandler(request)
        view.user = {"user_id": ADMIN_ID, "superuser": superuser}
        return view

    async def post(self, action: str, superuser: bool = True, *, client_uid: str = CLIENT_UID):
        view = self.view("POST", superuser=superuser, client_uid=client_uid)
        view._body = AsyncMock(return_value={"user_id": USER_ID, "action": action})
        return await inspect.unwrap(ClientAccessHandler.post)(view)

    async def delete(self, *, client_uid: str = CLIENT_UID):
        view = self.view("DELETE", f"/access?user_id={USER_ID}", client_uid=client_uid)
        return await inspect.unwrap(ClientAccessHandler.delete)(view)

    async def records(self) -> list[tuple[str, str]]:
        await self.events.drain()
        return [(event.event, dict(event.fields)["outcome"]) for event in self.received]


@pytest.mark.asyncio
async def test_gate_and_success_switches(logs, monkeypatch) -> None:
    """Gate and refusal records ignore the issuance switch; success is opt-in."""
    monkeypatch.setattr(auth_module, "OAUTH_AUDIT_ISSUANCE", False)
    driver = _Driver()
    client = SimpleNamespace(client_id=CLIENT_UID, tenant_id=TENANT_ID)
    gate = _Gate(_provider(client), _audit(driver=driver))

    assert (await gate.post("grant")).status == 200
    assert (await gate.delete()).status == 200
    await gate.storage.request_access(USER_ID + 1, CLIENT_UID)
    with pytest.raises(web.HTTPNotFound):
        await gate.post("approve")
    with pytest.raises(web.HTTPNotFound):
        await gate.post("reject")
    with pytest.raises(web.HTTPForbidden):
        await gate.post("grant", superuser=False)

    assert await gate.records() == [
        ("oauth.access.granted", "success"),
        ("oauth.access.revoked", "success"),
        ("oauth.access.granted", "refused"),
        ("oauth.access.revoked", "refused"),
    ]
    first = gate.received[0]
    assert first.tenant_id == TENANT_ID
    assert dict(first.fields) == {"actor": ADMIN_ID, "client_uid": CLIENT_UID, "outcome": "success", "user_id": USER_ID}
    assert len(driver.writes) == 4

    stub, app = gate.app["auth"], gate.app
    issued = {"client_uid": CLIENT_UID, "grant_type": "client_credentials"}
    success = project_oauth_event("oauth.token.issued", None, {**issued, "outcome": "success"}, fingerprint_key=None)
    refused = project_oauth_event("oauth.token.refused", None, {**issued, "outcome": "refused"}, fingerprint_key=None)
    await stub.audit_oauth(app, success)
    await stub.audit_oauth(app, refused)
    assert len(driver.writes) == 5
    monkeypatch.setattr(auth_module, "OAUTH_AUDIT_ISSUANCE", True)
    await stub.audit_oauth(app, success)
    assert len(driver.writes) == 6
    assert (await gate.records())[-2:] == [("oauth.token.refused", "refused"), ("oauth.token.issued", "success")]


@pytest.mark.asyncio
async def test_rejection_and_approval_are_recorded(logs) -> None:
    """A confirmed approval and rejection keep their own event and outcome."""
    client = SimpleNamespace(client_id=CLIENT_UID, tenant_id=TENANT_ID)
    gate = _Gate(_provider(client), _audit(driver=_Driver()))
    await gate.storage.request_access(USER_ID, CLIENT_UID)
    assert (await gate.post("approve")).status == 200
    await gate.storage.revoke(USER_ID, CLIENT_UID)
    gate.storage._rows.clear()
    await gate.storage.request_access(USER_ID, CLIENT_UID)
    assert (await gate.post("reject")).status == 200
    assert await gate.records() == [("oauth.access.granted", "success"), ("oauth.access.revoked", "success")]
    assert dict(gate.received[-1].fields)["client_uid"] == CLIENT_UID


@pytest.mark.asyncio
async def test_unregistered_client_is_omitted_from_audit(logs) -> None:
    """An accepted gate mutation does not make its URL client ID safe to log."""
    unregistered_uid = "unknown-test-client"
    driver, otel = _Driver(), _Otel()
    provider = _provider()
    provider.logger = audit_module.logger
    gate = _Gate(provider, _audit(driver=driver, otel=otel))

    assert (await gate.post("grant", client_uid=unregistered_uid)).status == 200
    assert (await gate.delete(client_uid=unregistered_uid)).status == 200
    assert await gate.records() == [("oauth.access.granted", "success"), ("oauth.access.revoked", "success")]
    assert [dict(event.fields)["client_uid"] for event in gate.received] == ["unknown", "unknown"]
    assert unregistered_uid not in repr((gate.received, logs, driver.writes, otel.offers))


@pytest.mark.asyncio
async def test_store_errors_are_failed_attempts(logs) -> None:
    """A store that raises is recorded as failed and still raises."""
    gate = _Gate(_provider(), _audit(driver=_Driver()))
    gate.storage.grant = AsyncMock(side_effect=RuntimeError(CANARY))
    gate.storage.revoke = AsyncMock(side_effect=RuntimeError(CANARY))
    with pytest.raises(RuntimeError):
        await gate.post("grant")
    with pytest.raises(RuntimeError):
        await gate.delete()
    assert await gate.records() == [("oauth.access.granted", "failed"), ("oauth.access.revoked", "failed")]
    assert CANARY not in repr((gate.received, logs))
    # Unconfirmed and unregistered: the URL value is not recorded.
    assert dict(gate.received[0].fields)["client_uid"] == "unknown"


def _scan_failure() -> MagicMock:
    storage = MagicMock(prefix="jti:", revoked_prefix="jti:revoked:")
    storage.redis.scan_iter = MagicMock(side_effect=RuntimeError(CANARY))
    return storage


@pytest.mark.asyncio
@pytest.mark.parametrize("step", ["grant", "refresh", "jti", "raised", "absent"])
async def test_failed_cascade_is_partial(logs, step) -> None:
    """A failed or skipped cascade is never a success and leaks no exception text."""
    provider = _provider()
    provider.logger = audit_module.logger
    if step == "grant":
        provider.grant_storage.revoke_grant.side_effect = RuntimeError(CANARY)
    elif step == "refresh":
        provider.refresh_token_storage.list_tokens.side_effect = RuntimeError(CANARY)
    elif step == "jti":
        provider.access_token_storage = _scan_failure()
    elif step == "raised":
        provider.cascade_access_revocation = AsyncMock(side_effect=RuntimeError(CANARY))
    if step in ("grant", "refresh", "jti"):
        assert (await provider.cascade_access_revocation(USER_ID, CLIENT_UID))["failed"] == [step]
    gate = _Gate(None if step == "absent" else provider, _audit(driver=_Driver()))
    await gate.storage.grant(USER_ID, CLIENT_UID)

    response = await gate.delete()

    body = json.loads(response.body)
    assert response.status == 200 and "failed" not in body["cascade"]
    assert await gate.records() == [("oauth.access.revoked", "partial")]
    assert CANARY not in repr((body, gate.received, logs))


@pytest.mark.asyncio
async def test_successful_cascade_omits_failed(logs) -> None:
    """Successful results keep their previous shape."""
    result = await _provider().cascade_access_revocation(USER_ID, CLIENT_UID)
    assert result == {"grants": 1, "refresh_chains": 0, "access_tokens": 0}


@pytest.mark.asyncio
async def test_audit_failure_keeps_response(logs) -> None:
    """A broken audit owner does not change the committed result."""
    log = MagicMock(log_oauth=AsyncMock(side_effect=RuntimeError(CANARY)))
    gate = _Gate(_provider(), log)
    gate.app["auth"].logger = audit_module.logger
    assert (await gate.post("grant")).status == 200
    assert await gate.storage.check(USER_ID, CLIENT_UID)
    assert CANARY not in repr(logs)


def _lifecycle_stub() -> SimpleNamespace:
    """The AuthHandler state used by startup and cleanup."""
    return SimpleNamespace(
        backends={},
        _backend_list=(),
        _exclude_providers=[],
        _load_subnet_service_tags=AsyncMock(),
        _auditlog=None,
        _owns_auditlog=False,
        events=AuthEvents(),
        logger=audit_module.logger,
    )


@pytest.mark.asyncio
async def test_owner_without_login_audit(logs, monkeypatch) -> None:
    """The owner exists with both login switches off and closes exactly once."""
    created = []

    def _factory():
        created.append(MagicMock(aclose=AsyncMock()))
        return created[-1]

    monkeypatch.setattr(auth_module, "setup_vault_keyring", MagicMock())
    monkeypatch.setattr(auth_module, "ENABLE_AUDIT_LOG", True)
    monkeypatch.setattr(auth_module, "AUDIT_LOGIN_FAILURES", False)
    monkeypatch.setattr(auth_module, "AUDIT_LOGIN_SUCCESSES", False)
    monkeypatch.setattr(auth_module, "AuditLog", _factory)

    owner = _lifecycle_stub()
    await AuthHandler.auth_startup(owner, {})
    await AuthHandler.auth_startup(owner, {})
    assert len(created) == 1 and owner._owns_auditlog
    await AuthHandler.on_cleanup(owner, {})
    await AuthHandler.on_cleanup(owner, {})
    created[0].aclose.assert_awaited_once()

    borrowed = MagicMock(aclose=AsyncMock())
    borrower = _lifecycle_stub()
    await AuthHandler.auth_startup(borrower, {"abac": SimpleNamespace(_auditlog=borrowed)})
    await AuthHandler.on_cleanup(borrower, {})
    assert borrower._auditlog is borrowed and len(created) == 1
    borrowed.aclose.assert_not_awaited()

    monkeypatch.setattr(auth_module, "AuditLog", MagicMock(side_effect=RuntimeError(CANARY)))
    broken = _lifecycle_stub()
    await AuthHandler.auth_startup(broken, {})
    assert broken._auditlog is None and CANARY not in repr(logs)

    monkeypatch.setattr(auth_module, "ENABLE_AUDIT_LOG", False)
    disabled = _lifecycle_stub()
    await AuthHandler.auth_startup(disabled, {})
    assert disabled._auditlog is None


@pytest.mark.asyncio
async def test_concurrent_cleanup_closes_owner_once() -> None:
    """Cleanup calls that overlap during event draining share one sink close."""
    owner = _lifecycle_stub()
    sink = MagicMock(aclose=AsyncMock())
    owner._auditlog, owner._owns_auditlog = sink, True

    async def drain() -> None:
        await asyncio.sleep(0)

    owner.events.drain = drain
    await asyncio.gather(AuthHandler.on_cleanup(owner, {}), AuthHandler.on_cleanup(owner, {}))

    sink.aclose.assert_awaited_once()


def _refusal() -> OAuthAuditEvent:
    return project_oauth_event(
        "oauth.token.refused", TENANT_ID, {"outcome": "refused", "reason": "denied"}, fingerprint_key=None
    )


@pytest.mark.asyncio
async def test_overflow_and_drain(logs, monkeypatch) -> None:
    """A blocked sink is bounded, losses are counted and shutdown drains the rest."""
    monkeypatch.setattr(audit_module, "_LOGIN_BACKLOG", 2)
    monkeypatch.setattr(audit_module, "_LOGIN_PRIMARY_TIMEOUT", 0.01)
    release = asyncio.Event()
    driver = _Driver(gate=release)
    log = _audit(driver=driver)

    for _ in range(4):
        await asyncio.wait_for(log.log_oauth(_refusal()), 1)
    assert log.oauth_stats()["dropped_full"] == 2 and not driver.writes

    owner = _lifecycle_stub()
    owner._auditlog, owner._owns_auditlog = log, True
    asyncio.get_running_loop().call_later(0.02, release.set)
    await AuthHandler.on_cleanup(owner, {})
    assert len(driver.writes) == 2


@pytest.mark.asyncio
async def test_transport_failure_and_stuck_shutdown(logs, monkeypatch) -> None:
    """Driver errors and writes cancelled at shutdown are counted without their text."""
    monkeypatch.setattr(audit_module, "_LOGIN_PRIMARY_TIMEOUT", 0.01)
    monkeypatch.setattr(audit_module, "_CLOSE_TIMEOUT", 0.05)
    failing = _audit("mongo", _Driver(error=RuntimeError(CANARY)))
    await failing.log_oauth(_refusal())
    await failing.aclose()
    assert failing.oauth_stats()["failed_writes"] == 1

    stuck = _audit(driver=_Driver(gate=asyncio.Event()))
    await stuck.log_oauth(_refusal())
    await asyncio.wait_for(stuck.aclose(), 1)
    assert stuck.oauth_stats()["timeouts"] == 1
    assert CANARY not in repr(logs)
    assert any("OAuth audit undelivered" in line for line in logs)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode,allowed,expected",
    [
        ("enforce", False, ["oauth.token.refused"]),
        ("audit", True, ["oauth.policy.would_refuse"]),
    ],
)
async def test_policy_refusals_outside_the_token_endpoint(monkeypatch, mode, allowed, expected) -> None:
    """Browser and device handlers publish each refusal once, and declined consent."""
    from types import SimpleNamespace

    from navigator_auth.backends.oauth2 import backend, resources
    from navigator_auth.backends.oauth2.resources import ResourceDecision

    monkeypatch.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", mode)
    published: list = []

    class Provider(backend.Oauth2Provider):
        async def _audit_dcr_event(self, app, event, tenant_id, fields):
            published.append((event, fields["reason"]))

    client = SimpleNamespace(client_id="client", tenant_id=1)
    decision = ResourceDecision(
        tenant_id=1,
        client_uid="client",
        resource="https://service.example/api",
        allowed=allowed,
        checked=False,
        reason="not_granted",
        resource_id=None,
        name=None,
    )

    @backend._audited_policy("authorization_code")
    async def handler(self, request):
        backend._note_policy(client, decision.resource, decision)
        backend._note_policy(client, decision.resource, decision)
        backend._note_policy(client, decision.resource, reason="access_denied")
        return "done"

    assert await handler(Provider.__new__(Provider), SimpleNamespace(app={})) == "done"
    assert published == [(name, "not_granted") for name in expected] + [("oauth.token.refused", "access_denied")]
