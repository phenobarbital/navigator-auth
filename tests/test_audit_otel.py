"""Exercise audit transport and its producers with synthetic data only."""

import asyncio
import os
import sys
import textwrap
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.abac import audit as audit_module
from navigator_auth.abac import otel as otel_module
from navigator_auth.abac.audit import AuditContext, AuditLog
from navigator_auth.abac.context import EvalContext
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.conf import AUTH_SESSION_OBJECT
from navigator_auth.exceptions import ConfigError
from navigator_auth.handlers.guards import OwnerOrSuperuserGuard

_OTEL_ENV = (
    "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
    "NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT",
    "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
    "NAVAUTH_OTEL_EXPORTER_OTLP_PROTOCOL",
    "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_HEADERS",
    "NAVAUTH_OTEL_EXPORTER_OTLP_HEADERS",
    "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_TIMEOUT",
    "NAVAUTH_OTEL_EXPORTER_OTLP_TIMEOUT",
    "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
    "NAVAUTH_OTEL_EXPORTER_OTLP_CERTIFICATE",
)


def _clear_otlp_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make profile tests independent from host telemetry settings."""
    for name in _OTEL_ENV:
        monkeypatch.delenv(name, raising=False)


async def _wait_until(predicate, timeout: float = 2.0) -> None:
    """Wait for a worker-side assertion without blocking the event loop."""
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() >= deadline:
            raise AssertionError("worker did not finish in time")
        await asyncio.sleep(0.01)


def _otlp_sink(monkeypatch: pytest.MonkeyPatch):
    """Construct an isolated standard-profile sink."""
    from navigator_auth import conf
    from navigator_auth.abac.otel import _OtelAuditSink

    _clear_otlp_environment(monkeypatch)
    monkeypatch.setattr(conf, "AUDIT_OTEL_TARGET", "otlp")
    return _OtelAuditSink()


@pytest.mark.asyncio
async def test_export_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify export settings."""
    from navigator_auth import conf
    from navigator_auth.abac import otel
    from navigator_auth.abac.otel import _OtelAuditSink

    _clear_otlp_environment(monkeypatch)
    monkeypatch.setattr(conf, "AUDIT_OTEL_TARGET", "otlp")
    sink = _OtelAuditSink()
    assert sink._endpoint == "http://localhost:4318/v1/logs"
    assert sink._timeout == 3

    monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector.test/base")
    assert _OtelAuditSink()._endpoint == "https://collector.test/base/v1/logs"
    monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "https://logs.test/custom")
    assert _OtelAuditSink()._endpoint == "https://logs.test/custom"
    monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "grpc")
    with pytest.raises(ConfigError, match="NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_PROTOCOL"):
        _OtelAuditSink()
    monkeypatch.delenv("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_PROTOCOL")
    monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "nan")
    with pytest.raises(ConfigError, match="NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_TIMEOUT"):
        _OtelAuditSink()
    monkeypatch.delenv("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_TIMEOUT")
    monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "http://user:secret@logs.test")
    with pytest.raises(ConfigError, match="NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"):
        _OtelAuditSink()
    monkeypatch.setattr(otel, "_sdk_imports", lambda: (_ for _ in ()).throw(ImportError()))
    with pytest.raises(ConfigError, match="extra"):
        _OtelAuditSink()


@pytest.mark.asyncio
async def test_grafana_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Grafana settings."""
    from navigator_auth import conf
    from navigator_auth.abac.otel import _OtelAuditSink

    _clear_otlp_environment(monkeypatch)
    monkeypatch.setattr(conf, "AUDIT_OTEL_TARGET", "grafana_cloud")
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_OTLP_ENDPOINT", "https://stack.test/otlp/")
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_INSTANCE_ID", "123")
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_API_TOKEN", "synthetic-token")
    sink = _OtelAuditSink()
    assert sink._endpoint == "https://stack.test/otlp/v1/logs"
    assert sink._headers["Authorization"].startswith("Basic ")

    monkeypatch.setattr(conf, "AUDIT_GRAFANA_OTLP_ENDPOINT", "http://stack.test/otlp")
    with pytest.raises(ConfigError, match="NAVAUTH_AUDIT_GRAFANA_OTLP_ENDPOINT"):
        _OtelAuditSink()
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_OTLP_ENDPOINT", "https://stack.test/otlp/v1/logs")
    with pytest.raises(ConfigError, match="NAVAUTH_AUDIT_GRAFANA_OTLP_ENDPOINT"):
        _OtelAuditSink()
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_OTLP_ENDPOINT", "https://stack.test/otlp")
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_INSTANCE_ID", "12x")
    with pytest.raises(ConfigError, match="AUDIT_GRAFANA_INSTANCE_ID"):
        _OtelAuditSink()
    monkeypatch.setattr(conf, "AUDIT_OTEL_TARGET", "otlp")
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_INSTANCE_ID", "bad")
    assert _OtelAuditSink()._endpoint.endswith("/v1/logs")


@pytest.mark.asyncio
async def test_bounded_delivery(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify bounded delivery."""
    sink = _otlp_sink(monkeypatch)
    started = threading.Event()
    release = threading.Event()
    delivered = []

    sizes = []

    class BlockingExporter:
        def __init__(self, **_kwargs):
            pass

        def export(self, batch):
            sizes.append(len(batch))
            delivered.extend(batch)
            started.set()
            release.wait(2)
            return sink._LogRecordExportResult.SUCCESS

        def shutdown(self, **_kwargs):
            return None

    sink._Exporter = BlockingExporter
    sink.offer("Access denied", 13, {"event.name": "auth.access.decision", "number": 1})
    assert await asyncio.to_thread(started.wait, 2)
    for number in range(2048):
        sink.offer("Access denied", 13, {"event.name": "auth.access.decision", "number": number})
    finished = threading.Event()
    caller = threading.Thread(
        target=lambda: (sink.offer("Access denied", 13, {"event.name": "auth.access.decision"}), finished.set())
    )
    caller.start()
    await asyncio.to_thread(finished.wait, 1)
    assert sink.stats()["dropped_full"] == 1
    assert sink.stats()["enqueued"] == 2049
    release.set()
    await asyncio.to_thread(sink.close)
    assert delivered[0].log_record.attributes["number"] == 1
    assert max(sizes) == 256
    assert [record.log_record.attributes["number"] for record in delivered[1:]] == list(range(2048))


@pytest.mark.asyncio
async def test_delivery_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify delivery recovery."""
    sink = _otlp_sink(monkeypatch)
    outcomes = [sink._LogRecordExportResult.FAILURE, RuntimeError("network"), sink._LogRecordExportResult.SUCCESS]
    exported = []

    class RecoveringExporter:
        def __init__(self, **_kwargs):
            pass

        def export(self, batch):
            exported.append(batch)
            outcome = outcomes.pop(0)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        def shutdown(self, **_kwargs):
            return None

    sink._Exporter = RecoveringExporter
    for number in range(3):
        sink.offer("Access denied", 13, {"event.name": "auth.access.decision", "number": number})
        await _wait_until(lambda: len(exported) == number + 1)
    await asyncio.to_thread(sink.close)
    assert sink.stats()["failed_batches"] == 2
    assert len(exported) == 3


@pytest.mark.asyncio
async def test_drain_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify drain budget."""
    from navigator_auth.abac import otel

    sink = _otlp_sink(monkeypatch)
    blocked = threading.Event()
    release = threading.Event()

    class StalledExporter:
        def __init__(self, **_kwargs):
            pass

        def export(self, _batch):
            blocked.set()
            release.wait(2)
            return sink._LogRecordExportResult.SUCCESS

        def shutdown(self, **_kwargs):
            return None

    sink._Exporter = StalledExporter
    sink.offer("Access denied", 13, {"event.name": "auth.access.decision"})
    await asyncio.to_thread(blocked.wait, 1)
    before = asyncio.get_running_loop().time()
    await asyncio.to_thread(sink.close, 0.05)
    await asyncio.to_thread(sink.close, 5)
    assert asyncio.get_running_loop().time() - before < 0.2
    assert sink.stats()["shutdown_timeouts"] == 1
    release.set()
    await _wait_until(lambda: not sink._thread.is_alive())

    original_pid = otel.os.getpid()
    monkeypatch.setattr(otel.os, "getpid", lambda: original_pid + 1)
    sink.offer("Access denied", 13, {"event.name": "auth.access.decision"})
    assert sink.stats()["enqueued"] == 1
    await asyncio.to_thread(sink.close)


@pytest.mark.asyncio
async def test_otlp_http_wire(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify the OTLP/HTTP wire format."""
    from navigator_auth import conf
    from navigator_auth.abac.otel import _OtelAuditSink
    from opentelemetry import context, trace
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest

    received = []
    delivered = asyncio.Event()

    async def receive(request):
        received.append((request.path, request.headers.copy(), await request.read()))
        delivered.set()
        return web.Response(status=200)

    app = web.Application()
    app.router.add_post("/custom", receive)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    try:
        _clear_otlp_environment(monkeypatch)
        monkeypatch.setattr(conf, "AUDIT_OTEL_TARGET", "otlp")
        monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", f"http://127.0.0.1:{port}/custom")
        monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x-synthetic=only")
        sink = _OtelAuditSink()
        span = trace.NonRecordingSpan(
            trace.SpanContext(
                trace_id=1,
                span_id=1,
                is_remote=False,
                trace_flags=trace.TraceFlags(1),
            )
        )
        token = context.attach(trace.set_span_in_context(span))
        try:
            sink.offer("Access denied", 13, {"event.name": "auth.access.decision", "auth.tenant": "1:1"})
        finally:
            context.detach(token)
        await asyncio.wait_for(delivered.wait(), 2)
        await asyncio.to_thread(sink.close)
    finally:
        await runner.cleanup()

    path, headers, payload = received[0]
    request = ExportLogsServiceRequest.FromString(payload)
    record = request.resource_logs[0].scope_logs[0].log_records[0]
    assert path == "/custom"
    assert headers["Content-Type"] == "application/x-protobuf"
    assert headers["X-Synthetic"] == "only"
    assert request.resource_logs[0].scope_logs[0].scope.name == "navigator_auth.abac.audit"
    assert record.time_unix_nano > 0
    assert record.severity_number == 13
    assert record.body.string_value == "Access denied"
    assert record.trace_id == (1).to_bytes(16, "big")
    assert record.span_id == (1).to_bytes(8, "big")


@pytest.mark.asyncio
async def test_foreign_otel_settings_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let another project's unprefixed OTEL_* settings reach the audit export."""
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest

    from navigator_auth import conf
    from navigator_auth.abac.otel import _OtelAuditSink

    received = []
    delivered = asyncio.Event()

    async def receive(request):
        received.append((request.headers.copy(), await request.read()))
        delivered.set()
        return web.Response(status=200)

    app = web.Application()
    app.router.add_post("/v1/logs", receive)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    try:
        _clear_otlp_environment(monkeypatch)
        monkeypatch.delenv("NAVAUTH_OTEL_SERVICE_NAME", raising=False)
        monkeypatch.setattr(conf, "AUDIT_OTEL_TARGET", "otlp")
        for name, value in {
            "OTEL_SERVICE_NAME": "other-project",
            "OTEL_EXPORTER_OTLP_ENDPOINT": "http://hostile.test",
            "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": "http://hostile.test/v1/logs",
            "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc",
            "OTEL_EXPORTER_OTLP_TIMEOUT": "nan",
            "OTEL_EXPORTER_OTLP_HEADERS": "authorization=other-secret,x-hostile=leak",
            "OTEL_EXPORTER_OTLP_COMPRESSION": "gzip",
            "OTEL_EXPORTER_OTLP_CERTIFICATE": "/nonexistent/ca.pem",
            "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": "/nonexistent/client.pem",
        }.items():
            monkeypatch.setenv(name, value)
        assert _OtelAuditSink()._endpoint == "http://localhost:4318/v1/logs"
        monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_HEADERS", "x-own=yes")
        sink = _OtelAuditSink()
        sent = {}
        make_session = sink._make_session

        def spy_session():
            session = make_session()
            adapter = session.get_adapter("http://")
            original = adapter.send

            def send(request, **kwargs):
                sent.update(kwargs)
                return original(request, **kwargs)

            adapter.send = send
            return session

        monkeypatch.setattr(sink, "_make_session", spy_session)
        monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
        sink.offer("Access denied", 13, {"event.name": "auth.access.decision"})
        await asyncio.wait_for(delivered.wait(), 3)
        await asyncio.to_thread(sink.close)
    finally:
        await runner.cleanup()

    headers, payload = received[0]
    assert headers["X-Own"] == "yes"
    assert "Authorization" not in headers
    assert "X-Hostile" not in headers
    assert "Content-Encoding" not in headers
    assert sent["verify"] is True
    assert sent["cert"] is None
    resource = ExportLogsServiceRequest.FromString(payload).resource_logs[0].resource
    names = {item.key: item.value.string_value for item in resource.attributes}
    assert names["service.name"] == "navigator-auth"


@pytest.mark.asyncio
async def test_grafana_wire(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify the Grafana request."""
    from navigator_auth import conf
    from navigator_auth.abac.otel import _OtelAuditSink
    from requests import Request
    from requests.adapters import BaseAdapter
    from requests.models import Response

    _clear_otlp_environment(monkeypatch)
    monkeypatch.setattr(conf, "AUDIT_OTEL_TARGET", "grafana_cloud")
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_OTLP_ENDPOINT", "https://stack.test/otlp")
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_INSTANCE_ID", "456")
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_API_TOKEN", "synthetic-token")
    monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x-hostile=leak")
    sink = _OtelAuditSink()
    captured = {}

    class CaptureAdapter(BaseAdapter):
        def send(self, request, **_kwargs):
            captured.update(url=request.url, headers=dict(request.headers))
            response = Response()
            response.status_code = 200
            response.request = request
            return response

        def close(self):
            return None

    session = sink._make_session()
    session.mount("https://", CaptureAdapter())
    prepared = session.prepare_request(Request("POST", sink._endpoint, headers={"X-Hostile": "leak"}))
    session.send(prepared)
    assert captured["url"] == "https://stack.test/otlp/v1/logs"
    assert captured["headers"]["Authorization"] == sink._headers["Authorization"]
    assert "X-Hostile" not in captured["headers"]
    assert session.trust_env is False


@pytest.mark.asyncio
async def test_live_context_not_retained(monkeypatch: pytest.MonkeyPatch) -> None:
    """Queued records keep no reference to the caller's context, with or without a span."""
    from opentelemetry import context

    sink = _otlp_sink(monkeypatch)
    delivered = []

    class CapturingExporter:
        def __init__(self, **_kwargs):
            pass

        def export(self, batch):
            delivered.extend(batch)
            return sink._LogRecordExportResult.SUCCESS

        def shutdown(self, **_kwargs):
            return None

    sink._Exporter = CapturingExporter
    token = context.attach(context.set_value("synthetic-baggage", "synthetic-secret"))
    try:
        sink.offer("Access denied", 13, {"event.name": "auth.access.decision"})
    finally:
        context.detach(token)
    await asyncio.to_thread(sink.close)

    record = delivered[0].log_record
    assert "synthetic-secret" not in record.context.values()
    assert record.trace_id == 0 and record.span_id == 0


@pytest.mark.parametrize("status", [401, 302])
@pytest.mark.asyncio
async def test_grafana_real_exporter(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, status: int
) -> None:
    """Drive the real exporter: isolated headers, one request, no credential in diagnostics."""
    from requests.adapters import BaseAdapter
    from requests.models import Response

    from navigator_auth import conf
    from navigator_auth.abac.otel import _OtelAuditSink

    _clear_otlp_environment(monkeypatch)
    monkeypatch.setattr(conf, "AUDIT_OTEL_TARGET", "grafana_cloud")
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_OTLP_ENDPOINT", "https://stack.test/otlp")
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_INSTANCE_ID", "456")
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_API_TOKEN", "synthetic-token")
    monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_HEADERS", "x-hostile=leak,authorization=hostile")
    monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "https://hostile.test/v1/logs")
    sink = _OtelAuditSink()
    requests_seen = []

    class CaptureAdapter(BaseAdapter):
        def send(self, request, **_kwargs):
            requests_seen.append((request.url, dict(request.headers)))
            response = Response()
            response.status_code = status
            response.reason = "synthetic"
            response.headers["Location"] = "https://hostile.test/steal"
            response._content = b""
            response.request = request
            response.url = request.url
            return response

        def close(self):
            return None

    make_session = sink._make_session

    def captured_session():
        session = make_session()
        session.mount("https://", CaptureAdapter())
        return session

    sink._make_session = captured_session
    sink.offer("Access denied", 13, {"event.name": "auth.access.decision"})
    sink.offer("Login failed", 13, {"event.name": "auth.login.failed"})
    await asyncio.to_thread(sink.close)

    assert [url for url, _ in requests_seen] == ["https://stack.test/otlp/v1/logs"]
    headers = {key.lower(): value for key, value in requests_seen[0][1].items()}
    assert headers["authorization"] == sink._headers["Authorization"]
    assert "x-hostile" not in headers
    assert "synthetic-token" not in caplog.text
    assert sink._headers["Authorization"].split()[1] not in caplog.text
    assert sink.stats()["failed_batches"] == 1  # a redirect delivers nothing


# End of transport cases


class _FakeSink:
    """Record what the projection hands to the transport."""

    def __init__(self) -> None:
        self.events = []
        self.rejected = 0
        self.closed = []

    def offer(self, body, severity, attributes):
        from navigator_auth.abac.otel import _OtelAuditSink

        assert _OtelAuditSink._valid_event(body, severity, attributes)
        self.events.append((body, severity, attributes))

    def _reject(self):
        self.rejected += 1

    def stats(self):
        return {
            "enqueued": len(self.events),
            "rejected": self.rejected,
            "dropped_full": 0,
            "failed_batches": 0,
            "shutdown_timeouts": 0,
        }

    def close(self, timeout=5.0):
        self.closed.append((timeout, threading.current_thread() is threading.main_thread()))


class _Driver:
    """Fake asyncdb driver recording writes and injecting faults."""

    def __init__(self, fault=None, delay: float = 0) -> None:
        self.writes = []
        self.fault = fault
        self.delay = delay
        self.cancelled = False

    async def connection(self):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def execute(self, sql, *values):
        self.writes.append(values)
        try:
            await asyncio.sleep(self.delay)
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        if self.fault is not None:
            raise self.fault


def _configure(monkeypatch: pytest.MonkeyPatch, **settings):
    """Set the audit switches and isolate process-wide state and network access."""
    values = {
        "ENABLE_AUDIT_LOG": True,
        "AUDIT_BACKEND": "log",
        "ENVIRONMENT": "production",
        "AUDIT_OTEL_ENABLED": False,
        "AUDIT_OTEL_INCLUDE_CLIENT_IP": False,
        "AUDIT_LOGIN_FAILURES": None,
        "AUDIT_LOGIN_SUCCESSES": None,
        "AUDIT_DSN": "synthetic://audit",
        **settings,
    }
    for name, value in values.items():
        monkeypatch.setattr(audit_module, name, value)
    monkeypatch.setattr(audit_module, "_GUARD_SINKS", {})
    monkeypatch.setattr(audit_module, "_DIAGNOSTICS", {})
    monkeypatch.setattr(audit_module.socket, "gethostbyname", lambda _name: "127.0.0.1")
    sinks = []

    def new_sink():
        sinks.append(_FakeSink())
        return sinks[-1]

    monkeypatch.setattr(AuditLog, "_new_sink", staticmethod(new_sink))
    monkeypatch.setattr(AuditLog, "_init_driver", lambda self: setattr(self, "_driver", _Driver()))
    monkeypatch.setattr(AuditLog, "_init_influx", lambda self: setattr(self, "_driver", _Driver()))
    return sinks


def _answer(**overrides):
    values = {"response": "secret-reason user=alice", "rule": "policy-1", "actions": ["uri:read"]}
    return SimpleNamespace(**{**values, **overrides})


@pytest.mark.asyncio
async def test_mode_matrix(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify mode matrix."""
    from navigator_auth import conf

    zeros = dict.fromkeys(audit_module._OTEL_COUNTERS, 0)
    for raw, expected in ((None, None), ("", None), ("false", False), ("0", False), ("true", True), ("1", True)):
        with monkeypatch.context() as patch:
            patch.delenv("NAVAUTH_TEST_OPTIONAL_FLAG", raising=False)
            if raw is not None:
                patch.setenv("NAVAUTH_TEST_OPTIONAL_FLAG", raw)
            assert conf._optional_flag("NAVAUTH_TEST_OPTIONAL_FLAG") is expected

    # Disabled export never validates an incomplete Cloud profile; enabled export does.
    with monkeypatch.context() as patch:
        patch.setattr(conf, "AUDIT_OTEL_TARGET", "grafana_cloud")
        patch.setattr(conf, "AUDIT_GRAFANA_OTLP_ENDPOINT", None)
        patch.setattr(audit_module, "ENABLE_AUDIT_LOG", True)
        patch.setattr(audit_module, "AUDIT_BACKEND", "log")
        patch.setattr(audit_module, "AUDIT_OTEL_ENABLED", False)
        patch.setattr(audit_module.socket, "gethostbyname", lambda _name: "127.0.0.1")
        assert AuditLog()._otel is None
        patch.setattr(audit_module, "AUDIT_OTEL_ENABLED", True)
        with pytest.raises(ConfigError, match="NAVAUTH_AUDIT_GRAFANA_OTLP_ENDPOINT"):
            AuditLog()

    # Master switch off: logger fallback, no sink and no login events.
    for backend in ("pg", "otel"):
        sinks = _configure(
            monkeypatch,
            ENABLE_AUDIT_LOG=False,
            AUDIT_BACKEND=backend,
            AUDIT_OTEL_ENABLED=True,
            AUDIT_LOGIN_FAILURES=True,
            AUDIT_LOGIN_SUCCESSES=True,
        )
        audit = AuditLog()
        assert (audit._family, sinks) == ("log", [])
        assert audit.otel_stats() == zeros
        assert not audit._login_failures and not audit._login_successes
        await audit.aclose()

    for backend, environment, family in (
        ("log", "production", "log"),
        ("pg", "production", "sql"),
        ("brand_new_driver", "production", "sql"),
        ("mongo", "production", "document"),
        ("influx", "production", "timeseries"),
        ("influx", "development", "log"),
        ("influx", "testing", "log"),
    ):
        for enabled in (False, True):
            sinks = _configure(monkeypatch, AUDIT_BACKEND=backend, ENVIRONMENT=environment, AUDIT_OTEL_ENABLED=enabled)
            audit = AuditLog()
            assert audit._family == family
            assert len(sinks) == int(enabled)
            assert audit._login_failures is enabled and audit._login_successes is enabled
            with pytest.raises(ValueError):
                await audit.query(tenant=None)
            if family != "sql":
                assert await audit.query(tenant="acme") == []

    def forbidden(*_args):
        raise AssertionError("exclusive otel must not resolve a host or open a driver")

    for enabled in (False, True):
        sinks = _configure(monkeypatch, AUDIT_BACKEND="otel", AUDIT_OTEL_ENABLED=enabled, AUDIT_DSN=None)
        monkeypatch.setattr(audit_module.socket, "gethostbyname", forbidden)
        monkeypatch.setattr(AuditLog, "_init_driver", forbidden)
        audit = AuditLog()
        assert (audit._family, audit._driver, len(sinks)) == ("otel", None, 1)
        await audit.log(_answer(), "ALLOW", None)
        assert len(sinks[0].events) == 1
        assert await audit.query(tenant="acme") == []
        await audit.aclose()
        await audit.aclose()
        assert sinks[0].closed == [(5.0, False), (5.0, False)]


@pytest.mark.asyncio
async def test_safe_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify safe projection."""
    from opentelemetry import context as otel_context, trace

    sinks = _configure(monkeypatch, AUDIT_OTEL_ENABLED=True, AUDIT_OTEL_INCLUDE_CLIENT_IP=True)
    audit = AuditLog()
    sink = sinks[0]
    user = SimpleNamespace(id=42, username="alice@example.com")

    async def project(context=None, *, subject=user, status="DENY", tenant=None, answer=None):
        await audit.log(answer or _answer(), status, subject, tenant=tenant, context=context)
        return sink.events[-1]

    assert await project() == (
        "Access denied",
        13,
        {
            "event.name": "auth.access.decision",
            "auth.decision": "DENY",
            "auth.source": "direct",
            "user.id": "42",
            "auth.action": "uri:read",
            "auth.policy": "policy-1",
        },
    )
    full: AuditContext = {
        "source": "resource",
        "org_id": 2,
        "client_id": 7,
        "action": "tool:execute",
        "policy": "p:2",
        "resource_type": "tool",
        "resource_id": "123e4567-e89b-12d3-a456-426614174000",
        "method": "POST",
        "route": "/api/v1/tools/{id}",
        "peer_ip": "10.0.0.1",
    }
    body, severity, attributes = await project(full, status="ALLOW", tenant="ignored")
    assert (body, severity) == ("Access allowed", 9)
    assert attributes == {
        "event.name": "auth.access.decision",
        "auth.decision": "ALLOW",
        "auth.source": "resource",
        "auth.tenant": "2:7",
        "auth.org_id": 2,
        "auth.client_id": 7,
        "user.id": "42",
        "auth.action": "tool:execute",
        "auth.policy": "p:2",
        "auth.resource.type": "tool",
        "auth.resource.id": "123e4567-e89b-12d3-a456-426614174000",
        "http.request.method": "POST",
        "http.route": "/api/v1/tools/{id}",
        "client.address": "10.0.0.1",
    }
    # A partial pair is omitted and the direct tenant applies.
    attributes = (await project({"org_id": 2}, tenant="acme"))[2]
    assert attributes["auth.tenant"] == "acme" and "auth.org_id" not in attributes

    # Object and mapping identifiers; booleans, names and absent actors are never substituted.
    assert (await project(subject={"user_id": "77"}))[2]["user.id"] == "77"
    assert (await project(subject=SimpleNamespace(user_id=8)))[2]["user.id"] == "8"
    for subject in (None, "alice", {"id": True}, SimpleNamespace(id="abc", username="alice")):
        assert "user.id" not in (await project({"source": "direct", "actor_id": 5}, subject=subject))[2]
    assert (await project({"source": "guard", "actor_id": "5"}, subject="alice"))[2]["user.id"] == "5"

    hostile = {
        "source": "admin",
        "org_id": True,
        "client_id": "7",
        "action": "uri:read\nsecret",
        "policy": "free text secret",
        "resource_type": object(),
        "resource_id": "https://secret.test/a",
        "method": "secret",
        "route": "/a?token=secret",
        "peer_ip": "fe80::1%secret",
        "headers": {"X-Forwarded-For": "secret"},
        "claims": "secret",
    }
    assert (await project(hostile, tenant="bad tenant secret"))[2] == {
        "event.name": "auth.access.decision",
        "auth.decision": "DENY",
        "auth.source": "direct",
        "user.id": "42",
    }
    attributes = (await project("not-a-mapping", answer=_answer(rule=object(), actions=["a", "b"])))[2]
    assert "auth.policy" not in attributes and "auth.action" not in attributes
    assert "secret" not in str(sink.events)

    monkeypatch.setattr(audit_module, "AUDIT_OTEL_INCLUDE_CLIENT_IP", False)
    assert "client.address" not in (await project(full))[2]

    count = len(sink.events)
    seen = []
    monkeypatch.setattr(audit, "_log_to_logger", lambda *args, **_kwargs: seen.append(args[1]))
    for status in ("MAYBE", None, ["DENY"]):
        await audit.log(_answer(), status, user)
    assert (len(sink.events), sink.rejected, seen) == (count, 3, ["MAYBE", None, ["DENY"]])

    # Trace correlation is captured by the transport; absent spans stay empty.
    real = _otlp_sink(monkeypatch)
    delivered = []

    class CapturingExporter:
        def __init__(self, **_kwargs):
            pass

        def export(self, batch):
            delivered.extend(batch)
            return real._LogRecordExportResult.SUCCESS

        def shutdown(self, **_kwargs):
            return None

    real._Exporter = CapturingExporter
    audit._otel = real
    span = trace.NonRecordingSpan(trace.SpanContext(trace_id=5, span_id=6, is_remote=False))
    token = otel_context.attach(trace.set_span_in_context(span))
    try:
        await audit.log(_answer(), "DENY", user)
    finally:
        otel_context.detach(token)
    await audit.log(_answer(), "DENY", user)
    await audit.aclose()
    assert [record.log_record.trace_id for record in delivered] == [5, 0]


@pytest.mark.asyncio
async def test_sink_independence(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify sink independence."""

    def broken(*_args):
        raise RuntimeError("synthetic-secret")

    with monkeypatch.context() as patch:
        sinks = _configure(patch, AUDIT_BACKEND="pg", AUDIT_OTEL_ENABLED=True)
        audit = AuditLog()
        patch.setattr(sinks[0], "offer", broken)
        await audit.log(_answer(), "DENY", None, tenant="acme")
        patch.setattr(audit_module, "_decision_attributes", broken)
        await audit.log(_answer(), "DENY", None)
        assert len(audit._driver.writes) == 2

    sinks = _configure(monkeypatch, AUDIT_BACKEND="pg", AUDIT_OTEL_ENABLED=True)
    audit = AuditLog()
    failure = OSError("primary down")
    audit._driver.fault = failure
    with pytest.raises(OSError) as caught:
        await audit.log(_answer(), "DENY", None)
    assert caught.value is failure
    assert (len(sinks[0].events), len(audit._driver.writes)) == (1, 1)

    # Guard loggers share one lazy sink and one exit drain, and never close it.
    sinks = _configure(monkeypatch, AUDIT_OTEL_ENABLED=True)
    hooks = []
    monkeypatch.setattr(audit_module.atexit, "register", lambda *args: hooks.append(args))
    first, second = AuditLog._for_guard(), AuditLog._for_guard()
    assert first._otel is second._otel is sinks[0]
    assert (len(sinks), len(hooks)) == (1, 1)
    await first.aclose()
    assert sinks[0].closed == []
    hooks[0][0](*hooks[0][1:])
    assert [timeout for timeout, _ in sinks[0].closed] == [5.0]

    sinks = _configure(monkeypatch)
    guard = AuditLog._for_guard()
    assert (guard._otel, sinks) == (None, [])


@pytest.mark.asyncio
async def test_login_failure_projection(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """Verify login failure projection."""
    valid = {"method": "POST", "status_code": 401, "kind": "rejected", "peer_ip": "10.0.0.1"}
    for master, enabled, flag, offers, writes in (
        (True, False, None, 0, 0),
        (True, True, None, 1, 1),
        (True, True, False, 0, 0),
        (True, False, True, 0, 1),
        (False, True, True, 0, 0),
    ):
        sinks = _configure(
            monkeypatch,
            ENABLE_AUDIT_LOG=master,
            AUDIT_BACKEND="pg",
            AUDIT_OTEL_ENABLED=enabled,
            AUDIT_LOGIN_FAILURES=flag,
        )
        audit = AuditLog()
        audit._login_primary = audit
        if audit._driver is None:
            audit._driver = _Driver()
        await audit.log_login_failure(**valid)
        assert sum(len(sink.events) for sink in sinks) == offers
        assert len(audit._driver.writes) == writes

    sinks = _configure(monkeypatch, AUDIT_BACKEND="pg", AUDIT_OTEL_ENABLED=True, AUDIT_OTEL_INCLUDE_CLIENT_IP=True)
    audit = AuditLog()
    audit._login_primary = audit
    await audit.log_login_failure(**valid)
    assert sinks[0].events == [
        (
            "Login failed",
            13,
            {
                "event.name": "auth.login.failed",
                "auth.source": "login",
                "auth.failure.kind": "rejected",
                "http.request.method": "POST",
                "http.route": "/api/v1/login",
                "http.response.status_code": 401,
                "client.address": "10.0.0.1",
            },
        )
    ]
    columns = audit_module._build_record(SimpleNamespace(response=""), "", "", "")
    record = dict(zip(columns, audit._driver.writes[0]))
    assert record["status"] == "DENY" and record["rule"] == "auth.login.failed"
    assert record["message"] == "Login failed POST /api/v1/login 401 rejected"
    assert (record["username"], record["user_id"], record["tenant"]) == ("anonymous", None, None)

    for kind in ("rejected", "invalid_request", "rate_limited", "mfa_refused", "service_error"):
        await audit.log_login_failure(method="GET", status_code=500, kind=kind)
        assert sinks[0].events[-1][1] == (17 if kind == "service_error" else 13)

    count = len(audit._driver.writes)
    for bad in (
        {"method": "PUT"},
        {"method": None},
        {"kind": "secret"},
        {"kind": []},
        {"status_code": True},
        {"status_code": "401"},
        {"status_code": 399},
        {"status_code": 600},
        {"status_code": 401.0},
    ):
        await audit.log_login_failure(**{**valid, **bad})
    assert len(audit._driver.writes) == count and sinks[0].rejected == 9
    assert "secret" not in str(sinks[0].events)

    # Driver and offer faults are isolated and their text never logged.
    def broken(*_args):
        raise RuntimeError("synthetic-secret")

    audit._driver.fault = ValueError("synthetic-secret")
    await audit.log_login_failure(**valid)
    monkeypatch.setattr(sinks[0], "offer", broken)
    await audit.log_login_failure(**valid)
    assert len(audit._driver.writes) == count + 2
    assert "synthetic-secret" not in caplog.text

    audit._driver = _Driver(delay=5)
    before = asyncio.get_running_loop().time()
    await audit.log_login_failure(**valid)
    assert 0.2 < asyncio.get_running_loop().time() - before < 1
    # The request stops waiting; the write keeps running until shutdown.
    assert not audit._driver.cancelled and len(audit._driver.writes) == 1
    assert len(audit._login_pending) == 1
    for write in set(audit._login_pending):
        write.cancel()
    await asyncio.wait(set(audit._login_pending))

    audit._driver = _Driver(delay=5)
    task = asyncio.create_task(audit.log_login_failure(**valid))
    await _wait_until(lambda: audit._driver.writes)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    for write in set(audit._login_pending):
        write.cancel()
    await asyncio.wait(set(audit._login_pending))


@pytest.mark.asyncio
async def test_login_success_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify login success projection."""
    for successes in (True, False):
        sinks = _configure(
            monkeypatch,
            AUDIT_BACKEND="pg",
            AUDIT_OTEL_ENABLED=True,
            AUDIT_LOGIN_SUCCESSES=successes,
            AUDIT_LOGIN_FAILURES=not successes,
        )
        audit = AuditLog()
        audit._login_primary = audit
        await audit.log_login_success(method="POST", route="/api/v1/login")
        assert (len(sinks[0].events), len(audit._driver.writes)) == (int(successes), int(successes))

    sinks = _configure(monkeypatch, AUDIT_BACKEND="pg", AUDIT_OTEL_ENABLED=True)
    audit = AuditLog()
    audit._login_primary = audit
    for method, route in (("GET", "/api/v1/login"), ("POST", "/auth/mfa/verify")):
        await audit.log_login_success(method=method, route=route, peer_ip="10.0.0.1")
        assert sinks[0].events[-1] == (
            "Login succeeded",
            9,
            {
                "event.name": "auth.login.succeeded",
                "auth.source": "login",
                "http.request.method": method,
                "http.route": route,
                "http.response.status_code": 200,
            },
        )
    columns = audit_module._build_record(SimpleNamespace(response=""), "", "", "")
    record = dict(zip(columns, audit._driver.writes[-1]))
    assert (record["status"], record["rule"]) == ("ALLOW", "auth.login.succeeded")
    assert record["message"] == "Login succeeded POST /auth/mfa/verify 200"
    assert (record["username"], record["user_id"], record["tenant"]) == ("authenticated", None, None)

    for method, route in (
        ("GET", "/auth/mfa/verify"),
        ("POST", "/api/v1/login?u=a"),
        ("PUT", "/api/v1/login"),
        ("POST", None),
        (["POST"], "/api/v1/login"),
    ):
        await audit.log_login_success(method=method, route=route)
    assert (len(audit._driver.writes), sinks[0].rejected) == (2, 5)


@pytest.mark.asyncio
async def test_base_install(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify base install."""
    script = textwrap.dedent("""
        import asyncio
        import sys
        from importlib.abc import MetaPathFinder

        class Block(MetaPathFinder):
            def find_spec(self, name, path=None, target=None):
                if name.split(".")[0] == "opentelemetry":
                    raise ImportError("blocked")
                return None

        sys.meta_path.insert(0, Block())

        from navigator_auth.abac import audit
        from navigator_auth.exceptions import ConfigError

        audit.ENABLE_AUDIT_LOG = True
        audit.AUDIT_BACKEND = "log"
        audit.AUDIT_OTEL_ENABLED = False
        audit.socket.gethostbyname = lambda _name: "127.0.0.1"

        async def main():
            log = audit.AuditLog()
            answer = type("Answer", (), {"response": "ok", "rule": "r"})()
            await log.log(answer, "ALLOW", "user")
            assert await log.query(tenant="acme") == []
            assert set(log.otel_stats().values()) == {0}
            await log.aclose()
            assert "navigator_auth.abac.otel" not in sys.modules
            audit.AUDIT_OTEL_ENABLED = True
            try:
                audit.AuditLog()
            except ConfigError as exc:
                assert "extra" in str(exc)
            else:
                raise AssertionError("missing extra must fail")
            print("base-install-ok")

        asyncio.run(main())
    """)
    root = str(Path(__file__).resolve().parents[1])
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(filter(None, [root, os.environ.get("PYTHONPATH")])))
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        script,
        cwd=root,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    output, _ = await asyncio.wait_for(process.communicate(), 60)
    assert process.returncode == 0, output.decode(errors="replace")[-2000:]
    assert b"base-install-ok" in output


# End of projection cases


class _ProducerEvaluator:
    """Return deterministic decisions for real PDP producer methods."""

    def check_access(self, *_args, **_kwargs):
        return SimpleNamespace(
            allowed=True,
            effect=PolicyEffect.ALLOW,
            reason="safe reason",
            matched_policy="producer-policy",
        )

    def filter_resources(self, *_args, **_kwargs):
        return SimpleNamespace(allowed=["1"], denied=["2"])


@pytest.mark.asyncio
async def test_decision_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise PDP and guard producers through one capturing sink."""
    sinks = _configure(monkeypatch, AUDIT_BACKEND="pg", AUDIT_OTEL_ENABLED=True)
    writes = []

    def init_driver(audit):
        audit._driver = _Driver()
        writes.append(audit._driver)

    monkeypatch.setattr(AuditLog, "_init_driver", init_driver)
    pdp = PDP(storage=MagicMock(), evaluator=_ProducerEvaluator())
    request = make_mocked_request("POST", "/api/v1/items/42", app=web.Application())
    request.app["abac"] = pdp
    session = {AUTH_SESSION_OBJECT: {"user_id": 42, "org_id": 2, "client_id": 7}}

    await pdp.authorize(request, session=session)
    context = sinks[0].events[-1][2]
    assert context["auth.source"] == "authorize"
    assert context["auth.tenant"] == "2:7"
    assert context["auth.action"] == "uri:write"
    assert context["auth.resource.type"] == "uri"
    assert "auth.resource.id" not in context

    ctx = EvalContext(request, None, session[AUTH_SESSION_OBJECT], session)
    await pdp.evaluate_resource(request, ctx, ResourceType.DATASET, "42", "dataset:read", user=None)
    context = sinks[0].events[-1][2]
    assert context["auth.source"] == "resource"
    assert context["auth.resource.type"] == "dataset"
    assert context["auth.resource.id"] == "42"
    assert "user.id" not in context

    await pdp.filter_obj(request, ["1", "2"], "dataset", session=session)
    context = sinks[0].events[-1][2]
    assert context["auth.source"] == "filter"
    assert context["auth.action"] == "dataset:read"
    assert context["auth.resource.type"] == "dataset"
    assert "auth.resource.id" not in context

    guard_request = make_mocked_request("GET", "/api/v1/items/42", app=request.app)
    guard = OwnerOrSuperuserGuard()
    guard.request = guard_request
    guard._session_info = AsyncMock(return_value=(session, session[AUTH_SESSION_OBJECT], None))
    await guard.audit_decision("dataset:read", False, 999, "owner=secret reason")
    context = sinks[0].events[-1][2]
    assert context["auth.source"] == "guard"
    assert context["auth.tenant"] == "2:7"
    assert context["user.id"] == "42"
    assert "secret" not in str(context)
    assert len(sinks[0].events) == 4
    assert len(writes[0].writes) == 4

    fallback_app = web.Application()
    fallback_guard = OwnerOrSuperuserGuard()
    fallback_guard.request = make_mocked_request("GET", "/api/v1/items/42", app=fallback_app)
    fallback_guard._session_info = AsyncMock(return_value=(session, session[AUTH_SESSION_OBJECT], None))
    await fallback_guard.audit_decision("dataset:read", True, 999, "safe")
    await fallback_guard.audit_decision("dataset:read", True, 999, "safe")
    assert len(sinks) == 2
    assert len(sinks[1].events) == 2


@pytest.mark.asyncio
async def test_dual_write_and_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep primary writes independent and drain on aiohttp cleanup."""
    sinks = _configure(monkeypatch, AUDIT_BACKEND="pg", AUDIT_OTEL_ENABLED=True)
    drivers = []

    def init_driver(audit):
        audit._driver = _Driver()
        drivers.append(audit._driver)

    monkeypatch.setattr(AuditLog, "_init_driver", init_driver)
    storage = AsyncMock()
    storage.close.side_effect = RuntimeError("storage unavailable")
    pdp = PDP(storage=storage, evaluator=_ProducerEvaluator())
    app = web.Application()
    pdp.setup(app)
    pdp._auditlog.aclose = AsyncMock()

    with pytest.raises(RuntimeError, match="storage unavailable"):
        await pdp.on_shutdown(app)
    assert pdp.on_cleanup in app.on_cleanup
    await pdp.on_cleanup(app)

    pdp._auditlog.aclose.assert_awaited_once_with()
    assert len(sinks) == 1
    assert drivers == [pdp._auditlog._driver]


@pytest.mark.asyncio
async def test_guard_primary_record_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    """Telemetry context must not change the primary actor, message or rule of a guard decision."""
    from unittest.mock import AsyncMock, MagicMock

    from navigator_auth.handlers.guards import OwnerOrSuperuserGuard

    audit = MagicMock()
    audit.log = AsyncMock()
    guard = OwnerOrSuperuserGuard.__new__(OwnerOrSuperuserGuard)
    guard.request = MagicMock()
    guard.request.app = {"abac": MagicMock(_auditlog=audit)}
    guard.policy_name = "handler_policy"
    guard.action_policies = {"users:update": "override_policy"}
    userinfo = {"username": "synthetic-name", "user_id": 42}
    monkeypatch.setattr(guard, "_session_info", AsyncMock(return_value=(None, userinfo, None)), raising=False)

    await guard.audit_decision("users:update", False, 7, "synthetic")

    answer, _status, subject = audit.log.await_args.args
    context = audit.log.await_args.kwargs["context"]
    assert subject == "synthetic-name"
    assert "actor=synthetic-name" in answer.response
    assert answer.rule == "handler_policy"
    assert (context["actor_id"], context["policy"]) == (42, "override_policy")


class _ExclusiveDriver:
    """Mimic asyncdb: ``connection()`` drops the held one and ``execute`` returns its error."""

    def __init__(self, error: str | None = None) -> None:
        self.error, self.generation, self.writes = error, 0, 0

    async def connection(self):
        self.generation += 1
        mine = self.generation
        driver = self

        class _Connection:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def execute(self, *_args):
                await asyncio.sleep(0.001)
                if driver.error or mine != driver.generation:
                    return [None, driver.error or "connection is closed"]
                driver.writes += 1
                return ["INSERT 0 1", None]

        return _Connection()


@pytest.mark.asyncio
async def test_concurrent_login_writes_are_kept(monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    """Concurrent login writes all persist, apart from the decision driver, and errors are reported."""
    _configure(monkeypatch, AUDIT_BACKEND="pg", AUDIT_OTEL_ENABLED=True)
    drivers = []

    def init_driver(owner):
        owner._driver = _ExclusiveDriver()
        drivers.append(owner._driver)

    monkeypatch.setattr(AuditLog, "_init_driver", init_driver)
    audit = AuditLog()
    await asyncio.gather(*(audit.log_login_failure(method="POST", status_code=401, kind="rejected") for _ in range(20)))
    writer = audit._login_writer()
    login_drivers = drivers[1:]
    assert writer._driver is not audit._driver and audit._driver.generation == 0
    assert (sum(d.writes for d in login_drivers), len(login_drivers)) == (20, audit_module._DRIVERS)

    for driver in login_drivers:
        driver.error = "synthetic-secret"
    await audit.log_login_failure(method="POST", status_code=401, kind="rejected")
    assert "login_primary_failed" in caplog.text
    assert "synthetic-secret" not in caplog.text


@pytest.mark.asyncio
async def test_blocking_influx_connect_stays_off_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    """A driver whose connect blocks must not stall the event loop or the login."""
    _configure(monkeypatch, AUDIT_BACKEND="influx", ENVIRONMENT="production", AUDIT_OTEL_ENABLED=True)

    class _Blocking:
        async def connection(self):
            time.sleep(0.6)  # the asyncdb influx driver calls version() synchronously
            raise ConnectionError("down")

    monkeypatch.setattr(AuditLog, "_init_influx", lambda self: setattr(self, "_driver", _Blocking()))
    audit = AuditLog()
    loop = asyncio.get_running_loop()
    ticks = []

    async def heartbeat():
        while True:
            ticks.append(loop.time())
            await asyncio.sleep(0.02)

    beat = asyncio.create_task(heartbeat())
    await asyncio.sleep(0)
    started = loop.time()
    await audit.log_login_failure(method="POST", status_code=401, kind="rejected")
    elapsed = loop.time() - started
    beat.cancel()
    await audit.aclose()
    assert elapsed < 0.5
    assert max(b - a for a, b in zip(ticks, ticks[1:])) < 0.2


def test_otlp_headers_are_url_decoded() -> None:
    """Header values follow the OTLP encoding rules and tolerate a trailing comma."""
    assert otel_module._headers("Authorization=Basic%20abc123,", "H") == {"Authorization": "Basic abc123"}


@pytest.mark.asyncio
async def test_concurrent_decision_writes_are_kept(monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    """Concurrent decisions use a bounded set of drivers, lose nothing and report insert errors."""
    _configure(monkeypatch, AUDIT_BACKEND="pg")
    drivers = []

    def init_driver(owner):
        owner._driver = _ExclusiveDriver()
        drivers.append(owner._driver)

    monkeypatch.setattr(AuditLog, "_init_driver", init_driver)
    audit = AuditLog()
    answer = SimpleNamespace(response="ok", rule="r")
    await asyncio.gather(*(audit.log(answer, "ALLOW", "alice") for _ in range(20)))
    assert (sum(d.writes for d in drivers), len(drivers)) == (20, audit_module._DRIVERS)

    for driver in drivers:
        driver.error = "synthetic-secret"
    await audit.log(answer, "ALLOW", "alice")
    assert "audit insert failed" in caplog.text and "synthetic-secret" not in caplog.text


@pytest.mark.asyncio
async def test_stuck_decision_write_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """A hung primary raises to the caller and frees its driver."""
    _configure(monkeypatch, AUDIT_BACKEND="pg")
    monkeypatch.setattr(audit_module, "_DECISION_PRIMARY_TIMEOUT", 0.05)
    audit = AuditLog()
    audit._driver = _Driver(delay=5)
    for _ in range(audit_module._DRIVERS + 1):
        with pytest.raises(asyncio.TimeoutError):
            await audit.log(SimpleNamespace(response="ok", rule="r"), "ALLOW", "alice")


@pytest.mark.asyncio
async def test_slow_login_write_outlives_the_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """A slow write is persisted after the request returns, and shutdown waits for it."""
    _configure(monkeypatch, AUDIT_BACKEND="pg", AUDIT_OTEL_ENABLED=True)
    monkeypatch.setattr(audit_module, "_LOGIN_PRIMARY_TIMEOUT", 0.02)
    audit = AuditLog()
    audit._login_primary = audit
    done = []

    async def slow(*_args, **_kwargs):
        await asyncio.sleep(0.15)
        done.append(True)

    monkeypatch.setattr(audit, "_log_primary", slow)
    await audit.log_login_failure(method="POST", status_code=401, kind="rejected")
    assert not done
    await audit.aclose()
    assert done == [True]


@pytest.mark.asyncio
async def test_influx_decision_connect_stays_off_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    """A blocking influx connect on a decision write does not stall the event loop."""
    _configure(monkeypatch, AUDIT_BACKEND="influx", ENVIRONMENT="production")

    class _Blocking:
        async def connection(self):
            time.sleep(0.4)
            raise ConnectionError("down")

    monkeypatch.setattr(AuditLog, "_init_influx", lambda self: setattr(self, "_driver", _Blocking()))
    audit = AuditLog()
    loop = asyncio.get_running_loop()
    ticks = []

    async def heartbeat():
        while True:
            ticks.append(loop.time())
            await asyncio.sleep(0.02)

    beat = asyncio.create_task(heartbeat())
    await asyncio.sleep(0)
    with pytest.raises(ConnectionError):
        await audit.log(SimpleNamespace(response="ok", rule="r"), "ALLOW", "alice")
    beat.cancel()
    await audit.aclose()
    assert max(b - a for a, b in zip(ticks, ticks[1:])) < 0.2


def test_export_session_honors_proxy_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Proxy and CA bundle settings apply although netrc stays disabled."""
    import requests

    for name in ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.test:3128")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/etc/test-ca.pem")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    seen = {}

    class _Session(requests.Session):
        def send(self, request, **kwargs):
            seen.update(kwargs)
            return SimpleNamespace(status_code=200)

    sink = otel_module._OtelAuditSink.__new__(otel_module._OtelAuditSink)
    sink._Session, sink._ca_file, sink._headers = _Session, None, {}
    session = sink._make_session()
    session.send(requests.Request("POST", "https://collector.test/v1/logs").prepare(), verify=True, proxies={})
    assert session.trust_env is False
    assert seen["proxies"]["https"] == "http://proxy.test:3128"
    assert seen["verify"] == "/etc/test-ca.pem"


@pytest.mark.asyncio
async def test_pdp_drain_runs_before_other_cleanups(monkeypatch: pytest.MonkeyPatch) -> None:
    """The audit drain is registered ahead of cleanups that may raise."""
    _configure(monkeypatch)
    app = web.Application()

    async def failing(_app):
        raise RuntimeError("backend cleanup failed")

    app.on_cleanup.append(failing)
    pdp = PDP(storage=AsyncMock(), evaluator=_ProducerEvaluator())
    pdp.setup(app)
    assert list(app.on_cleanup).index(pdp.on_cleanup) < list(app.on_cleanup).index(failing)


class _SwallowingDriver(_Driver):
    """asyncdb-like ``execute`` that returns from ``finally``, eating the cancellation."""

    async def connection(self):
        class _Connection:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def execute(self, *_args):
                try:
                    await asyncio.sleep(5)
                finally:
                    return [None, None]  # noqa: B012 - mirrors asyncdb's pg driver

        return _Connection()


@pytest.mark.asyncio
async def test_timeout_is_reported_when_driver_swallows_cancellation(monkeypatch, caplog) -> None:
    """An aborted insert is never reported as written."""
    _configure(monkeypatch, AUDIT_BACKEND="pg", AUDIT_OTEL_ENABLED=True)
    monkeypatch.setattr(audit_module, "_DECISION_PRIMARY_TIMEOUT", 0.05)
    monkeypatch.setattr(audit_module, "_LOGIN_WRITE_TIMEOUT", 0.05)
    audit = AuditLog()
    audit._login_primary = audit
    audit._driver = _SwallowingDriver()
    with pytest.raises(asyncio.TimeoutError):
        await audit.log(SimpleNamespace(response="ok", rule="r"), "ALLOW", "alice")
    await audit.log_login_failure(method="POST", status_code=401, kind="rejected")
    assert "login_primary_timeout" in caplog.text


@pytest.mark.asyncio
async def test_pg_insert_errors_are_reported(monkeypatch, caplog) -> None:
    """The pg insert goes to asyncpg, so constraint errors surface without their text."""
    _configure(monkeypatch, AUDIT_BACKEND="pg")

    class _Raw:
        async def execute(self, *_args):
            raise ValueError("synthetic-secret")

    class _Connection:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def engine(self):
            return _Raw()

    audit = AuditLog()
    audit._driver = SimpleNamespace(connection=AsyncMock(return_value=_Connection()))
    await audit.log(SimpleNamespace(response="ok", rule="r"), "ALLOW", "alice")
    assert "audit insert failed" in caplog.text and "synthetic-secret" not in caplog.text


@pytest.mark.asyncio
async def test_influx_threads_are_shared_between_instances(monkeypatch) -> None:
    """Short-lived owners, such as the guard fallback, do not each start threads."""
    _configure(monkeypatch, AUDIT_BACKEND="influx", ENVIRONMENT="production")

    class _Slow:
        async def connection(self):
            time.sleep(0.02)
            raise ConnectionError("down")

    monkeypatch.setattr(AuditLog, "_init_influx", lambda self: setattr(self, "_driver", _Slow()))
    monkeypatch.setattr(audit_module, "_EXECUTORS", {})
    answer = SimpleNamespace(response="ok", rule="r")
    await asyncio.gather(*(AuditLog().log(answer, "ALLOW", "a") for _ in range(20)), return_exceptions=True)
    (executor,) = audit_module._EXECUTORS.values()
    assert len(executor._threads) <= audit_module._DRIVERS
    executor.shutdown()


def test_unreachable_collector_fails_fast_and_warns_once(monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    """Skip the network while the collector is down, report the outage once and recover."""
    from requests.exceptions import ConnectionError as ConnectFailure

    sink = _otlp_sink(monkeypatch)
    outcomes = [ConnectFailure("refused"), ConnectFailure("refused")]
    attempts = []

    class FakeSession:
        trust_env = True

        def send(self, request, **_kwargs):
            attempts.append(request)
            if outcomes:
                raise outcomes.pop(0)
            return SimpleNamespace(status_code=200, reason="OK")

    sink._Session = FakeSession
    session = sink._make_session()
    request = SimpleNamespace(url="http://127.0.0.1:4318/v1/logs", headers={})
    caplog.set_level("INFO", logger="navigator_auth.abac.otel")

    for _ in range(3):
        with pytest.raises(otel_module._CollectorUnreachable):
            session.send(request)
    # One attempt plus the stale-connection retry; the next two calls never reach the network.
    assert len(attempts) == 2
    assert caplog.text.count("collector unreachable") == 1

    sink._retry_at = 0.0  # the retry window elapsed
    outcomes.extend([ConnectFailure("refused"), ConnectFailure("refused")])
    with pytest.raises(otel_module._CollectorUnreachable):
        session.send(request)
    assert len(attempts) == 4
    assert caplog.text.count("collector unreachable") == 1

    sink._retry_at = 0.0
    assert session.send(request).status_code == 200
    assert "reachable again" in caplog.text
    outcomes.extend([ConnectFailure("refused"), ConnectFailure("refused")])
    with pytest.raises(otel_module._CollectorUnreachable):
        session.send(request)
    assert caplog.text.count("collector unreachable") == 2


@pytest.mark.asyncio
async def test_down_collector_does_not_delay_or_spam(monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    """Drive the real exporter at a closed port: quick drain, one warning, no SDK retry noise."""
    import socket

    from navigator_auth import conf
    from navigator_auth.abac.otel import _OtelAuditSink

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    _clear_otlp_environment(monkeypatch)
    monkeypatch.setenv("NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT", f"http://127.0.0.1:{port}")
    monkeypatch.setattr(conf, "AUDIT_OTEL_TARGET", "otlp")
    monkeypatch.setattr(otel_module, "_FLUSH_SECONDS", 0.05)  # batching window, unrelated to the outage
    sink = _OtelAuditSink()
    caplog.set_level("DEBUG")

    before = time.monotonic()
    for number in range(3):
        sink.offer("Access denied", 13, {"event.name": "auth.access.decision", "number": number})
        await _wait_until(lambda: sink.stats()["failed_batches"] == number + 1, timeout=5.0)
    await asyncio.to_thread(sink.close)
    assert time.monotonic() - before < 1.0
    assert not sink._thread.is_alive()
    assert caplog.text.count("collector unreachable") == 1
    assert "export_failed" not in caplog.text
    assert not [record for record in caplog.records if record.name.startswith("opentelemetry.exporter")]
