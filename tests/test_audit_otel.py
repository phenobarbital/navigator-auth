"""Exercise audit transport and its producers with synthetic data only."""

import asyncio
import threading

import pytest
from aiohttp import web

from navigator_auth.exceptions import ConfigError

_OTEL_ENV = (
    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
    "OTEL_EXPORTER_OTLP_PROTOCOL",
    "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_LOGS_TIMEOUT",
    "OTEL_EXPORTER_OTLP_TIMEOUT",
    "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
    "OTEL_EXPORTER_OTLP_CERTIFICATE",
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

    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector.test/base")
    assert _OtelAuditSink()._endpoint == "https://collector.test/base/v1/logs"
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "https://logs.test/custom")
    assert _OtelAuditSink()._endpoint == "https://logs.test/custom"
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "grpc")
    with pytest.raises(ConfigError, match="OTEL_EXPORTER_OTLP_LOGS_PROTOCOL"):
        _OtelAuditSink()
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "nan")
    with pytest.raises(ConfigError, match="OTEL_EXPORTER_OTLP_LOGS_TIMEOUT"):
        _OtelAuditSink()
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "http://user:secret@logs.test")
    with pytest.raises(ConfigError, match="OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"):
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
    with pytest.raises(ConfigError, match="AUDIT_GRAFANA_OTLP_ENDPOINT"):
        _OtelAuditSink()
    monkeypatch.setattr(conf, "AUDIT_GRAFANA_OTLP_ENDPOINT", "https://stack.test/otlp/v1/logs")
    with pytest.raises(ConfigError, match="AUDIT_GRAFANA_OTLP_ENDPOINT"):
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
        monkeypatch.setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", f"http://127.0.0.1:{port}/custom")
        monkeypatch.setenv("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x-synthetic=only")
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
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x-hostile=leak")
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
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_HEADERS", "x-hostile=leak,authorization=hostile")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "https://hostile.test/v1/logs")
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
    assert sink.stats()["failed_batches"] == (1 if status == 401 else 0)
