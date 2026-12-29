"""Bounded best-effort audit delivery independent of the host telemetry pipeline."""

import base64
import logging
import os
import queue
import threading
import time
from urllib.parse import unquote, urlsplit

from navigator_auth import conf
from navigator_auth.abac.audit import _due
from navigator_auth.exceptions import ConfigError

_CAPACITY = 2048
_BATCH_SIZE = 256
_FLUSH_SECONDS = 1.0
_RETRY_SECONDS = 30.0
_THREAD_NAME = "navigator-auth-otlp-audit"
_COUNTER_NAMES = (
    "enqueued",
    "rejected",
    "dropped_full",
    "failed_batches",
    "shutdown_timeouts",
)
_SEVERITIES = {9: "INFO", 13: "WARN", 17: "ERROR"}


class _CollectorUnreachable(Exception):
    """Fail one export at once: the SDK retries only the transport's own connection errors."""


class _WorkerLogFilter(logging.Filter):
    """Drop the SDK's per-attempt export diagnostics for the audit worker thread only.

    The sink reports its own bounded warnings; the host's exporters, which log
    from other threads, keep theirs.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        """Return False for records emitted by the audit worker thread."""
        return record.threadName != _THREAD_NAME


_SDK_LOG_FILTER = _WorkerLogFilter()


def _sdk_imports():
    """Load optional SDK dependencies only when an audit sink is requested."""
    from opentelemetry import context, trace
    from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
    from opentelemetry.logs import LogRecord, SeverityNumber
    from opentelemetry.sdk.logs import ReadableLogRecord
    from opentelemetry.sdk.logs.export import LogRecordExportResult
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.util.instrumentation import InstrumentationScope
    from requests import Session

    return (
        context,
        trace,
        LogRecord,
        SeverityNumber,
        ReadableLogRecord,
        LogRecordExportResult,
        Resource,
        InstrumentationScope,
        OTLPLogExporter,
        Session,
    )


def _setting(logs_name: str, common_name: str, default: str | None = None) -> str | None:
    """Return the signal-specific setting before its common counterpart."""
    return os.environ.get(logs_name) or os.environ.get(common_name, default)


def _config_error(name: str) -> ConfigError:
    """Return a setting-only configuration error without exposing its value."""
    return ConfigError(f"Invalid {name} configuration.")


def _valid_url(value: str, name: str, *, secure: bool = False) -> str:
    """Validate an endpoint without retaining credentials or query content."""
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except (TypeError, ValueError):
        raise _config_error(name) from None
    if (
        parsed.scheme not in ({"https"} if secure else {"http", "https"})
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise _config_error(name)
    return value


def _headers(value: str | None, name: str) -> dict[str, str]:
    """Parse the standard comma-separated OTLP header setting safely."""
    if not value:
        return {}
    headers: dict[str, str] = {}
    for item in value.split(","):
        if not item.strip():
            continue
        key, separator, header_value = item.partition("=")
        # Values are URL encoded per the OTLP exporter specification.
        key, header_value = unquote(key.strip()), unquote(header_value.strip())
        if not separator or not key or "\r" in key or "\n" in key or "\r" in header_value or "\n" in header_value:
            raise _config_error(name)
        headers[key.strip()] = header_value.strip()
    return headers


class _OtelAuditSink:
    """Own one bounded queue and exporter. Never install global telemetry state."""

    _retry_at = 0.0
    _down = False

    def __init__(self) -> None:
        """Validate local settings and imports. Raise sanitized ConfigError on invalid setup."""
        try:
            (
                self._context,
                self._trace,
                self._LogRecord,
                self._SeverityNumber,
                self._ReadableLogRecord,
                self._LogRecordExportResult,
                Resource,
                InstrumentationScope,
                self._Exporter,
                self._Session,
            ) = _sdk_imports()
        except ImportError:
            raise ConfigError("OTLP audit extra is required.") from None

        self.logger = logging.getLogger(__name__)
        # addFilter is idempotent for the same filter object.
        logging.getLogger(self._Exporter.__module__).addFilter(_SDK_LOG_FILTER)
        self._target = conf.AUDIT_OTEL_TARGET
        self._timeout = self._timeout_setting()
        self._ca_file = _setting(
            "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
            "NAVAUTH_OTEL_EXPORTER_OTLP_CERTIFICATE",
        )
        self._is_cloud = self._target == "grafana_cloud"
        if self._target == "otlp":
            self._endpoint, self._headers = self._otlp_profile()
        elif self._is_cloud:
            self._endpoint, self._headers = self._grafana_profile()
        else:
            raise _config_error("NAVAUTH_AUDIT_OTEL_TARGET")

        self._resource = Resource(
            {
                "service.name": os.environ.get("NAVAUTH_OTEL_SERVICE_NAME", "navigator-auth"),
                "deployment.environment.name": conf.ENVIRONMENT,
            }
        )
        self._scope = InstrumentationScope("navigator_auth.abac.audit")
        self._pid = os.getpid()
        self._reset_state()

    def _timeout_setting(self) -> float:
        """Resolve the OTLP timeout without accepting non-finite values."""
        value = _setting(
            "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_TIMEOUT",
            "NAVAUTH_OTEL_EXPORTER_OTLP_TIMEOUT",
            "3",
        )
        try:
            timeout = float(value)
        except (TypeError, ValueError):
            raise _config_error("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_TIMEOUT") from None
        if timeout <= 0 or timeout != timeout or timeout == float("inf"):
            raise _config_error("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_TIMEOUT")
        return timeout

    def _otlp_profile(self) -> tuple[str, dict[str, str]]:
        """Resolve the standard collector profile."""
        protocol = _setting(
            "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
            "NAVAUTH_OTEL_EXPORTER_OTLP_PROTOCOL",
            "http/protobuf",
        )
        if protocol != "http/protobuf":
            raise _config_error("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_PROTOCOL")

        signal_endpoint = os.environ.get("NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT")
        if signal_endpoint:
            endpoint = _valid_url(signal_endpoint, "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT")
        else:
            base = _setting(
                "NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT",
                "NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT",
                "http://localhost:4318",
            )
            base = _valid_url(base, "NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT")
            endpoint = base.rstrip("/")
            if not endpoint.endswith("/v1/logs"):
                endpoint = f"{endpoint}/v1/logs"
        headers_value = _setting(
            "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_HEADERS",
            "NAVAUTH_OTEL_EXPORTER_OTLP_HEADERS",
        )
        return endpoint, _headers(headers_value, "NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_HEADERS")

    def _grafana_profile(self) -> tuple[str, dict[str, str]]:
        """Resolve the isolated Grafana Cloud profile."""
        endpoint = conf.AUDIT_GRAFANA_OTLP_ENDPOINT
        if not isinstance(endpoint, str):
            raise _config_error("NAVAUTH_AUDIT_GRAFANA_OTLP_ENDPOINT")
        endpoint = _valid_url(endpoint, "NAVAUTH_AUDIT_GRAFANA_OTLP_ENDPOINT", secure=True)
        if not endpoint.rstrip("/").endswith("/otlp"):
            raise _config_error("NAVAUTH_AUDIT_GRAFANA_OTLP_ENDPOINT")
        base = endpoint.rstrip("/")

        instance_id = conf.AUDIT_GRAFANA_INSTANCE_ID
        if not isinstance(instance_id, str) or not instance_id.isascii() or not instance_id.isdecimal():
            raise _config_error("NAVAUTH_AUDIT_GRAFANA_INSTANCE_ID")
        token = conf.AUDIT_GRAFANA_API_TOKEN
        if (
            not isinstance(token, str)
            or not token.strip()
            or any(ord(character) < 32 or ord(character) == 127 for character in token)
        ):
            raise _config_error("NAVAUTH_AUDIT_GRAFANA_API_TOKEN")
        credential = base64.b64encode(f"{instance_id}:{token}".encode()).decode()
        return f"{base}/v1/logs", {"Authorization": f"Basic {credential}"}

    def _reset_state(self) -> None:
        """Replace inherited synchronization primitives after a fork."""
        self._queue: queue.Queue = queue.Queue(maxsize=_CAPACITY)
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._closed = False
        self._close_deadline: float | None = None
        self._shutdown_timeout_recorded = False
        self._exporter = None
        self._sentinel = object()
        self._counters = {name: 0 for name in _COUNTER_NAMES}
        self._warnings: dict[str, float] = {}
        # Worker-thread state: when the next connection attempt is allowed, and whether an outage was reported.
        self._retry_at = 0.0
        self._down = False

    def _ensure_process(self) -> None:
        """Discard parent process state before touching inherited locks."""
        process_id = os.getpid()
        if process_id != self._pid:
            self._pid = process_id
            self._reset_state()

    def _increment(self, name: str) -> int:
        """Increment one counter while the caller owns the state lock."""
        self._counters[name] += 1
        return self._counters[name]

    def _warn(self, category: str, *, exception: BaseException | None = None) -> None:
        """Emit one bounded diagnostic per category without request data."""
        if not _due(self._warnings, category):
            return
        if exception is None:
            self.logger.warning("OTLP audit delivery %s", category)
        else:
            self.logger.warning("OTLP audit delivery %s (%s)", category, type(exception).__name__)

    @staticmethod
    def _valid_event(body: str, severity: int, attributes: dict[str, str | int]) -> bool:
        """Accept only the projected scalar shape retained by the transport."""
        if not isinstance(body, str) or any(ord(character) < 32 for character in body):
            return False
        if isinstance(severity, bool) or severity not in _SEVERITIES:
            return False
        if not isinstance(attributes, dict):
            return False
        for key, value in attributes.items():
            if not isinstance(key, str) or not key or any(ord(character) < 32 for character in key):
                return False
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                return False
            if isinstance(value, str) and any(ord(character) < 32 for character in value):
                return False
        return True

    def _reject(self) -> None:
        """Count an event the projection refused, so it never has to enter the queue."""
        self._ensure_process()
        with self._lock:
            self._increment("rejected")

    def offer(self, body: str, severity: int, attributes: dict[str, str | int]) -> None:
        """Snapshot a validated §2 event, time and span IDs. Count drops without waiting."""
        self._ensure_process()
        if not self._valid_event(body, severity, attributes):
            self._reject()
            return

        event_attributes = dict(attributes)
        current = self._trace.get_current_span().get_span_context()
        span = self._trace.INVALID_SPAN
        if current.is_valid:
            span = self._trace.NonRecordingSpan(
                self._trace.SpanContext(
                    trace_id=current.trace_id,
                    span_id=current.span_id,
                    is_remote=False,
                    trace_flags=current.trace_flags,
                )
            )
        # Never pass None or an empty Context: LogRecord would retain the live one (baggage included).
        event_context = self._trace.set_span_in_context(span, self._context.Context())
        timestamp = time.time_ns()
        record = self._ReadableLogRecord(
            self._LogRecord(
                timestamp=timestamp,
                observed_timestamp=timestamp,
                context=event_context,
                severity_text=_SEVERITIES[severity],
                severity_number=self._SeverityNumber(severity),
                body=body,
                attributes=event_attributes,
                event_name=event_attributes.get("event.name"),
                exception=None,
            ),
            self._resource,
            instrumentation_scope=self._scope,
        )
        with self._lock:
            if self._closed:
                self._increment("rejected")
                return
            try:
                self._queue.put_nowait(record)
            except queue.Full:
                self._increment("dropped_full")
                full = True
            else:
                full = False
                self._increment("enqueued")
            if not full and (self._thread is None or not self._thread.is_alive()):
                self._thread = threading.Thread(
                    target=self._run,
                    name=_THREAD_NAME,
                    daemon=True,
                )
                self._thread.start()
        if full:
            self._warn("queue_full")

    def stats(self) -> dict[str, int]:
        """Return a thread-safe copy of the five counters in §2."""
        self._ensure_process()
        with self._lock:
            return dict(self._counters)

    def close(self, timeout: float = 5.0) -> None:
        """Request final drain once and wait within budget off the event loop."""
        self._ensure_process()
        try:
            requested_timeout = max(0.0, float(timeout))
        except (TypeError, ValueError):
            requested_timeout = 0.0
        with self._lock:
            if self._close_deadline is None:
                self._close_deadline = time.monotonic() + requested_timeout
            self._closed = True
            thread = self._thread
            try:
                self._queue.put_nowait(self._sentinel)
            except queue.Full:
                pass
            deadline = self._close_deadline
        if thread is None or thread is threading.current_thread():
            return
        thread.join(max(0.0, deadline - time.monotonic()))
        if thread.is_alive():
            with self._lock:
                first = not self._shutdown_timeout_recorded
                if first:
                    self._shutdown_timeout_recorded = True
                    self._increment("shutdown_timeouts")
            if first:
                self._warn("shutdown_timeout")

    def _make_session(self):
        """Create a per-worker session that honors proxy settings but never reads netrc.

        An unreachable collector fails at once, is reported once per outage and is
        tried again every ``_RETRY_SECONDS``; batches offered in between are dropped
        without touching the network.
        """
        from requests.exceptions import ConnectionError as ConnectFailure
        from requests.exceptions import SSLError, Timeout
        from requests.utils import get_environ_proxies

        session = self._Session()
        session.trust_env = False
        original_send = session.send

        def send(request, **kwargs):
            # trust_env stays off for netrc's sake, so apply proxy and CA settings here.
            kwargs["proxies"] = kwargs.get("proxies") or get_environ_proxies(request.url)
            bundle = os.environ.get("REQUESTS_CA_BUNDLE")
            # The SDK falls back to the host's OTEL_* settings: keep only our own TLS and headers.
            kwargs["verify"] = self._ca_file or bundle or True
            kwargs["cert"] = None
            _restrict(request)
            kwargs["allow_redirects"] = False
            if time.monotonic() < self._retry_at:
                raise _CollectorUnreachable()
            try:
                try:
                    response = original_send(request, **kwargs)
                except ConnectFailure as exc:
                    if isinstance(exc, (Timeout, SSLError)):
                        raise
                    # A stale pooled connection fails the same way: one immediate retry reopens it.
                    response = original_send(request, **kwargs)
            except (ConnectFailure, Timeout) as exc:
                self._retry_at = time.monotonic() + _RETRY_SECONDS
                if not self._down:
                    self._down = True
                    self.logger.warning(
                        "OTLP audit collector unreachable (%s): audit telemetry is dropped until it answers, "
                        "next attempt every %ds",
                        type(exc).__name__,
                        _RETRY_SECONDS,
                    )
                raise _CollectorUnreachable() from None
            self._retry_at = 0.0
            if self._down:
                self._down = False
                self.logger.info("OTLP audit collector reachable again")
            # The SDK counts any status below 400 as delivered; a redirect delivers nothing.
            if 300 <= response.status_code < 400:
                response.status_code = 400
                response.reason = "Redirect refused"
            return response

        def _restrict(request):
            allowed = {
                key: value
                for key, value in request.headers.items()
                if key.lower() in {"content-type", "content-encoding", "user-agent"}
            }
            allowed.update(self._headers)
            request.headers.clear()
            request.headers.update(allowed)

        session.send = send
        return session

    def _is_closed(self) -> bool:
        with self._lock:
            return self._closed

    def _record_failed_batch(self, exception: BaseException | None = None) -> None:
        with self._lock:
            self._increment("failed_batches")
        if not self._down:  # an outage was already reported, once
            self._warn("export_failed", exception=exception)

    def _run(self) -> None:
        """Create, use and close the dedicated exporter on its worker thread."""
        exporter = None
        try:
            from opentelemetry.exporter.otlp.proto.http import Compression

            exporter = self._Exporter(
                endpoint=self._endpoint,
                compression=Compression.NoCompression,  # explicit, or the SDK reads the host's OTEL_* value
                certificate_file=self._ca_file,
                headers=self._headers,
                timeout=self._timeout,
                session=self._make_session(),
            )
            with self._lock:
                self._exporter = exporter
            while True:
                try:
                    first = self._queue.get(timeout=_FLUSH_SECONDS)
                except queue.Empty:
                    if self._is_closed():
                        break
                    continue
                batch = [] if first is self._sentinel else [first]
                deadline = time.monotonic() + _FLUSH_SECONDS
                while batch and len(batch) < _BATCH_SIZE:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    try:
                        item = self._queue.get(timeout=remaining)
                    except queue.Empty:
                        break
                    if item is self._sentinel:
                        break
                    batch.append(item)
                if batch:
                    try:
                        result = exporter.export(batch)
                    except Exception as exc:  # exporter failures are best effort
                        self._record_failed_batch(exc)
                    else:
                        if result != self._LogRecordExportResult.SUCCESS:
                            self._record_failed_batch()
                if self._is_closed() and self._queue.empty():
                    break
        except Exception as exc:  # exporter construction must not affect callers
            self._record_failed_batch(exc)
        finally:
            if exporter is not None:
                try:
                    exporter.shutdown(timeout_millis=0)
                except Exception as exc:  # shutdown is worker-owned best effort
                    self._warn("shutdown_failed", exception=exc)
            with self._lock:
                self._exporter = None
