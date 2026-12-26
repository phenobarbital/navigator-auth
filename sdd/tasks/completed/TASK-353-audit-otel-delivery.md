# TASK-353: Build the bounded OTLP sink and verify both transports

**Feature**: FEAT-139 - Audit access decisions and failed logins with OpenTelemetry and Grafana
**Spec**: `sdd/specs/audit-log-otel.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-352
**Assigned-to**: unassigned

## Context

M1 provides a private transport accepting only projected events. §2 requires fast offers even during an outage, one destination per sink and observable loss without changes to application logging.

## Scope

**Ladder**: R7 · reuses Extras at `pyproject.toml:63`. Does NOT Exist OTLP transport (query: `rg -i 'opentelemetry' navigator_auth pyproject.toml setup.py`). No stdlib, aiohttp or declared package supplies OTLP encoding and export. · est. ~205 LOC

Module estimate for M1: OTLP delivery (G1, G3, G5, AC3, AC4, AC7). Implement local validation, native trace capture, bounded batching, counters and shutdown. Test generic OTLP on loopback and Cloud through a fake HTTP transport. Provide a private rejection path for invalid projections so they never have to enter the queue.

**NOT in scope**: Enabling the sink in AuditLog, interpreting users or login reasons, adding SDK dependencies beyond §7, live ingestion or global instrumentation.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/otel.py` | CREATE | Dedicated OTLP/HTTP worker |
| `tests/test_audit_otel.py` | CREATE | M1 queue, profile and wire coverage |

## Codebase Contract (Anti-Hallucination)

Verified on dev at `0e1b619` against §6. Recheck dependency-provided interfaces when their tasks land.

### Verified Imports

```python
import base64
import logging
import os
import queue
import threading
import time
from urllib.parse import urlsplit

from navigator_auth import conf
from navigator_auth.exceptions import ConfigError

# Test imports (pytest group at pyproject.toml:103, aiohttp at :42)
import asyncio
import threading

import pytest
from aiohttp import web

from navigator_auth.exceptions import ConfigError
from navigator_auth.abac.otel import _OtelAuditSink  # created here, import inside tests
```

### Existing Signatures to Use

- `ConfigError` (`navigator_auth/exceptions.py:45`)

Use `navigator_auth/conf.py:31` for ENVIRONMENT and the four fields from TASK-352 next to :770. Verify SDK imports from the isolated install recorded by TASK-352 before using them. Required capabilities are active span lookup, native log records, Resource, instrumentation scope, ReadableLogRecord, OTLPLogExporter.export and shutdown. Verify the protobuf decoder in that environment too.

### Verified SDK APIs (recorded by TASK-352, installed 1.46.2)

The maintainer installed the extra into the shared `.venv`; do not install anything. pytest runs with
`filterwarnings=error`, so NEVER import `opentelemetry.sdk._logs` or `..._log_exporter` (deprecated).

```python
from opentelemetry import trace, context
from opentelemetry.logs import LogRecord, SeverityNumber  # INFO=9, WARN=13, ERROR=17
from opentelemetry.sdk.logs import ReadableLogRecord
from opentelemetry.sdk.logs.export import LogRecordExportResult  # SUCCESS=0, FAILURE=1
from opentelemetry.sdk.resources import Resource  # use Resource(attributes); Resource.create() adds forbidden metadata
from opentelemetry.sdk.util.instrumentation import InstrumentationScope
from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
```

- `LogRecord(*, timestamp, observed_timestamp, context, severity_text, severity_number, body, attributes, event_name, exception)`:
  no trace_id/span_id kwargs. Build a fresh Context with `trace.set_span_in_context(trace.NonRecordingSpan(SpanContext(...)), Context())`.
- `ReadableLogRecord(log_record, resource, instrumentation_scope=None, limits=None)`.
- `OTLPLogExporter(endpoint, certificate_file, client_key_file, client_certificate_file, headers, timeout, compression, session, ...)`,
  `export(batch) -> LogRecordExportResult`, `shutdown(timeout_millis)`.

Exporter pitfalls observed in the installed source (affect AC7 and spec §2):
1. `headers=` does not replace ambient `OTEL_EXPORTER_OTLP_[LOGS_]HEADERS`; they are merged first. Cloud must not leak them.
2. `endpoint`, TLS files, `compression` and `timeout` fall back to `OTEL_*` variables when None; a passed endpoint is verbatim.
3. Redirects are not followed, but any status 200–399 counts as success.
4. A default `requests.Session` has `trust_env=True` (netrc can override Authorization, proxies apply) and an env credential
   provider may inject a session. Pass an explicit session; set verification via `certificate_file` (session.verify is overwritten).
5. The exporter logs status/reason through its own loggers and retries within the timeout.

### Does NOT Exist

No OTLP exporter, SDK integration, delivery queue or stats API exists on the base branch. The local OpenTelemetry API alone cannot perform export.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/otel.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_audit_otel.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/exceptions.py#ConfigError"
  ]
}
```

## Implementation Notes

Consumes the otel extra, verified exporter APIs and AUDIT_OTEL_TARGET / AUDIT_GRAFANA_* settings from TASK-352.

## Implementation Blueprint

### Steps (in order)

1. Validate enabled settings and SDK availability without a network call. Raise ConfigError naming only the setting or extra, suppressing sensitive causes. Use logs-specific settings before common OTLP settings for endpoint, protocol, headers, CA and timeout. Accept only http/protobuf, a positive finite timeout (default 3 s) and HTTP(S) hosts without userinfo, query or fragment. Keep a custom logs path verbatim or append /v1/logs once to the base (default http://localhost:4318).
2. Keep Cloud selection isolated. Require HTTPS base ending /otlp with at most one trailing slash, decimal instance ID and nonblank control-free token. Supply only Basic base64(instance_id:token) and the resolved /otlp/v1/logs URL. Override ambient endpoint, protocol and headers, retain CA, verification and timeout, and prevent redirect leakage, credential fallback and SDK diagnostics containing secrets.
3. Capture UTC nanoseconds, sanitized scalars and valid native span IDs and flags at offer. Use only service.name (OTEL_SERVICE_NAME or navigator-auth) and deployment.environment.name, scope navigator_auth.abac.audit. Never retain live context, baggage, auto-detected resource fields or producer objects.
4. Use one process-local daemon, created lazily after fork, and build the exporter there. Replace inherited state before touching locks. Keep network calls outside locks. Count failed batch results and exceptions and continue. Serialize shutdown against offers and let only the worker close transport so repeated calls remain safe.
5. Use barriers, a fake clock and synthetic headers to make queue pressure, retry and timeout cases deterministic. Keep SDK-dependent test imports local so later base-install tests can collect.

### `navigator_auth/abac/otel.py` (CREATE)

```python
"""Bounded best-effort audit delivery independent of the host telemetry pipeline."""
import base64
import logging
import os
import queue
import threading
import time
from urllib.parse import urlsplit

from navigator_auth import conf
from navigator_auth.exceptions import ConfigError

class _OtelAuditSink:
    """Own one bounded queue and exporter. Never install global telemetry state."""

    def __init__(self) -> None:
        """Validate local settings and imports. Raise sanitized ConfigError on invalid setup."""
        # FILL IN: bind verified SDK imports here, resolve §2 profile, initialize counters and FIFO (AC7).

    def offer(self, body: str, severity: int, attributes: dict[str, str | int]) -> None:
        """Snapshot a validated §2 event, time and span IDs. Count drops without waiting."""
        # FILL IN: copy validated fields and span before put_nowait. Start one worker per PID (AC3).

    def stats(self) -> dict[str, int]:
        """Return a thread-safe copy of the five counters in §2."""
        # FILL IN: snapshot under a short lock. Use category-only throttled warnings (AC3).

    def close(self, timeout: float = 5.0) -> None:
        """Request final drain once and wait within budget off the event loop."""
        # FILL IN: close intake, signal and drain against one monotonic deadline (AC4).

    def _run(self) -> None:
        """Create, use and close the dedicated exporter on its worker thread."""
        # FILL IN: timed FIFO batching, export result checks, recovery and final shutdown (AC3–4).
```

**Why**: One explicit queue makes drops countable. Do not layer an SDK batch processor over it or register any global providers or handlers.

### `tests/test_audit_otel.py` (CREATE)

```python
"""Exercise audit transport and its producers with synthetic data only."""
import asyncio
import threading

import pytest
from aiohttp import web

from navigator_auth.exceptions import ConfigError

@pytest.mark.asyncio
async def test_export_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify export settings."""
    from navigator_auth.abac.otel import _OtelAuditSink
    # FILL IN: exercise the cases in Test Specification below for AC1.

@pytest.mark.asyncio
async def test_grafana_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Grafana settings."""
    # FILL IN: exercise the cases in Test Specification below for AC7.

@pytest.mark.asyncio
async def test_bounded_delivery(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify bounded delivery."""
    # FILL IN: exercise the cases in Test Specification below for AC3.

@pytest.mark.asyncio
async def test_delivery_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify delivery recovery."""
    # FILL IN: exercise the cases in Test Specification below for AC3.

@pytest.mark.asyncio
async def test_drain_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify drain budget."""
    # FILL IN: exercise the cases in Test Specification below for AC4.

@pytest.mark.asyncio
async def test_otlp_http_wire(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify the OTLP/HTTP wire format."""
    # FILL IN: exercise the cases in Test Specification below for AC4.

@pytest.mark.asyncio
async def test_grafana_wire(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify the Grafana request."""
    # FILL IN: exercise the cases in Test Specification below for AC7.

# End of transport cases
```

**Why**: Capture serialized requests below the SDK so defaults, header merges and redirects remain observable. Test the sink directly until the producers land.

### FILL IN checklist

- [ ] `navigator_auth/abac/otel.py` — Dedicated OTLP/HTTP worker. Finish profile validation, rejection accounting, worker and close races under AC3–4 and AC7.
- [ ] `tests/test_audit_otel.py` — M1 queue, profile and wire coverage. Complete the seven named cases with deterministic barriers and real serialization under AC3–4 and AC7.

## Acceptance Criteria

- [ ] AC3. Capacity is 2,048, overflow drops the incoming record immediately, batches contain at most 256 records and idle flush starts within one second of the oldest queued item.
- [ ] AC3–4. Report exactly enqueued, rejected, dropped_full, failed_batches and shutdown_timeouts. Repeated close stays within a single five-second budget, even during exporter shutdown. No duplicate transport, process-global changes or unbounded joins.
- [ ] AC7. Both wire cases verify the exact destination, header isolation, redaction and safe resource and correlation fields. No live credentials are needed.

## Validation Commands

- `pytest tests/test_audit_otel.py -q`

## Test Specification

- `test_export_settings` — Signal-specific precedence, base path, missing extra, invalid URLs, timeout and unsupported protocol. No network or leaked secrets on failure.
- `test_grafana_settings` — Assert exact HTTPS URL and Basic header with synthetic secrets. Reject incomplete configuration, plaintext, bad IDs and double suffixes. Verify standard OTLP target ignores Cloud secrets and skips Cloud validation. Check disabled AuditLog construction in the downstream mode matrix.
- `test_bounded_delivery` — Block a fake exporter, fill the queue, prove a heartbeat and a simulated caller finish before release (real authorization is checked with the producer integration), verify drop count and FIFO batches.
- `test_delivery_recovery` — Failure result, exception, then success. Verify counters, warning suppression, single worker and no logging recursion.
- `test_drain_budget` — Idle, nonempty, stalled and repeated close, concurrent offer, worker restart after PID change, and exact shutdown ownership.
- `test_otlp_http_wire` — With the extra installed, POST to a loopback receiver. Decode the protobuf request, verify path, content type, scope, timestamp, severity, attributes and native trace fields. Test custom endpoint, secret header isolation and a failed send.
- `test_grafana_wire` — Capture the real exporter's HTTP requests with a fake transport. Assert Cloud path, TLS and credentials with hostile ambient OTLP settings. Reject redirect credential leakage. Test both schemas in a batch and redact diagnostic output on HTTP 401. No live token.

## Agent Instructions

1. Use the FEAT-139 worktree provisioned by `$sdd-start TASK-353`. Read the approved spec and confirm dependencies are done in `sdd/tasks/index/audit-log-otel.json`.
2. Verify imports, signatures and anchor counts before editing. Refresh any stale contract first. Mark this task in-progress with its start time and commit only the index.
3. Complete every blueprint gap within the listed targets and §3 boundaries. Run the validation commands and save sanitized evidence in `artifacts/logs/`.
4. Commit only the declared changes. Use `parrot sdd task finalize` with real completion evidence and the exact implementation HEAD to record completion and move the task. Commit the resulting SDD state separately.

## Completion Note


- Task: TASK-353
- Feature: audit-log-otel
- Implementation SHA: 9c4284675fc276eef81902acea7ac423eae5fb32
- Closed at (UTC): 2026-12-26T18:43:38+00:00
- Fix commits: 9c4284675fc276eef81902acea7ac423eae5fb32

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| deferred | issue:7febd1495d36 (low, logging under lock); issue:5c46c39bcc6b (minor, proxies ignored) |
| lint | engine pass clean; black check clean |
| model_feedback | coder-feedback:c9b1a3976cb3016bd813662b (live context retained by SDK default; fixed and covered by test_live_context_not_retained) |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 2 · Duration: 1103s · Tokens: n/a |
