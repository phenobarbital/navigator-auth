# TASK-354: Route audit events and enforce privacy for decisions and logins

**Feature**: FEAT-139 - Audit access decisions and failed logins with OpenTelemetry and Grafana
**Spec**: `sdd/specs/audit-log-otel.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-352, TASK-353
**Assigned-to**: unassigned

## Context

M2 owns the trust boundary. The primary record deliberately contains response text and a username fallback. Project separately, before the logger early return, so none of that text reaches OTLP.

## Scope

**Ladder**: R7 · reuses Existing dispatch at `navigator_auth/abac/audit.py:277`. Does NOT Exist safe telemetry context (query: `rg 'AuditContext' navigator_auth`). Standard logging and DB records lack the disclosure rules in §2. · est. ~150 LOC

Module estimate for M2: Audit routing and projection (G1, G2, G6, AC1, AC2, AC8). Add the §3 context and audit interfaces with the §2 mode matrix, independent login flags, bounded projections, isolated primary dispatch and ownership-aware closure. Extend the shared test file with M2 cases.

**NOT in scope**: Changing tenant resolution, SQL schema, existing decision text, handler control flow or SDK internals.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/conf.py` | MODIFY | Export, IP and independent login switches |
| `navigator_auth/abac/audit.py` | MODIFY | Extend the existing class in place and add the context type |
| `tests/test_audit_otel.py` | MODIFY | Append projections, mode matrix and isolated base-install coverage |

## Codebase Contract (Anti-Hallucination)

Verified on dev at `0e1b619` against §6. Recheck dependency-provided interfaces when their tasks land.

### Verified Imports

```python
import asyncio
import atexit
import os
import re
import threading
from collections.abc import Mapping
from ipaddress import ip_address
from typing import Any, TypedDict
from uuid import UUID
from navigator_auth.conf import (
    AUDIT_OTEL_ENABLED, AUDIT_OTEL_INCLUDE_CLIENT_IP, AUDIT_LOGIN_FAILURES, AUDIT_LOGIN_SUCCESSES,
)
from navconfig import config, BASE_DIR  # conf.py:12
from navconfig.logging import logger  # audit.py:36
from navigator_auth.exceptions import ConfigError  # audit.py:37
from .otel import _OtelAuditSink  # TASK-353, only inside enabled construction
# Tests
import pytest
from navigator_auth.abac.audit import AuditLog, AuditContext  # context added here
```

### Existing Signatures to Use

- `AuditLog.__init__(self)` (`navigator_auth/abac/audit.py:208`)
- `AuditLog._resolve_family(backend: str) -> str` (`navigator_auth/abac/audit.py:232`)
- `async AuditLog.log(self, answer, status, user, *, tenant: str=None)` (`navigator_auth/abac/audit.py:277`)
- `AuditLog._log_to_logger(self, answer, status, user, *, tenant: str=None)` (`navigator_auth/abac/audit.py:298`)
- `async AuditLog._log_to_influx(self, answer, status, user, *, tenant: str=None)` (`navigator_auth/abac/audit.py:305`)
- `async AuditLog._log_to_document(self, answer, status, user, *, tenant: str=None)` (`navigator_auth/abac/audit.py:330`)
- `async AuditLog._log_to_db(self, answer, status, user, *, tenant: str=None)` (`navigator_auth/abac/audit.py:341`)
- `async AuditLog.query(self, *, tenant: str, user_id=None, username: str=None, status: str=None, rule: str=None, since: datetime=None, until: datetime=None, limit: int=100, offset: int=0) -> list[dict]` (`navigator_auth/abac/audit.py:356`)
- `_build_record(answer, status, user, host: str, *, tenant: str=None) -> dict` (`navigator_auth/abac/audit.py:169`)
- `ConfigError` (`navigator_auth/exceptions.py:45`)
- `PolicyResponse` (`navigator_auth/abac/policies/abstract.py:19`)

Use `navigator_auth/conf.py:770–801` with the existing Influx alias and SQL settings. `tests/test_audit_backends.py:199` bypasses construction, so keep tenant-scoped query independent of new fields. TASK-353 supplies `_OtelAuditSink()`, `offer(body, severity, attributes)`, `stats()` and `close(timeout=5.0)`. It also supplies the private `_reject()`: call it to count a projection you refuse (for example an invalid status) without offering it. The four settings imported from conf above are added in this task.

### Does NOT Exist

No AuditContext, _for_guard, otel_stats, aclose, log_login_failure or log_login_success on the baseline. _build_record is unsafe for telemetry. The test file first appears in TASK-353.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/audit.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_audit_otel.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/audit.py#AuditLog.__init__",
    "sym:navigator_auth/abac/audit.py#AuditLog._resolve_family",
    "sym:navigator_auth/abac/audit.py#AuditLog.log",
    "sym:navigator_auth/abac/audit.py#AuditLog._log_to_logger",
    "sym:navigator_auth/abac/audit.py#AuditLog._log_to_influx",
    "sym:navigator_auth/abac/audit.py#AuditLog._log_to_document",
    "sym:navigator_auth/abac/audit.py#AuditLog._log_to_db",
    "sym:navigator_auth/abac/audit.py#AuditLog.query",
    "sym:navigator_auth/abac/audit.py#_build_record",
    "sym:navigator_auth/exceptions.py#ConfigError",
    "sym:navigator_auth/abac/policies/abstract.py#PolicyResponse",
    "sym:navigator_auth/conf.py#ENABLE_AUDIT_LOG",
    "sym:navigator_auth/conf.py#AUDIT_BACKEND"
  ]
}
```

## Implementation Notes

Extends navigator_auth/conf.py after TASK-352. Uses _OtelAuditSink and appends to tests/test_audit_otel.py created by TASK-353.

- **OTLP** — Reuse timestamp, resource, scope, trace and optional transport IP rules. Use body
  `Login failed` and required attributes `event.name=auth.login.failed`, `auth.source=login`,
  `auth.failure.kind`, `http.request.method`, `http.route=/api/v1/login` and integer
  `http.response.status_code`. Omit `auth.decision` and policy attributes. An access denial
  and a failed authentication must never match each other's alert.
- **Primary** — Dispatch one sanitized record using existing writers with `status=DENY`,
  `rule=auth.login.failed`, constant subject `anonymous`, null user ID and null tenant.
  Use the bounded message `Login failed <method> /api/v1/login <status> <kind>` assembled only
  from the validated fields. Keep operational failures distinct via the category. Never generate a
  second access-decision export from this record. Unscoped SQL rows remain outside tenant queries.
- **Privacy** — Do not inspect request bodies again, look up accounts, infer tenants from request
  headers or reuse a session actor. Omit attempted usernames, emails, identifiers, query values,
  passwords, token material, cookies, headers, error text and MFA data from every new output.
- **Failure isolation** — Attempt OTLP enqueue before awaiting the primary. Bound the new primary
  await to 250 ms with cooperative cancellation. Suppress audit exceptions and timeout with a
  sanitized, rate-limited diagnostic. Preserve caller cancellation, the exact returned response
  or re-raised exception, cookies and headers. One attempt per destination is a local invariant,
  independent of remote retries or delivery failures.

### Completed logins

The handler task calls this API once at the successful return of `AuthHandler.finalize_login`,
after session creation and any mandatory refresh binding. This covers direct GET/POST login
and completed MFA via POST `/auth/mfa/verify`. Select a constant route from the matched route
name. Never copy a raw path. Do not emit from backend callbacks, the login wrapper, token refresh,
redirects, MFA challenges or failed finalization. A backend returning an opaque response without
establishing a session through the finalizer cannot prove a successful login.

Use INFO (9), body `Login succeeded`, `event.name=auth.login.succeeded`, `auth.source=login`,
canonical `http.route`, `http.request.method` and integer `http.response.status_code=200`.
Omit `auth.failure.kind` and `auth.decision`. Apply the same trace, IP, privacy and failure
isolation rules as above. Write `status=ALLOW`, `rule=auth.login.succeeded` and message
`Login succeeded <method> <route> 200` to the primary with a constant redacted subject
`authenticated` and null ID and tenant. Never queue userdata or read the token to identify a user.
Keep success and failure mutually exclusive, including on audit errors.

## Implementation Blueprint

### Steps (in order)

1. Read optional flags as tri-state values, testing explicit false separately from missing so operators can opt out under either OTEL mode. With the master disabled retain logger fallback and suppress both login outcomes. With master enabled, activate export for backend otel or the secondary flag. Unset login flags follow that result. Explicit true permits primary-only login auditing.
2. Resolve exclusive otel before host lookup, DSN or driver work. Preserve unknown-driver SQL and development/testing Influx fallback. Initialize an owned sink only when active. In _for_guard create temporary primaries without allocating throwaway workers, borrowing one PID-local sink with one bounded exit hook. Never infer ownership from user-supplied context.
3. Validate the §2 table field by field. Use ALLOW → Access allowed/9 and DENY → Access denied/13 with auth.access.decision, decision and one of the five sources (default direct). Count an invalid status as rejected and still dispatch the primary. Keep SQL tenant unchanged. Prefer a complete resolved pair over direct tenant and omit partial pairs. Only guard adapters may supply fallback actor_id. Reject booleans and nondecimal IDs. Never substitute a target for an absent actor.
4. Accept only bounded ASCII identifiers (1–128, letters, digits or _.:-), a single direct action, matched policy, checked type and numeric/UUID non-URI resource ID. Limit route templates to 256 without controls or query strings. Omit invalid fields without coercing objects. Accept only valid transport IPs on opt-in. Exclude claims, raw paths, headers, payloads, free text and session material.
5. Factor the current primary branch once. Access audit failures in projection or offer must leave exactly one normal primary call with its original exception semantics. For login events, offer first and await the redacted primary under a 250 ms cooperative timeout. Isolate both failures with category-only throttled diagnostics, preserve cancellation and avoid leaking driver exception text through new login paths.
6. Use the §2 closed login schemas in Implementation Notes. Never re-enter log for login events. Assert event counts before and after projection and primary faults so remote retries do not obscure local duplication. Use WARN (13) for rejected, invalid_request, rate_limited or mfa_refused and ERROR (17) for service_error. Reject invalid methods, kinds and non-integer or out-of-range statuses (400–599).

### `navigator_auth/conf.py` (MODIFY)

```python
# INSERT AFTER the anchor at navigator_auth/conf.py:770 (grep -Fxc, occurrences: 1)
# `ENABLE_AUDIT_LOG = config.getboolean("ENABLE_AUDIT_LOG", fallback=True)`
AUDIT_OTEL_ENABLED: bool = config.getboolean("AUDIT_OTEL_ENABLED", fallback=False)
AUDIT_OTEL_INCLUDE_CLIENT_IP: bool = config.getboolean("AUDIT_OTEL_INCLUDE_CLIENT_IP", fallback=False)
AUDIT_LOGIN_FAILURES: bool | None
AUDIT_LOGIN_SUCCESSES: bool | None
# FILL IN: assign both optional flags, preserving False vs unset even for falsey parsed values (AC8, AC10).
```

**Why**: The effective activation decision belongs to AuditLog and handler startup. Keep configuration read-only and preserve the destination fields from TASK-352.

### `navigator_auth/abac/audit.py` (MODIFY)

```python
# EXTEND log at navigator_auth/abac/audit.py:277 (grep -Fxc, occurrences: 1)
# `    async def log(self, answer, status, user, *, tenant: str = None):`
import asyncio
import atexit
import os
import re
import threading
from collections.abc import Mapping
from ipaddress import ip_address
from typing import Any, TypedDict
from uuid import UUID
from navigator_auth.conf import (
    AUDIT_OTEL_ENABLED, AUDIT_OTEL_INCLUDE_CLIENT_IP, AUDIT_LOGIN_FAILURES, AUDIT_LOGIN_SUCCESSES,
)
# Import _OtelAuditSink locally inside the active branch only.
class AuditContext(TypedDict, total=False):
    """Optional untrusted scalar inputs to the §2 projection. Never persist as SQL columns."""

    source: str
    org_id: int
    client_id: int
    actor_id: int | str
    action: str
    policy: str
    resource_type: str
    resource_id: str | int
    method: str
    route: str
    peer_ip: str

# Preserve existing methods and attributes. Edit in place at the following unique sites.
# class AuditLog: (audit.py:189, occurrences: 1)
#     def __init__(self): (audit.py:208, occurrences: 1)
#     def _resolve_family(backend: str) -> str: (audit.py:232, occurrences: 1)
class AuditLog:  # verified: navigator_auth/abac/audit.py:189
    """Retain the existing backend and optionally export sanitized decisions."""

    def __init__(self) -> None:  # verified: navigator_auth/abac/audit.py:208
        """Resolve the mode and validate enabled telemetry without connecting."""
        # FILL IN: Select mode before DNS, set ownership before early returns (AC1).

    @staticmethod
    def _resolve_family(backend: str) -> str:  # verified: navigator_auth/abac/audit.py:232
        """Recognize otel before falling through to SQL."""
        # FILL IN: Return "otel" for the exact backend before SQL fallback (AC1).

    async def log(  # verified: navigator_auth/abac/audit.py:277
        self, answer: Any, status: str, user: Any, *,
        tenant: str | None = None, context: AuditContext | None = None,
    ) -> None:
        """Allowlist a telemetry copy. Isolate projection errors and preserve the primary write."""
        # FILL IN: Isolate allowlisting and offer before the shared primary branch (AC2).

    @classmethod
    def _for_guard(cls) -> "AuditLog":
        """Create a fallback with its own primary and borrow the process guard sink when enabled."""
        # FILL IN: Bind the guard sink once per PID and arrange bounded exit drain (AC4).

    async def log_login_failure(
        self, *, method: str, status_code: int, kind: str, peer_ip: str | None = None,
    ) -> None:
        """Validate GET/POST, 400–599 and §2 kinds. Isolate both writes and propagate cancellation."""
        # FILL IN: Project the validated failure and bound primary dispatch (AC8–9).

    async def log_login_success(
        self, *, method: str, route: str, peer_ip: str | None = None,
    ) -> None:
        """Accept only the completed login routes in §2. Never expose session or token data."""
        # FILL IN: Validate method/route pairs and send a separate success record (AC10).

    def otel_stats(self) -> dict[str, int]:
        """Return local delivery counters without creating a worker."""
        # FILL IN: Return a snapshot or five zero counts without activating export (AC3).

    async def aclose(self) -> None:
        """Drain only owned telemetry off-loop. Leave storage and borrowed sinks alone."""
        # FILL IN: Await owned close off-loop against one total five-second deadline (AC4).
```

**Why**: The three positional arguments and tenant keyword stay compatible. Keep the four existing writers and scoped query semantics. A login payload has no PolicyResponse or login actor to export.

### `tests/test_audit_otel.py` (MODIFY)

```python
# APPEND AFTER `# End of transport cases` from TASK-353 (grep -Fxc in its blueprint, occurrences: 1).
# Recheck grep -Fxc after TASK-353 creates the file. Merge imports at the top. Keep SDK imports local.
from navigator_auth.abac.audit import AuditLog, AuditContext

@pytest.mark.asyncio
async def test_mode_matrix(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify mode matrix."""
    # FILL IN: exercise the cases in Test Specification below for AC1.

@pytest.mark.asyncio
async def test_safe_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify safe projection."""
    # FILL IN: exercise the cases in Test Specification below for AC2.

@pytest.mark.asyncio
async def test_sink_independence(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify sink independence."""
    # FILL IN: exercise the cases in Test Specification below for AC3.

@pytest.mark.asyncio
async def test_login_failure_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify login failure projection."""
    # FILL IN: exercise the cases in Test Specification below for AC8.

@pytest.mark.asyncio
async def test_login_success_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify login success projection."""
    # FILL IN: exercise the cases in Test Specification below for AC10.

@pytest.mark.asyncio
async def test_base_install(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify base install."""
    # FILL IN: exercise the cases in Test Specification below for AC5.

# End of projection cases
```

**Why**: Use isolated import blocking in the base environment. A module-level SDK import would make the base-only test impossible to collect.

### FILL IN checklist

- [ ] `navigator_auth/conf.py` — Export, IP and independent login switches. Prove unset, true and false remain distinct under AC8 and AC10.
- [ ] `navigator_auth/abac/audit.py` — Extend the existing class in place and add the context type. Complete both projections, shared dispatch, counters and ownership per AC1–4 and AC8–10.
- [ ] `tests/test_audit_otel.py` — Append projections, mode matrix and isolated base-install coverage. Cover malformed values, isolation and missing extras per AC1–5.

## Acceptance Criteria

- [ ] AC1–2. Exercise every mode including both switches true, legacy positional calls, absent actor, malformed fields, tenant-only SQL reads and optional IP. No unexpected DNS, DSN or OTLP import.
- [ ] AC3–5. Verify primary exception isolation, zero stats while disabled, close ownership and continued authorization during exporter stalls. Missing extra fails only when requested.
- [ ] AC7–10. Exercise each outcome switch independently, sentinel privacy, exact severity, null tenant and identity, timeout, cancellation and at most one attempt per destination.

## Validation Commands

- `pytest tests/test_audit_otel.py::test_mode_matrix tests/test_audit_otel.py::test_safe_projection tests/test_audit_otel.py::test_sink_independence tests/test_audit_otel.py::test_login_failure_projection tests/test_audit_otel.py::test_login_success_projection tests/test_audit_otel.py::test_base_install -q`
- `pytest tests/test_audit_backends.py -q`
- `pytest tests/test_audit_otel.py::test_base_install -q`

## Test Specification

- `test_mode_matrix` — Cover every §2 row, development fallback, unknown SQL driver, SQL tenant enforcement, non-SQL reads, and absent optional packages.
- `test_safe_projection` — Allow and deny, direct and absent actor, object and mapping IDs, malformed context, spoofed headers, URI secrets, IP opt-in, invalid status, trace present and absent.
- `test_sink_independence` — Enqueue or projection failure still attempts the primary. A primary exception follows the original path after a single offer.
- `test_login_failure_projection` — Exercise unset, true, false and master override, all categories and invalid fields. Verify one sanitized write per selected destination, null tenant, optional IP, no access event, no sensitive strings and bounded primary timeout.
- `test_login_success_projection` — Verify switches independently, both canonical routes, invalid route rejection, fixed 200, no failure kind and no user or session material.
- `test_base_install` — In a clean base install, run legacy calls and reads with OTEL imports blocked. Enabling OTLP produces actionable configuration failure.

Run the final node separately in a clean base install with optional modules blocked. Recheck disabled Cloud configuration in the matrix.

## Agent Instructions

1. Use the FEAT-139 worktree provisioned by `$sdd-start TASK-354`. Read the approved spec and confirm dependencies are done in `sdd/tasks/index/audit-log-otel.json`.
2. Verify imports, signatures and anchor counts before editing. Refresh any stale contract first. Mark this task in-progress with its start time and commit only the index.
3. Complete every blueprint gap within the listed targets and §3 boundaries. Run the validation commands and save sanitized evidence in `artifacts/logs/`.
4. Commit only the declared changes. Use `parrot sdd task finalize` with real completion evidence and the exact implementation HEAD to record completion and move the task. Commit the resulting SDD state separately.

## Completion Note


- Task: TASK-354
- Feature: audit-log-otel
- Implementation SHA: 8e90c716030ea0a65d46cf5a3764e5ef730b459d
- Closed at (UTC): 2026-12-26T18:51:34+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | real base install without the otel extra :: command=pytest tests/test_audit_otel.py::test_base_install in a clean venv :: prerequisite=PyPI access and a writable environment |
| lint | ruff not configured; black formatted tests only (audit.py out of authorized scope) |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 315s · Tokens: 161849 total |
| unchecked | live Influx, Mongo and SQL primaries; real atexit and fork behaviour |
