# TASK-358: Documentation — wiki/abac/audit-log-otel.md and documentation/audit-log.md

**Feature**: FEAT-139 - Audit access decisions and failed logins with OpenTelemetry and Grafana
**Spec**: `sdd/specs/audit-log-otel.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-352, TASK-353, TASK-354, TASK-355, TASK-356, TASK-357
**Assigned-to**: unassigned

## Context

§10 requires a wiki operator guide and an update to the existing backend guide. Operators need separate signals for access denials and login problems and a way to distinguish a quiet system from a broken pipeline.

## Scope

**Ladder**: R7 · reuses `navigator_auth/abac/pdp.py:752` and `navigator_auth/handlers/guards.py:464`. Context forwarding now exists (`_audit_context` in `navigator_auth/abac/pdp.py` and `navigator_auth/handlers/guards.py`, added by TASK-355). · est. ~55 LOC

Module estimate for M3: Decision producers (G2, G3, G4, AC2, AC5, AC6). Document installation, routing, privacy, failure semantics, use of the existing Grafana resources, two reproducible alert exercises and rollback. Use the template at sdd/templates/techwiki-page.md. Compare the examples with the implemented schemas.

**NOT in scope**: Changing dashboard or alert assets, deploying to a live stack, adding recipients, changing APIs, committing smoke logs or claiming unobserved alert results.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `documentation/audit-log.md` | MODIFY | Correct the backend inventory and link the operator guide |
| `wiki/abac/audit-log-otel.md` | CREATE | Operator guide and acceptance exercises |
| `examples/grafana/README.md` | MODIFY | Add the access-denial query beside the instant login query |

## Codebase Contract (Anti-Hallucination)

Verified on dev at `0e1b619` against §6. Recheck dependency-provided interfaces when their tasks land.

### Verified Imports

None. This task changes documentation only.

### Existing Signatures to Use

- `async AuditLog.log(self, answer, status, user, *, tenant: str=None)` (`navigator_auth/abac/audit.py:277`)
- `async AuditLog.query(self, *, tenant: str, user_id=None, username: str=None, status: str=None, rule: str=None, since: datetime=None, until: datetime=None, limit: int=100, offset: int=0) -> list[dict]` (`navigator_auth/abac/audit.py:356`)
- `async PDP.auditlog(self, answer, user)` (`navigator_auth/abac/pdp.py:752`)
- `async OwnerOrSuperuserGuard.audit_decision(self, action: str, allowed: bool, owner_id: Optional[int], reason: str) -> None` (`navigator_auth/handlers/guards.py:428`)
- `async AuthHandler.api_login(self, request: web.Request) -> web.Response` (`navigator_auth/auth.py:1075`)
- `async AuthHandler.finalize_login(self, request: web.Request, userdata: Any) -> web.Response` (`navigator_auth/auth.py:1130`)

Use the implemented `AuditContext`, `AuditLog.log(context=...)`, `log_login_failure`, `log_login_success`, `otel_stats()` and `aclose()`. Confirm public references against navigator_auth.abac.audit and the private transport in navigator_auth.abac.otel. `documentation/audit-log.md:31` currently describes four families. `examples/grafana/audit-log.dashboard.json:210` uses the five-minute window. `examples/grafana/audit-log.alerts.json:30,58` groups by service/environment and compares strictly above 10. Follow `examples/grafana/README.md` for import and datasource setup.

### Does NOT Exist

No wiki/abac/audit-log-otel.md on dev. Importing the dashboard alone creates no alert. These resources do not provide evidence that Loki received records.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "documentation/audit-log.md",
      "action": "MODIFY"
    },
    {
      "path": "wiki/abac/audit-log-otel.md",
      "action": "CREATE"
    },
    {
      "path": "examples/grafana/README.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/audit.py#AuditLog.log",
    "sym:navigator_auth/abac/audit.py#AuditLog.query",
    "sym:navigator_auth/abac/pdp.py#PDP.auditlog",
    "sym:navigator_auth/handlers/guards.py#OwnerOrSuperuserGuard.audit_decision",
    "sym:navigator_auth/auth.py#AuthHandler.api_login",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login"
  ]
}
```

## Implementation Notes

Documents TASK-352 otel settings, TASK-353 _OtelAuditSink transport, TASK-354 AuditLog and AuditContext, TASK-355 PDP/guard sources and TASK-356 AuthHandler boundaries. Uses TASK-357 test_login_outcome_wire as the event fixture reference for dashboard verification.

## Implementation Blueprint

### Steps (in order)

1. Update the existing configuration and family tables together to prevent contradictory instructions. Cover the four mode rows, opt-ins, independent login defaults, base install and SQL tenant requirement. Explain the rollback path and link the wiki guide.
2. Create the wiki page with module reference links. Include a working, versioned Collector logs pipeline listening on 4318 and forwarding to http://loki:3100/otlp, structured metadata, normalization of dots, service_name indexing, low-cardinality labels, TLS, managed secrets, tenant access and retention controls. Explain both Collector/Alloy and direct Cloud with the /otlp/v1/logs suffix and logs:write token, never a real credential.
3. Compare the SQL and wire fixtures in test_login_outcome_wire with the shipped resources. Document import, organization and both Loki UID replacements, selector scope, alerts independent of dashboard variables and the Cloud UI equivalent. Keep actor, policy, tenant, resource and IP in metadata.
4. Include the §10 denial query and the instant login query in examples/grafana/README.md and verify the two scenarios below in an authorized isolated environment. Record sanitized counts, versions, alert transitions and recovery under artifacts/logs/. If a stack is unavailable, state which observations remain outstanding. A passing page check alone cannot establish alert delivery.

### `documentation/audit-log.md` (MODIFY)

```markdown
<!-- UPDATE the section at documentation/audit-log.md:31 (grep -Fxc, occurrences: 1). -->
## Supported backends

Keep the existing primary and set `AUDIT_OTEL_ENABLED=true` to add export.
Select `AUDIT_BACKEND=otel` for export alone. Install `navigator-auth[otel]`
for either mode. Retain SQL for durable tenant-scoped reads.

[OpenTelemetry and Grafana operator guide](../wiki/abac/audit-log-otel.md)

<!-- FILL IN: reconcile the family count, existing tables, login defaults,
     privacy, delivery counters, shutdown and rollback with §2 and AC1. -->
```

**Why**: Existing users need to see the distinction between secondary and exclusive routing before changing their current backend.

### `wiki/abac/audit-log-otel.md` (CREATE)

````markdown
---
title: Audit access decisions and login outcomes with OpenTelemetry
summary: Configure audit export and verify separate Loki alerts for denials and login failures.
---

# Audit access decisions and login outcomes with OpenTelemetry

## Purpose
Monitor access decisions, terminal login failures and completed sessions independently.

## Public API
- [AuditLog](ref:navigator_auth.abac.audit) handles routing, statistics and shutdown.
- [AuditContext](ref:navigator_auth.abac.audit) carries optional decision context.
- [OTLP transport](ref:navigator_auth.abac.otel) describes the private delivery module.

## Configuration & Parameters
<!-- FILL IN: four modes, extra, settings, credentials and privacy defaults (AC1–2, AC7). -->

## Usage Examples
```dotenv
ENABLE_AUDIT_LOG=true
AUDIT_BACKEND=otel
AUDIT_LOGIN_FAILURES=true
AUDIT_LOGIN_SUCCESSES=true
AUDIT_OTEL_TARGET=otlp
OTEL_SERVICE_NAME=navigator-auth
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
```

<!-- FILL IN: dual, Cloud and Collector recipes and separate failure alert (AC7–10). -->

```logql
sum by (auth_tenant, user_id) (
  count_over_time(
    {service_name="navigator-auth"}
    | event_name="auth.access.decision"
    | auth_source="authorize"
    | auth_decision="DENY"
    | auth_tenant!="" | user_id!=""
    | keep auth_tenant, user_id
    [5m]
  )
)
```

<!-- FILL IN: describe both smoke exercises, thresholds and recovery (AC6, AC10). -->

## Gotchas
<!-- FILL IN: lifecycle, counters, losses, duplication, SQL scope and rollback (AC3–4). -->

## Related
- [Dashboard](https://github.com/phenobarbital/navigator-auth/blob/0e1b619fce00f490bcb3a90a34200293d5307713/examples/grafana/audit-log.dashboard.json)
- [Rule group](https://github.com/phenobarbital/navigator-auth/blob/0e1b619fce00f490bcb3a90a34200293d5307713/examples/grafana/audit-log.alerts.json)
- [Setup and test guide](https://github.com/phenobarbital/navigator-auth/blob/0e1b619fce00f490bcb3a90a34200293d5307713/examples/grafana/README.md)
````

**Why**: Use commit-pinned links for files outside the wiki. Mere presence of a dashboard cannot confirm correct routing, ingestion or the rule threshold.

### FILL IN checklist

- [ ] `documentation/audit-log.md` — Correct the backend inventory and link the operator guide. Reconcile the routing and configuration tables under AC1.
- [ ] `wiki/abac/audit-log-otel.md` — Operator guide and acceptance exercises. Complete the template and verify both operator exercises under AC6–10.

## Acceptance Criteria

- [ ] AC1–7. Both guides explain counters, best-effort losses, explicit standalone aclose, IP opt-in, trace handling and safe rollback. The wiki check succeeds and example links resolve.
- [ ] AC6. The denial rule groups by tenant and actor and excludes anonymous and guard denials. Verify firing and recovery separately from failed logins.
- [ ] AC9–10. Panel 3 agrees with the rule across all five terminal categories. Pending MFA, completed sessions and decisions are excluded. Report any missing operator evidence explicitly.

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/audit-log-otel.spec.md --root .`

## Test Specification

Evaluate once a minute, no pending delay, five-minute range, threshold strictly above 10 and no data Normal. Monitor errors and ingestion separately.

- Access decisions in one environment. Send ten authorize denials for actor 42 in `2:7`, one in `3:7`, an allow, an anonymous denial and a guard denial. Only the eleventh matching `2:7` denial should fire. Verify recovery after expiry and missing-series resolution.
- Login failures for one service. Compare ten production failures plus one staging failure against the panel. Add one production failure. Verify only production fires at eleven, then recovers below eleven. Verify all five kinds count, challenges are silent, and completed MFA sessions and denials appear separately.

## Facts from review (document these as current behaviour)

- The export session ignores `HTTP(S)_PROXY`, `NO_PROXY`, `REQUESTS_CA_BUNDLE` and netrc for both targets
  (`trust_env=False`, issue:5c46c39bcc6b). Use the OTLP certificate settings for a custom CA.
- An unexpected backend error during login keeps its HTTP 400 and is audited as `service_error`.

## Amendments (approved by the maintainer on 2026-12-26)

- `examples/grafana/README.md` is a declared target of this task. Dashboard and alert assets stay unchanged.
- No live Grafana/Loki stack is available: list both alert exercises as not yet observed in the wiki page.
  Do not create any file under `artifacts/logs/`; this overrides step 4 and Agent Instructions 3.
- Line numbers in the Codebase Contract predate TASK-352 to TASK-357. Read the current code by symbol name;
  these shifts and the implemented `_audit_context` are not a reason to stop.

## Agent Instructions

1. Use the FEAT-139 worktree provisioned by `$sdd-start TASK-358`. Read the approved spec and confirm dependencies are done in `sdd/tasks/index/audit-log-otel.json`.
2. Verify imports, signatures and anchor counts before editing. Refresh any stale contract first. Mark this task in-progress with its start time and commit only the index.
3. Complete every blueprint gap within the listed targets and §3 boundaries. Run the validation commands and save sanitized evidence in `artifacts/logs/`.
4. Commit only the declared changes. Use `parrot sdd task finalize` with real completion evidence and the exact implementation HEAD to record completion and move the task. Commit the resulting SDD state separately.

## Completion Note


- Task: TASK-358
- Feature: audit-log-otel
- Implementation SHA: 3eefc1294466145e81ecb26af18171bd14f82fd6
- Closed at (UTC): 2026-12-26T19:28:17+00:00
- Fix commits: 416df17c4b7232f951be4cc1ceac69933aecca46

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| host_deferred | denial and login alert exercises (AC6, AC9, AC10) :: command=run both exercises in wiki/abac/audit-log-otel.md :: prerequisite=authorized isolated Grafana and Loki stack |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 3 (2 stopped on a brief conflict) · Duration: 552s for attempt 3 · Tokens: n/a |
