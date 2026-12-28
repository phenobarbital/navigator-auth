---
title: Audit access decisions and login outcomes with OpenTelemetry
summary: Configure audit export and verify separate Loki alerts for denials and login failures.
---

# Audit access decisions and login outcomes with OpenTelemetry

## Purpose

Monitor access decisions, terminal login failures, and completed sessions as
separate signals. OTLP is a best-effort operational copy; retain SQL when the
application needs durable, tenant-scoped audit reads.

## Public API

- [AuditLog](ref:navigator_auth.abac.audit) handles routing, local statistics,
  and shutdown.
- [AuditContext](ref:navigator_auth.abac.audit) carries the optional
  allowlisted decision context.
- [OTLP transport](ref:navigator_auth.abac.otel) is the private bounded
  delivery module.

## Configuration & Parameters

Install the optional exporter before enabling it:

```bash
uv add 'navigator-auth[otel]'
```

Use one of these routing modes. `NAVAUTH_ENABLE_AUDIT_LOG=false` retains the existing
logger fallback for access decisions but suppresses OTLP and both login
outcomes.

| Primary backend | `NAVAUTH_AUDIT_OTEL_ENABLED` | Effective routing |
|---|---:|---|
| `log`, Influx, document, or SQL | `false` | Primary write only. |
| `log`, Influx, document, or SQL | `true` | Primary write plus one OTLP enqueue. |
| `otel` | either value | OTLP only; no driver, DSN, DNS lookup, or primary write. |

`NAVAUTH_AUDIT_LOGIN_FAILURES` and `NAVAUTH_AUDIT_LOGIN_SUCCESSES` are independent optional
booleans. When unset, each follows effective OTLP activation; set either to
`false` to suppress only that outcome, or `true` to write it to the configured
primary even without OTLP. Access decisions remain governed by the primary
audit setting.

For the standard Collector or Alloy profile, set `NAVAUTH_AUDIT_OTEL_TARGET=otlp`.
`NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` takes precedence and is used as supplied.
Otherwise the exporter appends `/v1/logs` once to
`NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT` (default `http://localhost:4318`). The supported
protocol is `http/protobuf`; signal-specific protocol, headers, CA certificate,
and timeout settings take precedence over their common OTLP counterparts.
Keep certificate verification enabled and use the OTLP certificate settings for
a custom CA. The audit HTTP session honors `HTTP_PROXY`, `HTTPS_PROXY`,
`NO_PROXY` and `REQUESTS_CA_BUNDLE` (the OTLP certificate settings win), and
never reads netrc, for both targets. Unprefixed `OTEL_*` variables belong to
the host application and are ignored, including those the SDK reads by itself
(headers, certificates and compression).

For direct Grafana Cloud, set `NAVAUTH_AUDIT_OTEL_TARGET=grafana_cloud` and provide a
stack HTTPS base URL ending in `/otlp`, a decimal OpenTelemetry instance ID, and
a secret-managed token with `logs:write`:

```dotenv
NAVAUTH_AUDIT_GRAFANA_OTLP_ENDPOINT=https://logs-<stack>.grafana.net/otlp
NAVAUTH_AUDIT_GRAFANA_INSTANCE_ID=<decimal-instance-id>
NAVAUTH_AUDIT_GRAFANA_API_TOKEN=<secret-managed-logs-write-token>
```

The exporter adds `/v1/logs`, producing the required `/otlp/v1/logs` suffix.
Never put a dashboard URL or an ingestion token in Grafana JSON, source control,
or diagnostic output. The Cloud profile does not merge ambient OTLP headers or
fall back to an unauthenticated collector.

OTLP records contain only fixed fields. They omit request bodies, raw URLs and
query strings, headers, cookies, credentials, free-form errors, attempted
usernames or emails, and claims. Validated actor IDs are included only for
access decisions. `client.address` is absent unless
`NAVAUTH_AUDIT_OTEL_INCLUDE_CLIENT_IP=true`, and then comes only from a validated
transport peer address. Active trace IDs and flags are snapshotted before
enqueue; baggage and the caller's live context are not retained. Keep tenant,
actor, policy, resource, and IP as structured metadata rather than Loki labels,
and enforce tenant access in the logging backend.

## Usage Examples

### OTLP-only through Collector or Alloy

```dotenv
NAVAUTH_ENABLE_AUDIT_LOG=true
NAVAUTH_AUDIT_BACKEND=otel
NAVAUTH_AUDIT_LOGIN_FAILURES=true
NAVAUTH_AUDIT_LOGIN_SUCCESSES=true
NAVAUTH_AUDIT_OTEL_TARGET=otlp
NAVAUTH_OTEL_SERVICE_NAME=navigator-auth
ENVIRONMENT=production
NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
NAVAUTH_OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
```

Keep the primary backend and set `NAVAUTH_AUDIT_OTEL_ENABLED=true` instead when the
application must write both the primary record and its OTLP copy. This example
uses the `otelcol-contrib` distribution; pin it in the deployment manifest,
for example `otel/opentelemetry-collector-contrib:0.114.0`, rather than using a
floating tag. It exposes an OTLP/HTTP logs receiver on port 4318 and forwards
to Loki's `/otlp` base with the [Collector OTLP/HTTP exporter](https://github.com/open-telemetry/opentelemetry-collector/tree/main/exporter/otlphttpexporter):

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
processors:
  batch: {}
exporters:
  otlphttp/loki:
    endpoint: http://loki:3100/otlp
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlphttp/loki]
```

Use TLS and managed credentials outside an isolated loopback deployment. In
Loki, enable native OTLP ingestion, index `service_name`, and let dots in OTLP
attribute names normalize to underscores (`event.name` becomes `event_name`).
Keep `auth_tenant`, `user_id`, policy, resource, IP, and trace data as
structured metadata; index only low-cardinality fields such as `service_name`.
Configure tenant access controls and retention independently of this
application.

### Grafana resources and alert selectors

Import the shipped dashboard, select the Loki data source, and set its Service
and Environment variables to the exact resource values. The dashboard and
rule group have independent Loki UID references: replace both occurrences in
the rule's query-A datasource and the dashboard import datasource when your
UID differs. Dashboard variables do not constrain an alert rule. Grafana Cloud
uses a Grafana-managed rule in the UI; the shipped rule group is file
provisioning format for self-hosted Grafana.

Panel 3 and the login rule count terminal `auth.login.failed` events over five
minutes per service and environment. They evaluate every minute, have no
pending delay, are Normal for no data, Error for query failures, and fire
strictly above 10 (the first firing count is 11). The five categories are
`rejected`, `rate_limited`, `invalid_request`, `mfa_refused`, and
`service_error`. Pending MFA challenges, completed sessions, and access
decisions do not match this selector. An unexpected backend error can retain
HTTP 400 while being classified as `service_error`.

Use this access-denial query for a separate rule; unlike the login rule, it
groups by tenant and actor and excludes anonymous and guard denials:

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

The login instant query is:

```logql
sum by (service_name, deployment_environment_name) (
  count_over_time(
    {service_name="navigator-auth"}
    | deployment_environment_name!=""
    | event_name="auth.login.failed"
    | auth_source="login"
    | http_route="/api/v1/login"
    | keep service_name, deployment_environment_name
    [5m]
  )
)
```

Compare the decoded SQL and OTLP records in
`tests/test_login_failure_audit.py::test_login_outcome_wire` with these
selectors before modifying panels or rules. The test is an event-fixture
reference, not proof that a deployed Loki instance received a record.

### Reproducible alert exercises

Both exercises were observed on 2026-12-26 in an isolated local stack: Grafana
12.3.0, Loki 3.5.8 and Collector contrib 0.148.0, with synthetic events sent by
the real login handler and `AuditLog` over OTLP.

| Step | Access denials (`2:7`, actor `42`) | Login failures (production) |
|---|---|---|
| Ten events, two evaluations | 10, Normal | 10, Normal; staging 1, Normal |
| Eleventh event | 11, Alerting; `3:7` stayed Normal | 11, Alerting; staging stayed Normal |
| First ten events expired | 1, Normal | 1, Normal |
| All events expired | No series, Normal (NoData) | No series, Normal (NoData) |

Panel 3 matched the login query at each step. The three MFA challenges produced
no event, and the two completed sessions (one direct, one after MFA) stayed at 2.
This does not cover a production deployment or Grafana Cloud. Repeat the
exercises after changing the rules, the selectors or the ingestion path.

1. For access denials in one environment, send ten `authorize` denials for
   actor `42` in tenant `2:7`, one in `3:7`, one allow, one anonymous denial,
   and one guard denial. Confirm no series fires at ten; add the eleventh
   matching `2:7` denial and verify only that `(auth_tenant, user_id)` pair
   fires. After the five-minute range expires, confirm recovery and the
   missing-series behavior.
2. For login failures, send ten production failures and one staging failure,
   then compare panel 3 with the query. Add one production failure and verify
   only production fires at 11, then recovers below 11. Exercise all five
   failure kinds; confirm challenges are silent and completed MFA sessions and
   access denials remain separate.

## Gotchas

`AuditLog.otel_stats()` reports local cumulative `enqueued`, `rejected`,
`dropped_full`, `failed_batches`, and `shutdown_timeouts` counters. A zero is
not proof that Loki received nothing or that the system is quiet: export may be
off, ingestion may be broken, or the selected environment may be wrong. Queue
overflow drops the incoming record, exporter retries can duplicate records, and
process loss can discard queued records.

Primary writes never share an asyncdb driver while in flight: each audit log keeps
up to four drivers for access decisions and four for login records, and runs
Influx writes off the event loop. A decision write is abandoned after 5 seconds
and reported as "Error saving policy Log". A login request waits at most 250 ms
(`login_primary_slow`); the write continues for up to 10 seconds, with at most
1000 unfinished writes (`login_primary_overflow`), and shutdown waits up to
5 seconds for them. A redirect from the OTLP endpoint is never followed and
counts as a failed batch.

The OTLP queue is bounded and asynchronous. PDP cleanup calls `aclose()` after
requests drain; standalone owners must await `aclose()` themselves. OTLP does
not make `AuditLog.query()` searchable: structured reads remain SQL-only and
require an explicit tenant. To roll back, disable `NAVAUTH_AUDIT_OTEL_ENABLED` or
restore the previous primary backend and restart. Keep the primary/SQL backend
enabled until the replacement routing and retention controls have been
independently verified.

## Related

- [Backend guide](https://github.com/phenobarbital/navigator-auth/blob/dev/documentation/audit-log.md) — backend families, tenant-scoped SQL reads, and routing.
- [Dashboard](https://github.com/phenobarbital/navigator-auth/blob/dev/examples/grafana/audit-log.dashboard.json)
- [Rule group](https://github.com/phenobarbital/navigator-auth/blob/dev/examples/grafana/audit-log.alerts.json)
- [Setup and test guide](https://github.com/phenobarbital/navigator-auth/blob/dev/examples/grafana/README.md)
