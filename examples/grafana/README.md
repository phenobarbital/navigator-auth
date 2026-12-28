# Navigator Auth audit dashboard

[Dashboard JSON](audit-log.dashboard.json) · [Alert group JSON](audit-log.alerts.json) · [FEAT-139 event contract](../../sdd/specs/audit-log-otel.spec.md)

These resources expect the OTLP events specified in FEAT-139. The current text logger alone
cannot populate them. **Check a real event in Explore before treating a zero as evidence of no failures.**
A zero can also mean that export is disabled, ingestion stopped or the selected environment is wrong.

## Connect the data source

Use one Loki data source with [native OTLP ingestion and structured metadata](https://grafana.com/docs/loki/latest/send-data/otel/).
Expect `service_name` as an indexed label. The queries filter on `deployment_environment_name`,
`event_name`, `auth_source`, `auth_failure_kind` and `http_route` after Loki normalizes dots
to underscores. Avoid indexing usernames, IDs, IPs or trace IDs.

The following settings are proposed for the FEAT-139 implementation. Keep the current primary by
setting `NAVAUTH_AUDIT_OTEL_ENABLED=true` instead of changing `NAVAUTH_AUDIT_BACKEND`. For OTLP alone use the following settings.

```dotenv
NAVAUTH_ENABLE_AUDIT_LOG=true
NAVAUTH_AUDIT_BACKEND=otel
NAVAUTH_AUDIT_LOGIN_SUCCESSES=true
NAVAUTH_AUDIT_LOGIN_FAILURES=true
NAVAUTH_OTEL_SERVICE_NAME=navigator-auth
ENVIRONMENT=production
NAVAUTH_AUDIT_OTEL_TARGET=otlp
NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
NAVAUTH_OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
```

For the **Collector or Alloy** path, configure a logs pipeline to send to Loki's `/otlp` base
or the Grafana Cloud gateway. Keep upstream credentials in the collector. Use TLS outside loopback.

For **direct Grafana Cloud**, switch to `NAVAUTH_AUDIT_OTEL_TARGET=grafana_cloud`. Copy the
[stack OTLP endpoint](https://grafana.com/docs/grafana-cloud/send-data/otlp/send-data-otlp/)
ending in `/otlp` into `NAVAUTH_AUDIT_GRAFANA_OTLP_ENDPOINT` and the OpenTelemetry instance ID into
`NAVAUTH_AUDIT_GRAFANA_INSTANCE_ID`. Inject `NAVAUTH_AUDIT_GRAFANA_API_TOKEN` from a secret manager with
[logs:write](https://grafana.com/docs/grafana-cloud/security-and-account-management/authentication-and-permissions/access-policies/).
The exporter adds `/v1/logs`. Keep ingestion credentials out of both Grafana JSON files.

## Import the dashboard

1. Open **Dashboards → New → Import** and upload [audit-log.dashboard.json](audit-log.dashboard.json).
2. Select the Loki data source at the **Audit logs** prompt. Keep dashboard UID `navigator-auth-audit` for the alert link.
3. Set **Service** and **Environment** to the exact resource values. The defaults are `navigator-auth` and `production`.
4. Check the totals over the selected time range. The alert panel and trends use rolling five-minute counts. The alert panel ends at the dashboard's selected end time. Use **now** to compare with the current evaluation.

A completed session emits `auth.login.succeeded` once, including after MFA. Pending challenges,
redirects and intermediate backend retries generate neither outcome. `auth.login.failed` covers
terminal failures at `/api/v1/login`. Inspect the cause panel for `rejected`, `rate_limited`,
`invalid_request`, `mfa_refused` and `service_error`. Access decisions use their own event.

## Enable the separate alert

The dashboard import creates panels only. The rule evaluates once a minute with no pending delay.
It fires above **10 failed logins in 5 minutes** per service and environment, across all replicas.
It counts all five categories, including storage outages. Investigate the breakdown before
assuming a credential attack. No matching series is normal. Query errors enter Error state.
Monitor ingestion separately. Route `component=authentication` and `severity=warning` through
your existing notification policy. The examples contain no recipients or contact point secrets.

### Self-hosted Grafana

1. In a deployment copy of [audit-log.alerts.json](audit-log.alerts.json), set `orgId` and replace
   both occurrences of the Loki **UID** (default `loki`) in query A. Keep the datasource type `loki`.
   Adjust the service selector if needed. Dashboard variables do not affect the rule.
2. Place the rule file in Grafana's `provisioning/alerting/` directory and reload provisioning
   or restart Grafana. See [file provisioning](https://grafana.com/docs/grafana/latest/alerting/set-up/provision-alerting-resources/file-provisioning/).
3. Confirm **Navigator Auth → Excessive login failures** is healthy and links to panel 3.
   The rule is managed by its file. Changing the threshold requires adjusting condition B
   and the panel's red threshold (the first firing integer, 11 by default).

### Grafana Cloud or manual setup

Create a [Grafana-managed alert](https://grafana.com/docs/grafana/latest/alerting/alerting-rules/create-grafana-managed-rule/)
in the UI. Choose the same Loki source and use one of these **instant** query-A
expressions. The login query is independent from access denials; configure a
separate rule for the denial query when it is an operational signal.

```logql
sum by (service_name, deployment_environment_name) (count_over_time({service_name="navigator-auth"} | deployment_environment_name!="" | event_name="auth.login.failed" | auth_source="login" | http_route="/api/v1/login" | keep service_name, deployment_environment_name [5m]))
```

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

The denial query deliberately excludes anonymous and guard decisions: their
source is not `authorize`, or they have no actor or tenant pair. Do not index
the tenant or actor as Loki labels; they remain structured metadata.

Set B to **Threshold → A is above 10**, use B as the condition, select an evaluation group
with interval **1m**, pending **0s**, no data **Normal** and execution errors **Error**. Apply
the labels above. Link it to panel 3 of the imported dashboard. The rule group JSON uses
Grafana's file provisioning format, which Grafana Cloud does not support.

## Verify with synthetic events in an isolated stack

Within five minutes, ingest ten failures in production and one in staging, one completed login
and one access denial. Verify neither environment fires. Add one production failure. Check
that only production fires, panel 3 shows 11, and the success count is unchanged. Check
recovery after expiration and the next evaluations. Confirm the alert link points to the right
environment by matching the alert labels to the dashboard filters.
