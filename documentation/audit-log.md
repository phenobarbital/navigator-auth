# PBAC Audit Log Backends

The ABAC/PBAC **Policy Decision Point** (`navigator_auth/abac/pdp.py`) records
every access decision through the pluggable `AuditLog`
(`navigator_auth/abac/audit.py`). Each `allow`/`deny` outcome is written to the
configured backend.

## Configuration

All settings live in `navigator_auth/conf.py` and are read from the environment.

| Setting             | Default          | Purpose                                                              |
|---------------------|------------------|----------------------------------------------------------------------|
| `NAVAUTH_ENABLE_AUDIT_LOG`  | `true`           | Master switch. When `false`, access decisions fall back to the logger and OTLP/login outcomes are suppressed. |
| `NAVAUTH_AUDIT_BACKEND`     | `influx`         | Which backend to use (see below).                                    |
| `NAVAUTH_AUDIT_OTEL_ENABLED` | `false`         | Adds best-effort OTLP export alongside the configured primary backend. |
| `NAVAUTH_AUDIT_OTEL_TARGET` | `otlp`           | OTLP destination profile: `otlp` or `grafana_cloud`.                 |
| `NAVAUTH_AUDIT_LOGIN_FAILURES` | follows OTLP  | Enables terminal failed-login audit records independently.            |
| `NAVAUTH_AUDIT_LOGIN_SUCCESSES` | follows OTLP | Enables completed-login audit records independently.                  |
| `NAVAUTH_AUDIT_OTEL_INCLUDE_CLIENT_IP` | `false` | Includes a validated transport peer address in OTLP records only.     |
| `NAVAUTH_AUDIT_DSN`         | `None`           | Connection DSN for SQL/document drivers. **Required** for those.     |
| `NAVAUTH_AUDIT_TABLE`       | `audit_log`      | Destination table (SQL) or collection (document/Mongo).              |
| `NAVAUTH_AUDIT_PARAMSTYLE`  | `format`         | SQL placeholder dialect for drivers not auto-detected.               |
| `INFLUX_*`          | see below        | InfluxDB credentials (host/port/database/org/token).                 |

### InfluxDB credentials (`NAVAUTH_AUDIT_BACKEND=influx`)

| Setting          | Default            |
|------------------|--------------------|
| `INFLUX_HOST`    | `localhost`        |
| `INFLUX_PORT`    | `8086`             |
| `INFLUX_DATABASE`| `navigator_audit`  |
| `INFLUX_ORG`     | `navigator`        |
| `INFLUX_TOKEN`   | *(unset)*          |

## Supported backends

The backend is selected by name and classified into one of five **families**,
each with its own write mechanism:

| `NAVAUTH_AUDIT_BACKEND`            | Family       | Write mechanism                          | Extra config    |
|---------------------------|--------------|------------------------------------------|-----------------|
| `log`                     | logger       | `logger.info(...)`                       | none            |
| `otel`                    | OTLP-only    | bounded OTLP/HTTP export; no primary write | `navigator-auth[otel]` |
| `influx`                  | time-series  | asyncdb point `write()` to `audit`       | `INFLUX_*`      |
| `mongo` / `documentdb`    | document     | asyncdb `insert(collection, record)`     | `NAVAUTH_AUDIT_DSN`     |
| `pg`, `postgres`          | SQL          | `INSERT ... VALUES ($1, $2, ...)`        | `NAVAUTH_AUDIT_DSN`     |
| `mysql`, `mysqlclient`, `mariadb` | SQL  | `INSERT ... VALUES (%s, %s, ...)`        | `NAVAUTH_AUDIT_DSN`     |
| `mssql`, `sqlite`, `duckdb` | SQL        | `INSERT ... VALUES (?, ?, ...)`          | `NAVAUTH_AUDIT_DSN`     |
| `oracle`                  | SQL          | `INSERT ... VALUES (:1, :2, ...)`        | `NAVAUTH_AUDIT_DSN`     |
| *any other asyncdb driver*| SQL          | uses `NAVAUTH_AUDIT_PARAMSTYLE` placeholders      | `NAVAUTH_AUDIT_DSN`     |

### OpenTelemetry routing and login outcomes

Install `navigator-auth[otel]` before enabling an OTLP destination. The mode
matrix is intentionally small:

| `NAVAUTH_ENABLE_AUDIT_LOG` | `NAVAUTH_AUDIT_BACKEND` | `NAVAUTH_AUDIT_OTEL_ENABLED` | Result |
|---|---|---|---|
| `false` | any | any | Logger fallback for access decisions; no exporter or login outcome. |
| `true` | an existing primary | `false` | Current primary behavior only. |
| `true` | an existing primary | `true` | One primary write plus one best-effort OTLP copy. |
| `true` | `otel` | either | OTLP only; no driver, DSN, DNS lookup, or primary write. |

When either OTLP mode is effective, unset `NAVAUTH_AUDIT_LOGIN_FAILURES` and
`NAVAUTH_AUDIT_LOGIN_SUCCESSES` each default to enabled. Set either flag explicitly to
control that outcome alone; an explicit `true` also permits that primary audit
outcome without the OTLP extra. Failed and completed logins are distinct from
access decisions. A terminal login failure is one of `rejected`,
`rate_limited`, `invalid_request`, `mfa_refused`, or `service_error`; pending
MFA challenges, redirects, intermediate backend attempts, and completed
sessions are not failed logins. Unexpected backend errors retain their HTTP
400 response where applicable, but are categorized as `service_error`.

OTLP exports only an allowlisted projection: it does not copy request bodies,
credentials, cookies, raw URLs, query parameters, free-form errors, or
identity claims. Trace identifiers are snapshotted when an active span exists;
baggage and the live context are not retained. Client IP is omitted unless
`NAVAUTH_AUDIT_OTEL_INCLUDE_CLIENT_IP=true`, and then only a validated transport peer
address is emitted. Operators must enforce tenant access in their logging
backend; metadata is not an authorization boundary.

Primary writes use up to four drivers per audit log, apart for decisions and
logins, so concurrent writes cannot close each other's connection. A decision
write is bounded to 5 seconds. A login request waits 250 ms for its record; the
write then continues in the background.

The exporter queues records locally before the primary write. Delivery is
best-effort: a full queue drops the incoming record, remote retries can create
duplicates, and process failure can lose queued records. Inspect
`AuditLog.otel_stats()` for local cumulative `enqueued`, `rejected`,
`dropped_full`, `failed_batches`, and `shutdown_timeouts` counters; they are
not a receipt from Loki. Applications that create a standalone `AuditLog` must
await `aclose()` during cleanup so its owned worker can drain. PDP-managed
instances are closed through aiohttp cleanup.

To roll back, first set `NAVAUTH_AUDIT_OTEL_ENABLED=false` (or restore the prior
primary `NAVAUTH_AUDIT_BACKEND`) and restart the application. Keep SQL selected where
durable, tenant-scoped `AuditLog.query(tenant=...)` reads are required: that
API is SQL-only and always requires a tenant. See the
[OpenTelemetry and Grafana operator guide](../wiki/abac/audit-log-otel.md)
for endpoint profiles, Collector routing, privacy, and alert exercises.

### Development / testing fallback

When `ENVIRONMENT` is `development` or `testing` **and** `NAVAUTH_AUDIT_BACKEND=influx`,
the audit log is silently downgraded to the `log` backend to avoid needing a
live InfluxDB. All other backends are honoured in every environment.

## SQL placeholder dialects

SQL drivers accept a uniform `execute(sentence, *values)` call but differ in the
bind-parameter placeholder they expect. `AuditLog` resolves this automatically
from `SQL_PARAMSTYLES`:

| Dialect     | Placeholder | Drivers                              |
|-------------|-------------|--------------------------------------|
| `numeric`   | `$1, $2`    | `pg`, `postgres` (asyncpg)           |
| `format`    | `%s`        | `mysql`, `mysqlclient`, `mariadb`    |
| `qmark`     | `?`         | `mssql`, `sqlite`, `duckdb`          |
| `named`     | `:1, :2`    | `oracle`                             |

Any SQL driver **not** in that table falls back to `NAVAUTH_AUDIT_PARAMSTYLE`
(default `format`). Set `NAVAUTH_AUDIT_PARAMSTYLE` explicitly if you point
`NAVAUTH_AUDIT_BACKEND` at a driver whose dialect differs from the default.

> **Note on Oracle / DuckDB:** these drivers have driver-specific bind
> behaviours in `asyncdb` and may require additional tuning of
> `NAVAUTH_AUDIT_PARAMSTYLE` or the target schema. `pg`/`postgres`, `mysql`, `mssql`
> and `sqlite` are the exercised SQL paths.

## Audit record schema

SQL and document backends store a flat record with these columns/fields:

| Field         | Type              | Description                                  |
|---------------|-------------------|----------------------------------------------|
| `timestamp`   | UTC datetime      | When the decision was made.                  |
| `environment` | string            | `ENVIRONMENT` (e.g. `production`).           |
| `domain`      | string            | `DOMAIN`.                                     |
| `host`        | string            | Resolved host IP of the auth service.        |
| `status`      | string            | `ALLOW` / `DENY` (the `PolicyEffect` name).  |
| `message`     | string            | The policy answer `response`.                |
| `rule`        | string \| null    | Matched policy rule, if any.                 |
| `username`    | string            | Subject username.                            |
| `user_id`     | int \| null       | Subject id.                                  |
| `tenant`      | string \| null    | Owning tenant (see *Tenant scoping* below).  |

The InfluxDB backend stores the same information as a point in the `audit`
measurement: `status` as a field, and host/region/message/answer/username/user/tenant
as tags.

## Tenant scoping & querying

Audit entries carry an optional **`tenant`** so a multi-tenant deployment can
attribute — and, crucially, read back — decisions per tenant (mirroring the
per-tenant policy scoping in `sdd/specs/per-tenant-policy-scoping.spec.md`).

### Writing with a tenant

`AuditLog.log()` accepts a keyword-only `tenant`; it is threaded to every write
family (SQL column, document field, influx tag, logger message). It is optional,
so existing PDP callers (`log(answer, status, user)`) are unaffected.

```python
await audit.log(answer, status, user, tenant="acme")
```

### Reading back — `AuditLog.query()`

```python
rows = await audit.query(
    tenant="acme",                 # REQUIRED — always constrains the read
    status="DENY",                 # optional equality filters
    user_id=42, username="alice", rule="rule-1",
    since=start, until=end,        # optional inclusive timestamp range
    limit=100, offset=0,           # pagination (newest first)
)
```

- **`tenant` is mandatory** and is always the first `WHERE` predicate — a query
  can never span tenants (passing `tenant=None` raises `ValueError`).
- Structured `query()` is implemented for **SQL backends only**. For the
  `influx`, `mongo`/`documentdb` and `log` families it logs a warning and returns
  `[]` (those stores remain write-only through this API — query them directly).
- Reads are **best-effort**: driver errors are caught, logged, and surface as `[]`,
  consistent with the write side.

## Examples

### Log only (no external dependency)

```bash
NAVAUTH_AUDIT_BACKEND=log
```

### PostgreSQL

```bash
NAVAUTH_AUDIT_BACKEND=pg
NAVAUTH_AUDIT_DSN=postgres://user:pass@localhost:5432/navigator
NAVAUTH_AUDIT_TABLE=audit_log
```

```sql
CREATE TABLE audit_log (
    timestamp   timestamptz NOT NULL,
    environment text,
    domain      text,
    host        text,
    status      text,
    message     text,
    rule        text,
    username    text,
    user_id     integer,
    tenant      text
);

-- Speeds up the tenant-scoped, newest-first reads issued by AuditLog.query().
CREATE INDEX idx_audit_log_tenant_ts ON audit_log (tenant, timestamp DESC);
```

> **Migration (existing deployments).** The `tenant` column is additive and
> nullable, so adding it is non-breaking:
>
> ```sql
> ALTER TABLE audit_log ADD COLUMN tenant text;
> CREATE INDEX idx_audit_log_tenant_ts ON audit_log (tenant, timestamp DESC);
> ```
>
> DDL/migrations are owned by the consuming service — `navigator-auth` does not
> manage them.

### MySQL / MariaDB

```bash
NAVAUTH_AUDIT_BACKEND=mysql
NAVAUTH_AUDIT_DSN=mysql://user:pass@localhost:3306/navigator
```

### MongoDB

```bash
NAVAUTH_AUDIT_BACKEND=mongo
NAVAUTH_AUDIT_DSN=mongodb://user:pass@localhost:27017/navigator
NAVAUTH_AUDIT_TABLE=audit_log            # used as the collection name
```

### InfluxDB (production default)

```bash
NAVAUTH_AUDIT_BACKEND=influx
INFLUX_HOST=influx.internal
INFLUX_PORT=8086
INFLUX_DATABASE=navigator_audit
INFLUX_ORG=navigator
INFLUX_TOKEN=***
```

### Unlisted SQL driver

```bash
NAVAUTH_AUDIT_BACKEND=some_new_sql_driver
NAVAUTH_AUDIT_DSN=...
NAVAUTH_AUDIT_PARAMSTYLE=qmark           # tell AuditLog which placeholder to emit
```

## Implementation notes

- `resolve_paramstyle(backend, default)` — maps a driver name to its dialect.
- `build_placeholders(paramstyle, count)` — renders the bind placeholders.
- `build_insert(table, record, paramstyle)` — assembles the `INSERT` `(sql, values)`
  pair.
- `build_select(table, conditions, paramstyle, *, order_by, descending, limit,
  offset)` — assembles the `SELECT` `(sql, values)` pair for `query()`; each
  condition is a `(column, operator, value)` triple with the value bound as a
  placeholder, `LIMIT`/`OFFSET` inlined as coerced ints.

These helpers are pure and unit-tested in
`tests/test_audit_backends.py` (no live database required). Driver I/O is
exercised in integration tests.
