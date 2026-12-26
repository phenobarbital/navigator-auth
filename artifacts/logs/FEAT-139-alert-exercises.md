# FEAT-139 host-deferred checks (2026-12-26)

Synthetic data only. Stack: Grafana 12.3.0, Loki 3.5.8, otelcol-contrib 0.148.0, loopback ports, removed afterwards.
Rules: shipped `examples/grafana/audit-log.alerts.json` unchanged; denial rule built from the query in `wiki/abac/audit-log-otel.md`.
Login events came from `AuthHandler.api_login` with fake backends; decisions from `AuditLog.log`.

- TASK-352: wheel built; `[otel]` metadata correct; clean venvs without the extra (35 passed) and with it (36 passed).
- TASK-354: `tests/test_audit_otel.py::test_base_install` passed in the clean venv without the extra.
- TASK-358: alert timeline below.

| UTC | Step | Denials 2:7/42 | Login production | Staging | Rules |
|---|---|---|---|---|---|
| 20:25:50 | ten events | 10 | 10 | 1 | all Normal |
| 20:26:54 | eleventh event | 11 | 11 | 1 | Alerting only for 2:7/42 and production |
| 20:28:53 | first ten expired | 1 | 1 | 0 | login recovered (denials at 20:29:20) |
| 20:33:04 | all expired | none | none | none | Normal (NoData) |

Failure kinds at the peak: rejected 3, invalid_request 2, rate_limited 2, mfa_refused 2, service_error 2.
Three MFA challenges emitted nothing. Successes stayed at 2 (direct and MFA). Nothing dropped, rejected or failed.
The wheel checks ran before origin/dev was merged; the feature tests were rerun after the merge.
