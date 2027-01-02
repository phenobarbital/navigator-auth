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

## Redis lockout and audit verification (TASK-479, 2027-01-02)

Fresh observations below come from the commands listed here. Prior observations are the historical entries above, recorded at 46d98a60 and not re-run.

### Fresh run: conditions

- Capture time: `date -u` returned 2027-01-02 11:43:29Z. Every command below ran before that capture.
- Tested revision: HEAD d44029f6 on branch `feat-FEAT-160-fixgroup-14b0e72be62c--TASK-479-a1-bfc15969ac644981a1c017be5bb1ae59`. `navigator_auth` was confirmed to import from this worktree.
- Redis: `redis-server` 7.0.15, run from a symlink to the `/usr/bin/redis-check-rdb` multi-call binary. It bound to 127.0.0.1:6379 with `--save ''`, `--appendonly no` and a temporary data directory. `redis-cli ping` returned PONG and `redis_version:7.0.15`. Each run was stopped with `shutdown nosave`.
- Test target: `conf.REDIS_AUTH_URL` parses to host localhost, port 6379, db 1, no password. The URL and any credential are not recorded. The server was fresh and disposable, so no shared Redis data was used.
- Python 3.11.15, pytest 9.1.1, redis-py 5.2.1, from the shared `.venv` (read-only use, nothing installed). `PYTHONPATH` pointed at the worktree.
- One invocation used `-p no:logging`. It collected no tests (exit 4), so it was discarded and the runs were repeated without that flag.

### Fresh run: command outcomes

| Command | Outcome |
|---|---|
| `pytest -rs -q tests/test_login_attempts.py` | 56 passed, 0 skipped, exit 0 |
| `pytest -rs -q tests/test_login_failure_audit.py` | 5 passed, 0 skipped, exit 0 |
| `pytest -rs -q tests/test_audit_otel.py::test_base_install` | 1 passed, exit 0 |
| Isolated `-k` run of 10 lockout checks in `tests/test_login_attempts.py` (`-rA`) | 10 passed, 46 deselected |
| Isolated `tests/test_login_failure_audit.py` run (`-rA`, Redis up) | 5 passed: test_login_outcomes, test_login_audit_lifecycle, test_login_completed_once, test_login_response_unchanged_by_sink_faults, test_login_outcome_wire |
| Isolated `tests/test_audit_otel.py::test_base_install` (`-rA`) | 1 passed |

No skip was counted as a pass. No run reported a skip.

### Fresh run: acceptance evidence

- 429 with Retry-After: `test_login_locks_with_429_and_retry_after` passed. It asserts 429, `0 < Retry-After <= 30`, `X-AUTH-CODE: too_many_attempts`, and that `open_session` is not awaited.
- One failure per request: `test_backend_loop_counts_one_failure_and_locks` passed. Three backend-loop attempts return 403 and the fourth returns 429 with Retry-After. `test_tenth_failure_locks_untrusted_only` also passed.
- Counter reset: `test_right_password_resets_and_logs_in` and `test_success_resets_the_client_counter` passed.
- Store outage: `test_store_outage_is_503_and_not_counted`, `test_redis_error_fails_open` and `test_device_mode_redis_error_fails_open` passed.
- Audit sink failures: `test_login_response_unchanged_by_sink_faults` passed.
- Wheel extras: `test_base_install` passed. `pyproject.toml` at the tested revision still declares the `otel = [` extra.
- Not covered by a fresh run: tenant and environment separation of the alert series, alert recovery, and the wheel build itself. The Redis suite does not test these. They stay prior observations only.

### Reconciliation with the historical entries

- The timeline table above (UTC 20:25:50 to 20:33:04) matches row for row the exercise table in `wiki/abac/audit-log-otel.md`: denials 10, 11, 1, none and production login failures 10, 11, 1, none, with staging at 1 in the first step.
- `examples/grafana/audit-log.alerts.json` has no diff since 46d98a60. The login rule is titled "Excessive login failures", has `for` 0s, `noDataState` OK (Grafana Normal), `execErrState` Error, and a threshold of `gt` 10 on reducer `last`. The wiki says "strictly above 10" and "first firing count is 11", which matches the shipped threshold. The wiki's "every minute" evaluation interval is not checked here, because the interval is not a per-rule field in the shipped JSON.
- The shipped login expression groups by `service_name` and `deployment_environment_name`, which gives environment separation. The wiki denial query groups by `auth_tenant` and `user_id`, which gives tenant separation. The denial query is not in the shipped file, so its threshold of 11 rests only on the historical exercise.
- Wiki drift since 46d98a60: commit 03e289ed renamed the audit and OTEL settings with a `NAVAUTH_` prefix. The historical exercise used the pre-rename names. No changed line in the wiki diff touches the alert selectors, thresholds, NoData or tenant text. Any repeat of the exercise must use the current `NAVAUTH_` names.
- The historical commit 46d98a60 is confirmed to add 20 lines to `artifacts/logs/FEAT-139-alert-exercises.md`, and that file has no diff since then.

### Prior observations at 46d98a60 (not re-run)

- TASK-352: the wheel was built, `[otel]` metadata was correct, and clean venvs passed 35 tests without the extra and 36 with it. This was not repeated here.
- TASK-354: `tests/test_audit_otel.py::test_base_install` passed in a clean venv without the extra. The fresh pass above was in the shared `.venv`, so it is separate evidence.
- TASK-358 alert exercise: Grafana 12.3.0, Loki 3.5.8 and otelcol-contrib 0.148.0 on loopback. No stack was started here, so these results are historical only.

### Blocked or not re-run

- Grafana and Loki alert exercises: not re-run, because no external stack was started.
- Wheel build and clean-venv checks: not re-run (not in the validation commands and would have to install).
- Tenant and environment separation, and alert recovery, from the Redis suite: not covered by these tests.
