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
- Wheel extras: `test_base_install` passed. `git diff 46d98a60 -- pyproject.toml` shows the `otel` extra unchanged; the only changes are `cryptography>=45.0` (was `>=41.0`) and a new `e2e` pytest marker, so the historical `[otel]` metadata result still applies.
- Not covered by a fresh run: tenant and environment separation of the alert series, alert recovery, and the wheel build itself. The Redis suite does not test these. They stay prior observations only.

### Reconciliation with the historical entries

- The timeline table above (UTC 20:25:50 to 20:33:04) matches row for row the exercise table in `wiki/abac/audit-log-otel.md`: denials 10, 11, 1, none and production login failures 10, 11, 1, none, with staging at 1 in the first step.
- `examples/grafana/audit-log.alerts.json` has no diff since 46d98a60. The login rule is titled "Excessive login failures", has `for` 0s, `noDataState` OK (Grafana Normal), `execErrState` Error, and a threshold of `gt` 10 on reducer `last`. The wiki says "strictly above 10" and "first firing count is 11", which matches the shipped threshold. The shipped rule group sets `interval` 1m, which matches the wiki's evaluation every minute.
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

### Review addendum: FEAT-139 test contract and AC5, AC6, AC9

Run at 2027-01-02 11:46:21Z on revision f2c92a66 (same code as d44029f6; only this report differs), with a disposable Redis 7.0.15 set up as above. Each file ran separately with `pytest -rsf -q`; no test was skipped.

| File (FEAT-139 spec section 4) | Outcome |
|---|---|
| `tests/test_audit_backends.py` | 34 passed |
| `tests/test_pdp_evaluate_resource.py` | 5 passed |
| `tests/test_pdp_shutdown.py` | 2 passed |
| `tests/unit/handlers/test_owner_superuser_guard.py` | 33 passed |
| `tests/test_audit_otel.py` | 34 passed |
| `tests/test_login_failure_audit.py` | 5 passed |
| `tests/test_mfa_auth_login_integration.py` | 11 passed |
| `tests/test_mfa_verify.py` | **1 failed**, 12 passed |
| `tests/test_login_attempts.py` | 56 passed |

- **AC5: not fully met.** The base installation check (`test_base_install`) passes, but the enabled-environment contract has one failure (192 passed, 1 failed). `test_mfa_verify.py::test_routes_absent_when_disabled` expects the exclude list to be only `/auth/welcome/*`; it now also holds the two password-recovery paths. This is outside the audit and lockout code and is filed as `issue:aa71071fe308`.
- **AC6: met on prior evidence.** `wiki/abac/audit-log-otel.md` and `documentation/audit-log.md` exist. The tenant and actor isolation and the return to normal after expiry come from the 46d98a60 exercise (login recovered at 20:28:53, denials at 20:29:20) and were not re-run.
- **AC9: partially evidenced.** Login responses are unchanged with a raising or full OTLP sink (`test_login_response_unchanged_by_sink_faults`), slow or hung primary writes are covered in `tests/test_audit_otel.py`, and the lockout suite passes with Redis. No test runs lockout counting while auditing fails: the sink fault test has no lockout guard and the lockout fixture attaches no audit log (`issue:c619719782cb`). The login alert threshold (above 10 in five minutes), its five failure kinds and the silent MFA challenges rest on the shipped rule and the 46d98a60 exercise.
- Alert count change since the exercise: `AuthHandler.api_login` now audits a login proof-of-work challenge (`LoginChallengeRequired`, 401) as a `rejected` failure, so it counts toward the login alert. This applies only with `AUTH_LOGIN_DEVICE_COOKIE` enabled (off by default), so the historical counts hold for the default configuration only. No audit test covers it; whether challenges should count is open (`issue:9d5f85c4cabb`).
- Transport changes since 46d98a60: `navigator_auth/abac/otel.py` now handles an unreachable collector (fail fast, retry after 30 s) and applies only its own TLS and header settings. Event names and attributes in the diff are unchanged, so the alert selectors still apply (see the counting change above); the live delivery path was not re-exercised against a Collector. `test_login_outcome_wire` covers delivery to a loopback receiver.
- Isolation caveat: the SDD engine's own merge check (run outside these commands at about 11:45:13Z on the merged report, 62 passed, no skips) also ran the lockout tests. It had no disposable server started by this task, so it reached some other Redis, probably a local service on the host. Its identity was not checked. Those tests write short-lived keys for random synthetic users and scan lockout key names; they do not flush the database. That run is not used as evidence for any criterion here.
- Note on the store outage check above: `test_store_outage_is_503_and_not_counted` fails the user store (503, not counted); the Redis error tests cover the lockout counter store (fail open).
