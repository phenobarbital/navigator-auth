---
type: feature
base_branch: dev
tags: [audit, login, ledger-fix]
docs:
  policy: none
---

# Feature Specification: Audit and lockout acceptance evidence

**Feature ID**: FEAT-160
**Date**: 2027-01-02
**Status**: approved

## 1. Motivation and goals

The ledger describes missing FEAT-139 host checks. The alert and packaging report is now tracked, but it contains no measured Redis lockout results. Reconcile actual observations against the original requirements.

Out of scope — Application, test, dashboard, alert rule or configuration changes. Do not send events to external services or use shared Redis data.

## 2. Architectural design

Use the existing test fixtures and append sanitized evidence to the tracked report. Confirm the test process targets an isolated Redis via REDIS_AUTH_URL before running it. Run on synthetic data only. The original issue has no files field entries. Its about references guide validation but cannot satisfy ledger diff evidence. Leave ledger closure to a separate evidence check.

## 3. Module breakdown

### M1 — Verify Redis lockout accounting and reconcile the alert evidence

`issue:d211ae6728f1`

FEAT-139 AC5, AC6 and AC9 need traceable validation. Commit 46d98a60 already records the isolated alert timeline and packaging checks. The current lockout suite skips when its pool cannot reach Redis. Append a dated, sanitized verification section to the tracked report. Use a disposable local Redis instance and the current tests, including the audit fault matrix. Reconcile the historical wheel and alert results against their recorded revision, the shipped rule and the wiki. Repeat only missing or invalidated checks in isolation. Keep historical and fresh observations distinct.

- `artifacts/logs/FEAT-139-alert-exercises.md` — Append the verified lockout totals and provenance for each previously deferred check.

### Interface skeletons

- `tests/test_login_attempts.py:65` — `async def pool():`
- `tests/test_login_attempts.py:978` — `async def test_login_locks_with_429_and_retry_after(login_app):`
- `tests/test_login_attempts.py:1006` — `async def test_backend_loop_counts_one_failure_and_locks(login_app):`
- `tests/test_login_failure_audit.py:707` — `async def test_login_response_unchanged_by_sink_faults(monkeypatch: pytest.MonkeyPatch) -> None:`
- `tests/test_audit_otel.py:1012` — `async def test_base_install(monkeypatch: pytest.MonkeyPatch) -> None:`

## 4. Test specification

- M1 — Check 429 with Retry-After, one failure per request, counter reset, store outage and audit sink failures. Compare both alert thresholds, tenant and environment separation, recovery and wheel extras against the existing report. Never count Redis skips as success.

### Validation Contract

tests:
- tests/test_login_attempts.py
- tests/test_login_failure_audit.py
- tests/test_audit_otel.py::test_base_install
markers: none

## 5. Acceptance criteria

- [ ] AC1 — Both Redis lockout and audit fault tests actually execute and pass. The report names the tested revision, UTC date, versions, commands, pass/skip totals and evidence for each acceptance criterion. Record any unmet prerequisite as blocked and leave the task incomplete.

## 6. Codebase contract

### Verified imports

- `import redis.asyncio as aioredis` at `tests/test_login_attempts.py:15`
- `from navigator_auth import conf` at `tests/test_login_attempts.py:19`

### Does NOT Exist

- The tracked report has no Redis lockout totals. Its existing alert table cannot establish current Redis coverage.

### Edit Sites (Blueprint Anchors)

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `artifacts/logs/FEAT-139-alert-exercises.md` | MODIFY | `The wheel checks ran before origin/dev was merged; the feature tests were rerun after the merge.` | `artifacts/logs/FEAT-139-alert-exercises.md:20` | 1 |

## 7. Implementation constraints

Preserve all historical records. Never record URLs, credentials, personal identifiers, cookies, raw traces or request bodies. If an isolated service is unavailable, report the missing check. Do not change the shared environment. No new dependencies or public interfaces.

## Worktree Strategy

Use `feat-FEAT-160-fixgroup-14b0e72be62c` from origin/dev. Serialize writers to the same module. Run each test file separately.

## 8. Open questions

None.

## 9. Design research

Skipped under the repository reviewer setting.

## 10. Documentation

Append only to the existing FEAT-139 evidence report.
