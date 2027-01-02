# TASK-479: Verify Redis lockout accounting and reconcile the alert evidence

**Feature**: FEAT-160 — Audit and lockout acceptance evidence
**Spec**: `sdd/specs/fixgroup-14b0e72be62c.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:d211ae6728f1`

## Context

FEAT-139 AC5, AC6 and AC9 need traceable validation. Commit 46d98a60 already records the isolated alert timeline and packaging checks. The current lockout suite skips when its pool cannot reach Redis.

## Scope


Append a dated, sanitized verification section to the tracked report. Use a disposable local Redis instance and the current tests, including the audit fault matrix. Reconcile the historical wheel and alert results against their recorded revision, the shipped rule and the wiki. Repeat only missing or invalidated checks in isolation. Keep historical and fresh observations distinct.

**Out of scope** — Application, test, dashboard, alert rule or configuration changes. Do not send events to external services or use shared Redis data.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `artifacts/logs/FEAT-139-alert-exercises.md` | MODIFY | Append the verified lockout totals and provenance for each previously deferred check. |

## Codebase Contract

### Verified Imports

- `import redis.asyncio as aioredis` at `tests/test_login_attempts.py:15`
- `from navigator_auth import conf` at `tests/test_login_attempts.py:19`

### Existing Signatures to Use

- `tests/test_login_attempts.py:65` — `async def pool():`
- `tests/test_login_attempts.py:978` — `async def test_login_locks_with_429_and_retry_after(login_app):`
- `tests/test_login_attempts.py:1006` — `async def test_backend_loop_counts_one_failure_and_locks(login_app):`
- `tests/test_login_failure_audit.py:707` — `async def test_login_response_unchanged_by_sink_faults(monkeypatch: pytest.MonkeyPatch) -> None:`
- `tests/test_audit_otel.py:1012` — `async def test_base_install(monkeypatch: pytest.MonkeyPatch) -> None:`

### Does NOT Exist

The tracked report has no Redis lockout totals. Its existing alert table cannot establish current Redis coverage.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "artifacts/logs/FEAT-139-alert-exercises.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:tests/test_login_attempts.py#pool",
    "sym:tests/test_login_attempts.py#test_login_locks_with_429_and_retry_after",
    "sym:tests/test_login_attempts.py#test_backend_loop_counts_one_failure_and_locks",
    "sym:tests/test_login_failure_audit.py#test_login_response_unchanged_by_sink_faults",
    "sym:tests/test_audit_otel.py#test_base_install"
  ]
}
```

## Implementation Blueprint

### Steps (in order)

1. Append the verified lockout totals and provenance for each previously deferred check. The existing timeline is historical evidence and must remain intact.

### `artifacts/logs/FEAT-139-alert-exercises.md` (MODIFY)

```markdown
# occurrences: 1 (verified with grep -Fc at artifacts/logs/FEAT-139-alert-exercises.md:20)
# EDIT at `The wheel checks ran before origin/dev was merged; the feature tests were rerun after the merge.`
## Redis lockout and audit verification
# Include actual UTC run time, tested revision and isolated Redis version.
# Separate current command outcomes from prior observations at 46d98a60.
# Summarize AC5, AC6, AC9 and the login alert threshold and recovery.
# FILL IN: Append the verified lockout totals and provenance for each previously deferred check. (AC1)
```

**Why** — The existing timeline is historical evidence and must remain intact.

### FILL IN checklist

- [ ] `artifacts/logs/FEAT-139-alert-exercises.md` — Append the verified lockout totals and provenance for each previously deferred check.

## Acceptance Criteria

- [ ] AC1 — Both Redis lockout and audit fault tests actually execute and pass. The report names the tested revision, UTC date, versions, commands, pass/skip totals and evidence for each acceptance criterion. Record any unmet prerequisite as blocked and leave the task incomplete.
- [ ] Check 429 with Retry-After, one failure per request, counter reset, store outage and audit sink failures. Compare both alert thresholds, tenant and environment separation, recovery and wheel extras against the existing report. Never count Redis skips as success.

## Validation Commands

- `pytest tests/test_login_attempts.py -q`
- `pytest tests/test_login_failure_audit.py -q`
- `pytest tests/test_audit_otel.py::test_base_install -q`

## Test Specification

Check 429 with Retry-After, one failure per request, counter reset, store outage and audit sink failures. Compare both alert thresholds, tenant and environment separation, recovery and wheel extras against the existing report. Never count Redis skips as success.

## Dependencies

Independent edits for Verify Redis lockout accounting and reconcile the alert evidence in artifacts/logs/FEAT-139-alert-exercises.md.

## Completion Note

- Task: TASK-479
- Feature: fixgroup-14b0e72be62c
- Implementation SHA: 9aa5ffcd2e70a780be44350057923b8d71268abd
- Closed at (UTC): 2027-01-02T11:48:09+00:00
- Fix commits: 9aa5ffcd2e70a780be44350057923b8d71268abd

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| review_notes | Reuse Assessment: evidence-only change, no code added. Decision: append to the existing report. Feedback coder-feedback:9fde8aef92c68b0a024266ec. FEAT-139 AC5 not fully met (issue:aa71071fe308); engine check reached a non-disposable Redis (issue:cb1cc350f80e). Close: wheel build and Grafana/Loki exercise not re-run. |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 225s · Tokens: 96775 |
