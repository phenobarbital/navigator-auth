# TASK-298 — Enforce the revocation marker lifetime invariant

**Feature**: FEAT-131 — Authentication and session revocation fixes
**Discovered-from**: `issue:ccdb594dc3fc`
**Status**: done
**Spec**: `sdd/specs/navigator-auth-auth-fixes-2.spec.md`

## Context

Document the invariant at the epoch TTL declaration. Add a direct test comparing production constants so decreasing epoch TTL below binding TTL fails. Preserve deployed durations.

## Scope

Update SessionRevoker._mark_refresh_epoch and its regression coverage.

## Files to Create / Modify

| File | Action | Description |
| --- | --- | --- |
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | Enforce the revocation marker lifetime invariant |
| `tests/test_refresh_epoch.py` | MODIFY | Exercise the acceptance criteria |

## Codebase Contract

Verified edit sites in `navigator_auth/handlers/recovery/revoke.py`: SessionRevoker._mark_refresh_epoch. Use the existing test module and its fixtures. No new external dependency.

## Implementation Blueprint

1. In `navigator_auth/handlers/recovery/revoke.py`, locate `REFRESH_EPOCH_TTL =` (1 occurrence). Document the invariant at the epoch TTL declaration. Add a direct test comparing production constants so decreasing epoch TTL below binding TTL fails. Preserve deployed durations.
2. In `tests/test_refresh_epoch.py`, follow the existing pytest setup (anchor `async def test_revoke_user_marks_refresh_epoch(live_app: TestClient, epoch_redis, monkeypatch):`). Add or adapt focused assertions for the stated behavior and retain existing compatibility cases.

## Acceptance Criteria

- [ ] Document the invariant at the epoch TTL declaration. Add a direct test comparing production constants so decreasing epoch TTL below binding TTL fails. Preserve deployed durations.
- [ ] The focused suite passes from the feature checkout.

## Validation Commands

- `pytest tests/test_refresh_epoch.py -q`

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/recovery/revoke.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_refresh_epoch.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._mark_refresh_epoch"
  ]
}
```

## Completion Note

- Task: TASK-298
- Feature: navigator-auth-auth-fixes-2
- Implementation SHA: d3b098ea9ce9b9ceac1e6ea5213d909de21736c8
- Closed at (UTC): 2026-12-24T04:04:55+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 183.8s · Tokens: n/a |
