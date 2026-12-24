# TASK-297 — Use the same epoch namespace for reads, watches and writes

**Feature**: FEAT-131 — Authentication and session revocation fixes
**Discovered-from**: `issue:c9836d417362`
**Status**: done
**Spec**: `sdd/specs/navigator-auth-auth-fixes-2.spec.md`

## Context

Reuse REFRESH_EPOCH_PREFIX from recovery/revoke.py in the read and WATCH. Verify both operations target the exact key written by the revoker, including revocation during rotation.

## Scope

Update AuthHandler._refresh_revoked, AuthHandler._unbound_refresh_exchange and its regression coverage.

## Files to Create / Modify

| File | Action | Description |
| --- | --- | --- |
| `navigator_auth/auth.py` | MODIFY | Use the same epoch namespace for reads, watches and writes |
| `tests/test_refresh_epoch.py` | MODIFY | Exercise the acceptance criteria |

## Codebase Contract

Verified edit sites in `navigator_auth/auth.py`: AuthHandler._refresh_revoked, AuthHandler._unbound_refresh_exchange. Use the existing test module and its fixtures. No new external dependency.

## Implementation Blueprint

1. In `navigator_auth/auth.py`, locate `epoch = await conn.get` (1 occurrence). Reuse REFRESH_EPOCH_PREFIX from recovery/revoke.py in the read and WATCH. Verify both operations target the exact key written by the revoker, including revocation during rotation.
2. In `tests/test_refresh_epoch.py`, follow the existing pytest setup (anchor `async def test_revoke_user_marks_refresh_epoch(live_app: TestClient, epoch_redis, monkeypatch):`). Add or adapt focused assertions for the stated behavior and retain existing compatibility cases.

## Acceptance Criteria

- [ ] Reuse REFRESH_EPOCH_PREFIX from recovery/revoke.py in the read and WATCH. Verify both operations target the exact key written by the revoker, including revocation during rotation.
- [ ] The focused suite passes from the feature checkout.

## Validation Commands

- `pytest tests/test_refresh_epoch.py -q`

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_refresh_epoch.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler._refresh_revoked",
    "sym:navigator_auth/auth.py#AuthHandler._unbound_refresh_exchange"
  ]
}
```

## Completion Note

- Task: TASK-297
- Feature: navigator-auth-auth-fixes-2
- Implementation SHA: d35b29c24670aaa124db19b3329bbeb886710e3d
- Closed at (UTC): 2026-12-24T04:00:32+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 157.7s · Tokens: n/a |
