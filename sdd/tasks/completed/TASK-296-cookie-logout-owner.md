# TASK-296 — Recover cookie logout ownership from the stored session

**Feature**: FEAT-131 — Authentication and session revocation fixes
**Discovered-from**: `issue:255fda878e0d`
**Status**: done
**Spec**: `sdd/specs/navigator-auth-auth-fixes-2.spec.md`

## Context

When user decoding fails, recover the user_id from the server-side session row using the existing ownership conventions. Delete only a matching binding before forgetting the session. Test a malformed serialized user, a valid stored owner and a foreign binding.

## Scope

Update AuthHandler.api_logout and its regression coverage.

## Files to Create / Modify

| File | Action | Description |
| --- | --- | --- |
| `navigator_auth/auth.py` | MODIFY | Recover cookie logout ownership from the stored session |
| `tests/test_basic_auth.py` | MODIFY | Exercise the acceptance criteria |

## Codebase Contract

Verified edit sites in `navigator_auth/auth.py`: AuthHandler.api_logout. Use the existing test module and its fixtures. No new external dependency.

## Implementation Blueprint

1. In `navigator_auth/auth.py`, locate `user = await self.get_session_user(session) if session else None` (1 occurrence). When user decoding fails, recover the user_id from the server-side session row using the existing ownership conventions. Delete only a matching binding before forgetting the session. Test a malformed serialized user, a valid stored owner and a foreign binding.
2. In `tests/test_basic_auth.py`, follow the existing pytest setup (anchor `async def test_successful_login_json(live_app: TestClient):`). Add or adapt focused assertions for the stated behavior and retain existing compatibility cases.

## Acceptance Criteria

- [ ] When user decoding fails, recover the user_id from the server-side session row using the existing ownership conventions. Delete only a matching binding before forgetting the session. Test a malformed serialized user, a valid stored owner and a foreign binding.
- [ ] The focused suite passes from the feature checkout.

## Validation Commands

- `pytest tests/test_basic_auth.py -q`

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
      "path": "tests/test_basic_auth.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.api_logout"
  ]
}
```

## Completion Note

- Task: TASK-296
- Feature: navigator-auth-auth-fixes-2
- Implementation SHA: f212cf6d453be367c926f71a392fb6682b54eb39
- Closed at (UTC): 2026-12-24T03:56:51+00:00
- Fix commits: ff16215221d6cde05a213656940eeb2afb895d3f

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| review_fix | session user lookup kept inside a catch-all handler; feedback coder-feedback:58e315a97b43379c33c48ae9; 203 passed |
| seat_summary | Seat: kimi · Backend: nova · Model: moonshotai.kimi-k2.5 · Attempts: 1 · Duration: 223.7s · Tokens: 1643755 in / 5097 out |
