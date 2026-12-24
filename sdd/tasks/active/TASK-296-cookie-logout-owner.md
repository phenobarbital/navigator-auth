# TASK-296 — Recover cookie logout ownership from the stored session

**Feature**: FEAT-131 — Authentication and session revocation fixes
**Discovered-from**: `issue:255fda878e0d`
**Status**: pending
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
