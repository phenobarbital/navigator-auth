# TASK-299 — Share creation of the session Redis client

**Feature**: FEAT-131 — Authentication and session revocation fixes
**Discovered-from**: `issue:61dc0c6ca867`
**Status**: done
**Spec**: `sdd/specs/navigator-auth-auth-fixes-2.spec.md`

## Context

Extract a private client factory using the configured session storage pool. Replace repeated construction in logout, renewal, login and availability checks. Preserve exception mapping at each caller, lazy imports and existing client lifecycle. Exercise the successful and missing-pool paths.

## Scope

Update AuthHandler._require_session_store, AuthHandler._drop_refresh_bindings, AuthHandler.api_refresh_token, AuthHandler.finalize_login and its regression coverage.

## Files to Create / Modify

| File | Action | Description |
| --- | --- | --- |
| `navigator_auth/auth.py` | MODIFY | Share creation of the session Redis client |
| `tests/test_basic_auth.py` | MODIFY | Exercise the acceptance criteria |

## Codebase Contract

Verified edit sites in `navigator_auth/auth.py`: AuthHandler._require_session_store, AuthHandler._drop_refresh_bindings, AuthHandler.api_refresh_token, AuthHandler.finalize_login. Use the existing test module and its fixtures. No new external dependency.

## Implementation Blueprint

1. In `navigator_auth/auth.py`, locate `async def _require_session_store(` (1 occurrence). Extract a private client factory using the configured session storage pool. Replace repeated construction in logout, renewal, login and availability checks. Preserve exception mapping at each caller, lazy imports and existing client lifecycle. Exercise the successful and missing-pool paths.
2. In `tests/test_basic_auth.py`, follow the existing pytest setup (anchor `async def test_successful_login_json(live_app: TestClient):`). Add or adapt focused assertions for the stated behavior and retain existing compatibility cases.

## Acceptance Criteria

- [ ] Extract a private client factory using the configured session storage pool. Replace repeated construction in logout, renewal, login and availability checks. Preserve exception mapping at each caller, lazy imports and existing client lifecycle. Exercise the successful and missing-pool paths.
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
    "sym:navigator_auth/auth.py#AuthHandler._require_session_store",
    "sym:navigator_auth/auth.py#AuthHandler._drop_refresh_bindings",
    "sym:navigator_auth/auth.py#AuthHandler.api_refresh_token",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login"
  ]
}
```

## Completion Note

- Task: TASK-299
- Feature: navigator-auth-auth-fixes-2
- Implementation SHA: 2b17e19373f7690ea712764ba0d1851d56abee21
- Closed at (UTC): 2026-12-24T04:04:55+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: ergo · Backend: nova · Model: us.amazon.ergo-1.0 · Attempts: 1 · Duration: 125.2s · Tokens: 965388 in / 24163 out |
