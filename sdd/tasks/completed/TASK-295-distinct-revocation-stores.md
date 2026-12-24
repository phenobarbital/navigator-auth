# TASK-295 — Keep unidentified revocation stores distinct

**Feature**: FEAT-131 — Authentication and session revocation fixes
**Discovered-from**: `issue:0f459ac51917`
**Status**: done
**Spec**: `sdd/specs/navigator-auth-auth-fixes-2.spec.md`

## Context

Use object identity when neither host nor socket path identifies a pool. Verify two distinct endpoint-less storages are consulted when only the second reports revocation. Keep deduplication for known equivalent stores.

## Scope

Update AuthHandler._token_is_revoked and its regression coverage.

## Files to Create / Modify

| File | Action | Description |
| --- | --- | --- |
| `navigator_auth/auth.py` | MODIFY | Keep unidentified revocation stores distinct |
| `tests/test_jti_revocation_failures.py` | MODIFY | Exercise the acceptance criteria |

## Codebase Contract

Verified edit sites in `navigator_auth/auth.py`: AuthHandler._token_is_revoked. Use the existing test module and its fixtures. No new external dependency.

## Implementation Blueprint

1. In `navigator_auth/auth.py`, locate `kwargs = storage.redis.connection_pool.connection_kwargs` (1 occurrence). Use object identity when neither host nor socket path identifies a pool. Verify two distinct endpoint-less storages are consulted when only the second reports revocation. Keep deduplication for known equivalent stores.
2. In `tests/test_jti_revocation_failures.py`, follow the existing pytest setup (anchor `async def test_middleware_outage_never_authenticates(public: bool, caplog: pytest.LogCaptureFixture) -> None:`). Add or adapt focused assertions for the stated behavior and retain existing compatibility cases.

## Acceptance Criteria

- [ ] Use object identity when neither host nor socket path identifies a pool. Verify two distinct endpoint-less storages are consulted when only the second reports revocation. Keep deduplication for known equivalent stores.
- [ ] The focused suite passes from the feature checkout.

## Validation Commands

- `pytest tests/test_jti_revocation_failures.py -q`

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
      "path": "tests/test_jti_revocation_failures.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler._token_is_revoked"
  ]
}
```

## Completion Note

- Task: TASK-295
- Feature: navigator-auth-auth-fixes-2
- Implementation SHA: d62a25238bfeb42bf8df24cff222ec2baad775de
- Closed at (UTC): 2026-12-24T03:51:18+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: kimi · Backend: nova · Model: moonshotai.kimi-k2.5 · Attempts: 3 · Duration: 206.1s · Tokens: 1177698 in / 7194 out |
