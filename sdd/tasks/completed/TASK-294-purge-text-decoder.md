# TASK-294 — Pass text to the configured session decoder

**Feature**: FEAT-131 — Authentication and session revocation fixes
**Discovered-from**: `issue:fa19946cb3e4`
**Status**: done
**Spec**: `sdd/specs/navigator-auth-auth-fixes-2.spec.md`

## Context

Decode UTF-8 inside the existing exception boundary and update the decoder annotation. Adjust test_purge_uses_the_storage_decoder to require text. Confirm malformed UTF-8 skips only its own row and bindings still use JSON.

## Scope

Update SessionRevoker._decode_row and its regression coverage.

## Files to Create / Modify

| File | Action | Description |
| --- | --- | --- |
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | Pass text to the configured session decoder |
| `tests/test_password_recovery.py` | MODIFY | Exercise the acceptance criteria |

## Codebase Contract

Verified edit sites in `navigator_auth/handlers/recovery/revoke.py`: SessionRevoker._decode_row. Use the existing test module and its fixtures. No new external dependency.

## Implementation Blueprint

1. In `navigator_auth/handlers/recovery/revoke.py`, locate `row = decoder(raw)` (1 occurrence). Decode UTF-8 inside the existing exception boundary and update the decoder annotation. Adjust test_purge_uses_the_storage_decoder to require text. Confirm malformed UTF-8 skips only its own row and bindings still use JSON.
2. In `tests/test_password_recovery.py`, follow the existing pytest setup (anchor `def test_defaults(self):`). Add or adapt focused assertions for the stated behavior and retain existing compatibility cases.

## Acceptance Criteria

- [ ] Decode UTF-8 inside the existing exception boundary and update the decoder annotation. Adjust test_purge_uses_the_storage_decoder to require text. Confirm malformed UTF-8 skips only its own row and bindings still use JSON.
- [ ] The focused suite passes from the feature checkout.

## Validation Commands

- `pytest tests/test_password_recovery.py -q`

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
      "path": "tests/test_password_recovery.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/recovery/revoke.py#SessionRevoker._decode_row"
  ]
}
```

## Completion Note

- Task: TASK-294
- Feature: navigator-auth-auth-fixes-2
- Implementation SHA: f1578346a9007e22172a4d9857bd329d01925de6
- Closed at (UTC): 2026-12-24T03:51:09+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: glm · Backend: nova · Model: zai.glm-4.7-flash · Attempts: 3 · Duration: 237.3s · Tokens: 2524940 in / 8427 out |
