---
type: feature
base_branch: dev
docs:
  policy: none
---
# Authentication and session revocation fixes

**Feature ID**: FEAT-131
**Status**: approved

## Motivation

Resolve the owner-independent authentication and session storage findings from ledger group `fixgroup:b5b285d4f9ff`. Each task names the finding and its acceptance check.

## Architecture and codebase contract

AuthHandler owns HTTP behavior and uses the session storage Redis pool. SessionRevoker owns bulk session deletion and writes the refresh epoch. Keep persisted key formats and TTLs compatible with existing sessions. Use the installed Redis client and existing session decoder.

## Module breakdown and acceptance criteria

### TASK-294 — Pass text to the configured session decoder

Ledger issue `issue:fa19946cb3e4`. Decode UTF-8 inside the existing exception boundary and update the decoder annotation. Adjust test_purge_uses_the_storage_decoder to require text. Confirm malformed UTF-8 skips only its own row and bindings still use JSON. Production target: `navigator_auth/handlers/recovery/revoke.py`. Verify with `tests/test_password_recovery.py`.

### TASK-295 — Keep unidentified revocation stores distinct

Ledger issue `issue:0f459ac51917`. Use object identity when neither host nor socket path identifies a pool. Verify two distinct endpoint-less storages are consulted when only the second reports revocation. Keep deduplication for known equivalent stores. Production target: `navigator_auth/auth.py`. Verify with `tests/test_jti_revocation_failures.py`.

### TASK-296 — Recover cookie logout ownership from the stored session

Ledger issue `issue:255fda878e0d`. When user decoding fails, recover the user_id from the server-side session row using the existing ownership conventions. Delete only a matching binding before forgetting the session. Test a malformed serialized user, a valid stored owner and a foreign binding. Production target: `navigator_auth/auth.py`. Verify with `tests/test_basic_auth.py`.

### TASK-297 — Use the same epoch namespace for reads, watches and writes

Ledger issue `issue:c9836d417362`. Reuse REFRESH_EPOCH_PREFIX from recovery/revoke.py in the read and WATCH. Verify both operations target the exact key written by the revoker, including revocation during rotation. Production target: `navigator_auth/auth.py`. Verify with `tests/test_refresh_epoch.py`.

### TASK-298 — Enforce the revocation marker lifetime invariant

Ledger issue `issue:ccdb594dc3fc`. Document the invariant at the epoch TTL declaration. Add a direct test comparing production constants so decreasing epoch TTL below binding TTL fails. Preserve deployed durations. Production target: `navigator_auth/handlers/recovery/revoke.py`. Verify with `tests/test_refresh_epoch.py`.

### TASK-299 — Share creation of the session Redis client

Ledger issue `issue:61dc0c6ca867`. Extract a private client factory using the configured session storage pool. Replace repeated construction in logout, renewal, login and availability checks. Preserve exception mapping at each caller, lazy imports and existing client lifecycle. Exercise the successful and missing-pool paths. Production target: `navigator_auth/auth.py`. Verify with `tests/test_basic_auth.py`.

## Test specification

### Validation Contract

tests:
- tests/test_basic_auth.py
- tests/test_jti_revocation_failures.py
- tests/test_password_recovery.py
- tests/test_refresh_epoch.py
markers: none

## Worktree strategy

Use the FEAT-131 feature worktree based on dev. Verify all tasks there before closeout.
