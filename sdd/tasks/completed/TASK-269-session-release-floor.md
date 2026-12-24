# TASK-269: Require and verify the published navigator-session fix

**Feature**: FEAT-126 - BasicAuth token renewal and sliding sessions
**Spec**: `sdd/specs/refresh-token-session-extension-basicauth.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-265, TASK-268
**Assigned-to**: unassigned

## Context

Consume the first actual published navigator-session release containing the companion changes. Link the upstream commits, release and paired-checkout test evidence. TASK-265 supplies the release API RedisStorage.renew_session; TASK-268 completes the endpoint behaviors exercised by the joint gate. Exclusive dependency manifest and upstream release coordination.

## Scope

**Ladder**: R7 · M2 BasicAuth issuance and renewal · reuses existing login, ephemeral issuer and JTI index (§6) · binding, migration and HTTP integration · goals 1–3 · est. 135 non-test LOC across M2.

Consume the first actual published navigator-session release containing the companion changes. Link the upstream commits, release and paired-checkout test evidence.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `pyproject.toml` | MODIFY | Raise only the navigator-session dependency minimum to the actual published version containing TASK-264/265 |

## Codebase Contract

### Verified Imports

This task needs no additional imports.

### Existing Signatures to Use

The manifest floor is verified at pyproject.toml:53 and the editable development source at pyproject.toml:155.

### Does NOT Exist

No published version number is specified by FEAT-126. Verify the actual release before editing the manifest.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "pyproject.toml",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

## Implementation Blueprint

### Steps (in order)

1. Raise only the navigator-session dependency minimum to the actual published version containing TASK-264/265. Use the companion release process. Record its tag/distribution and verify a clean install resolving the minimum, since the existing editable override masks the installed floor. Retain the local development override.

### `pyproject.toml` (MODIFY)

Verified anchor at pyproject.toml:53. Occurrences: 1.

```text
"navigator-session>=1.1.1",
```

Raise only the navigator-session dependency minimum to the actual published version containing TASK-264/265. Use the companion release process. Record its tag/distribution and verify a clean install resolving the minimum, since the existing editable override masks the installed floor. Retain the local development override.

### FILL IN checklist

- [ ] Paired checkouts pass their scoped suites. Repeat auth integration tests with the released distribution at the declared minimum. Record installed version and import path.
- [ ] The release includes the verified storage commit; capture upstream pytest evidence from TASK-264/265.

## Acceptance Criteria

- [ ] Paired checkouts pass their scoped suites. Repeat auth integration tests with the released distribution at the declared minimum. Record installed version and import path.
- [ ] The release includes the verified storage commit; capture upstream pytest evidence from TASK-264/265.

## Validation Commands

- `pytest tests/test_basic_auth.py tests/test_basic_open_session.py`

## Test Specification

Paired checkouts pass their scoped suites. Repeat auth integration tests with the released distribution at the declared minimum. Record installed version and import path. The release includes the verified storage commit; capture upstream pytest evidence from TASK-264/265.

## Agent Instructions

Record the exact command, repository revision and result in completion evidence.

## Completion Note


- Task: TASK-269
- Feature: refresh-token-session-extension-basicauth
- Implementation SHA: 1ee8e6233fc780fa8c687d564dad6b7cea1bf3cb
- Closed at (UTC): 2026-12-23T23:07:52+00:00
- Fix commits: dd894addaecadd35d44f80c440162f4710c7cdef

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| floor | navigator-session>=1.2.0 (seat delivered 1.1.2, corrected in dd894ad). Editable override retained. |
| released_distribution | Run by the user on the host at HEAD 99f6115: navigator-session==1.2.0 installed with --no-deps into /tmp/tmp.GrMj4PUKLT; tests/test_basic_auth.py and tests/test_basic_open_session.py: 56 passed; import path /tmp/tmp.GrMj4PUKLT/navigator_session/__init__.py. Upstream TASK-264/265 evidence: see those task records. |
| seat_summary | Seat: mistral · Backend: nova · Model: mistral.devstral-2-123b · Attempts: 1 · Duration: 70s · Tokens: 461084/1140 |
