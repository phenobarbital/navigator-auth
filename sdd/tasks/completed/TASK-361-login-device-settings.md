# TASK-361: Declare login protection settings and lower the default limit

**Feature**: FEAT-140 - Login brute-force protection — device cookie, proof-of-work challenge and e-mail unlock
**Spec**: `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

§3 M1. The guard needs consistent thresholds in both password paths. AC 1 fixes the shared default at ten even with device mode disabled.

## Scope

**Ladder**: R6 · reuses `config.getint` / `config.getboolean` — verified: `navigator_auth/conf.py:290` · est. ~10 LOC

- Change the fallback only. Preserve environment overrides, window, lockout switch and lock TTL.
- Insert all six §3 settings after AUTH_LOGIN_LOCKOUT_TTL.

**NOT in scope**: Guard behavior, calibration and per-mode defaults.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/conf.py` | MODIFY | Set the global fallback to 10 and add six opt-in device controls |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from navconfig import config, BASE_DIR
```

Reuse the imports above in their existing modules.

### Existing Signatures to Use

Verified against `5cde441`.

`navigator_auth/conf.py:12,287–290` uses `config.getint(name, fallback=...)` and `config.getboolean(name, fallback=...)`. The old maximum is 20.

### Does NOT Exist

- The six new keys are absent from conf.py. No separate legacy maximum exists.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/conf.py#AUTH_LOGIN_MAX_ATTEMPTS",
    "sym:navigator_auth/conf.py#AUTH_LOGIN_LOCKOUT_TTL"
  ]
}
```

## Delegation Contract

```json
{
  "schema_version": 1,
  "task_id": "TASK-361",
  "spec_path": "sdd/specs/login-bruteforce-device-cookie-challenge.spec.md",
  "design_complete": true,
  "targets": [
    {
      "path": "navigator_auth/conf.py",
      "action": "modify",
      "expected_sha256": "2128764153ae6c5a13dc8588f6bb2de9ee58d1652cd5fdfcc595c1fedccaf70a",
      "planned_changes": "Set the global fallback to 10 and add six opt-in device controls",
      "blocks": [
        "settings"
      ]
    }
  ],
  "references": [
    {
      "path": "navigator_auth/conf.py",
      "sha256": "2128764153ae6c5a13dc8588f6bb2de9ee58d1652cd5fdfcc595c1fedccaf70a",
      "start_line": 280,
      "end_line": 290,
      "purpose": "Existing lockout controls and defaults"
    }
  ],
  "implementation_blocks": [
    "settings"
  ],
  "acceptance_criteria": [
    "Defaults in §3 M1 order are 10, false, 5, 16, 2592000, 5, 900. Existing explicit values still win.",
    "The legacy login guard suite passes."
  ],
  "validation_commands": [
    [
      "pytest",
      "tests/test_login_attempts.py",
      "-q"
    ]
  ]
}
```

## Implementation Notes

Only conf.py changes. The config getters and legacy guard tests already exist.

Use the approved defaults. Q4 is a measurement request and Q5 is a possible future change. Neither changes AC 1.

## Implementation Blueprint

### Steps (in order)

1. Replace the maximum assignment to preserve explicit configuration.
2. Insert the new group after the existing TTL so related switches stay together.

### `navigator_auth/conf.py` (MODIFY)

```python id=settings
# occurrences: 1 (grep -Fc, navigator_auth/conf.py:287) AUTH_LOGIN_MAX_ATTEMPTS = config.getint("AUTH_LOGIN_MAX_ATTEMPTS", fallback=20)
# occurrences: 1 (grep -Fc, navigator_auth/conf.py:290) AUTH_LOGIN_LOCKOUT_TTL = config.getint("AUTH_LOGIN_LOCKOUT_TTL", fallback=300)
# REPLACE the first anchor with the next assignment.
AUTH_LOGIN_MAX_ATTEMPTS = config.getint("AUTH_LOGIN_MAX_ATTEMPTS", fallback=10)   # was 20
# AFTER the second anchor, insert the rest of this block.
# Device cookie, proof-of-work challenge and per-user lock (off: user + IP lock as before).
AUTH_LOGIN_DEVICE_COOKIE = config.getboolean("AUTH_LOGIN_DEVICE_COOKIE", fallback=False)
# Failures by clients without the user's device cookie after which a login needs a proof of work.
AUTH_LOGIN_CHALLENGE_ATTEMPTS = config.getint("AUTH_LOGIN_CHALLENGE_ATTEMPTS", fallback=5)
# Leading zero bits of the first challenge; one more per further failure.
AUTH_LOGIN_POW_BITS = config.getint("AUTH_LOGIN_POW_BITS", fallback=16)
AUTH_LOGIN_DEVICE_TTL = config.getint("AUTH_LOGIN_DEVICE_TTL", fallback=2592000)
# Different non-existent usernames tried with one device cookie that revoke it.
AUTH_LOGIN_UNKNOWN_USERS = config.getint("AUTH_LOGIN_UNKNOWN_USERS", fallback=5)
# Lifetime of an unlock code, and minimum time between two unlock e-mails for one user.
AUTH_LOGIN_UNLOCK_TTL = config.getint("AUTH_LOGIN_UNLOCK_TTL", fallback=900)
```

**Why**: Both password backends construct the same guard. One shared fallback keeps their limits consistent.

### FILL IN checklist

- [ ] No design gaps. Verify the seven getter defaults with overrides unset and confirm existing overrides still win.

## Acceptance Criteria

- [ ] AC 1 — The six settings of Module 1 exist with the stated defaults; `AUTH_LOGIN_MAX_ATTEMPTS` defaults to 10.
- [ ] Defaults in §3 M1 order are 10, false, 5, 16, 2592000, 5, 900. Existing explicit values still win.
- [ ] The legacy login guard suite passes.
- [ ] AC 38 — Stay within the declared targets and interfaces. The owner authorized §4 test files as edit sites. Add no dependencies.

## Validation Commands

- `pytest tests/test_login_attempts.py -q`

## Test Specification

Run the existing per-IP lock and disabled-guard tests. Inspect the seven imported values separately in an environment without overrides, since the fixture supplies its own maximum.

## Agent Instructions

1. Use the FEAT-140 feature worktree. Read `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md` and verify dependencies in `sdd/tasks/index/login-bruteforce-device-cookie-challenge.json`.
2. Recheck anchors, signatures and imports after dependencies land. Follow the SDD start procedure and record in-progress status before edits.
3. Complete the blueprint and remove all planning markers. Run each validation command separately. Save logs under `artifacts/logs/`.
4. Commit only declared files. Use `parrot sdd task finalize` with the implementation HEAD and actual completion evidence. Let it record the completion note and move the task.

## Completion Note


- Task: TASK-361
- Feature: login-bruteforce-device-cookie-challenge
- Implementation SHA: 915a43bc99a5f5657f8e41129d73a706193de937
- Closed at (UTC): 2026-12-27T10:20:42+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 52s · Tokens: n/a |
