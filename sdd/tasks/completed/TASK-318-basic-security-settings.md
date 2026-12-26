# TASK-318: Security settings: AUTH_BASIC_SECURITY and AUTH_BASIC_HANDSHAKE_RATE

**Feature**: FEAT-135 — BasicAuth — hard cut of plaintext GET and encrypted credentials
**Spec**: `sdd/specs/basicauth-hardcut-get-encrypted-credentials.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 1h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1. Every other server-side change reads these two settings. Both keep today's behaviour by default: the flag is off.

---

## Scope

**Ladder**: R6 · reuses `config.getboolean` (`navigator_auth/conf.py:741`) · est. 6 LOC

- Add `AUTH_BASIC_SECURITY` (boolean, default `False`) and `AUTH_BASIC_HANDSHAKE_RATE` (string, default `"30/minute"`).

**NOT in scope**: reading the settings anywhere (TASK-320); `AUTH_BASIC_SECURITY_TTL` (deferred by the spec); documentation (TASK-323).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/conf.py` | MODIFY | Two settings |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `a193a89` (dev). Use these names verbatim and verify anything not listed before using it.

### Verified Imports
None. The file already defines `config`.

### Existing Signatures to Use
```python
# navigator_auth/conf.py:739-741
## Two-factor authentication for BasicAuth (FEAT-106).
# Global kill switch. The per-tenant policy is data, not configuration.
AUTH_BASIC_2FA_ENABLED = config.getboolean("AUTH_BASIC_2FA_ENABLED", fallback=False)
AUTH_OTP_SECRET = config.get("AUTH_OTP_SECRET")  # line 743, after a comment that belongs to it
```

### Does NOT Exist
- ~~`AUTH_BASIC_SECURITY`~~, ~~`AUTH_BASIC_HANDSHAKE_RATE`~~ — created here
- ~~`AUTH_BASIC_SECURITY_TTL`~~ — deferred, do not add it

---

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
  "contract_symbols": []
}
```

---

## Delegation Contract

```json
{
  "schema_version": 1,
  "task_id": "TASK-318",
  "spec_path": "sdd/specs/basicauth-hardcut-get-encrypted-credentials.spec.md",
  "design_complete": true,
  "targets": [
    {
      "path": "navigator_auth/conf.py",
      "action": "modify",
      "expected_sha256": "39cdc5a2c82969991249eac45b607cdc1e955196c722d5724012e324fb266a16",
      "planned_changes": "Insert AUTH_BASIC_SECURITY and AUTH_BASIC_HANDSHAKE_RATE below AUTH_BASIC_2FA_ENABLED",
      "blocks": [
        "impl-conf"
      ]
    }
  ],
  "references": [
    {
      "path": "navigator_auth/conf.py",
      "sha256": "39cdc5a2c82969991249eac45b607cdc1e955196c722d5724012e324fb266a16",
      "start_line": 739,
      "end_line": 742,
      "purpose": "insertion point"
    }
  ],
  "implementation_blocks": [
    "impl-conf"
  ],
  "acceptance_criteria": [
    "pytest tests/test_login_attempts.py passes"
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

---

## Implementation Notes

### Key Constraints
- FEAT-134 (TASK-309) also edits `conf.py`, in another region. If it merged first the anchor line number moves; its text stays unique.
- An empty `AUTH_BASIC_HANDSHAKE_RATE` means "no limit". Do not validate the value here: `parse_rate_limit` does.
- **New symbols allowed**: only those the spec §3 skeletons declare, plus underscore-private helpers.

---

## Implementation Blueprint

### Steps (in order)
1. Insert the block below the anchor — *why*: the two BasicAuth switches stay together.

### `navigator_auth/conf.py` (MODIFY)
```python id=impl-conf
# occurrences: 1 (verified: grep -Fc 'AUTH_BASIC_2FA_ENABLED = config' navigator_auth/conf.py)
# AFTER — insert below `AUTH_BASIC_2FA_ENABLED = config.getboolean("AUTH_BASIC_2FA_ENABLED", fallback=False)` (verified: navigator_auth/conf.py:741)

## Encrypted credentials for BasicAuth. When true: POST /auth/basic/handshake exists, and
## /api/v1/login requires the "credentials" envelope (a plaintext password is refused).
## GET never accepts a plaintext password, whatever this flag says.
AUTH_BASIC_SECURITY = config.getboolean("AUTH_BASIC_SECURITY", fallback=False)
# Handshakes allowed per client IP, as count/window (second, minute, hour or day). Empty disables the limit.
AUTH_BASIC_HANDSHAKE_RATE = config.get("AUTH_BASIC_HANDSHAKE_RATE", fallback="30/minute")
```
**Why**: names, types and defaults are fixed by spec §3 Module 1. Keep one blank line before the `# REQUIRED when enabled` comment, which belongs to `AUTH_OTP_SECRET`.

### FILL IN checklist
- [ ] none — the block is complete

---

## Acceptance Criteria

- [ ] Both settings exist with the defaults above.
- [ ] Nothing else in `conf.py` changes.

---

## Validation Commands

- `pytest tests/test_login_attempts.py -q`

---

## Test Specification

No new test: TASK-320 covers the behaviour of both settings.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug basicauth-hardcut-get-encrypted-credentials --feature-id FEAT-135`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/basicauth-hardcut-get-encrypted-credentials.json`
4. **Verify the Codebase Contract** before writing any code; if a line number moved, re-locate the anchor and update the contract first
5. **Update status** in `sdd/tasks/index/basicauth-hardcut-get-encrypted-credentials.json` → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** from the Implementation Blueprint; complete every `# FILL IN:` marker; never change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-318 basicauth-hardcut-get-encrypted-credentials verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-318
- Feature: basicauth-hardcut-get-encrypted-credentials
- Implementation SHA: a91c7d4701f809efb5023aa9693bee2d0b2bd2b6
- Closed at (UTC): 2026-12-26T16:07:15+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_basic_auth.py (54 setup errors) :: command=merge-tier validation :: prerequisite=PostgreSQL server; tests/test_login_attempts.py (17 skipped) :: command=pytest tests/test_login_attempts.py -q :: prerequisite=Redis server |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 39s · Tokens: n/a |
