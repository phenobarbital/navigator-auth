# TASK-371: Documentation — wiki/users/login-attack-protection.md

**Feature**: FEAT-140 - Login brute-force protection — device cookie, proof-of-work challenge and e-mail unlock
**Spec**: `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-361, TASK-362, TASK-363, TASK-364, TASK-365, TASK-366, TASK-367, TASK-368, TASK-370
**Assigned-to**: unassigned

## Context

§3 M9. Operators need the global default change, rollout tradeoffs and a usable client protocol in one place. This is the single required documentation task.

## Scope

**Ladder**: R7 · reuses page layout of `wiki/users/basic-encrypted-login.md`; `docs/login_lockout.md` — verified: `docs/login_lockout.md:1`. No page describes this protection: Does NOT Exist `wiki/users/login-attack-protection.md` (query: `ls wiki/users/login-attack-protection.md`) · est. ~120 LOC

- Create the wiki page from sdd/templates/techwiki-page.md. Add a Device mode section to the lockout guide and document both release changes.
- Check all six settings and three client-visible names in the page test.

**NOT in scope**: Changes to old release history, generated references, configuration or package metadata.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/login-attack-protection.md` | CREATE | User and operator guide |
| `docs/login_lockout.md` | MODIFY | Explain legacy scope and new limit |
| `CHANGELOG.md` | MODIFY | Announce protection and migration under 1.1.0 |
| `tests/test_login_protection_docs.py` | CREATE | Verify settings and wire names in the required page |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from pathlib import Path
```

The only test import is from the standard library. Read all new public APIs from the completed module tasks before describing them.

### Existing Signatures to Use

Verified against `5cde441`.

`wiki/users/basic-encrypted-login.md:1–20` shows YAML frontmatter and defining-module ref links. `docs/login_lockout.md:1` describes legacy per-IP behavior. `CHANGELOG.md:1,3,52` contains the 1.0.0 heading and both release subsections. `navigator_auth/conf.py:287` is the maximum fallback. The guard methods are in `navigator_auth/libs/login_attempts.py:130,155,206`, BasicAuth.authenticate at `navigator_auth/backends/basic.py:427`, finalize_login at `navigator_auth/auth.py:1394`, auth_login at `navigator_auth/backends/oauth2/backend.py:2424` and basicLogin at `navigator_auth/assets/js/basic_login.js:112` before integration.

### Does NOT Exist

- No login-attack-protection page, client Postman solver or unlock link is provided.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/login-attack-protection.md",
      "action": "CREATE"
    },
    {
      "path": "docs/login_lockout.md",
      "action": "MODIFY"
    },
    {
      "path": "CHANGELOG.md",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_login_protection_docs.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.check",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.failure",
    "sym:navigator_auth/libs/login_attempts.py#LoginAttemptGuard.success",
    "sym:navigator_auth/backends/basic.py#BasicAuth.authenticate",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.auth_login",
    "sym:navigator_auth/assets/js/basic_login.js#basicLogin",
    "sym:navigator_auth/conf.py#AUTH_LOGIN_MAX_ATTEMPTS"
  ]
}
```

## Implementation Notes

TASK-361 supplies the seven configuration defaults. TASK-362 supplies the cookie format and flags. TASK-363 supplies the signed challenge and solution contract. TASK-364 supplies unlock message wording and lifetime. TASK-365 supplies admission and exception payloads. TASK-366 supplies counter, revocation and unlock behavior. TASK-367 supplies the API and verified MFA cookie flow. TASK-368 supplies the form challenge and completion behavior. TASK-370 supplies solveChallenge and basicLogin retry semantics.

Explain the recommended rollout without asserting a measured phone cost. Keep the approved defaults, including 10 in legacy mode. Describe the need for a stable shared AUTH_SECRET_KEY, HTTPS and same-site cookies.

## Implementation Blueprint

### Steps (in order)

1. Use the existing page template so the wiki checker and generated reference links resolve.
2. Separate legacy and device-mode semantics so operators can predict lockout behavior.
3. Keep 1.0.0 history intact and add the two entries for the 1.1.0 target. Check all client names against the final implementation.

### `wiki/users/login-attack-protection.md` (CREATE)

```markdown
---
title: Password login attack protection
summary: Configure device cookies, proof of work and email recovery for password logins.
---

# Password login attack protection

## Purpose
Explain which password endpoints share counters and what the default protects.

## Public API
- [LoginAttemptGuard](ref:navigator_auth.libs.login_attempts)
- [DeviceCookie](ref:navigator_auth.libs.login_device)
- [issue_challenge and verify_solution](ref:navigator_auth.libs.login_pow)

## Configuration & Parameters
FILL IN: Document all M1 settings, counting window, lockout switch and TTL (AC 1–2).

## Decision table
FILL IN: Reproduce all six §2 states with password evaluation, status and counter effects.

## Wire formats
FILL IN: Explain cookie, challenge and solution, plus the 12-character unlock code.

## Usage Examples
FILL IN: Show a body-only POST, encrypted retry with a new handshake, and email unlock.
Cover solveChallenge, basicLogin, OAuth2 and post-MFA cookie issuance (AC 25–36).

## Gotchas
FILL IN: Explain Redis fail-open, proxy handling, initial rollout, shared browsers,
cross-site and TLS constraints, revocation and mail suppression (AC 10–24).

## Related
- [Encrypted BasicAuth login](basic-encrypted-login.md)
```

**Why**: Follow the required techwiki headings and keep examples free of real credentials.

### `docs/login_lockout.md` (MODIFY)

```markdown
# occurrences: 1 (grep -Fc, docs/login_lockout.md:1) # Failed-login lockout
## Device mode

With `AUTH_LOGIN_DEVICE_COOKIE=true`, clients without a matching device cookie
share a counter for each username across IP addresses. See
[Password login attack protection](../wiki/users/login-attack-protection.md).

FILL IN: Qualify the original counter table and lock statements as legacy mode.
Update the maximum default from 20 to 10 for both modes (AC 1).
```

**Why**: The old unqualified per-user lock statement no longer applies in device mode.

### `CHANGELOG.md` (MODIFY)

```markdown
# occurrences: 1 (grep -Fc, CHANGELOG.md:3) ## Breaking changes
# occurrences: 1 (grep -Fc, CHANGELOG.md:52) ## Security
# 1.1.0

## Breaking changes

- The default for `AUTH_LOGIN_MAX_ATTEMPTS` falls from 20 to 10 in both modes.
  Explicitly set it to 20 to retain the former threshold.

## Security

- Enable `AUTH_LOGIN_DEVICE_COOKIE` for per-device limits, proof-of-work
  challenges and email unlock on BasicAuth and OAuth2 password logins.
```

**Why**: Use the two existing headings as layout anchors for a new release above 1.0.0. Merge into 1.1.0 if it exists by execution time.

### `tests/test_login_protection_docs.py` (CREATE)

```python
"""Keep the user guide aligned with the login contract."""
from pathlib import Path

def test_login_protection_page_lists_every_setting() -> None:
    """Document all six settings and the public cookie and body fields."""
    page = Path(__file__).resolve().parents[1] / "wiki/users/login-attack-protection.md"
    content = page.read_text(encoding="utf-8")
    # FILL IN: assert all six M1 keys, AUTH_LOGIN_MAX_ATTEMPTS and
    # nav_login_device, pow and unlock_code as exact names (AC 37).
```

**Why**: Checking names catches drift that the structural wiki check cannot see.

### FILL IN checklist

- [ ] Replace every outline instruction with complete prose and working examples from M1–M8. Include safe mail, expiry and retry semantics.
- [ ] Check the default in both guides and both release entries. Test all names and run techwiki.

## Acceptance Criteria

- [ ] AC 37 — Documentation pages declared in §10 exist under `wiki/` (`parrot sdd techwiki check`).
- [ ] The guide contains the decision table, three wire formats, body-only proof and unlock handling, operational limits and links. Release history remains accurate.
- [ ] AC 38 — Stay within the declared targets and interfaces. The owner authorized §4 test files as edit sites. Add no dependencies.

## Validation Commands

- `pytest tests/test_login_protection_docs.py -q`
- `parrot sdd techwiki check --spec sdd/specs/login-bruteforce-device-cookie-challenge.spec.md --root .`

## Test Specification

Read the actual UTF-8 wiki file from the repository root. Check exact names rather than loose substrings.

- `test_login_protection_page_lists_every_setting` — the wiki page names the six settings and the three body/cookie names

## Agent Instructions

1. Use the FEAT-140 feature worktree. Read `sdd/specs/login-bruteforce-device-cookie-challenge.spec.md` and verify dependencies in `sdd/tasks/index/login-bruteforce-device-cookie-challenge.json`.
2. Recheck anchors, signatures and imports after dependencies land. Follow the SDD start procedure and record in-progress status before edits.
3. Complete the blueprint and remove all planning markers. Run each validation command separately. Save logs under `artifacts/logs/`.
4. Commit only declared files. Use `parrot sdd task finalize` with the implementation HEAD and actual completion evidence. Let it record the completion note and move the task.

## Completion Note


- Task: TASK-371
- Feature: login-bruteforce-device-cookie-challenge
- Implementation SHA: 25fb9310b4a40dd78cb1a5e15ea2d96869fb9ab2
- Closed at (UTC): 2026-12-27T11:24:41+00:00
- Fix commits: b1f7d2aabbe469d406d987bbb51e83f277798400

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 367s · Tokens: n/a |
