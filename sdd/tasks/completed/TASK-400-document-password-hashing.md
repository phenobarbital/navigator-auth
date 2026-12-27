# TASK-400: Documentation — wiki/users/password-hashing.md

**Feature**: FEAT-143 - Argon2id password hashing alongside PBKDF2
**Spec**: `sdd/specs/argon2id-password-hashing.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (1–2h)
**Depends-on**: TASK-394, TASK-395, TASK-396, TASK-397, TASK-398
**Assigned-to**: unassigned

---

## Context

§7, §10 and AC12 require a migration guide and release warning. An older node cannot read a password once a new node has upgraded it.

---

## Scope

**Ladder**: R7 · reuses `Argon2id` — `pyproject.toml:60`, `hashlib.pbkdf2_hmac`, `asyncio.to_thread`. Nothing covers dispatch by prefix. Does NOT Exist `navigator_auth.libs.passwords` (query `git grep -niE "argon2" -- navigator_auth`) · est. ~85 LOC

**Ladder**: R7 · reuses `IdentityProvider.check_password` — verified at `navigator_auth/backends/idp/__init__.py:244`. Nothing rewrites a hash. Does NOT Exist `IdentityProvider.upgrade_password_hash` (query `git grep -niE "rehash" -- navigator_auth/backends navigator_auth/handlers`) · est. ~45 LOC

**Ladder**: R6 · reuses `set_basic_password` — verified at `navigator_auth/handlers/users/passwd.py:12` · est. ~12 LOC

**Ladder**: R6 · reuses `_fresh_password_ok` — verified at `navigator_auth/handlers/mfa.py:181` · est. ~6 LOC

Create the single required wiki page from sdd/templates/techwiki-page.md. Update the Spanish variables table and the Unreleased changelog entry in the same documentation task. Ladder estimates describe the documented modules.

**NOT in scope**: Generated reference files, runtime changes, release tags, new settings and additional wiki pages.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/password-hashing.md` | CREATE | Create the required user guide from the techwiki template |
| `docs/upgrade-1.0/variables.md` | MODIFY | Correct the default and document both values in Spanish |
| `CHANGELOG.md` | MODIFY | Warn about the new default and rollback in Unreleased |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports

No runtime imports. Check the module reference against the merged API.

### Existing Signatures to Use

- `navigator_auth/conf.py:389` currently defaults AUTH_PWD_ALGORITHM to pbkdf2_sha256. Check the TASK-394 default and validation after merge.
- The §3 M1 API is `hash_password(password)`, `hash_pbkdf2(password, token_num=6, iterations=600000, salt=None)`, `verify_password(stored, password)`, `needs_rehash(stored)` and `async run_password_work(func, *args, **kwargs)` in `navigator_auth.libs.passwords`.
- Check the synchronous compatibility wrappers at `navigator_auth/handlers/users/passwd.py:12,28` and `navigator_auth/backends/idp/__init__.py:244,265`. Verify the new `upgrade_password_hash(self, user, stored, password)` against TASK-396.
- `navigator_auth/handlers/users/session.py:113,180`, `navigator_auth/handlers/recovery/handler.py:287`, `navigator_auth/invitations/handler.py:101` and `navigator_auth/handlers/mfa.py:181` cover password_change, password_reset, _step3_confirm, _complete and _fresh_password_ok. The latter becomes async.
- `navigator_auth/mfa/security.py:313` includes the password in MfaSecurity.context_digest. `wiki/users/first-access-invitation.md` is an existing related page. `CHANGELOG.md:1–3` is the current Unreleased section.

### Does NOT Exist

- `wiki/users/password-hashing.md` is new. No operator settings for lanes, memory or concurrency are declared.
- There is no automatic conversion back to PBKDF2 and no bulk rewrite of inactive users.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/password-hashing.md",
      "action": "CREATE"
    },
    {
      "path": "docs/upgrade-1.0/variables.md",
      "action": "MODIFY"
    },
    {
      "path": "CHANGELOG.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/users/passwd.py#set_basic_password",
    "sym:navigator_auth/handlers/users/passwd.py#check_password",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.check_password",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.set_password",
    "sym:navigator_auth/handlers/users/session.py#UserSession.password_change",
    "sym:navigator_auth/handlers/users/session.py#UserSession.password_reset",
    "sym:navigator_auth/handlers/recovery/handler.py#PasswordRecoveryHandler._step3_confirm",
    "sym:navigator_auth/invitations/handler.py#InvitationHandler._complete",
    "sym:navigator_auth/handlers/mfa.py#MfaHandler._fresh_password_ok",
    "sym:navigator_auth/mfa/security.py#MfaSecurity.context_digest"
  ]
}
```

---

## Implementation Notes

Documents TASK-394 password APIs and setting, TASK-395 helper compatibility, TASK-396 upgrade_password_hash, TASK-397 worker bindings in the four writers and TASK-398 async _fresh_password_ok. The page and release notes can be checked independently of writer test changes.

Follow the wiki template and use ref: links to defining modules. Keep the two rollout steps and the rollback limit prominent in the wiki and changelog. Preserve the language of each file. Recheck anchors at execution. Keep changes inside the declared targets (AC13).

---

## Implementation Blueprint

### Steps (in order)

1. Compare the merged configuration, helpers and worker behavior with §7 because the guide must describe the shipped API.
2. Write the page and align the two operator references because switching back to the old writer cannot recover compatibility with old readers.
3. Run the required techwiki check and review the release warning and table by hand because they are outside the wiki bundle.

### `wiki/users/password-hashing.md` (CREATE)

```markdown
---
title: Password hashing
summary: Choose the password writer and migrate BasicAuth and OAuth2 logins safely.
---

# Password hashing

## Purpose

<!-- FILL IN: stored prefixes, first access and password writers, conditional upgrade before MFA. -->

## Public API

- [`hash_password` and `hash_pbkdf2`](ref:navigator_auth.libs.passwords)
- [`verify_password` and `needs_rehash`](ref:navigator_auth.libs.passwords)
- [`run_password_work`](ref:navigator_auth.libs.passwords)

## Configuration & Parameters

<!-- FILL IN: default, both valid options, format parameters and ConfigError. -->

## Usage Examples

<!-- FILL IN: copyable two-step deployment and awaited worker example from the merged API. -->

## Gotchas

<!-- FILL IN: rollback, memory, cancellation, stale challenges and OpenSSL requirements. -->

## Related

- [First-access invitations](first-access-invitation.md)
```

**Why**: Keep the template headings and link API names to the defining module. Explain the difference between selecting a writer and reading an existing hash.

### `docs/upgrade-1.0/variables.md` (MODIFY)

```text
# REPLACE `| `AUTH_PWD_ALGORITHM` | texto | `pbkdf2_sha256` |` (docs/upgrade-1.0/variables.md:95)
# occurrences: 1 (verified with grep -Fc)
| `AUTH_PWD_ALGORITHM` | texto | `argon2id` |
# FILL IN: below the table explain both writer values and rollout in Spanish (AC8, AC12).
```

**Why**: The variables reference currently presents compatibility mode as the default. Keep the existing table structure.

### `CHANGELOG.md` (MODIFY)

```text
# AT `# Unreleased` (CHANGELOG.md:1)
# occurrences: 1 (verified with grep -Fc)
# AFTER `## Breaking changes` (CHANGELOG.md:3, 31, 61)
# occurrences: 3 (verified with grep -Fc)
# Match only this exact heading pair at lines 1–3:
# Unreleased

## Breaking changes
# FILL IN: prepend a bullet with default, two-step deployment and rollback limits (AC12).
```

**Why**: Use the section under Unreleased. Historical entries describe already released behavior.

### FILL IN checklist

- [ ] Document costs, stored-prefix reads, upgrade conditions, unchanged security state, management checks and pending challenge behavior.
- [ ] Include the rollout, rollback and process-memory guidance in the appropriate operator references. Check the required page against the template.

---

## Acceptance Criteria

- [ ] The wiki covers both stored formats, active writer, explicit helper overrides, conditional upgrade, unchanged sessions, generation and trust, stale challenges and the five APIs.
- [ ] The wiki and changelog say to deploy all readers first with `AUTH_PWD_ALGORITHM=pbkdf2_sha256`, keep that stage short, then switch to `argon2id`. Rolling back below 1.2.0 locks out upgraded users until reset.
- [ ] Document 46 MiB per Argon2id job, four concurrent slots, 184 MiB nominal per process and the cancellation caveat. The Spanish table matches the default.
- [ ] The required techwiki check passes and the only new page is the one listed in the spec.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/argon2id-password-hashing.spec.md --root .`

---

## Test Specification

Compare the guide, variables reference and changelog for consistent defaults and migration order. Check that the guide covers 80,000-round reads, 600,000-round PBKDF2 writes, the OpenSSL prerequisite, the PBKDF2 option for deployments requiring it and retrying an outstanding stale challenge. Verify links and examples against the implemented signatures.

---

## Agent Instructions

1. Use the FEAT-143 worktree provisioned by `$sdd-start`. Read the spec and confirm dependencies are done in `sdd/tasks/index/argon2id-password-hashing.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any stale contract first. Record the start in the per-spec index.
3. Complete the blueprint, remove all planning markers and run the listed checks. Save logs under `artifacts/logs/`. Compare failures with dev (AC11).
4. Commit only declared implementation targets. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note and status move.

---

## Completion Note

Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 339s · Tokens: n/a

Review fixes: none. Closed as `partial`: the merge-tier check (handle `02c0c30e:chunk4:merge`) timed out at the engine's 60 s pytest runner limit with only passes and skips printed. Database-backed tests are pending host verification (prerequisites: Redis, Postgres).

Full check rerun (supersedes `partial`): handle `364d2ae5:full:merge` on HEAD 0eb9467 with the pytest runner limit raised to 600 s: 341 passed, 6 skipped, 0 failed. Verification set to `verified`.
