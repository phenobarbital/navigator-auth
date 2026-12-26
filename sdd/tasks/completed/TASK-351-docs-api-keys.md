# TASK-351: Documentation — wiki/users/api-keys.md

**Feature**: FEAT-138 — Disallow authentication using API keys
**Spec**: `sdd/specs/disallow-auth-using-apikeys.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-344, TASK-347, TASK-348, TASK-349
**Assigned-to**: unassigned

---

## Context

The feature changes how every API-key client behaves; operators need the breaking changes and the opt-in instructions before upgrading.

---

## Scope

**Ladder**: documentation task (spec §10)

- Create `wiki/users/api-keys.md` from `sdd/templates/techwiki-page.md`.

**NOT in scope**: other pages and generated reference pages.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/api-keys.md` | CREATE | the page |

---

## Codebase Contract (Anti-Hallucination)

Verified against efdf383. Re-check an anchor with `grep -c` before using it.

### Verified Imports
```python
from navigator_auth.decorators import allow_apikeys, AllowAPIKeysMixin, apikey_required  # created by TASK-343
```

### Existing Signatures to Use
```python
# routes: /api/v1/api_keys, /api/v1/api_keys/{device_id} (TASK-348)
# codes: apikey_not_allowed, apikey_invalid, apikey_expired, user_disabled, device_token_disabled (TASK-346)
```

### Does NOT Exist
- ~~`?key=`~~ — only `X-API-KEY` and `?apikey=`
- ~~settings for the durations~~ — 90, 180 and 730 are constants

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/api-keys.md",
      "action": "CREATE"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

- Async only; `self.logger`; Google-style docstrings; type hints.
- Run each test file on its own with a timeout: the suite hangs in one process. `--timeout` is not available (no pytest-timeout).
- Tests that mint JWTs patch `idp.SECRET_KEY`: the local `env/.env` has a 6-byte secret.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths are fixed.

### Steps (in order)
1. Read the merged code — *why*: the page must describe what was built.
2. Write the page and run the check.

### `wiki/users/api-keys.md` (CREATE)
```markdown
---
title: API keys
summary: Open a resource to API keys, manage and expire keys, and read their usage record.
---

# API keys

## Purpose

An API key authorizes single requests. It cannot log in, and it opens no session.

## Public API

- [`allow_apikeys`](ref:navigator_auth.decorators) — opens a function or view to API keys.
- [`AllowAPIKeysMixin`](ref:navigator_auth.decorators) — the same for class-based views.
- [`APIKeyAuth`](ref:navigator_auth.backends.api) — validates keys.
- [`APIKeyHandler`](ref:navigator_auth.handlers.apikeys) — `/api/v1/api_keys`.

<!-- FILL IN the remaining template sections — bounded by spec §2 (status table, routes), §3 M4 (record fields), §7:
Configuration & Parameters: durations 90/180/730; ALLOWED_IP_TRUSTED_PROXIES; AUDIT_BACKEND; the default policy
Usage Examples: decorator, mixin, create, call, revoke
Gotchas: every breaking change of §7; run `navauth self upgrade` before the new code serves traffic, or every key
  answers 503; allowed_groups and the other session-reading decorators refuse API keys; a subclass of an opened
  view is open; never delete rows of auth.api_keys; the header is preferred because URLs end up in proxy logs
Related: session-invalidation.md, the ABAC audit log -->
```
**Why**: Remove the comment once the sections are written.

### FILL IN checklist
- [ ] `api-keys.md` — the remaining template sections — bounded by spec §2 (status table, routes), §3 M4 (record fields), §7:

---

## Acceptance Criteria

- [ ] The page exists and lists the breaking changes of spec §7.
- [ ] `parrot sdd techwiki check` passes.
- [ ] The Validation Commands pass; `ruff check` reports nothing new on the changed Python files.
- [ ] No public symbol, file or dependency beyond the spec's Interface Skeletons and Edit Sites.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/disallow-auth-using-apikeys.spec.md --root .`

---

## Test Specification

None (documentation).

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug disallow-auth-using-apikeys --feature-id FEAT-138`).
2. Read the spec; check that every `Depends-on` task is `"done"` in `sdd/tasks/index/disallow-auth-using-apikeys.json`.
3. Verify the Codebase Contract before writing code; correct it first if an anchor moved.
4. Set the task `"in-progress"` in the index and commit only that file.
5. Implement from the blueprint, run the Validation Commands, commit only the files listed above.
6. Close with `parrot sdd task close TASK-351 disallow-auth-using-apikeys verified`, fill in the Completion Note, commit the SDD state.

---

## Completion Note


- Task: TASK-351
- Feature: disallow-auth-using-apikeys
- Implementation SHA: 609b7ae6b496e807932c2051e1dd0f36091d843f
- Closed at (UTC): 2026-12-26T18:42:54+00:00
- Fix commits: cb154bc0154785ffd477da386fb6f4ab8a5ec002

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 216s · Tokens: n/a |
