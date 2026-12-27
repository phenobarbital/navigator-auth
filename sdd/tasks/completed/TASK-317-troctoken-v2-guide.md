# TASK-317: Documentation — `wiki/users/troctoken-v2.md`

**Feature**: FEAT-134 — TrocToken v2 — AES-256-GCM and mandatory key replacement
**Spec**: `sdd/specs/troctoken-v2.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-316
**Assigned-to**: unassigned

---

## Context

Spec §10 (policy `required`) and AC8. Partners and operators need the wire contract, the breaking changes and an
offline cutover procedure before traffic can reopen.

---

## Scope

**Ladder**: R7 · part of M5 · documentation only, 0 LOC

- Create `wiki/users/troctoken-v2.md` from `sdd/templates/techwiki-page.md` with everything spec §10 lists.

**NOT in scope**: Incident details, real identifiers or keys, `docs/settings.rst` and `CHANGELOG.md`.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/troctoken-v2.md` | CREATE | Partner contract and operator guide |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `30d8575` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers in files an earlier task edits will have moved: locate the anchor by its text.

### Verified Imports
```python
# None: documentation only. Link targets (spec frontmatter docs.api_modules):
#   navigator_auth.backends.troc, navigator_auth.libs.troctoken, navigator_auth.middlewares.troc
```

### Existing Signatures to Use
```python
# wiki/users/session-invalidation.md — existing page to follow for tone and layout, and to link
# POST /api/v1/users/sessions/revoke — existing revocation endpoint, documented on that page
# tests/test_troctoken_iat.py — LOGIN_VECTOR and LOGIN_KEY from TASK-311, the synthetic interop fixture
```

### Does NOT Exist
- ~~a dual-reader or grace period~~ — do not describe one
- ~~a key-management endpoint or automatic reload~~ — rotation is a coordinated restart
- ~~a wiki index page~~ — `wiki/` has none to update

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/troctoken-v2.md",
      "action": "CREATE"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Use `ref:<module>` links under Public API, as in the template; class names go in the link label.
- Every key, id and token on the page must be the synthetic fixture and be labelled as such.
- Take setting names and status codes from the merged code, not from memory.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Read the merged code and the spec §2 — *why*: the page must describe what shipped.
2. Write the page — *why*: AC8 requires it for the release.
3. Run the techwiki check — *why*: it validates the page against the spec.

### `wiki/users/troctoken-v2.md` (CREATE)
```markdown
---
title: TrocToken v2
summary: Wire contract, key provisioning, rotation and cutover for TrocToken 1.0.0.
---

# TrocToken v2

## Purpose
FILL IN: what it is, who holds keys, and that every v1 token and key is refused — bounded by spec §1

## Breaking changes
FILL IN: table of removed settings, transports and signatures (GET gen_token, ?auth=, X-Token, redirect_uri,
PARTNER_KEY fallback, cipher injection, user_fn argument) with the replacement for each — bounded by spec §2

## Public API
- [`TrocTokenCodec`](ref:navigator_auth.libs.troctoken) — issues login tickets and opens credentials.
- [`TrocToken`](ref:navigator_auth.backends.troc) — login backend and access middleware.
- [`troctoken_middleware`](ref:navigator_auth.middlewares.troc) — standalone access validator.

## Configuration & Parameters
FILL IN: TROCTOKEN_KEYRING fields with a synthetic example, TROCTOKEN_ISSUE_BUDGET, TROCTOKEN_MAX_AGE,
TROCTOKEN_ALLOWED_CLAIMS, AUTH_TOKEN_SECRET, AUTH_DEVICE_API_KEY — bounded by spec §2 Provisioning

## Wire contract
FILL IN: segments, protected header, claims and limits, and the synthetic vector — bounded by spec §2 Wire profile

## Usage Examples
FILL IN: POST gen_token, POST login and an access request with curl; response JSON; 401/403/503 table

## Operations
FILL IN: provisioning, planned rotation, emergency rotation, derivative revocation, release gates and safe
rollback, as checklists — bounded by spec "Rotation, containment and release sequence" and AC9

## Gotchas
FILL IN: a fresh budget per process start, no fork after start, key withdrawal does not end sessions

## Related
- [Invalidate user sessions](session-invalidation.md) — revokes sessions and derived credentials.
```
**Why**: The headings come from the page template plus the sections spec §10 requires. The `docs.api_modules` list in the spec matches the three links.

### FILL IN checklist
- [ ] Every `FILL IN` section of the page; bounded by spec §10

---

## Acceptance Criteria

- [ ] Every item in spec §10 is covered (spec AC8).
- [ ] No incident detail, real key, partner name or account appears.
- [ ] The techwiki check passes.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/troctoken-v2.spec.md --root .`

---

## Test Specification

None: the techwiki check is the validation.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug troctoken-v2 --feature-id FEAT-134`).
2. Read the spec §2 and this task's module in §3; check that every Depends-on task is `"done"` in `sdd/tasks/index/troctoken-v2.json`.
3. Re-verify the Codebase Contract, then implement from the blueprint and complete every `# FILL IN:`.
4. `source .venv/bin/activate` before any Python command; run the Validation Commands.
5. Commit only the files listed above; close with `parrot sdd task close TASK-317 troctoken-v2 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-317
- Feature: troctoken-v2
- Implementation SHA: 209a73c0ff9cea170e11ab225812aa6e99ab1a58
- Closed at (UTC): 2026-12-26T17:07:41+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 199.9s · Tokens: n/a |
