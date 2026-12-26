# TASK-341: Documentation — wiki/oauth2/compliance-hardening.md

**Feature**: FEAT-137 — OAuth2 delegation, credential lifecycle and code reuse
**Spec**: `sdd/specs/oauth2-compliance-hardening.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-335, TASK-336, TASK-337, TASK-338, TASK-339, TASK-340
**Assigned-to**: unassigned

---

## Context

Spec §10 (docs policy `required`) and AC 10. Operators need to know what delegated tokens can no longer do, how to cut over stored grants, and what a reused code causes.

---

## Scope

**Ladder**: docs · 0 production LOC

- Create the wiki page for the shipped parts: operation matrix, grant cutover, code reuse, custom stores.
- State that credential rotation (Module 3) is not shipped yet.
- Correct the two existing documents that these changes make wrong.

**NOT in scope**: the M3 parts of §10 (CLI, one-time secret output, credential lookup, migration reconciliation): the M3 tasks extend this page later.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/oauth2/compliance-hardening.md` | CREATE | Operator page |
| `docs/oauth2_compliance_review.md` | MODIFY | Dated status note |
| `documentation/identity-vault.md` | MODIFY | Delegated access to identities |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `0273267` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers move when an earlier task edits the file: locate every anchor by its text.

### Verified Imports
None: documentation only.

### Existing Signatures to Use
```python
# Symbols the page links to with ref:<module>
navigator_auth.decorators                     # first_party_only
navigator_auth.backends.oauth2.models         # OauthCodeReceipt, grant_client_ref
navigator_auth.backends.oauth2.code_backend   # consume_with_receipt, get_receipt, revoke_code_family
navigator_auth.backends.oauth2.backend        # Oauth2Provider
# Page style: wiki/oauth2/federated-device-authorization.md and sdd/templates/techwiki-page.md
```

### Does NOT Exist
- ~~a `rotate-secret` command, `oauth_client_secrets`, secret overlap~~ — not implemented; do not document them as available
- ~~an automatic conversion of stored grants~~ — old grants are refused

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/oauth2/compliance-hardening.md",
      "action": "CREATE"
    },
    {
      "path": "docs/oauth2_compliance_review.md",
      "action": "MODIFY"
    },
    {
      "path": "documentation/identity-vault.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Describe what the merged code does. Read it; do not copy the spec's plan.
- Keep the findings of the #698 review as they are and add dated links.
- Use a commit-pinned GitHub URL for files outside `wiki/`.
- The operational owner is an open approval in spec §8. Ask for the name; do not invent one.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Write the page — *why*: `parrot sdd techwiki check` reports it as missing today.
2. Add the dated note to the review — *why*: its pending table still lists two findings that are now addressed.
3. Correct `identity-vault.md` — *why*: it says OAuth2 clients can list, renew and delete identities.

### `wiki/oauth2/compliance-hardening.md` (CREATE)
```markdown
---
title: OAuth2 Compliance Hardening
summary: What delegated tokens cannot do, how stored grants change, and what happens when a code is reused.
---

# OAuth2 Compliance Hardening

## Purpose

<!-- FILL IN: two or three sentences; say that client secret rotation is not part of this release -->

## Public API

- [`first_party_only`](ref:navigator_auth.decorators) — refuses tokens issued to OAuth2 clients.
- [`grant_client_ref`](ref:navigator_auth.backends.oauth2.models) — the only client data a grant keeps.
- [`OauthCodeReceipt`](ref:navigator_auth.backends.oauth2.models) — evidence of a consumed code.
- [`Oauth2Provider`](ref:navigator_auth.backends.oauth2.backend) — token endpoint and startup check.

## Privileged operations

<!-- FILL IN: table path | methods | delegated token | first-party; from PRIVILEGED and OPEN in tests/unit/test_first_party_only.py -->

## Configuration & Parameters

### Custom stores

<!-- FILL IN: required methods, ConfigError at startup, calling _require_code_reuse_support after replacing a store -->

## Rollout and rollback

<!-- FILL IN: pause exchanges, drain codes, revoke or drain old refresh tokens and tell users to authorize again,
     keep jti records, reopen; rollback must understand envelope v2 and every revocation (spec §7) -->

## Code reuse

<!-- FILL IN: replay window = remaining code life; proof required; what is revoked and what is not;
     a legitimate duplicate exchange also forces a new authorization; 400 and 503 answers -->

## Gotchas

<!-- FILL IN: anonymous client list, single Redis node, live policy checks per resource -->

## Related

- [OAuth2 Federated Device Authorization](federated-device-authorization.md) — device codes keep their own path.
```
**Why**: replace every comment; the page ships without them.

### `docs/oauth2_compliance_review.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -cF, docs/oauth2_compliance_review.md:69) -->
<!-- AFTER the heading, before the table: -->
> **Actualización AAAA-MM-DD (FEAT-137)** — `issue:1136afe39222` y `issue:8bece5210561`: corregidos en <commits>.
> `issue:be2e72bc3e64`: los grants ya no guardan el cliente; la rotación de credenciales sigue pendiente.
```
**Why**: the document is in Spanish and is a dated record. Fill in the date and commit links; leave the table untouched.

### `documentation/identity-vault.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -cF, documentation/identity-vault.md:116) -->
<!-- REPLACE that bullet (3 lines) with: -->
- Every identity route refuses (`403`) access tokens issued to OAuth2 clients
  (`@first_party_only()`): list, link, renew, delete, credential and management page.
```
**Why**: also correct the later bullet about the `identity:credential` scope. The credential endpoint now refuses delegated tokens before that scope is checked; confirm it in `navigator_auth/handlers/user_identities.py`.

### FILL IN checklist
- [ ] Six page sections
- [ ] Date, commits and operational owner
- [ ] The `identity:credential` paragraph

---

## Acceptance Criteria

- [ ] `parrot sdd techwiki check --spec sdd/specs/oauth2-compliance-hardening.spec.md --root .` reports no missing page.
- [ ] The page covers the operation matrix, rollout and rollback, replay window, failure answers and custom stores (AC 10).
- [ ] Nothing from Module 3 is described as available.
- [ ] A named operational owner is recorded, or AC 10 is reported as still open.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/oauth2-compliance-hardening.spec.md --root .`

---

## Test Specification

No code. The validation command checks that the page exists and its links resolve.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec section named in Context.
2. Check that every `Depends-on` task is `"done"` in `sdd/tasks/index/oauth2-compliance-hardening.json`.
3. Verify the Codebase Contract before writing code; if an anchor moved, find it by its text.
4. Implement from the blueprint, complete every `# FILL IN:` marker, run the Validation Commands one file at a time.
5. Commit only the files this task lists, then close it with
   `parrot sdd task close TASK-341 oauth2-compliance-hardening verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-341
- Feature: oauth2-compliance-hardening
- Implementation SHA: 3f786f3b78b5058ed8b90d956ee5582b082c3a37
- Closed at (UTC): 2026-12-26T16:33:09+00:00
- Fix commits: 3f786f3b78b5058ed8b90d956ee5582b082c3a37

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 315s · Tokens: n/a |
