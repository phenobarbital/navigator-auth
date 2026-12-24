# TASK-293: Documentation — wiki/oauth2/federated-device-authorization.md

**Feature**: FEAT-130 — OAuth2 backend fixes (consent CSRF, device verification)
**Spec**: `sdd/specs/oauth2-backend-fixes.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-289, TASK-290, TASK-291
**Assigned-to**: unassigned
**Discovered-from**: `issue:a161e0a2b6c3`

---

## Context

Spec §10 and §3 Module 4 (docs part). The wiki page must describe the behaviour TASK-289, TASK-290 and
TASK-291 deliver, plus the pairing caveat recorded in `issue:a161e0a2b6c3`.

---

## Scope

**Ladder**: R6 · reuses the existing page (`wiki/oauth2/federated-device-authorization.md`) · est. 0 LOC (docs only)

- Under `## Configuration & Parameters`: the decision Origin is derived from `OAUTH_DEVICE_VERIFICATION_URI`, or `PREFERRED_AUTH_SCHEME` + the request host when unset; behind a TLS-terminating proxy set one of them (and the first when the proxy rewrites `Host`).
- A short "Verification errors" paragraph: failed verification re-renders the code form with a generic error and the original HTTP status (400, 429, 403, 503).
- A short caveat: a device code is marked CONSUMED before the token exchange completes, so a transient 503 at that point loses the pairing and the device must start again.
- One sentence on the consent page: the server-rendered consent form carries a hidden `csrf_token` field that the CSRF middleware accepts for form posts.

**NOT in scope**: new wiki pages; API reference changes.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/oauth2/federated-device-authorization.md` | MODIFY | Four short additions |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
None (documentation only).

### Existing Signatures to Use
```
wiki/oauth2/federated-device-authorization.md
  line 6:  # OAuth2 Federated Device Authorization
  line 17: ## Configuration & Parameters
  line 22: ## Usage Examples
navigator_auth/conf.py:921  OAUTH_DEVICE_VERIFICATION_URI   (default "")
navigator_auth/conf.py:417  PREFERRED_AUTH_SCHEME           (default "https")
navigator_auth/middlewares/csrf.py  CSRF_FORM_FIELD = "csrf_token"   (created by TASK-289)
```

### Does NOT Exist
- ~~an `X-Forwarded-Proto` setting~~ — do not document one.
- ~~a configurable CSRF form-field name~~ — it is a constant.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/oauth2/federated-device-authorization.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Read the merged code of TASK-289/290/291 first and describe what it does, not what the spec planned.
- Keep the page's existing headings and frontmatter; plain sentences, no marketing.

---

## Implementation Blueprint

### Steps (in order)
1. Read the three tasks' final code — *why*: docs must match what shipped.
2. Add the paragraphs — *why*: spec AC12.
3. Run the techwiki check.

### `wiki/oauth2/federated-device-authorization.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^## Configuration & Parameters' wiki/oauth2/federated-device-authorization.md) -->
<!-- AFTER — append to the section that starts at `## Configuration & Parameters` (verified: line 17) -->
Behind a TLS-terminating proxy, set `OAUTH_DEVICE_VERIFICATION_URI` to the public URL of the device page.
The Allow/Deny request must come from that URL's origin. When the setting is empty, the expected origin is
`PREFERRED_AUTH_SCHEME` plus the request host.
<!-- FILL IN: the "Verification errors" paragraph, the CONSUMED-before-exchange caveat and the consent
     csrf_token sentence — bounded by the Scope bullets and AC12; place them under the headings the page
     already uses for behaviour and limitations. -->
```

### FILL IN checklist
- [ ] three remaining paragraphs — Scope bullets, AC12

---

## Acceptance Criteria

- [ ] Spec AC12 holds.
- [ ] `parrot sdd techwiki check --spec sdd/specs/oauth2-backend-fixes.spec.md --root .` passes.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/oauth2-backend-fixes.spec.md --root .`

---

## Test Specification

None (documentation).

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug oauth2-backend-fixes --feature-id FEAT-130`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/oauth2-backend-fixes.json`
4. **Verify the Codebase Contract** before writing any code; if a line number moved, re-locate the anchor and update the contract first
5. **Update status** in `sdd/tasks/index/oauth2-backend-fixes.json` → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** from the Implementation Blueprint; complete every `# FILL IN:` marker; never change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-293 oauth2-backend-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-293
- Feature: oauth2-backend-fixes
- Implementation SHA: 9321eeb29a5ad4952279e5b4a1c21c25293494ac
- Closed at (UTC): 2026-12-24T03:02:50+00:00
- Fix commits: 1fe252a2faf79fd441e8bb8faeb17d58f521ecbd

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| model_feedback | coder-feedback:a2bb8f9f0a9ebcaa1df62698 (dropped scope clause; added in 1fe252a) |
| seat_summary | Seat: qwen · Backend: nova · Model: qwen.qwen3-coder-next · Attempts: 1 (salvaged) · Duration: 116.4s · Tokens: 2318187/4470 |
