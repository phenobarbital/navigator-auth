# TASK-410: Documentation — api-keys.md, entra-resource-bearer.md and release 1.2.0

**Feature**: FEAT-144 — Entra resource bearer, Basic-transported API keys and API-key rotation
**Spec**: `sdd/specs/entra-resource-bearer-apikey-rotation.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-401, TASK-402, TASK-405, TASK-407, TASK-408, TASK-409
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 7 and §10 (AC10). `docs.policy` is `required`: both wiki pages are deliverables, built from `sdd/templates/techwiki-page.md`. The same task closes the coordinated release (version 1.2.0, changelog).

---

## Scope

- Update `wiki/users/api-keys.md`: API key as the Basic password (marker, HTTPS only, username ignored, refusal codes), rotation (endpoint, body, grace, zero-grace cutover, 409, lost response → rotate the successor, new `device_id` and device policies, `apikey:rotate` for custom admin policies).
- Create `wiki/users/entra-resource-bearer.md` from the template: purpose, the seven settings and their validation, the two markers, versioned resource registration (v1 Application ID URI, v2 client GUID), client allow-list, single tenant, request state (`AUTH_MECHANISM_ENTRA`, `entra_claims`), refusal codes, re-linking of legacy identities, rollout order (migrations 010 and 011 before enabling readers), middleware order, OAuth2 server tokens on resource routes.
- Set `__version__ = "1.2.0"` and add the `# 1.2.0` section at the top of `CHANGELOG.md`.

**NOT in scope**: QuerySource documentation (FEAT-188 TASK-993), code changes.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/api-keys.md` | MODIFY | Basic transport and rotation |
| `wiki/users/entra-resource-bearer.md` | CREATE | Entra resource bearer guide |
| `navigator_auth/version.py` | MODIFY | 1.2.0 |
| `CHANGELOG.md` | MODIFY | 1.2.0 entry |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `ef5383c` (branch `dev`). Use these imports and signatures verbatim. Verify anything
> not listed here before using it.

### Verified Imports
```python
# Documentation task: no Python imports. Public names to cite (created by earlier tasks):
#   navigator_auth.decorators: allow_basic_apikeys, allow_entra_bearer, AllowBasicAPIKeysMixin, AllowEntraBearerMixin   (TASK-401)
#   navigator_auth.conf: AUTH_MECHANISM_ENTRA and the seven settings                                                   (TASK-401)
#   navigator_auth.backends.entra_resource: EntraResourceAuth                                                          (TASK-408)
```

### Existing Signatures to Use
```python
# wiki/users/api-keys.md:56            `### Responses and routes` (refusal table follows)
# navigator_auth/version.py:7          `__version__ = "1.1.0"  # pragma: no cover`
# CHANGELOG.md:1                       `# 1.1.0` (sections: `## Breaking changes`, …)
# sdd/templates/techwiki-page.md       front matter (title, summary), sections Purpose / Public API (`ref:<module>` links) /
#                                      Configuration & Parameters / Usage Examples — read the whole template
# POST /api/v1/api_keys/{device_id}/rotate -> 201 {…, rotated_from, api_key, previous_expires_at}; 409 apikey_not_rotatable
# Settings: ENTRA_RESOURCE_AUDIENCES, ENTRA_RESOURCE_TENANTS, ENTRA_RESOURCE_SCOPE (user_impersonation),
#   ENTRA_RESOURCE_CLIENT_IDS, JWKS_CACHE_TTL (3600), JWKS_KID_REFRESH_MIN_SECONDS (60), APIKEY_ROTATION_GRACE_HOURS (168)
```

### Does NOT Exist
- ~~per-key scopes, multi-tenant acceptance, expiry notifications~~ — non-goals; do not document them as features
- ~~a deployment scope name or app registration shipped by this package~~ — the consuming application owns them
- ~~`wiki/users/entra-resource-bearer.md`~~ — created here

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/api-keys.md",
      "action": "MODIFY"
    },
    {
      "path": "wiki/users/entra-resource-bearer.md",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/version.py",
      "action": "MODIFY"
    },
    {
      "path": "CHANGELOG.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

- Document what was built: read the Completion Notes of TASK-401 to TASK-409 first, in particular the trusted-resource decision of TASK-409 and whether live migration tests ran.
- Examples use placeholders (`api://<application-id>`, `<tenant-guid>`); no real tenant, client id, host or key.
- Public API links use `ref:navigator_auth.decorators` and `ref:navigator_auth.backends.entra_resource`, as the template prescribes.
- Follow the heading and table style of the existing `wiki/users/api-keys.md`.

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change
> a signature, class name or file path fixed here.

### Steps (in order)
1. Read the template and the existing page.
2. Write the new page.
3. Extend the API-keys page at its anchor.
4. Bump the version and write the changelog entry in the style of the 1.1.0 section.
5. Run the techwiki check.

### `wiki/users/entra-resource-bearer.md` (CREATE)
```markdown
---
title: Entra resource bearer
summary: Accept Microsoft Entra access tokens issued for your API on routes that opt in.
---

# Entra resource bearer

## Purpose
<!-- FILL IN: what it does, when to use it, what it never does (no session, no account creation, no Graph). -->

## Public API
- [`allow_entra_bearer`](ref:navigator_auth.decorators) — mark a route for Entra resource tokens
- [`allow_basic_apikeys`](ref:navigator_auth.decorators) — mark a route for an API key sent as the Basic password
- [`EntraResourceAuth`](ref:navigator_auth.backends.entra_resource) — the verifier

## Configuration & Parameters
<!-- FILL IN: settings table with defaults and startup validation; v1/v2 resource registration; client allow-list;
     single tenant; rollout order (migrations, re-linking, then enable). -->

## Usage Examples
<!-- FILL IN: a marked aiohttp handler reading request["userdata"] and request["entra_claims"]; refusal codes
     table (401 entra_invalid, 503); OAuth2 server tokens with requires_scopes on the same route. -->
```
**Why**: Template sections with the three public names the spec lists under API modules.

### `wiki/users/api-keys.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^### Responses and routes' wiki/users/api-keys.md — line 56) -->
<!-- BEFORE — insert above `### Responses and routes` -->
### API key as the Basic password
<!-- FILL IN -->

### Rotating a key
<!-- FILL IN -->
<!-- FILL IN: also add the new refusal rows (apikey_not_rotatable, Basic-related apikey_invalid) to the table below the anchor. -->
```
**Why**: New sections sit before the refusal table so the table stays the page's reference block.

### `navigator_auth/version.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '__version__ = "1.1.0"  # pragma: no cover' navigator_auth/version.py — line 7)
# REPLACE that line WITH
__version__ = "1.2.0"  # pragma: no cover
```
**Why**: Spec target version; QuerySource FEAT-188 pins this release.

### `CHANGELOG.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^# 1.1.0' CHANGELOG.md — line 1) -->
<!-- BEFORE — insert above `# 1.1.0` -->
# 1.2.0

<!-- FILL IN: features (Basic-transported keys, Entra resource bearer, rotation, JWKS TTL cache, OAuth2 tokens
     on resource routes), migrations 010 and 011, upgrade notes (apply migrations first; legacy Azure links
     must sign in again; custom admin policies need apikey:rotate). Same section style as 1.1.0. -->
```
**Why**: Newest release goes first, as in the file.

### FILL IN checklist
- [ ] every section of the new page
- [ ] two sections and the table rows of `api-keys.md`
- [ ] changelog entry

---

## Acceptance Criteria

- [ ] Both pages cover settings, markers, refusal codes, re-linking, rollout and rotation (spec AC10).
- [ ] `parrot sdd techwiki check` passes for the spec.
- [ ] Version is `1.2.0` and the changelog has its section with upgrade notes.
- [ ] No real tenant, client id, host, key or token appears.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/entra-resource-bearer-apikey-rotation.spec.md --root .`

---

## Test Specification

No pytest for this task; the techwiki check is the validation. If any test asserts the version string, run it and report it in the Completion Note.

---

## Agent Instructions

1. Work in the FEAT-144 feature worktree
   (`parrot sdd worktree ensure --slug entra-resource-bearer-apikey-rotation --feature-id FEAT-144`), never on `dev`.
2. Read the spec section named in Context. Check every `Depends-on` task is `done` in
   `sdd/tasks/index/entra-resource-bearer-apikey-rotation.json`.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Implement from the blueprint, complete every `FILL IN`, run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-410 entra-resource-bearer-apikey-rotation verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-410
- Feature: entra-resource-bearer-apikey-rotation
- Implementation SHA: afb998d754c37d67eb89fba0eb914ae2594b7970
- Closed at (UTC): 2026-12-28T17:08:03+00:00
- Fix commits: 1c5518c84b0416a27f26bbdc91061afc5d75e753

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 397s · Tokens: n/a |
