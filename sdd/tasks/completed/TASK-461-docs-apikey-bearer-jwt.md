# TASK-461: Documentation — api-keys.md and changelog entry

**Feature**: FEAT-153 — API key as a Bearer JWT
**Spec**: `sdd/specs/apikey-bearer-jwt.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-458, TASK-459, TASK-460
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 5 and §10. The page `wiki/users/api-keys.md` today says a key travels only in
`X-API-KEY`, `?apikey=` or the Basic password. This task documents the bearer form as it was built by
the code tasks, and adds one changelog entry. Describe behaviour that exists in the merged code of this
feature, not the spec's intent: read the code before writing.

---

## Scope

**Ladder**: R6 · reuses `wiki/users/api-keys.md`, `CHANGELOG.md:1` · est. 0 LOC

- Update `wiki/users/api-keys.md` with the items of spec §10.
- Add one entry at the top of `CHANGELOG.md`.

**NOT in scope**: `navigator_auth/version.py` — the maintainer bumps it at release time (spec rev 0.3).
No new wiki page. No code.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/api-keys.md` | MODIFY | The bearer form |
| `CHANGELOG.md` | MODIFY | One entry |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
# No imports: this task writes Markdown. Names the page may cite:
navigator_auth.libs.apikey_jwt          # TASK-457: APIKEY_JWT_TYP = "apikey+jwt", APIKEY_JWT_AUDIENCE = "apikey"
navigator_auth.backends.api.APIKeyAuth  # verified: navigator_auth/backends/api.py:98
navigator_auth.handlers.apikeys.APIKeyHandler   # verified: navigator_auth/handlers/apikeys.py:81
```

### Existing Signatures to Use
```text
wiki/users/api-keys.md (224 lines) — headings:
  ## Purpose (8) · ## Public API (13) · ## Configuration & Parameters (20) · ### Key lifetime (22)
  ### Request audit record (29) · ### Management policy (49) · ### API key as the Basic password (58)
  ### Rotating a key (81) · ### Responses and routes (116) · ## Usage Examples (140)
  ### Create, call, and revoke a key (160) · ## Gotchas (203) · ## Related (224)
  Front matter (lines 1-4): title, summary.
  Public API links use the form [`Name`](ref:dotted.module).

CHANGELOG.md — top of file:
  # 1.2.1
  ## Fixes
  - <entries>
  # 1.2.0
  ## Breaking changes
  Headings are `# <version>` then `## <kind>`; entries are `- ` bullets wrapped at ~110 columns.

Facts to document (from TASK-457, TASK-458, TASK-459, TASK-460 as merged):
  - create and rotate responses carry "jwt" beside "api_key", once
  - request form: Authorization: Bearer <jwt>
  - token: HS256, typ "apikey+jwt", claims user_id, device_id, jti, exp (= expires_at), aud "apikey"
  - signed with a key derived from AUTH_DEVICE_API_KEY (no new setting)
  - same route opt-in, refusal codes and usage record; the record's transport is "bearer"
  - precedence X-API-KEY, ?apikey=, bearer JWT
  - the row decides: revocation and rotation grace apply to the JWT
  - migration: identity 012 adds auth.api_keys.jti; `navauth self upgrade` before deploying
  - keys created before this release have no JWT until rotated
```

### Does NOT Exist
- ~~a setting for the JWT secret~~ — do not document one
- ~~a `jwt` field on `GET`, the list or `:meta`~~ — only create and rotate return it
- ~~an endpoint that issues a JWT for an existing key~~ — rotation is the only way
- ~~a new refusal code~~ — the table gains rows that reuse `apikey_invalid`, `apikey_expired`, `apikey_not_allowed`
- ~~a version number for this feature~~ — do not invent one in the changelog heading

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "wiki/users/api-keys.md", "action": "MODIFY"},
    {"path": "CHANGELOG.md", "action": "MODIFY"}
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Keep the page's voice: short declarative sentences, present tense, no marketing.
- Every claim must be checked against the code merged by the dependencies; if the code differs from
  the facts listed above, document the code and say so in the Completion Note.
- Do not print a real or realistic token in examples: use `<jwt>`.
- Update the front-matter `summary` only if it becomes wrong.

### References in Codebase
- `wiki/users/api-keys.md:58-79` — "API key as the Basic password": the model for a transport section
- `sdd/specs/apikey-bearer-jwt.spec.md` §2 and §7 — design and gotchas

---

## Implementation Blueprint

### Steps (in order)
1. Read the merged `navigator_auth/libs/apikey_jwt.py`, `handlers/apikeys.py` and `backends/api.py` — *why*: the page documents the code, not the plan.
2. Edit `wiki/users/api-keys.md` with the five blocks — *why*: they are the items of spec §10.
3. Add the changelog entry.
4. Run the Validation Command.

### `wiki/users/api-keys.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -cF '### Rotating a key' wiki/users/api-keys.md) -->
<!-- BEFORE — insert above `### Rotating a key` (verified: wiki/users/api-keys.md:81) -->
### API key as a Bearer JWT

FILL IN: 8–14 lines. What it is (the same key, as a JWT for clients that can only send
`Authorization: Bearer`); where it comes from (the `jwt` field of the create and rotate responses,
shown once); how it is judged (same row, same opt-in, same refusals, usage record `transport=bearer`);
precedence with `X-API-KEY` and `?apikey=`; its lifetime (`exp` is the key's `expires_at`; revocation
and the rotation grace apply). One short table of the header and claims. — bounded by spec §2 Overview.
```
```markdown
<!-- occurrences: 1 — AFTER the row `| The device JWT of an API-key row, live or revoked, is used as a bearer token | 401 | ...` (verified: wiki/users/api-keys.md:130) -->
| An API-key JWT is forged, has another `jti` than its row, or its row has no JWT | 401 | `apikey_invalid` | `API Key: Invalid Token` |

<!-- occurrences: 1 — REPLACE the row `| `/api/v1/api_keys` | `PUT`, `POST` | Creates a key; `api_key` is returned only in the `201` response. |` (verified: :135) -->
| `/api/v1/api_keys` | `PUT`, `POST` | Creates a key; `api_key` and `jwt` are returned only in the `201` response. |
```
```markdown
<!-- occurrences: 1 — BEFORE the paragraph that starts `Revoke the key when it is no longer needed. Revocation takes effect on the` (verified: wiki/users/api-keys.md:195) -->
FILL IN: a `curl` example with `-H 'Authorization: Bearer <jwt>'` on the same `/reports` route, and one
sentence saying the route needs the same opt-in. — mirror the `X-API-KEY` example above it (lines 183-186).
```
```markdown
<!-- occurrences: 1 — BEFORE `- Put `@allow_apikeys()` outermost, unless decorators above it preserve` (verified: wiki/users/api-keys.md:220) -->
- Keys created before this release have no JWT. Rotate a key to get one.
- Run `navauth self upgrade` before deploying this release: it adds `auth.api_keys.jti`. Without the
  column every API-key request, in any form, fails closed with `503`.
- FILL IN: one bullet — the JWT is signed with a key derived from `AUTH_DEVICE_API_KEY`; changing that
  setting invalidates every JWT together with every key.
```
**Why**: spec §10 lists exactly these: the bearer form, the `jwt` response field, a usage example and
the two gotchas. The rotation section (lines 81-115) also describes the rotate response: add `jwt` there
if it lists the response fields.

### `CHANGELOG.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^# 1.2.1$' CHANGELOG.md) -->
<!-- BEFORE — insert above `# 1.2.1` (verified: CHANGELOG.md:1) -->
# Unreleased

## Features

- **An API key can be sent as `Authorization: Bearer` (FEAT-153).** FILL IN: 3–5 lines — creating or
  rotating a key now also returns a `jwt`; it is accepted wherever the key is, is signed apart from
  session tokens, and dies with its key. Run `navauth self upgrade` before deploying (identity 012).
```
**Why**: `navigator_auth/version.py` and the changelog headings do not share a number on `dev`, so the
entry goes under `# Unreleased` and the maintainer renames the heading at release time. If the top
heading is already `# Unreleased` when this task runs, add the `## Features` entry under it instead of
creating a second heading.

### FILL IN checklist
- [ ] `api-keys.md` — the "API key as a Bearer JWT" section, checked against the merged code
- [ ] `api-keys.md` — the `curl` example
- [ ] `api-keys.md` — the signing-key gotcha
- [ ] `api-keys.md` — `jwt` in the rotation section, if it lists response fields
- [ ] `CHANGELOG.md` — the entry text

---

## Acceptance Criteria

- [ ] Spec AC10: `wiki/users/api-keys.md` documents the bearer form, the `jwt` field, an example and the two gotchas
- [ ] Nothing on the page contradicts the merged code (transport names, claim names, codes)
- [ ] No real token, secret or `jti` value appears in either file
- [ ] `navigator_auth/version.py` is untouched
- [ ] The Validation Command passes

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/apikey-bearer-jwt.spec.md --root .`

---

## Test Specification

No pytest for this task; the techwiki check is the validation.

---

## Agent Instructions

1. Work in the FEAT-153 feature worktree
   (`parrot sdd worktree ensure --slug apikey-bearer-jwt --feature-id FEAT-153`), never on `dev`.
2. Read spec §10. Check every `Depends-on` task is `done` in `sdd/tasks/index/apikey-bearer-jwt.json`.
3. Re-verify the Codebase Contract before writing; if something moved, fix the contract first.
4. Write from the blueprint, complete every `FILL IN`, run the Validation Command.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-461 apikey-bearer-jwt verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-461
- Feature: apikey-bearer-jwt
- Implementation SHA: 20c6ef0ad7794ff2b37821d032719df2c69aa5ec
- Closed at (UTC): 2026-12-31T19:32:11+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 257s · Tokens: n/a |
