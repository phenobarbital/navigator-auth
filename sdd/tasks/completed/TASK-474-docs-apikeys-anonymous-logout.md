# TASK-474: Documentation — API keys, anonymous routes, logout, changelog

**Feature**: FEAT-157 — Auth and API-key fixes from the ledger, second group
**Spec**: `sdd/specs/navigator-auth-auth-tech-debt-2.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-471, TASK-472, TASK-473
**Assigned-to**: unassigned
**Discovered-from**: `issue:b74a5dee7d0f`
**Discovered-from**: `issue:1beea80eb42d`

---

## Context

Spec §3 Module 4 and §10 (`docs.policy: required`). The owner asked for the limits of `@allow_anonymous` and the
transports of the API-key JWT to be documented.

---

## Scope

**Ladder**: R6 · reuses `wiki/users/api-keys.md`, `wiki/users/session-invalidation.md` · est. 0 LOC

- `wiki/users/api-keys.md`: transports of the JWT, the `?apikey=` refusal, the code of a device JWT on a resource route.
- `wiki/users/session-invalidation.md`: what an `@allow_anonymous` route enforces; logout with only a `user` claim.
- `CHANGELOG.md`: a `## Fixes` section under `# Unreleased`.

**NOT in scope**: code and tests.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/api-keys.md` | MODIFY | JWT transports and refusal codes |
| `wiki/users/session-invalidation.md` | MODIFY | Anonymous routes and logout owner |
| `CHANGELOG.md` | MODIFY | Entries of FEAT-157 |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
# none — documentation only
```

### Existing Signatures to Use
```text
wiki/users/api-keys.md
  § API key as a Bearer JWT — ends its second paragraph with
      "apply to it. The row stores the `jti`, not the JWT itself."
  § Responses and routes — rows `device_token_disabled` and "An API-key JWT is forged, ..."
  "`?apikey=<api_key>` is also accepted where query parameters are available"
wiki/users/session-invalidation.md
  "`secure_cookies=True`. A handler marked `@allow_anonymous` is served without credentials in both modes."
  § Logout — "The body `refresh_token` of an identified caller (valid bearer token or session cookie) ..."
CHANGELOG.md
  "# Unreleased" / "## Features" — its only entry ends with "migration `012` adds `auth.api_keys.jti`."
```
Read the merged code of TASK-471, TASK-472 and TASK-473 before writing.

### Does NOT Exist
- ~~a `## Fixes` heading under `# Unreleased`~~ — add it after the `## Features` entry.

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
      "path": "wiki/users/session-invalidation.md",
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

## Implementation Blueprint

### Steps (in order)
1. Read the merged code. — *why*: the pages describe behaviour, not intent.
2. Edit the three files. Keep their style and short sentences.

### `wiki/users/api-keys.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -cF 'apply to it. The row stores the `jti`, not the JWT itself.' wiki/users/api-keys.md) -->
<!-- AFTER — insert below that line -->

The JWT is also accepted in `X-API-KEY` and, on a route marked with `@allow_basic_apikeys()`, as the Basic password.
It is refused in `?apikey=` with `401 apikey_invalid`, because URLs end up in access logs. Only the opaque key may be
sent there.
```
- In the table, add `?apikey=` to the "An API-key JWT is forged" row.
- In the `device_token_disabled` row, add that a route marked with `@allow_basic_apikeys()` or `@allow_entra_bearer()`
  answers `401 token_revoked` instead.

### `wiki/users/session-invalidation.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -cF 'A handler marked `@allow_anonymous` is served without credentials in both modes.' wiki/users/session-invalidation.md) -->
<!-- AFTER — insert below that paragraph -->

An `@allow_anonymous` route is open, not authorized: the request is not stamped as authorized, so a downstream enforcer
that needs a session or a stamp may still refuse it. On such a route:

- a valid bearer, or a session cookie with `secure_cookies=True`, still identifies the caller;
- the OAuth2 baseline scopes are not enforced, so check scopes in the handler if they matter;
- Django, Token, Troc and API-key credentials are neither judged nor recorded, and give no identity.
```
<!-- FILL IN: in § Logout, one sentence: a valid bearer without `jti` names its caller by `user_id`, else by a decimal
     `user` claim; one that names neither is treated as unidentified — bounded by AC4 -->

### `CHANGELOG.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -cF 'migration `012` adds `auth.api_keys.jti`.' CHANGELOG.md) -->
<!-- AFTER — insert below that line -->

## Fixes

- **An API-key JWT is refused in `?apikey=` (FEAT-157).** It answers `401 apikey_invalid`; send it as a bearer, in
  `X-API-KEY` or as the Basic password. Opaque keys are still accepted in the URL.
- **`@allow_anonymous` no longer marks the request as authorized (FEAT-157).** The route stays open, but a downstream
  enforcer that accepted the `authz_backend` stamp, such as QuerySource, now sees a request without authorization.
```
<!-- FILL IN: one entry each for the logout owner (TASK-472) and for the private keys left out of the session answer
     (TASK-473) — bounded by AC9 -->

### FILL IN checklist
- [ ] `session-invalidation.md` § Logout — the owner sentence; bounded by AC4
- [ ] `CHANGELOG.md` — two more entries; bounded by AC9

---

## Acceptance Criteria

- [ ] AC9 of the spec.
- [ ] Every statement matches the merged code.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/navigator-auth-auth-tech-debt-2.spec.md --root .`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every `Depends-on` task is done.
2. Verify the Codebase Contract before writing code; line numbers move, the anchors do not.
3. Implement from the blueprint, complete every `FILL IN`, and change no signature or path it fixes.
4. Run the Validation Commands, commit only the files listed above, and close the task with
   `parrot sdd task close TASK-474 navigator-auth-auth-tech-debt-2 verified`.

---

## Completion Note

- Task: TASK-474
- Feature: navigator-auth-auth-tech-debt-2
- Implementation SHA: f5a14e530aefd9cff6322722ca9a649e38ed0164
- Closed at (UTC): 2027-01-02T11:44:12+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| reuse | R6, edits to the two existing wiki pages and CHANGELOG.md |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 233.8s · Tokens: n/a |
