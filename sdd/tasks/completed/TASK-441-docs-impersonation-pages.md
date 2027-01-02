# TASK-441: Documentation — impersonation, troctoken-v2, session-invalidation, auth-events

**Feature**: FEAT-149 — Audited, short-lived user impersonation
**Spec**: `sdd/specs/short-lived-tokens.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-440
**Assigned-to**: unassigned

---

## Context

Spec §10 (`docs.policy: required`). Four wiki pages describe the feature for the people who call it and operate it.
One is new; three are updated where they describe impersonation, session ending and events.

---

## Scope

**Ladder**: R7 (documentation) · reuses `sdd/templates/techwiki-page.md` · est. 0 LOC (documentation only)

- Create `wiki/users/impersonation.md` from the template.
- Update `wiki/users/troctoken-v2.md`, `wiki/users/session-invalidation.md` and `wiki/events/auth-events.md`.

**NOT in scope**: code, tests, docstrings, generated reference pages.

**OWNER RULE (approved 2027-01-02, TASK-440 and TASK-441)**: where this task text disagrees with the spec or the
shipped code, follow the spec, do not stop, and report every such change in the delivery summary. STOP only if the
spec and the code disagree, a production file would have to change, or a file outside the table is needed. Line
numbers and anchors below may have moved; find headings by name.

**Behaviour added by TASK-440 that the pages must describe** (read the merged code): an undecodable ticket session
makes `DELETE` answer 503 (also for another impersonation sharing the actor or target) until it is gone; every
`gen_token` response is `no-store`; cookie-only logout answers 503 when the session store cannot be read; a refused
impersonation credential sent with a session cookie to a public route answers 401 (v1 logout stays 202).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/impersonation.md` | CREATE | both kinds, requirements, examples, validators, rollout |
| `wiki/users/troctoken-v2.md` | MODIFY | ticket expiry versus session deadline, issuer groups, record and event migration |
| `wiki/users/session-invalidation.md` | MODIFY | both selectors, logout scope, partial failure, retry, record-based denial |
| `wiki/events/auth-events.md` | MODIFY | event replacement, timing, delivery limits, `attach_bus`, payload allowlist |

---

## Codebase Contract (Anti-Hallucination)

> Verified against `dev` at `7574fe7`. Use these imports and signatures verbatim. Symbols marked *created by TASK-NNN*
> exist only after that task lands: confirm them in the worktree before use.

### Verified Imports
```python
# no code imports. Page template: sdd/templates/techwiki-page.md (front matter title/summary, then the sections
# Purpose, Public API, Configuration & Parameters, Usage Examples, Gotchas, Related)
# API modules to link with ref: targets (spec §10): navigator_auth.security_state.impersonation, navigator_auth.events
# existing pages for style: wiki/users/troctoken-v2.md, wiki/users/session-invalidation.md, wiki/events/auth-events.md
```

### Existing Signatures to Use
```python
# what the pages describe — read the merged code, do not copy from this list
#   POST   /api/v2/user/gen_token/{userid}            body {"kind": "troctoken"|"jwt", "duration": seconds}
#          troctoken: default 3600, 60..28800;  jwt: default 900, 60..3600
#   DELETE /api/v2/user/gen_token/{impersonation_id}  200 / 404 / 503
#   setting AUTH_IMPERSONATION_GROUPS (default superuser,security_admin); issuer urn:Navigator:impersonation
#   events ImpersonationStarted / ImpersonationEnded (replace UserImpersonated); AuthEvents.attach_bus(bus)
#   table auth.impersonations (migration through ensure_security_state_tables)
# current headings (verified)
#   wiki/users/troctoken-v2.md: "## Impersonation" line 181 with "### Issuing" 185, "### Redeeming" 192,
#     "### What the session and token carry" 198, "### What is refused" 205, "### Ending the session" 215,
#     "### Audit" 222, "### Behaviour change" 228; the name UserImpersonated appears on line(s) 226
#   wiki/users/session-invalidation.md: "## Usage Examples" 83, "## Gotchas" 200, "## Logout" 238, "## Related" 264
#   wiki/events/auth-events.md: "## Public API" 26, "## Configuration & Parameters" 35, "## Usage Examples" 54, "## Gotchas" 71
```

### Does NOT Exist
- ~~`UserImpersonated`~~ — removed; the pages name it only as "replaced by"
- ~~a refresh token, a stored session or a cookie for the `jwt` kind~~
- ~~event delivery guarantees~~ — events are in-process and best-effort after commit; the record is the source of truth
- ~~a real token, key, password or user email in an example~~ — use placeholders

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/impersonation.md",
      "action": "CREATE"
    },
    {
      "path": "wiki/users/troctoken-v2.md",
      "action": "MODIFY"
    },
    {
      "path": "wiki/users/session-invalidation.md",
      "action": "MODIFY"
    },
    {
      "path": "wiki/events/auth-events.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Describe behaviour that the merged code has; where this task's summary and the code disagree, the code wins.
- Every example is copy-pasteable and uses placeholders for hosts, ids and tokens.
- Keep each existing page's front matter and heading structure; add sections, do not reorder.
- Cross-link the four pages in their `## Related` sections.
- Log identifiers, reason codes and exception type names only — never a token, session id, decoded claim, username or e-mail, also at debug level (spec §7).
- Database writes use `fetchval` with `RETURNING`; asyncdb `conn.execute()` does not raise on a failed statement. A missing expected result is an error.
- Run each test file on its own with a shell timeout (`timeout 600 pytest <file> -q`). `pytest-timeout` is not installed: never pass `--timeout`. Live tests skip when PostgreSQL or Redis is missing; report the skip.

---

## Implementation Blueprint

> Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths fixed here are not
> renegotiable. Re-run the quoted `grep -cF` before using an anchor: a different count means the anchor moved.

### Steps (in order)
1. Read the four spec §10 lines and the merged handlers — *why*: the page must match what shipped.
2. Write `impersonation.md` from the template — *why*: `parrot sdd techwiki check` validates its shape.
3. Update the three existing pages in place — *why*: they currently describe the FEAT-146 behaviour.
4. Run the Validation Command.

### `wiki/users/impersonation.md` (CREATE)
```markdown
---
title: User impersonation
summary: Audited, short-lived impersonation of a user by ticket session or by a dedicated JWT.
---

# User impersonation

## Purpose

<!-- FILL IN: what impersonation is for, the two kinds and when to choose each (browser session by ticket versus
     API calls by JWT), and that every impersonation is one row in auth.impersonations — bounded by spec §1-§2 -->

## Public API

- [`navigator_auth.security_state.impersonation`](ref:navigator_auth.security_state.impersonation) — the record and its transitions
- [`navigator_auth.events`](ref:navigator_auth.events) — `ImpersonationStarted`, `ImpersonationEnded`, `AuthEvents.attach_bus`

<!-- FILL IN: the two routes (POST and DELETE on /api/v2/user/gen_token/...), who may call them, request and
     response bodies for both kinds, and the status-code table (200, 400, 401, 403, 404, 503) — bounded by AC1, AC12 -->

## Configuration & Parameters

<!-- FILL IN: AUTH_IMPERSONATION_GROUPS, the duration ranges and defaults per kind, the dedicated issuer, the
     required migration, ENABLE_AUDIT_LOG — bounded by AC1, AC2 -->

## Usage Examples

<!-- FILL IN: curl examples — issue a jwt and call an API with it; issue and redeem a ticket; end by id; log out;
     one error example (protected target) — bounded by AC3, AC8 -->

## Gotchas

<!-- FILL IN: superusers and members of any issuer group cannot be impersonated; the jwt kind is accepted only by
     the main middleware (list the validators that refuse it); a committed end denies the next request; 503 means
     "not confirmed, retry"; rollout and rollback order — bounded by AC3, AC7, AC8, AC9 -->

## Related

- [TrocToken v2](troctoken-v2.md) — the ticket format and its redemption
- [Invalidate user sessions](session-invalidation.md) — every way an impersonation ends
- [Auth lifecycle events](../events/auth-events.md) — the two impersonation events
```
**Why this shape**: The section set and order are the template's; the checker reads them. The two `ref:` targets are the API modules spec §10 lists.

### `wiki/users/troctoken-v2.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^## Impersonation$' wiki/users/troctoken-v2.md) -->
<!-- REPLACE within `## Impersonation` (verified: wiki/users/troctoken-v2.md:181), up to `## Operations` (line 232), keeping its sub-headings:
     FILL IN "### Issuing": the request body (kind, duration), issuer groups instead of "superuser only", the record
       created before the ticket, the ticket's own short expiry versus the session duration
     FILL IN "### Redeeming": the ticket is bound to its record (imp) and can start it once
     FILL IN "### What the session and token carry": add impersonation_id; the fixed deadline
     FILL IN "### Ending the session": link to impersonation.md and session-invalidation.md; DELETE by id
     FILL IN "### Audit": ImpersonationStarted / ImpersonationEnded replace UserImpersonated (line(s) 226)
     FILL IN "### Behaviour change": the mandatory auth.impersonations migration and the event migration
   — bounded by spec §10 "ticket expiry versus session deadline, issuer groups, mandatory record and event migration" -->
```
**Why**: The page keeps its role as the ticket reference; the general description moves to the new page and is linked.

### `wiki/users/session-invalidation.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^## Related$' wiki/users/session-invalidation.md) -->
<!-- BEFORE — insert above `## Related` (verified: wiki/users/session-invalidation.md:264), after the `## Logout` section (line 238):
## Impersonations
     FILL IN: the two selectors (by user: revoke and security transitions end every impersonation the user is actor
       or target of; by id: DELETE and logout end one); what logout does and does not touch for each kind; partial
       failure (503, the record is already ended, retry completes the cleanup); the record, not Redis, denies the
       next request — bounded by AC8, AC9
   and in "## Logout": FILL IN one paragraph — an invalid, expired or malformed bearer on /api/v1/logout answers 202
     and no longer forgets the cookie session
   and add impersonation.md to "## Related" -->
```
**Why**: FEAT-148 TASK-421 edits the same page on another branch; adding one self-contained section keeps the merge small.

### `wiki/events/auth-events.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^## Gotchas$' wiki/events/auth-events.md) -->
<!-- REPLACE in place, section by section, from `## Public API` (line 26) to `## Gotchas` (verified: wiki/events/auth-events.md:71):
     FILL IN "## Public API": list ImpersonationStarted and ImpersonationEnded with their fields; state that
       UserImpersonated was replaced
     FILL IN "## Configuration & Parameters": AuthEvents.attach_bus(bus) — the application owns the transport; the
       payload allow-list (ids, kind, timestamps, reason only)
     FILL IN "## Usage Examples": a subscriber for both events and an attach_bus example
     FILL IN "## Gotchas": one event per committed transition, published after commit, never on rollback; delivery
       is in-process and best-effort; a failing subscriber or bus never fails the request
   — bounded by AC10, AC11; add impersonation.md to "## Related" -->
```
**Why**: Subscribers of the removed event need the replacement and its timing in the place they already read.

### FILL IN checklist
- [ ] `impersonation.md` — five sections
- [ ] `troctoken-v2.md` — six sub-sections of "Impersonation"
- [ ] `session-invalidation.md` — new section, logout paragraph, related link
- [ ] `auth-events.md` — four sections and related link

---

## Acceptance Criteria

- [ ] `wiki/users/impersonation.md` exists with the template's sections and `parrot sdd techwiki check --spec sdd/specs/short-lived-tokens.spec.md --root .` passes
- [ ] The three existing pages describe the new behaviour and no longer present `UserImpersonated` as current
- [ ] No example contains a real secret, token or personal address
- [ ] The four pages link to each other
- [ ] Every Validation Command below passes (or reports a skip for a missing live service)
- [ ] No public symbol, file or dependency beyond the "Files to Create / Modify" table

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/short-lived-tokens.spec.md --root .`

---

## Test Specification

No test code. The techwiki check is the validation.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug short-lived-tokens --feature-id FEAT-149`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/short-lived-tokens.json`
4. **Verify the Codebase Contract** before writing any code; if something moved, update the contract first.
   Never reference an import, attribute or method that is not in the contract without verifying it exists
5. **Update status** in `sdd/tasks/index/short-lived-tokens.json` → `"in-progress"` and commit only that index file
6. **Implement** — start from the Implementation Blueprint blocks, complete every `FILL IN` marker, and never
   change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands, one file at a time
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-441 short-lived-tokens verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-441
- Feature: short-lived-tokens
- Implementation SHA: 90daeacdefd7facf681771bcfbe138892dcd875a
- Closed at (UTC): 2027-01-02T02:09:03+00:00
- Fix commits: a1345a0269c804ac4be6289cf557920e475477ed

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 159s · Tokens: n/a |
