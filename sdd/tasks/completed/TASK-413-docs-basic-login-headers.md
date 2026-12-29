# TASK-413: Documentation — wiki/users/basic-encrypted-login.md

**Feature**: FEAT-145 — Basic and BasicEncrypted headers for BasicAuth login
**Spec**: `sdd/specs/basicauth-authorization-headers.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---
## Context

Spec §3 Module 3 and §10 (G1, G2; AC8). The guide describes body and query credentials only. Client authors need the
two header formats, which one each server mode accepts, and how to retry safely.

This task documents the HTTP contract of spec §2, not new symbols, so it depends on no other task.

---

## Scope

**Ladder**: R6 · reuses the matrix at `wiki/users/basic-encrypted-login.md:75` · est. 0 LOC

- Add the header matrix, the wire rules and the source conflicts after the method and flag rules.
- Correct the sentences that headers change: the selector advice and the `400` / `401` rows of the errors table.
- Add two independent JavaScript examples with the existing helpers, one per header.
- Add the header gotchas: static credentials, retries, proxies and redirects.

**NOT in scope**: changes to `basic_login.js` or the Postman script (the page embeds it byte for byte), other wiki
pages, version or changelog.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/basic-encrypted-login.md` | MODIFY | Header formats, errors, examples and gotchas |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `063426b` (branch `dev`). Verify anything not listed here before using it.

### Verified Imports
```js
// navigator_auth/assets/js/basic_login.js — the only exports a header example needs
import { requestHandshake, encryptCredentials } from "/static/js/basic_login.js";   // :63, :77
```

### Existing Signatures to Use
```js
export async function requestHandshake(baseUrl, options = {})                                  // :63
export async function encryptCredentials(handshake, username, password, options = {})          // :77, returns the envelope
```
Page headings: `### Rules by method and flag` (:75), `### Errors` (:97), `### JavaScript module` (:115),
`### Postman` (:176), `## Gotchas` (:326). Template: `sdd/templates/techwiki-page.md`.

### Does NOT Exist
- ~~A `basicLogin` option that sends a header~~ — it posts a body or uses GET. Do not document one.
- ~~New settings~~ — only `AUTH_BASIC_SECURITY` selects the mode.
- ~~A `WWW-Authenticate: Basic` challenge~~ — the server never prompts a browser.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "wiki/users/basic-encrypted-login.md", "action": "MODIFY"}
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

- Spec §2 is the source of truth for every rule and status. Do not name private helpers in the page.
- Keep the table style and the 120-column wrapping of the page. Use synthetic credentials only.

---

## Implementation Blueprint

> Write each block to the page nearly verbatim, then complete every `FILL IN` marker.

### Steps (in order)
1. Insert the header section — *because* readers look for it next to the existing matrix.
2. Correct the older sentences — *because* they now contradict the header rules.
3. Add the examples and gotchas, then run the techwiki check.

### `wiki/users/basic-encrypted-login.md` (MODIFY) — header section
```markdown
<!-- occurrences: 1 (verified: grep -c '### Errors' wiki/users/basic-encrypted-login.md — line 97) -->
<!-- BEFORE — insert above `### Errors` -->
### Credentials in the Authorization header

A `POST /api/v1/login` can carry the credentials in one `Authorization` header instead of the body. The startup value
of `AUTH_BASIC_SECURITY` decides which format is accepted. `E` is a fresh envelope, as described above.

| `Authorization` value | Flag off | Flag on |
|---|---|---|
| `Basic ` + Base64 of `username:password` (UTF-8) | Logs in | `400` "Encrypted credentials required" |
| `Basic ` + Base64 of `encrypted:` + `E` | `400` | The envelope is opened and the login continues |
| `BasicEncrypted ` + `E` | `400` | The envelope is opened and the login continues |

With the flag off, `Authorization: Basic dGVzdDoxMjM0` is the user `test` with the password `1234`.

<!-- FILL IN: (1) a client with Basic username/password fields enters the literal lowercase `encrypted` and the whole
     envelope; the marker is not an account; (2) `BasicEncrypted` is specific to Navigator and is not Base64-encoded
     again; (3) the header goes to BasicAuth only, with or without `X-Auth-Method: BasicAuth`, and a refusal never
     falls back; (4) what conflicts: GET, a second Authorization value, another selector, `X-Token`, `X-API-KEY`,
     `auth` / `apikey` and credentials in the query, any body field except `pow` and `unlock_code` (JSON or
     URL-encoded) — all `400`, and the envelope is not spent. Bounded by spec §2 steps 1-6. -->
```
**Why**: It is the spec's §2 matrix in the words of the page.

### `wiki/users/basic-encrypted-login.md` (MODIFY) — corrections
```markdown
<!-- occurrences: 1 each (verified: lines 90 and 99-102 of the page) -->
<!-- FILL IN: in "Send the header `X-Auth-Method: BasicAuth` to get ..." say it applies to logins without a Basic
     or BasicEncrypted header; extend the `400` row with the header refusals and the `401` row with "no password
     backend is enabled, or the user of a header login is unknown"; extend the `403` row with a wrong password.
     Bounded by spec §2 "HTTP outcomes". -->
```
**Why**: Without a header these rules are unchanged, so edit the sentences and rows, not the existing matrix.

### `wiki/users/basic-encrypted-login.md` (MODIFY) — examples
```markdown
<!-- occurrences: 1 (verified: grep -c '### Postman' wiki/users/basic-encrypted-login.md — line 176) -->
<!-- BEFORE — insert above `### Postman` -->
### Authorization header

Each example uses its own handshake. For a client that only has Basic username and password fields:

~~~js
import { requestHandshake, encryptCredentials } from "/static/js/basic_login.js";

const envelope = await encryptCredentials(await requestHandshake(baseUrl), username, password);
const response = await fetch(baseUrl + "/api/v1/login", {
  method: "POST",
  redirect: "error",
  headers: { Authorization: "Basic " + btoa("encrypted:" + envelope) },
});
~~~

For a client that can set the whole header:

~~~js
import { requestHandshake, encryptCredentials } from "/static/js/basic_login.js";

const envelope = await encryptCredentials(await requestHandshake(baseUrl), username, password);
const response = await fetch(baseUrl + "/api/v1/login", {
  method: "POST",
  redirect: "error",
  headers: { Authorization: "BasicEncrypted " + envelope },
});
~~~
<!-- FILL IN: one paragraph on the second factor and proof: a repeated login needs a new handshake; `pow` and
     `unlock_code` go in the body. Bounded by spec §2 step 7. -->
```
**Why**: Two independent examples, as §10 asks. In the page write normal backtick fences instead of `~~~`.

### `wiki/users/basic-encrypted-login.md` (MODIFY) — gotchas
```markdown
<!-- occurrences: 1 (verified: grep -c -- '- Prefer POST. An encrypted GET' — line 336) -->
<!-- BEFORE — insert above that list item -->
- A static Basic username and password logs in only with the flag off. Base64 is not encryption: never send the real
  password that way to a server with the flag on. The refusal does not undo the exposure.
<!-- FILL IN: items for: a refused encrypted login may have spent its key, so always start from a new handshake and
     never retry in a weaker format; proxies must forward exactly one Authorization value, allow about 5.5 KB for it
     and redact it in logs; a stale Basic header next to a valid body is now a `400`, so remove it before rollout.
     Bounded by spec §7 Known Risks. -->
```
**Why**: These are the operational risks of spec §7 that a client author can act on.

### FILL IN checklist
- [ ] header section — wire rules and conflicts; bounded by spec §2 steps 1–6
- [ ] corrections — selector sentence and error rows; bounded by spec §2 HTTP outcomes
- [ ] examples — second factor and proof paragraph; bounded by spec §2 step 7
- [ ] gotchas — retry, proxy and stale-header items; bounded by spec §7
- [ ] no `FILL IN` or HTML comment of this blueprint is left in the page

---

## Acceptance Criteria

- [ ] The page shows both header constructions, both security modes, proof-only bodies, status codes and retry rules (AC8).
- [ ] It says that static Basic credentials work only with encryption off.
- [ ] Both examples use only functions that `basic_login.js` exports.
- [ ] The embedded Postman script is unchanged.
- [ ] The techwiki check passes; only the listed file changes.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/basicauth-authorization-headers.spec.md --root .`

---

## Test Specification

No pytest for this task; the techwiki check is the validation. Compare every status in the page with spec §2.

---

## Agent Instructions

1. Work in the FEAT-145 feature worktree
   (`parrot sdd worktree ensure --slug basicauth-authorization-headers --feature-id FEAT-145`), never on `dev`.
2. Read the spec sections named in Context. Check every `Depends-on` task is `done` in
   `sdd/tasks/index/basicauth-authorization-headers.json`.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Set the task to `in-progress` in the index, implement from the blueprint, complete every `FILL IN`,
   and run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-413 basicauth-authorization-headers verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-413
- Feature: basicauth-authorization-headers
- Implementation SHA: d8bfbe7264216d90f413aee9a969a299c4e3f8b3
- Closed at (UTC): 2026-12-28T14:12:31+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | merge-tier live tests (tests/test_basic_auth.py, tests/test_credential_envelope.py, tests/test_troctoken_jti.py) :: command=coder_run_validation tier=merge :: prerequisite=reachable PostgreSQL and Redis |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 266.4s · Tokens: n/a |
