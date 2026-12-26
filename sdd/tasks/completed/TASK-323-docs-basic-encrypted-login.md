# TASK-323: Documentation — wiki/users/basic-encrypted-login.md

**Feature**: FEAT-135 — BasicAuth — hard cut of plaintext GET and encrypted credentials
**Spec**: `sdd/specs/basicauth-hardcut-get-encrypted-credentials.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (1-2h)
**Depends-on**: TASK-320, TASK-321, TASK-322
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 5, part (b), and §10. One page documents the server contract, the JavaScript module and the Postman script for the people who write clients.

---

## Scope

**Ladder**: R7 · reuses the layout of `wiki/users/basic-session-renewal.md` · est. 0 LOC (docs only)

- Create the page with the outline of spec §3 Module 5.

**NOT in scope**: changelog and version (TASK-320); other wiki pages; `docs/`.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/basic-encrypted-login.md` | CREATE | Client and operator documentation |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `a193a89` (dev). Use these names verbatim and verify anything not listed before using it.

### Verified Imports
None (documentation only).

### Existing Signatures to Use
```text
sdd/templates/techwiki-page.md — required sections: Purpose, Public API, Configuration & Parameters, Usage Examples, Gotchas, Related
wiki/users/basic-session-renewal.md — front matter (title, summary) and `ref:` links to copy
navigator_auth/backends/basic.py — BasicAuth.handshake (TASK-320)
navigator_auth/assets/js/basic_login.js — requestHandshake, encryptCredentials, basicLogin (TASK-321)
examples/postman/basic_login_prerequest.js (TASK-322)
```

### Does NOT Exist
- ~~`AUTH_BASIC_SECURITY_TTL`~~ — the 120 s lifetime is fixed; do not document a setting
- ~~an exception list for plaintext clients~~ — rejected by the spec
- ~~a tested Postman app version~~ — nobody has recorded one yet; do not invent it

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/basic-encrypted-login.md",
      "action": "CREATE"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Read the merged code first and describe what it does, not what the spec planned.
- **Postman version (AC 21).** What is known: the script ran in `postman-sandbox` 6.0.0 (2025-02-21) and 6.9.0, and 6.0.0 is the release that added the crypto globals. The version of the desktop app has to come from someone who runs the script in it. Ask the owner (Jesus Lara). Without an answer, write the sandbox versions, state that the app was not verified, and leave AC 21 open in the Completion Note.
- Copy the Postman script from the file, byte for byte.
- **New symbols allowed**: only those the spec §3 skeletons declare, plus underscore-private helpers.

---

## Implementation Blueprint

### Steps (in order)
1. Read the final code of the three dependencies.
2. Write the page and complete the `FILL IN` markers.
3. Run the techwiki check.

### `wiki/users/basic-encrypted-login.md` (CREATE)
```markdown
---
title: BasicAuth login with encrypted credentials
summary: Encrypt username and password at the client before sending them to /api/v1/login.
---

# BasicAuth login with encrypted credentials

## Purpose

With `AUTH_BASIC_SECURITY=true`, the username and password of a BasicAuth login are encrypted in the client with a
single-use key. Proxies, gateways and request logs that see the request after TLS ends cannot read them.

`GET /api/v1/login` never accepts a plaintext password, whatever the setting says.

## Public API

- [`BasicAuth.handshake`](ref:navigator_auth.backends.basic) — issue a single-use public key.
- [`CredentialHandshake`](ref:navigator_auth.libs.credential_envelope) — create keys and open envelopes.

## Configuration & Parameters

| Setting | Default | Effect |
|---|---|---|
| `AUTH_BASIC_SECURITY` | `false` | Adds the handshake endpoint and requires encrypted credentials. Needs a restart. |
| `AUTH_BASIC_HANDSHAKE_RATE` | `30/minute` | Handshakes allowed per client IP. Empty: no limit. |

<!-- FILL IN: "### Handshake endpoint" (request, the four response fields, 120 s, single use) and "### Envelope format"
     (the five parts, ECDH, HKDF salt and info, additional data, plaintext JSON, 4096 characters) — bounded by spec §2 -->
<!-- FILL IN: "### Rules by method and flag", the table of spec §2 in client terms, and "### Errors" for 400, 401, 404,
     429 and 503. State that a Redis outage answers 429 on the handshake while a limit is set, and 503 otherwise -->

## Usage Examples

<!-- FILL IN: "### JavaScript module" — browser and Node examples, the JSDoc types for TypeScript, .status and .body on
     errors, the MFA challenge included — bounded by the exports of basic_login.js -->
<!-- FILL IN: "### Postman" — collection variables, installation steps, the full script, the version note — AC 21 -->
<!-- FILL IN: "### Migration from plaintext GET" — replace it with POST, or with the module when the flag is on -->

## Gotchas

- This does not replace TLS. The handshake response is not authenticated, so without TLS an active attacker can
  substitute the key.
- Turning the setting on stops every BasicAuth client that sends a plaintext password, scripts and services included.
<!-- FILL IN: secure context (HTTPS or localhost) for WebCrypto; clients behind one NAT share the limit; prefer POST,
     because an encrypted GET still leaves the envelope in logs; why the Postman script keeps a timer — bounded by spec §7 -->

## Related

- [BasicAuth token and session renewal](basic-session-renewal.md) — keep the session alive after this login.
```
**Why this shape**: the headings are those the techwiki template requires; the outline of spec §3 fits below them as subsections.

### FILL IN checklist
- [ ] handshake and envelope — spec §2
- [ ] rules and errors — spec §2 and the merged code
- [ ] JavaScript, Postman and migration — AC 13, AC 21
- [ ] gotchas — spec §7

---

## Acceptance Criteria

- [ ] Spec AC 13 holds: `parrot sdd techwiki check` passes.
- [ ] The script in the page is identical to `examples/postman/basic_login_prerequest.js`.
- [ ] AC 21 holds, or the Completion Note says which part is open and why.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/basicauth-hardcut-get-encrypted-credentials.spec.md --root .`

---

## Test Specification

None (documentation).

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug basicauth-hardcut-get-encrypted-credentials --feature-id FEAT-135`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/basicauth-hardcut-get-encrypted-credentials.json`
4. **Verify the Codebase Contract** before writing any code; if a line number moved, re-locate the anchor and update the contract first
5. **Update status** in `sdd/tasks/index/basicauth-hardcut-get-encrypted-credentials.json` → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** from the Implementation Blueprint; complete every `# FILL IN:` marker; never change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-323 basicauth-hardcut-get-encrypted-credentials verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-323
- Feature: basicauth-hardcut-get-encrypted-credentials
- Implementation SHA: 664ce914fc18860815d42bf5a463f489cef06f9a
- Closed at (UTC): 2026-12-26T16:59:15+00:00
- Fix commits: 664ce914fc18860815d42bf5a463f489cef06f9a

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| host_verified | AC 21 passed with the script from `0d68d24` in Postman Desktop 12.42.3 on Linux (Lightweight API Client, PostmanRuntime 7.57.0). The request-level test initialized collection variables with synthetic data. A local fixture verified the credentials with `CredentialHandshake.open`, the token and the ISO expiry. Two consecutive executions triggered one login. |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: n/a · Tokens: n/a |
