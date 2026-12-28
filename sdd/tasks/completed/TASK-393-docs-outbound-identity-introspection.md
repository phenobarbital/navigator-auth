# TASK-393: Documentation — wiki/oauth2/outbound-identity.md, wiki/oauth2/resource-introspection.md

**Feature**: FEAT-142 — Shared outbound OAuth2 manager, identity grants and resource server introspection
**Spec**: `sdd/specs/oauth2-outbound-identity.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-389, TASK-390, TASK-392
**Assigned-to**: unassigned

---

## Context

Spec §10 (`docs.policy: required`). Two new wiki pages: one for consumers of the outbound client and delegated grants, one for operators enabling resource-server introspection. They are written last so every example is checked against the implemented API and tests.

---

## Scope

**Ladder**: R7 · reuses IdentityFlowStore.getdel (`navigator_auth/identity/flow_store.py:33`) · est. 430 LOC

Module 3's row also applies to the second page: R7 · reuses Oauth2Provider.introspect (`navigator_auth/backends/oauth2/backend.py:3638`) · est. 145 LOC.

- Create `wiki/oauth2/outbound-identity.md` and `wiki/oauth2/resource-introspection.md` from `sdd/templates/techwiki-page.md`.

**NOT in scope**: editing other wiki pages; hand-writing generated reference pages; AI-Parrot documentation; code changes.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/oauth2/outbound-identity.md` | CREATE | Consumer guide for the outbound client and delegated grants |
| `wiki/oauth2/resource-introspection.md` | CREATE | Operator guide for foreign-token introspection |

---

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0a9c802`. Symbols from TASK-383 to TASK-392 exist only after those tasks land; read the implemented code before writing an example.

### Verified Imports

No imports. API link targets: `ref:navigator_auth.oauth2` and `ref:navigator_auth.identity.store` (spec frontmatter `docs.api_modules`). Existing sibling pages in `wiki/oauth2/`: `compliance-hardening.md`, `federated-device-authorization.md`, `oauth-clients.md`.

### Existing Signatures to Use

- `navigator_auth/identity/store.py:242` · `IdentityStore` — `refresh_lock` (line 270), `get_for_provider_account` (line 548), `masked` (line 699); plus `save_delegated_grant` / `disconnect_grant` from TASK-385.
- `navigator_auth/identity/flow_store.py:18` · `IdentityFlowStore` — `__init__(self, pool: aioredis.ConnectionPool)`.
- `navigator_auth/identity/refresh.py:9` · `refresh_linked_identity` — the existing helper that shares the account guard.
- `navigator_auth/backends/oauth2/backend.py:3638` · `Oauth2Provider.introspect` — `POST /oauth2/introspect` (route name `nav_oauth2_introspect`, backend.py:419).
- `navigator_auth/conf.py` · `OAUTH_INTROSPECTION_RESOURCES` (TASK-391), `OAUTH_ALLOW_PUBLIC_CLIENTS` (line 927), `IDENTITY_REFRESH_LOCK_TIMEOUT` (line 647).
- TASK-383/387/388/389 · `navigator_auth.oauth2`: `OAuth2ProviderDescriptor`, `OAuth2ClientError` (codes `configuration`, `invalid_state`, `access_denied`, `invalid_grant`, `invalid_response`, `temporary`, `persistence`, `relink_required`), `StandardOAuth2Manager` with `create_authorization_url`, `handle_callback`, `start_device_authorization`, `complete_device_authorization`, `refresh_identity_tokens`, `get_valid_token`, `revoke`.

### Does NOT Exist

- No YAML loader and no multi-descriptor loader in navigator-auth: the host parses YAML and validates each mapping with `OAuth2ProviderDescriptor.model_validate`. Show it that way.
- No AI-Parrot import shim, channel mapping, events or UI in this repository (deferred).
- No dynamic registration of resource servers and no request parameter that selects a resource.
- No positive introspection cache in the authorization server.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/oauth2/outbound-identity.md",
      "action": "CREATE"
    },
    {
      "path": "wiki/oauth2/resource-introspection.md",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/identity/store.py#IdentityStore",
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore",
    "sym:navigator_auth/identity/refresh.py#refresh_linked_identity",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.introspect"
  ]
}
```

---

## Implementation Notes

Take every example from a passing test: code and device flows from `tests/test_outbound_oauth2.py`, lifecycle from `tests/unit/identity/test_delegated_grants.py`, the projection from `tests/test_oauth2_resource_introspection.py`. Redact every credential (`"<client-secret>"`, `"<access-token>"`). Remove all template blockquote guidance and all planning comments before committing.

---

## Implementation Blueprint

### Steps (in order)

1. Copy `sdd/templates/techwiki-page.md` twice and fill the frontmatter — *why*: `parrot sdd techwiki check` validates the template sections.
2. Write the consumer page — *why*: spec §10 lists its contents: public imports, descriptor mapping and YAML host example, hook registration, device flow, account selection, errors, lifecycle and the AI-Parrot migration sequence.
3. Write the operator page — *why*: spec §10 lists: operator registration, PKCE client and resource roles, response matrix, revocation latency, tenant isolation, rollback and a redacted example.
4. Run the techwiki check and fix every finding — *why*: it is this task's validation command.

### `wiki/oauth2/outbound-identity.md` (CREATE)

````markdown
---
title: Outbound OAuth2 client and delegated grants
summary: Link a local user to an external provider, keep the grant in the Identity Vault and renew or disconnect it per account.
---

# Outbound OAuth2 client and delegated grants

## Purpose

Use `StandardOAuth2Manager` when your application acts for a local user at an external
service. It is the outbound direction only; Navigator's own authorization server is a
different component and its tokens are never sent to a downstream provider.

## Public API

- [`StandardOAuth2Manager`](ref:navigator_auth.oauth2) — authorization code, device flow, refresh, read and revoke.
- [`OAuth2ProviderDescriptor`](ref:navigator_auth.oauth2) — strict provider configuration without credentials.
- [`OAuth2ClientError`](ref:navigator_auth.oauth2) — stable `code` and `retryable`.
- [`IdentityStore`](ref:navigator_auth.identity.store) — `save_delegated_grant`, `disconnect_grant`.

## Configuration & Parameters

<!-- FILL IN: descriptor field table (required/optional/default), constructor arguments, the rule
"credentials are passed separately, never inside the descriptor", HTTPS-only endpoints, the
caller-owned aiohttp session (dedicated, no ambient cookies or auth, never closed by the manager),
hook mapping of async callables, device_pkce — bounded by spec §2, §10 -->

## Usage Examples

<!-- FILL IN: (1) host loads YAML with its own loader and calls model_validate per entry;
(2) browser link: create_authorization_url -> handle_callback with the same binding;
(3) device flow: start -> poll loop honoring the returned interval;
(4) get_valid_token / revoke with an explicit account_id;
(5) error handling table: code -> meaning -> what the caller should do (only "temporary" retries)
— every snippet taken from a passing test, credentials redacted — bounded by spec §10 -->

## Gotchas

<!-- FILL IN: explicit account selection (no "latest account"); switching A to B leaves A linked;
one refresh owner across workers (same guard as refresh_linked_identity); local-first disconnect
and provider-wide revocation semantics; relink_required vs temporary; never run two refresh
implementations over one grant during migration; the AI-Parrot migration sequence (drain old
workers, switch one provider at a time, adapter for the old constructor) — bounded by spec §7, §10 -->

## Related

- [OAuth clients](oauth-clients.md) — the inbound authorization server's client registry.
- [Resource server introspection](resource-introspection.md) — validating Navigator tokens at a resource.
````

**Why**: section headings come from the template and must stay. The link targets are the two `api_modules` of the spec.

### `wiki/oauth2/resource-introspection.md` (CREATE)

````markdown
---
title: Resource server introspection
summary: Let an operator-registered confidential resource server introspect user access tokens issued for its exact audience.
---

# Resource server introspection

## Purpose

A public PKCE client obtains a user access token for resource R. R, a separately
registered confidential client, validates that token at `POST /oauth2/introspect` with
its own credentials. Disabled by default.

## Public API

- [`IdentityStore`](ref:navigator_auth.identity.store) — not used here; see the outbound page.

<!-- FILL IN: replace the line above with the correct reference entry for the introspection
endpoint if a generated reference page exists for navigator_auth.backends.oauth2.backend; otherwise
describe the endpoint in prose and delete the bullet — bounded by "techwiki check passes" -->

## Configuration & Parameters

<!-- FILL IN: OAUTH_INTROSPECTION_RESOURCES record shape and every validation rule; one static
confidential client per resource and tenant; exact-string resource match including the trailing
slash; restart required; DCR clients can originate tokens but never introspect foreign ones
— bounded by spec §2, §10 -->

## Usage Examples

<!-- FILL IN: registry JSON example; the authorize/token request of the public client with
resource=R; R's introspection request and the nine-key active response, all redacted; the full
response matrix from spec §3 M3 as a table — bounded by spec §10 -->

## Gotchas

<!-- FILL IN: revocation latency equals the resource server's own cache (Navigator caches no
positive answer); tenant isolation and fail-closed cases; the resource server still enforces
audience, scope and policy per operation; rollout with an empty registry first; rollback =
remove entries and restart, consumers evict positive decisions — bounded by spec §7, §10 -->

## Related

- [OAuth clients](oauth-clients.md) — provisioning the confidential resource client.
- [Outbound OAuth2 client and delegated grants](outbound-identity.md) — the other direction.
````

**Why**: same template; the response matrix is the operator-facing form of the spec's decision table.

### FILL IN checklist

- [ ] `outbound-identity.md` — Configuration, Usage Examples, Gotchas; bounded by spec §10 first bullet.
- [ ] `resource-introspection.md` — Public API line, Configuration, Usage Examples, Gotchas; bounded by spec §10 second bullet.
- [ ] No HTML comment, blockquote guidance or unredacted credential remains in either page.

---

## Acceptance Criteria

- [ ] AC 9 (part) — both §10 pages exist, built from the template, and cover every item spec §10 lists for them.
- [ ] Every code and configuration example matches the implemented signatures and a passing test.
- [ ] `parrot sdd techwiki check --spec sdd/specs/oauth2-outbound-identity.spec.md --root .` passes.

---

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/oauth2-outbound-identity.spec.md --root .`

---

## Test Specification

Walk each example against the tests named in Implementation Notes. Confirm both `ref:` targets and the relative links resolve.

---

## Agent Instructions

1. Work in the FEAT-142 feature worktree (`parrot sdd worktree ensure --slug oauth2-outbound-identity --feature-id FEAT-142`), never on `dev`. Read the spec and confirm every Depends-on task is `"done"` in `sdd/tasks/index/oauth2-outbound-identity.json`.
2. Verify the Codebase Contract before writing code: re-run the `grep -c` of every anchor and re-read every cited signature. Line numbers shift once dependencies land; refresh them in this file first. Never use an import, attribute or method that is not listed without verifying it exists.
3. Mark TASK-393 `"in-progress"` in the index (set `started_at`) and commit only that index file.
4. Start from the Implementation Blueprint, complete every `# FILL IN:` marker and never change a signature, class name or path the blueprint fixes. Add no public symbol, file or dependency beyond this task's table.
5. Run the Validation Commands and check each acceptance criterion. Save the output under `artifacts/logs/`. Stage only the files this task lists (never `git add .` / `-A`) and commit.
6. Close with `parrot sdd task close TASK-393 oauth2-outbound-identity verified`, fill in the Completion Note and commit the SDD state.

---

## Completion Note


- Task: TASK-393
- Feature: oauth2-outbound-identity
- Implementation SHA: a7e8976ed825e75934bb20a867a79f39ae7c25ad
- Closed at (UTC): 2026-12-27T10:59:51+00:00
- Fix commits: b7bfbe58d42272ab658ddb8d4f9f243d27c47d99

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 256s · Tokens: n/a · Feedback: coder-feedback:a2f43e4271e6b231d6c44ec6 (four statements contradicted the code; fixed in b7bfbe5, techwiki check ok) |
