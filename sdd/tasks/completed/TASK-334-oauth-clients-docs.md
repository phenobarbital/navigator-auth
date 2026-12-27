# TASK-334: Documentation — wiki/oauth2/oauth-clients.md

**Feature**: FEAT-136 — OAuth2 clients in their own table (hard cut from auth.clients)
**Spec**: `sdd/specs/oauth2-clients-table.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (1–2h)
**Depends-on**: TASK-324, TASK-325, TASK-326, TASK-327, TASK-328, TASK-329, TASK-330, TASK-331, TASK-332, TASK-333
**Assigned-to**: unassigned

## Context

§10 requires a single operator guide for the hard cut plus links from both existing reference documents.

## Scope

**Ladder**: §10 explicitly requires this page and two documentation updates. No runtime code.

Create the required wiki page from sdd/templates/techwiki-page.md. Reconcile both older guides with the shipped storage and provisioning contracts.

**NOT in scope**: Runtime edits, extra pages, generated API files, deployment, actual credential creation or changes to the spec.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/oauth2/oauth-clients.md` | CREATE | Complete all template sections and the tenant-1 walkthrough. |
| `documentation/oauth.md` | MODIFY | Fix the client key table and the DCR column paragraph. |
| `documentation/client_changes.md` | MODIFY | Mark the historical ALTER statements as superseded and link to the wiki. |

## Codebase Contract (Anti-Hallucination)

Verified on `dev` at `0c50d0b` including PR #698. Recheck dependency outputs before editing.

### Verified Imports

No imports. Use the existing documentation template and the verified API references below.

### Existing Signatures to Use

- `navigator_auth/backends/oauth2/client_backend.py:176` · `class PostgresClientStorage(ClientStorage):`
- `navigator_auth/backends/oauth2/models.py:72` · `class OAuthClient(BaseModel):`
- `navigator_auth/migrations/cli.py:24` · `def build_parser() -> argparse.ArgumentParser:`
- `navigator_auth/migrations/catalog.py:62` · `def discover(sets: Iterable[str] | None = None) -> tuple[MigrationFile, ...]:`
- `navigator_auth/models.py:361` · `class TenantClient(Model):`

### Does NOT Exist

The wiki page and provisioning module are absent at planning time. The provisioning API comes from TASK-331. No self update, rotation or seed command is part of this release.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/oauth2/oauth-clients.md",
      "action": "CREATE"
    },
    {
      "path": "documentation/oauth.md",
      "action": "MODIFY"
    },
    {
      "path": "documentation/client_changes.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/client_backend.py#PostgresClientStorage",
    "sym:navigator_auth/backends/oauth2/models.py#OAuthClient",
    "sym:navigator_auth/migrations/cli.py#build_parser",
    "sym:navigator_auth/migrations/catalog.py#discover",
    "sym:navigator_auth/models.py#TenantClient"
  ]
}
```

## Implementation Notes

TASK-324 supplies migration 002 and its purge list. TASK-325 supplies the 002 postcondition checks described in rollback guidance. TASK-326 supplies runtime grants for oauth_clients and its sequence. TASK-327 supplies OAuthClient.tenant_id. TASK-328 supplies OAuth2ClientModel and the trimmed TenantClient. TASK-329 supplies the PostgreSQL identifier mapping and active-client behavior. TASK-330 supplies OAUTH_DCR_DEFAULT_CLIENT_ID. TASK-331 supplies build_static_client, insert_oauth_client and CLI syntax. TASK-332 supplies the tenant endpoint write restrictions. TASK-333 supplies the 0.31.0 release entry and runnable tenant-1 example.

Keep the scope within the table. Preserve unrelated behavior and avoid logging credentials or raw database errors. Run each test file in a separate process.

## Implementation Blueprint

### Steps (in order)

1. Verify the merged API names before writing reference links because the wiki resolver expects module targets.
2. Write the upgrade warning before the worked example so operators understand the data loss.
3. Replace stale descriptions and link both documents back to the canonical page to prevent manual replay of historical DDL.

### `wiki/oauth2/oauth-clients.md` (CREATE)

```markdown
---
title: OAuth2 clients and tenant ownership
summary: Upgrade the client registry and provision separate credentials per tenant.
---

# OAuth2 clients and tenant ownership

## Purpose

<!-- FILL IN: §2 identity table, multiple registrations, scopes and deactivation. -->

## Public API

- [PostgresClientStorage](ref:navigator_auth.backends.oauth2.client_backend)
- [build_static_client and insert_oauth_client](ref:navigator_auth.backends.oauth2.provisioning)

## Configuration & Parameters

<!-- FILL IN: OAUTH_DCR_DEFAULT_CLIENT_ID defaults to 1. Describe the tenant
     prerequisite, DCR server_error and the static grant/redirect rules. -->

## Usage Examples

<!-- FILL IN: explain the five purged tables, DCR tenants, twelve dropped fields,
     name collisions and backups before the first command. Install 0.31.0 first. -->

    navauth self upgrade --check
    navauth self upgrade
    navauth self upgrade --check

<!-- FILL IN: check pending then applied, runtime privileges and restart after upgrade. -->

    navauth oauth2 client create --tenant 1 --name navigator-test --scope default --grant-type client_credentials

<!-- FILL IN: use only synthetic output. Explain one-time display, safe storage
     and a token check using the returned wire uid and secret, AC 11/12. -->

## Gotchas

<!-- FILL IN: dependent views or references roll back 002. Repair and retry.
     Explain plaintext-at-rest risk, no migration of credentials and no manual SQL. -->

## Related

[OAuth2 device authorization](federated-device-authorization.md)
```

**Why** — Use the exact headings and ref targets. Cover each tenant/registration identifier and both DCR and operator paths.

### `documentation/oauth.md` (MODIFY)

```markdown
<!-- Anchor `| `client_pk` | `int` \| `None` | Internal surrogate PK from `auth.clients.client_id` bigserial.  Used only as FK target in token/grant tables; never exposed to clients. |` (documentation/oauth.md:19, occurrences: 1 via grep -Fxc) -->
<!-- Anchor `New `auth.clients` columns: `token_endpoint_auth_method`, `registration_source`` (documentation/oauth.md:582, occurrences: 1 via grep -Fxc) -->
<!-- UPDATE the identifier rows and DCR storage paragraph. -->
[OAuth2 client ownership and migration](../wiki/oauth2/oauth-clients.md)
<!-- FILL IN: client_pk maps to oauth_clients.oauth_client_id, client_id to
     client_uid and tenant_id to the tenant FK. Move DCR field references
     to oauth_clients and document the configured default tenant (§10). -->
```

**Why** — Both the introductory table and the DCR section still describe the old tenant storage.

### `documentation/client_changes.md` (MODIFY)

```markdown
<!-- Anchor `> **Superseded (FEAT-110).** This patch is now the managed migration` (documentation/client_changes.md:1, occurrences: 1 via grep -Fxc) -->
<!-- REPLACE the supersession notice. Keep the historical SQL clearly archival. -->
> Migration 002 moves OAuth2 columns off `auth.clients` into `auth.oauth_clients`.
> Use [the managed upgrade guide](../wiki/oauth2/oauth-clients.md).
> Do not run this historical patch manually.
```

**Why** — Readers must not restore columns removed by the managed upgrade.

### FILL IN checklist

- [ ] `wiki/oauth2/oauth-clients.md` — Complete all template sections and the tenant-1 walkthrough. Verify against §10.
- [ ] `documentation/oauth.md` — Fix the client key table and the DCR column paragraph. Verify against §10.
- [ ] `documentation/client_changes.md` — Mark the historical ALTER statements as superseded and link to the wiki. Verify against §10.

## Acceptance Criteria

- [ ] §10 — The wiki checker passes with the required page and both API modules. All links resolve and both old documents point to this guide.
- [ ] The worked example uses tenant 1 and client_credentials. Purge, schema hazards, rollback, redeployment order and secret handling are explicit.

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/oauth2-clients-table.spec.md --root .`

## Test Specification

Compare the example with the merged parser and inspect rendered links. Never paste a live secret. Run the required techwiki validation from the feature root.

## Agent Instructions

1. Use the FEAT-136 worktree created by `$sdd-start TASK-334`. Check dependencies in `sdd/tasks/index/oauth2-clients-table.json` and record the in-progress state there.
2. Read the spec and recheck all anchors and imports. Refresh stale contracts before editing. Complete every planning gap within the listed targets.
3. Run the validation commands separately and record evidence, including skips, under `artifacts/logs/`. Commit only declared implementation files.
4. Use `parrot sdd task finalize` with real TaskCompletionEvidence and the implementation HEAD. It owns the state transition and completion note.

## Completion Note


- Task: TASK-334
- Feature: oauth2-clients-table
- Implementation SHA: 2d0c509622ffceb139950a0f2a2f85c92a592f01
- Closed at (UTC): 2026-12-26T16:57:43+00:00
- Fix commits: fe7aff5cad87056786eb273cae79b1718648d557

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 224.12s · Tokens: n/a |
