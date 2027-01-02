# TASK-456: Documentation — wiki/oauth2/oauth-clients.md

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-442, TASK-443, TASK-444, TASK-445, TASK-446, TASK-447, TASK-448, TASK-449, TASK-450, TASK-451, TASK-452, TASK-453, TASK-454, TASK-455
**Assigned-to**: unassigned

## Context

Operators need a staged migration guide and consumers need exact verification rules before relying on enforcement.

Wiki coverage for M4 and the public interfaces of M6 and M7. Spec §§2–4 and AC10 govern this slice.

## Scope

**Ladder**: R7 · reuses `insert_oauth_client` — verified: `navigator_auth/backends/oauth2/provisioning.py:111`. Does NOT Exist `bind_resource` (query: `rg 'bind_resource' navigator_auth tests`) · est. ~245 LOC

The estimate covers the entire module. This task changes only its wiki page.

- Update the operator and consumer guide.

**NOT in scope** — Runtime changes, new pages and generated API files.

**Scheduling** — Only the existing wiki page changes. Use the repository template and verify public links against the merged code. Documents migration 003 from TASK-442. Describes the dual reader from TASK-443. Documents the safe event schema from TASK-444. Links local_user_id from TASK-445. Explains authorize_resource and settings from TASK-446. Documents grant migration from TASK-447. Covers selective cleanup from TASK-448. Describes the audit defaults from TASK-449. Covers reaper behavior from TASK-450. Checks admin commands from TASK-451. Explains the one-use approval from TASK-452. Describes device permission from TASK-453. Documents signed evidence from TASK-454. Links check_resource_token and bearer_context_from_claims from TASK-455.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/oauth2/oauth-clients.md` | MODIFY | Update the operator and consumer guide |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

No runtime imports. Verify documentation links against the defining modules and the page template.

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/abac/context.py:86` | `bearer_context_from_claims` | `def bearer_context_from_claims(payload: Mapping[str, Any]) -> MappingProxyType:` |
| `navigator_auth/migrations/cli.py:24` | `build_parser` | `def build_parser() -> argparse.ArgumentParser:` |
| `navigator_auth/backends/oauth2/provisioning.py:111` | `insert_oauth_client` | `async def insert_oauth_client(conn: Any, client: OAuthClient) -> int:` |

### Does NOT Exist

- M4 — `bind_resource` (commands and cleanup). Query `rg 'bind_resource' navigator_auth tests`.
- The existing guide has no live resource authorization contract.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/oauth2/oauth-clients.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/context.py#bearer_context_from_claims",
    "sym:navigator_auth/migrations/cli.py#build_parser",
    "sym:navigator_auth/backends/oauth2/provisioning.py#insert_oauth_client"
  ]
}
```

## Implementation Notes

Follow spec §10 and sdd/templates/techwiki-page.md. Show safe examples using synthetic tenants, CLI flags, opt-in issuance audit, fingerprint key loss, gate precedence, reader-first deployment and fallback to audit. Explain when to require fresh review and why offline checks cannot detect immediate withdrawal.

## Implementation Blueprint

### Steps (in order)

1. Update the operator and consumer guide. Readers need a safe deployment order and a precise contract for immediate withdrawal.

### `wiki/oauth2/oauth-clients.md` (MODIFY)

```markdown
<!-- MODIFY at `# OAuth2 clients and tenant ownership` (verified: wiki/oauth2/oauth-clients.md:6) -->
<!-- occurrences: 1 (verified: grep -Fc -- '# OAuth2 clients and tenant ownership' wiki/oauth2/oauth-clients.md) -->
## Public API

- [Oauth2Provider.check_resource_token](ref:navigator_auth.backends.oauth2.backend) checks current permission.
- [bearer_context_from_claims](ref:navigator_auth.abac.context) projects validated claims.
- [local_user_id](ref:navigator_auth.identities) returns a verified local integer or None.
<!-- FILL IN: Merge links into the existing section using sdd/templates/techwiki-page.md. Preserve title, -->
<!--   summary and existing content. Document all §10 settings, CLI examples, operator identity, device -->
<!--   opt-in, DCR precedence, safe events, staged grants, withdrawal recovery, rollback, offline expiry, -->
<!--   consumer checks and coordinated ai-parrot adoption. (AC10) -->
```

**Why** — Readers need a safe deployment order and a precise contract for immediate withdrawal.

### FILL IN checklist

- [ ] `wiki/oauth2/oauth-clients.md` — Update the operator and consumer guide. Check AC10.

## Acceptance Criteria

- [ ] The guide explains 003, safe audit, mixed-reader rollout, withdrawal, live and offline behavior, local ID recovery and rejection of missing or mismatched proof without exposing secrets.
- [ ] Run `parrot sdd techwiki check --spec sdd/specs/oauth2-client-resource-authorization.spec.md --root .` and verify every documented interface against its defining module.

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/oauth2-client-resource-authorization.spec.md --root .`

## Test Specification

Follow the guide using synthetic registrations. Verify the three ref targets and compare CLI flags with the actual parser.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Run the wiki check as well.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-456
- Feature: oauth2-client-resource-authorization
- Implementation SHA: 62d51a312f6990207250747203c69d29128f61f4
- Closed at (UTC): 2027-01-02T01:57:59+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 465s · Tokens: 216356 |
