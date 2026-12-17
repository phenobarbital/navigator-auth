# TASK-251: Documentation — documentation/pdp.md and CHANGELOG.md

**Feature**: FEAT-122 — Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload
**Spec**: `sdd/specs/abac-policy-admin-hardening.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (1–2h)
**Depends-on**: TASK-241, TASK-242, TASK-243, TASK-244, TASK-245, TASK-246, TASK-247
**Assigned-to**: unassigned

## Context

Operators need to know who can write policies and when their changes become visible.

## Scope

**Ladder**: R2 · reuses `documentation/pdp.md` "Loading the admin policy packs" · est. ~50 LOC

Module 5 estimate covers the whole module. TASK-241 supplies guard configuration. TASK-242 supplies strict YAML reload behavior. TASK-243 supplies PostgreSQL empty result semantics. TASK-244 supplies PolicyHandler and the shipped pack. TASK-245 supplies ReloadStatus and PolicyReloadError. TASK-246 supplies tenant snapshot visibility. TASK-247 supplies PolicyReloadView HTTP behavior.

**NOT in scope**: Schema changes, new dependencies, extra routes or files outside the table.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `documentation/pdp.md` | MODIFY | Extend the existing pack table and guide so administrators can configure the shipped grants. |
| `CHANGELOG.md` | MODIFY | Add one entry per defect to make deployment changes discoverable. |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

No runtime imports. Use sdd/templates/techwiki-page.md for API, configuration, examples, pitfalls and related links.

### Existing Signatures to Use

Existing symbols verified at `26f63e3`. Imports supplied by dependencies must be verified after those tasks land. Recheck anchors after dependencies land.

- `navigator_auth/abac/pdp.py` — `PDP.reload_policies`, `PDP.setup`
- `navigator_auth/abac/policyhandler.py` — `PolicyHandler`
- `navigator_auth/handlers/guards.py` — `OwnerOrSuperuserGuard`
- `navigator_auth/abac/storages/yaml_storage.py` — `YAMLStorage.reload`

#### Call signatures

- `async PDP.reload_policies(self) -> int`
- `PDP.setup(self, app: web.Application)`
- `async YAMLStorage.reload(self) -> list[dict]`

### Does NOT Exist

No automatic pack loading or security_admin provisioning exists. No extra wiki page is declared.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "documentation/pdp.md",
      "action": "MODIFY"
    },
    {
      "path": "CHANGELOG.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/pdp.py#PDP.reload_policies",
    "sym:navigator_auth/abac/pdp.py#PDP.setup",
    "sym:navigator_auth/abac/policyhandler.py#PolicyHandler",
    "sym:navigator_auth/handlers/guards.py#OwnerOrSuperuserGuard",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.reload"
  ]
}
```

## Implementation Notes

Follow §2 and the module skeleton in §3. Use the existing interfaces listed above and keep the test boundaries in §4.

## Implementation Blueprint

### Steps (in order)

1. Extend the existing pack table and guide so administrators can configure the shipped grants.
2. Add one entry per defect to make deployment changes discoverable.
3. Exercise AC10 with the checks below to catch regressions at the boundary.

### `documentation/pdp.md` (MODIFY)

- `## Loading the admin policy packs` (documentation/pdp.md:66, occurrences: 1 via grep -Fc)

```markdown
## Policy administration
The admin grant covers reads and reloads for superuser and security_admin.
Only security_admin can write policies by default. Seed its first member
using [Protected groups](../docs/auth_crud_authorization.rst#protected-groups).
<!-- FILL IN: AC10, add all three names and routes to the table, explain
group membership versus flags, separation of duties and policies/**.
Include a POST example, status fields, stale recovery and worker visibility. -->
```

**Why** — Extend the existing pack table and guide so administrators can configure the shipped grants.

### `CHANGELOG.md` (MODIFY)

- `# Unreleased` (CHANGELOG.md:1, occurrences: 1 via grep -Fc)

```markdown
- Policy CRUD now requires named grants from auth_crud_admin_access.yaml.
- POST /api/v1/abac/reload now returns 200 with a count on success.
- Reload failures preserve published policies and raise PolicyReloadError.
<!-- FILL IN: AC10, expand these three bullets with every §7 behavior change. -->
```

**Why** — Add one entry per defect to make deployment changes discoverable.

### FILL IN checklist

- [ ] Complete `documentation/pdp.md` against AC10 and verify the behavior below.
- [ ] Complete `CHANGELOG.md` against AC10 and verify the behavior below.
- [ ] Resolve every marked decision and remove planning markers before committing.

## Acceptance Criteria

- [ ] Document absent packs and membership, URI versus named checks, subtree scope, 401/403/405/503, explicit empty YAML and broken-pack recovery.
- [ ] Explain serialized reloads, cancellation, reload_status, direct callers including PEP.reload, tenant snapshots and per-worker refresh via ABAC_RELOAD_INTERVAL.

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/abac-policy-admin-hardening.spec.md --root .`

## Test Specification

Check §7 against all three release entries. Verify the seeding link, API names and example responses against the implemented symbols. Preserve existing FEAT-121 material.

## Agent Instructions

Use the feature worktree and read the approved spec. Check dependencies in `sdd/tasks/index/abac-policy-admin-hardening.json`, verify the contract and mark this task in progress. Commit only declared files. Record validation evidence and use `parrot sdd task finalize` with the implementation HEAD.

## Completion Note


- Task: TASK-251
- Feature: abac-policy-admin-hardening
- Implementation SHA: 13a5bfc530fed92f6b77ba24783d1304ba946a77
- Closed at (UTC): 2026-12-17T01:05:10+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 128.0s · Tokens: n/a |
