# TASK-382: Documentation — wiki/abac/credential-subjects.md

**Feature**: FEAT-118 - Credential constraints for ABAC resource policies
**Spec**: `sdd/specs/abac-auth-methods.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (1–2h)
**Depends-on**: TASK-372, TASK-373, TASK-374, TASK-378, TASK-379, TASK-380, TASK-381
**Assigned-to**: unassigned

## Context

§10 requires one policy-author guide for navigator_auth.abac.policies.resources. Readers need to know why a nonmatching rule alone cannot prevent an overlapping grant.

## Scope

**Ladder**: R7 · reuses Does NOT Exist D1, query `rg 'auth_methods|api_keys' navigator_auth/abac` · est. 105 LOC

Create the required guide from `sdd/templates/techwiki-page.md`. Document the M2 selector contract with evidence, engine, cache and rollout examples checked against the implemented fixtures.

**NOT in scope**: Editing other wiki pages, generating reference files by hand, changing deployment state, API key rotation or UI documentation.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/abac/credential-subjects.md` | CREATE | Write the policy-author guide |

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0524ef8`. Recheck line numbers after dependencies land.

### Verified Imports

No imports. Use `ref:navigator_auth.abac.policies.resources` for the API link. The existing related page is `wiki/users/api-keys.md`.

### Existing Signatures to Use

- `navigator_auth/abac/policies/resources.py:137` · `SubjectSpec.from_dict` — `def from_dict(cls, data: dict) -> 'SubjectSpec':`
- `navigator_auth/abac/policies/resources.py:147` · `SubjectSpec.matches_user` — `def matches_user( self, username: str, user_groups: Set[str], user_roles: Set[str] = None, authenticated: bool = True, ) -> bool:`
- `navigator_auth/abac/policies/adapter.py:38` · `PolicyAdapter.METHOD_ACTION_MAP` — `METHOD_ACTION_MAP = {"GET": "uri:read", "HEAD": "uri:read", "POST": "uri:write", "PUT": "uri:write", "PATCH": "uri:write", "DELETE": "uri:delete"}`
- `navigator_auth/abac/policies/adapter.py:159` · `PolicyAdapter._adapt_resource` — `def _adapt_resource(policy_dict: dict) -> AdapterResult:`
- `navigator_auth/abac/pdp.py:650` · `PDP.authorize` — `async def authorize( self, request: web.Request, session: SessionData = None, user: Any = None, effect: PolicyEffect = PolicyEffect.ALLOW, ):`
- `navigator_auth/abac/pdp.py:519` · `PDP.reload_policies` — `async def reload_policies(self) -> int:`
- `navigator_auth/backends/api.py:204` · `APIKeyAuth.authorize` — `async def authorize(self, request: web.Request) -> Optional[dict]:`
- `navigator_auth/abac/guardian.py:176` · `Guardian.filter_resources` — `async def filter_resources( self, resources: List[str], request: web.Request, resource_type: ResourceType = ResourceType.TOOL, action: str = "tool:execute", ) -> "FilteredResources":`
- `navigator_auth/rs_pep/src/lib.rs:658` · `rs_pep` — `fn rs_pep(m: &Bound<'_, PyModule>) -> PyResult<()>`
- `navigator_auth/abac/policies/evaluator.py:513` · `PolicyEvaluator.invalidate_cache` — `def invalidate_cache(self, user_id: str = None) -> None:`

### Does NOT Exist

The page is absent on dev. D1–D3 describe pre-feature behavior. There is no new endpoint or login method, and no policy can opt a route into API key access.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/abac/credential-subjects.md",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/policies/resources.py#SubjectSpec.from_dict",
    "sym:navigator_auth/abac/policies/resources.py#SubjectSpec.matches_user",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.METHOD_ACTION_MAP",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._adapt_resource",
    "sym:navigator_auth/abac/pdp.py#PDP.authorize",
    "sym:navigator_auth/abac/pdp.py#PDP.reload_policies",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.authorize",
    "sym:navigator_auth/abac/guardian.py#Guardian.filter_resources",
    "sym:navigator_auth/rs_pep/src/lib.rs#rs_pep",
    "sym:navigator_auth/abac/policies/evaluator.py#PolicyEvaluator.invalidate_cache"
  ]
}
```

## Implementation Notes

TASK-372 defines request evidence, TASK-373 defines SubjectSpec and CredentialSubjectError, TASK-374 exports CREDENTIAL_SUBJECTS_V1 and TASK-378 defines cache behavior. Use the opted-in request fixture from TASK-379, rejected reload from TASK-380 and owner/device matrix from TASK-381 as worked examples.

Use the estimates above for the whole module. Follow §2 for wire values and §7 for compatibility. Keep raw credentials out of examples, logs, errors and cache keys.

## Implementation Blueprint

### Steps (in order)

1. Map GET/HEAD to `uri:read`, POST/PUT/PATCH to `uri:write` and DELETE to `uri:delete` because PDP maps HTTP methods before evaluation. Explain opt-in and the decorator-only case.
2. Check examples against the regression fixtures. Explain why adding bearer to a method list cannot satisfy a simultaneous key requirement, why different entries cannot combine, and how an independent grant can still allow access.
3. Show A/B/A cache behavior, replacement versus owner-only rules and a rejected reload. Deploy compatible native and Python versions first, verify the capability and remove constrained rules before rollback because old engines can ignore them. Remove all planning comments.

### `wiki/abac/credential-subjects.md` (CREATE)

````markdown
---
title: Credential constraints for ABAC resource policies
summary: Limit a resource rule to a verified request method, a key owner or one issued key.
---

# Credential constraints for ABAC resource policies

## Purpose

Use credential subjects to narrow an individual resource rule. For exclusive access,
start with a deny default and check every other grant covering the same action.

## Public API

- [`SubjectSpec`](ref:navigator_auth.abac.policies.resources) parses and matches subjects.
- [`CredentialSubjectError`](ref:navigator_auth.abac.policies.resources) reports invalid configuration.

## Configuration & Parameters

<!-- FILL IN: AC1–4 document opt-in, all six methods, owner-only and paired entries,
login assurance, action mapping, exclusions and role/group/user requirements. -->

## Usage Examples

```yaml
version: "1.0"
defaults:
  effect: deny
policies:
  - name: reports_integration
    effect: allow
    resources: ["uri:/api/reports/*"]
    actions: ["uri:read"]
    subjects:
      auth_methods: [apikey]
      api_keys:
        - user_id: 42
          device_id: "a7b3c9d2-1234-5678-abcd-123456789abc"
```

<!-- FILL IN: §10 add method-only, key-only, owner-only and overlapping-grant examples. -->

## Gotchas

<!-- FILL IN: AC3–7 explain mixed methods, key replacement, cache changes, safe rollout,
failed reload and rollback with concrete outcomes from the tests. -->

## Related

- [API keys](../users/api-keys.md) covers route opt-in and key management.
````

**Why** — Use the template sections and one complete deny-default example. The resource adapter passes action strings through verbatim.

### FILL IN checklist

- [ ] AC1–4 — complete and verify every example against the documented action mapping and constraints.
- [ ] AC5–7 — include marker, deployment order, cache and failed activation outcomes.

## Acceptance Criteria

- [ ] §10 — one template-based page documents both selectors, all example shapes, action names, authorization boundaries and overlapping grants.
- [ ] AC5–7 — readers can verify capability, predict cache isolation and roll back safely. Techwiki validation passes.

## Validation Commands

- `parrot sdd techwiki check --spec sdd/specs/abac-auth-methods.spec.md --root .`

## Test Specification

Verify the module reference and related page resolve. Walk through each YAML example with the request and outcome in the test fixtures, including same owner with a changed device, a different owner, and an independent grant.

## Agent Instructions

1. Use the FEAT-118 feature worktree provisioned by `parrot sdd worktree ensure --slug abac-auth-methods --feature-id FEAT-118`. Read the spec and confirm dependencies are done in `sdd/tasks/index/abac-auth-methods.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any shifted locations. Mark TASK-382 in progress with its start time and commit only the index.
3. Complete the blueprint within the declared files. Resolve every FILL IN item and preserve existing behavior outside the scope above.
4. Run the validation commands and check each criterion. Record evidence under `artifacts/logs/`. Stage only the declared changes and commit them.
5. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note, task move and index update. Commit the resulting SDD state.

## Completion Note


- Task: TASK-382
- Feature: abac-auth-methods
- Implementation SHA: 8e4378a1c775de04a31b70995f0d393f5a3c6a4f
- Closed at (UTC): 2026-12-27T13:32:01+00:00
- Fix commits: c6b694884a64173928f1b87240e862a6004d143e

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 316s · Tokens: n/a |
