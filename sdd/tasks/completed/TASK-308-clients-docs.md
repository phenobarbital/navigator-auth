# TASK-308: Document the clients endpoint and the migration

**Feature**: FEAT-133 — Shared tenant clients handler and method-aware exclusions
**Spec**: `sdd/specs/tenant-clients-manager.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-305
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 5 and §7 Application migration.

---

## Scope

**Ladder**: R6 · reuses the `Guarded surfaces` table (`docs/auth_crud_authorization.rst:14`) · est. 0 LOC

- Add the surface to the table, a section on the clients endpoint and one on method-limited exclusions.
- Add the policy to the pack list of the page.
- Add a `CHANGELOG.md` entry.

**NOT in scope**: a version bump; wiki pages; naming any application or deployment.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `docs/auth_crud_authorization.rst` | MODIFY | Surface, exclusions, migration |
| `CHANGELOG.md` | MODIFY | Entry under Unreleased |

---

## Codebase Contract (Anti-Hallucination)

Verified against `e797f01`.

### Verified Imports
None.

### Existing Signatures to Use
`docs/auth_crud_authorization.rst`: table at line 14, `/api/v1/permissions` row at line 70, "Reading versus writing" and "Deploying the policy pack" sections.

### Does NOT Exist
- ~~A method suffix in `ROUTES_EXCLUDED`~~ — deferred; the page must say that the setting covers every method.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "docs/auth_crud_authorization.rst",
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

## Implementation Notes

Read the implemented handler first and document what it does. The repository is public: describe behaviour, not the state of any deployment.

---

## Implementation Blueprint

### Steps (in order)
1. Add the table row, then the sections — *why*: the table is the operator contract of the page.
2. Add the changelog entry.

### `docs/auth_crud_authorization.rst` (MODIFY)
```rst
.. occurrences: 1 (verified: grep -c '/api/v1/permissions' row at docs/auth_crud_authorization.rst:70)
.. AFTER — insert below the nine cells of the ``/api/v1/permissions`` row; do not copy these two comment lines
   * - ``/api/v1/clients`` (opt-in: ``ClientManager.configure(app)``)
     - ``ClientManager`` / ``ModelView``
     - None
     - ``clients_admin_access``
     - ``client:read``, ``client:create``, ``client:update``
     - None
     - ``client_name``, ``description``, ``client_slug``, ``subdomain_prefix``, ``is_active``, ``auth_backends``, ``attributes``, ``branding``, ``slideshow``, ``client_logo_uri``, ``policy_uri``
     - Admin update set plus ``client``
     - IDs, ``client_secret``, ``user_id``, audit fields and OAuth2 settings
```
**Why**: "Reading versus writing" says that every verb of the other surfaces needs a superuser, so the new section must state the exception: the collection `GET` is public.

New sections: "Tenant clients" (public columns, two filters, `405` on DELETE, `AUTH_TENANT_CLIENT_MODEL`, the four migration steps of spec §7) and "Method-limited exclusions" (`auth.add_exclude_list(path, methods=("GET",))`; `HEAD` is not implied).

### `CHANGELOG.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^# Unreleased' CHANGELOG.md) — insert below line 1, after a blank line -->
- **New — `ClientManager` serves `/api/v1/clients`.** FILL IN: opt-in registration, public collection read, superuser writes, and exclusions limited to HTTP methods — bounded by the implemented behaviour
```

### FILL IN checklist
- [ ] `auth_crud_authorization.rst` — two sections; bounded by spec §2 Behaviour and §7
- [ ] `CHANGELOG.md` — entry text; bounded by the implemented behaviour

---

## Acceptance Criteria

- [ ] The table row, both sections and the migration steps are in the page (AC14).
- [ ] "Deploying the policy pack" lists `clients_admin_access`.
- [ ] The page and the entry name no application.
- [ ] The Validation Commands pass.

---

## Validation Commands

- `pytest tests/unit/handlers/test_auth_crud_policy_pack.py -q`

---

## Test Specification

No new tests. The command only checks that the documented policy still parses.

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug tenant-clients-manager --feature-id FEAT-133`), never on `dev`.
2. Read the spec, and check that every `Depends-on` task is `"done"` in `sdd/tasks/index/tenant-clients-manager.json`.
3. Verify the Codebase Contract before writing code. If something moved, update the contract first.
4. Implement from the blueprint and complete every `FILL IN`. Never change a signature or a path it fixes.
5. Run the Validation Commands with `.venv` active. Do not run the whole suite: it hangs.
6. Commit only the files this task lists, then close with `parrot sdd task close TASK-308 tenant-clients-manager verified`.
7. Fill in the Completion Note and commit the staged SDD state.

---

## Completion Note


- Task: TASK-308
- Feature: tenant-clients-manager
- Implementation SHA: 8ce2b4f4f394b3399fff2664136268a174a3939a
- Closed at (UTC): 2026-12-24T13:44:40+00:00
- Fix commits: 8ce2b4f4f394b3399fff2664136268a174a3939a

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| notes | Docs added by the coder; review fixed the created_by claim, added the ROUTES_EXCLUDED statement and restored the four migration steps. Feedback coder-feedback:ee87084eaeb0ba382b0064ee. Reuse: extends the existing Guarded surfaces table; no new behaviour. |
| seat_summary | Seat: kimi · Backend: nova · Model: moonshotai.kimi-k2.5 · Attempts: 1 · Duration: 78s · Tokens: 575717 in / 2857 out |
