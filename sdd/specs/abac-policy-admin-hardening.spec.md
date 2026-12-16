---
type: feature
base_branch: dev
projects: [abac]
tags: [authorization, abac, policies, reload, crud, hardening]
docs:
  policy: required
  pages: [documentation/pdp.md]
  api_modules: [navigator_auth.abac.policyhandler, navigator_auth.abac.pdp]
---

# Feature Specification: Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload

**Feature ID**: not reserved yet — the author has no push access to `phenobarbital/navigator-auth`,
so `parrot sdd ids reserve` cannot run. The maintainer reserves the id when accepting the spec
(the ledger on `origin/dev` @ `30f44f7` says the next one is FEAT-120).
**Date**: 2026-12-16
**Author**: Juan (Juan2coder) / Claude, for Jesus Lara
**Status**: draft
**Target version**: next patch release after 0.29.3
**Requested by**: navigator-api FEAT-180 rev 0.3 (`dashboard-slug-pbac`), which stores per-slug grants in
`auth.policies` and needs them to (a) be writable only by superusers, (b) be reloadable on demand, and
(c) never vanish because one reload hit a database error.

---

## 1. Motivation & Business Requirements

### Problem Statement

Three defects in the policy-administration surface, all verified on `origin/dev` @ `30f44f7`
(`__version__ = "0.29.3"`):

1. **The policy CRUD has no authorization of its own.** `PDP.setup()` registers
   `/api/v1/abac/policies/{id}` and `/api/v1/abac/policies{meta}` on `PolicyHandler`
   (`abac/pdp.py:569-570`). `PolicyHandler` (`abac/policyhandler.py:8`) is a bare `ModelHandler`, and
   `ModelHandler` only requires a session (`handlers/model.py:96-104`). Unless the application happens to
   load a URI policy that closes `/api/v1/abac/policies*`, **any signed-in user can create, change or
   delete rows of `auth.policies`**. For example, they can insert an ALLOW policy for their own group on
   any resource, or delete a DENY. Every other admin CRUD was closed by `auth-model-crud-hardening`
   (`OwnerOrSuperuserGuard` plus a named policy in `default_policies/auth_crud_admin_access.yaml`, registered
   with `require_policy`, `handlers/__init__.py:65-82`). `PolicyHandler` is the one CRUD left out, and it
   is the one that writes the rules all the others depend on.
2. **`POST /api/v1/abac/reload` cannot succeed.** It is registered as
   `add_post("/api/v1/abac/reload", PolicyHandler.reload)` (`abac/pdp.py:563`). `reload` is an instance
   method (`policyhandler.py:17-18`, `async def reload(self, request)`), so aiohttp calls it with the request
   only. `groups_protected` takes the function path (`abac/decorators.py:69-77`). A caller outside the
   `superuser` group gets 401. A caller inside it reaches `handler(request)` (`abac/decorators.py:125`) and gets
   `TypeError: missing 1 required positional argument: 'request'` → **500**. The route is also excluded from
   the ABAC middleware (`abac/middleware.py:8`), so nothing else protects or rescues it.
3. **A hot reload drops every DB policy when the DB read fails.** `PDP.reload_policies()`
   (`abac/pdp.py:466-519`) catches the storage exception, logs it (`:479-480`), and goes on to build and
   `swap_index` with the YAML and registered policies only. After one transient database error, every
   policy that lives in `auth.policies` disappears from the evaluator until the next successful reload:
   - DB **DENY** policies vanish, so access **opens**.
   - DB **ALLOW** policies vanish, so access closes.

   A YAML read failure behaves the same way. Two concurrent reloads (the periodic task plus an API call)
   are not serialized either (no lock in `reload_policies` or `_periodic_reload`, `:521-535`).

### Goals

- **G1** — Only callers allowed by a named ABAC policy (`abac_policies_admin_access`, granted to the
  `superuser` group by the shipped pack) can read, create, update or delete `auth.policies` through
  `/api/v1/abac/policies*`. Without that policy loaded, the routes fail closed (403) and the PDP warns at
  startup, the same contract as the other admin CRUDs.
- **G2** — `POST /api/v1/abac/reload` works for callers allowed `policy:reload` by that same policy. It
  answers 200 with the policy count, 401 when not authenticated and 403 when not allowed. It never answers
  500 for an authorization reason.
- **G3** — A reload is all-or-nothing. If any configured source (DB storage, YAML storage) fails to load
  or adapt, the evaluator keeps the index it already had. The failure is reported to the caller
  (`PolicyReloadError`) and recorded in `PDP.reload_status`.
- **G4** — Reloads are serialized. A reload requested while another one runs waits for it, then runs
  (it reads fresh data; it is not skipped).
- **G5** — No change to evaluation semantics, to the policy schema, to `auth.policies`, or to the
  startup load path (`_load_policies`).

### Non-Goals (explicitly out of scope)

- Per-tenant scoping of the policy CRUD (`per-tenant-policy-scoping` owns tenancy).
- Validating policy content on write (e.g. refusing a resource with regex metacharacters). The
  `PolicyAdapter` behaviour on load is unchanged.
- Auto-reload after a CRUD write. Callers decide when to reload, through the endpoint or
  `pdp.reload_policies()`.
- Changing the startup load (`_load_policies`, `abac/pdp.py:256-284`), including its skip when the
  evaluator was pre-loaded (`_has_external_policies`).
- Multi-worker propagation. Each process reloads itself; the periodic `ABAC_RELOAD_INTERVAL` task is the
  cross-worker mechanism and stays as is.

---

## Governing Decisions

decision audit not configured in this repository

---

## 2. Architectural Design

### Overview

1. **Guarded `PolicyHandler`.** `PolicyHandler` becomes `class PolicyHandler(OwnerOrSuperuserGuard, ModelHandler)`,
   following `PermissionHandler` (`handlers/permissions.py:9-80`) verb by verb:
   - `owner_column = None`; the superuser path is the only path.
   - `policy_name = "abac_policies_admin_access"`.
   - `superuser_actions = {"policy:read", "policy:create", "policy:update", "policy:delete"}`.
   - `writable_by_admin` = every `ModelPolicy` column except `policy_id`, `created_at` and `updated_at`
     (`storages/pg.py:69-…`).
   - `privileged_columns = {"policy_id", "created_at"}`.
   - `head`/`get` → `policy:read`; `put` → `policy:create`; `patch` → `policy:update` (`:meta` →
     `policy:read`); `post` → create **and** update; `delete` → `policy:delete` with `not_found_on_deny`.
   - A non-object JSON body → 400, as `_client_keys` does.
2. **The pack entry.** Add `abac_policies_admin_access` to `default_policies/auth_crud_admin_access.yaml`:
   - effect allow, `resources: ["uri:/api/v1/abac/policies*", "uri:/api/v1/abac/reload"]`;
   - `actions: ["policy:read", "policy:create", "policy:update", "policy:delete", "policy:reload"]`;
   - `subjects.groups: ["superuser"]`, priority 90, enforcing.
3. **Required-policy registration.** `PDP.setup()` calls
   `require_policy(app, PolicyHandler.policy_name, "/api/v1/abac/policies")` and the same for
   `"/api/v1/abac/reload"`. The startup warning (`pdp.py:426-449`) then names these routes when the pack
   is not loaded.
4. **Reload endpoint as a class-based view.** New `PolicyReloadView(BaseView)` in `abac/policyhandler.py`,
   with `post()` only:
   - not authenticated → 401;
   - `policy_allows("abac_policies_admin_access", request, action="policy:reload")` false → 403
     (fail-closed);
   - otherwise `await request.app["abac"].reload_policies()`:
     - 200 `{"status": "ok", "reloaded": n}`;
     - on `PolicyReloadError` → 503 `{"status": "stale", "error": <message>, "last_success_at": <iso|null>}`.

   `PDP.setup()` registers it with `add_view("/api/v1/abac/reload", PolicyReloadView)` in place of
   `add_post(..., PolicyHandler.reload)`. `PolicyHandler.reload` is removed. The route stays in the
   middleware exception list (`middleware.py:8`): the view authorizes itself, as `/authorize` does.
5. **All-or-nothing, serialized reload.** In `PDP`:
   - `self._reload_lock = asyncio.Lock()` (created in `__init__`).
   - `reload_policies()` runs under the lock and loads every configured source. If any load **raises**,
     it records the failure and raises `PolicyReloadError(source, cause)` **before** building the index;
     the current index stays.
   - Adapter warnings (skipped policies) stay warnings, not failures, as today.
   - On success it swaps the index as today and records success.
   - `_periodic_reload()` keeps catching the exception and logging it; the next tick retries.
6. **`PDP.reload_status`.** A read-only property returning a frozen dataclass `ReloadStatus`:
   - `last_attempt_at`, `last_success_at`: `datetime | None`, UTC;
   - `last_error`: `str | None`, cleared on success;
   - `policies`: `int`, the count loaded on the last success.

   It is for callers such as navigator-api, which reports `X-PBAC-Reload: ok|stale|failed`.

### Component Diagram

```
HTTP /api/v1/abac/policies*  ──► PolicyHandler (OwnerOrSuperuserGuard) ──policy_allows(abac_policies_admin_access, policy:<verb>)──► 403 | ModelHandler CRUD on auth.policies
HTTP POST /api/v1/abac/reload ─► PolicyReloadView ──policy_allows(…, policy:reload)──► 403 | PDP.reload_policies()
PDP._periodic_reload ─────────────────────────────────────────────────────────────────────────┘
PDP.reload_policies: async with _reload_lock → load DB + YAML (any raise → PolicyReloadError, index untouched)
                                              → adapt → + _registered → PolicyIndex → swap_index → reload_status
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `abac/policyhandler.py::PolicyHandler` | modifies | guard mixin + verbs; `reload` removed |
| `abac/policyhandler.py` | extends | `PolicyReloadView(BaseView)` |
| `abac/pdp.py::PDP.setup` | modifies | reload route → `add_view(PolicyReloadView)`; two `require_policy` calls |
| `abac/pdp.py::PDP.reload_policies` / `_periodic_reload` / `__init__` | modifies | lock, all-or-nothing, `reload_status` |
| `handlers/guards.py::OwnerOrSuperuserGuard` | uses | unchanged |
| `decorators.py::policy_allows` | uses | unchanged, fail-closed |
| `abac/required_policies.py::require_policy` | uses | unchanged |
| `default_policies/auth_crud_admin_access.yaml` | modifies | new `abac_policies_admin_access` entry |
| `abac/middleware.py` exceptions | unchanged | `/api/v1/abac/reload` stays excluded; the view authorizes itself |

### Data Models

```python
# navigator_auth/abac/pdp.py
@dataclass(frozen=True)
class ReloadStatus:
    last_attempt_at: Optional[datetime] = None
    last_success_at: Optional[datetime] = None
    last_error: Optional[str] = None
    policies: int = 0

# navigator_auth/exceptions.py (or abac/exceptions if that is where ABAC errors live)
class PolicyReloadError(Exception):
    def __init__(self, source: str, cause: BaseException): ...   # source: "DB storage" | "YAML storage"
```

### New Public Interfaces

```python
class PDP:
    async def reload_policies(self) -> int            # unchanged signature; now raises PolicyReloadError
    @property
    def reload_status(self) -> ReloadStatus           # new

class PolicyReloadView(BaseView):                     # new, POST only
    async def post(self) -> web.Response
```

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1 Guarded PolicyHandler + pack + require_policy | R2 | `OwnerOrSuperuserGuard` (`handlers/guards.py:38`); verb pattern `handlers/permissions.py:23-80`; `require_policy` (`abac/required_policies.py`); pack format `auth_crud_admin_access.yaml` | G1 | mixin attrs + 6 verbs + YAML entry | ~90 |
| M2 PolicyReloadView | R3 | `policy_allows` (`decorators.py:1377`); `BaseView` | G2 | 1 small view, route swap | ~45 |
| M3 All-or-nothing, locked reload + status | R2 | `reload_policies` body (`pdp.py:466-519`) | G3, G4 | lock, raise-before-swap, dataclass | ~60 |
| M4 Docs + CHANGELOG | R1 | `documentation/pdp.md` "Loading the admin policy packs" | all | text | ~40 |

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | yes | copy of `PermissionHandler` with the policy/actions/columns above | — |
| M2 | yes | status codes and bodies in §2 pt 4 | — |
| M3 | yes | §2 pt 5-6 | — |
| M4 | yes | — | — |

### Module 1: Guarded PolicyHandler
- **Paths**: `navigator_auth/abac/policyhandler.py`, `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml`,
  `navigator_auth/abac/pdp.py` (`setup`, two `require_policy` lines).
- **Import cycle watch**: `policyhandler.py` imports `handlers/guards.py`. Verify that `handlers/__init__`
  does not import `abac.pdp` at module level; if it does, import `OwnerOrSuperuserGuard` from
  `navigator_auth.handlers.guards` directly (not from the package).

### Module 2: PolicyReloadView
- **Path**: `navigator_auth/abac/policyhandler.py`; route in `abac/pdp.py::setup`.
- **No PDP on the app** (`request.app.get("abac")` is None) → 503 `{"status": "unavailable"}`.

### Module 3: Reload
- **Path**: `navigator_auth/abac/pdp.py`.
- The lock wraps the whole method body. `_periodic_reload` calls `reload_policies()`, which takes the
  lock; do not take the lock twice.
- Record `last_attempt_at` at entry. On failure, record `last_error`; on success, record
  `last_success_at`, `policies`, and clear `last_error`.
- A storage that returns `None` or `[]` is a success (an empty table is legitimate). Only an exception
  is a failure.

### Module 4: Docs
- `documentation/pdp.md`:
  - list `abac_policies_admin_access` among the admin packs, with its routes;
  - document reload semantics (all-or-nothing, serialized, `reload_status`, 503 `stale`).
- `CHANGELOG.md` "Unreleased": three entries, one per defect, in the style of the existing ones.

---

## 4. Test Specification

### Unit / Integration Tests

| Test | Module | Description |
|---|---|---|
| `tests/test_policy_crud_guard.py::test_ordinary_user_cannot_write_policies` | M1 | real PDP with the pack loaded; session in group `staff`; PUT/POST/PATCH/DELETE on `/api/v1/abac/policies` → 403/404, no row written (storage call never reached) |
| `…::test_superuser_can_crud_policies` | M1 | `superuser` session → GET 200; PUT reaches the model insert |
| `…::test_fails_closed_without_pack` | M1 | pack not loaded → superuser gets 403; `missing_required_policies(app)` names both routes |
| `…::test_privileged_columns_refused` | M1 | PUT with `policy_id`/`created_at` → refused by the guard |
| `tests/test_pdp_reload_endpoint.py::test_superuser_reload_200` | M2 | real app (`aiohttp_client`), superuser → 200 `{"status":"ok","reloaded":n}` |
| `…::test_non_superuser_reload_403` | M2 | → 403, `reload_policies` not called |
| `…::test_anonymous_reload_401` | M2 | → 401 |
| `…::test_reload_failure_503_stale` | M2 | storage raises → 503 with `status: stale` |
| `tests/test_pdp_reload_atomic.py::test_db_failure_keeps_previous_index` | M3 | load A (DB) + B (YAML); storage raises on reload → `PolicyReloadError`; `get_by_name("A")` still present; decision for A's subject unchanged |
| `…::test_yaml_failure_keeps_previous_index` | M3 | same for YAML |
| `…::test_success_after_failure_clears_error` | M3 | `reload_status.last_error` set, then None; `last_success_at` advances |
| `…::test_concurrent_reloads_serialize` | M3 | storage `load_policies` blocks on an `asyncio.Event`; two `reload_policies()` → the second starts loading only after the first swapped (`max concurrent loads == 1`) |
| `…::test_empty_table_is_success` | M3 | storage returns `[]` → no error, DB policies gone, YAML + registered kept |
| existing `tests/test_pdp_*`, `tests/test_auth_crud_write_envelope.py` | all | stay green |

Requests are built with `aiohttp.test_utils.make_mocked_request` or through a real `aiohttp_client`, with
the session installed the way the auth middleware installs it. Use the real `PDP` and evaluator, as
`tests/test_pdp_required_policies.py` does, not the `FakePDP` stubs that hid the 0.29.2 lookup bug.
Mutation check for each gate:
- removing the `authorize_row` call from one verb must turn its test red;
- removing the raise-before-swap must turn `test_db_failure_keeps_previous_index` red.

### Validation Contract

none — fallback

### Focused Validation Command

```bash
pytest tests/test_policy_crud_guard.py tests/test_pdp_reload_endpoint.py tests/test_pdp_reload_atomic.py tests/test_pdp_required_policies.py tests/test_pdp_registry_hardening.py tests/test_auth_crud_write_envelope.py -q
```

---

## 5. Acceptance Criteria

- [ ] AC1 — A signed-in user outside `superuser` cannot read or write `auth.policies` through `/api/v1/abac/policies*` (403/404), whatever URI policies the application loads.
- [ ] AC2 — A `superuser` can CRUD policies when `abac_policies_admin_access` is loaded; without it every verb is 403 and the PDP logs the startup warning naming the route.
- [ ] AC3 — `POST /api/v1/abac/reload`: superuser → 200 with the count; other user → 403; anonymous → 401; never 500 for authorization.
- [ ] AC4 — A reload whose DB or YAML source raises leaves the previous index in place, raises `PolicyReloadError`, and the endpoint answers 503 `stale`.
- [ ] AC5 — Concurrent reloads never interleave their load/swap.
- [ ] AC6 — `PDP.reload_status` reports attempt, success, error and count.
- [ ] AC7 — Startup load, evaluation results, the policy schema and `auth.policies` are unchanged.
- [ ] AC8 — CHANGELOG and `documentation/pdp.md` describe the three fixes and the new pack entry.

---

## 6. Codebase Contract

> Verified against: `origin/dev` @ `30f44f7` (2026-12-16), `__version__ = "0.29.3"`.

### Verified Anchors

```python
# navigator_auth/abac/pdp.py:563   self.app.router.add_post("/api/v1/abac/reload", PolicyHandler.reload)
# navigator_auth/abac/pdp.py:569   self.app.router.add_view(r"/api/v1/abac/policies/{id:.*}", PolicyHandler, name="api_abac_policies_id")
# navigator_auth/abac/pdp.py:570   self.app.router.add_view(r"/api/v1/abac/policies/{meta:\:?.*}", PolicyHandler, name="api_abac_policies")
# navigator_auth/abac/pdp.py:466   async def reload_policies(self) -> int:
# navigator_auth/abac/pdp.py:479-480  except Exception as exc: self.logger.error("Reload: Error loading from DB: %s", exc)
# navigator_auth/abac/pdp.py:508   self._evaluator.swap_index(new_index)
# navigator_auth/abac/pdp.py:521   async def _periodic_reload(self):
# navigator_auth/abac/policyhandler.py:8   class PolicyHandler(ModelHandler):
# navigator_auth/abac/policyhandler.py:17-18  @groups_protected(groups=['superuser']) / async def reload(self, request: web.Request)
# navigator_auth/abac/middleware.py:8  exceptions = ("/api/v1/abac/authorize", "/api/v1/abac/is_allowed", "/api/v1/abac/reload")
# navigator_auth/abac/decorators.py:69-77  _func_wrapper → handler(*args) with args == (request,)
# navigator_auth/handlers/permissions.py:9   class PermissionHandler(OwnerOrSuperuserGuard, ModelHandler):
# navigator_auth/handlers/guards.py:38       class OwnerOrSuperuserGuard:
# navigator_auth/handlers/__init__.py:65-79  require_policy(app, handler.policy_name, label) loop
# navigator_auth/decorators.py:1377          async def policy_allows(policy, request, action=None, resource=None, resource_type=None, require_all=False)
# navigator_auth/abac/storages/pg.py:18      async def load_policies(...)  — SELECT … FROM auth.policies WHERE enabled = TRUE
```

### Does NOT Exist (Anti-Hallucination)

- ~~Any guard, `policy_name` or `require_policy` for `PolicyHandler`~~ — none today.
- ~~A lock in `PDP`~~ around reload.
- ~~`PDP.reload_status`, `ReloadStatus`, `PolicyReloadError`~~ — all new.
- ~~A policy named `abac_policies_admin_access`~~ in any shipped pack.

---

## 7. Implementation Notes & Constraints

- **Behaviour change for direct callers of `reload_policies()`.** A failure now raises instead of
  silently dropping a source. `_periodic_reload` already catches. Applications that call it directly must
  catch `PolicyReloadError`. Call this out in the CHANGELOG.
- **`is_superuser` flag without the `superuser` group.** The pack grants by group, like every other admin
  pack. A user who only has the flag is refused, consistent with the rest of the admin surface.
- **Deployments that load no packs** lose the policy CRUD (403) until they load
  `auth_crud_admin_access.yaml`. That is the intended fail-closed outcome. The startup warning says so.
- No new dependencies.

## Consequences

- navigator-api FEAT-180 (slug grants in `auth.policies`) can drop three workarounds and use the PDP
  directly, with `ABAC_RELOAD_INTERVAL` for cross-worker propagation:
  - its own last-good storage wrapper;
  - its own reload lock;
  - its YAML deny on `uri:/api/v1/abac/policies*`.

## 8. Open Questions

- [ ] Q1 — Should the pack also grant `policy:read` to a non-superuser auditor group? Default: no. *Owner: Jesus*
- [ ] Q2 — `PolicyReloadError` in `navigator_auth.exceptions` or an ABAC-local module? Default: wherever
      the other ABAC exceptions live. *Owner: Jesus*

## 9. Design Research Cross-Check

> Status: skipped (hardening that reuses the `auth-model-crud-hardening` pattern; defects verified in code).

## 10. Documentation

- **Policy**: required
- **Pages**: `documentation/pdp.md` (modify), `CHANGELOG.md` (modify).

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-16 | Juan / Claude | Initial draft, requested by navigator-api FEAT-180 rev 0.3 |
