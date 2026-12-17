---
type: feature
base_branch: dev
projects: [abac]
tags: [authorization, abac, policies, reload, crud, hardening]
docs:
  policy: required
  pages: [documentation/pdp.md]
  api_modules: [navigator_auth.abac.policyhandler, navigator_auth.abac.pdp, navigator_auth.handlers.guards]
---

# Feature Specification: Policy administration hardening — guarded policy CRUD, working reload, no-loss hot reload

**Feature ID**: FEAT-122
**Date**: 2026-12-16 (revised 2026-12-17)
**Author**: Juan (Juan2coder) / Claude, for Jesus Lara
**Status**: review
**Target version**: next patch release after 0.29.3
**Requested by**: navigator-api FEAT-180 rev 0.3 (`dashboard-slug-pbac`), which stores per-slug grants in
`auth.policies` and needs them to (a) be writable only by administrators, (b) be reloadable on demand, and
(c) never vanish because one reload hit an error.
**Depends on**: FEAT-119 (`ABACMixin` / `require_action`, merged in `dev` @ `b1ebd9b`).

---

## 1. Motivation & Business Requirements

### Problem Statement

Three defects in the policy-administration surface, verified on `dev` @ `5d12ab9` (`__version__ = "0.29.3"`):

1. **The policy CRUD has no authorization of its own.** `PDP.setup()` registers `PolicyHandler` on
   `/api/v1/abac/policies/{id:.*}` and `/api/v1/abac/policies/{meta:\:?.*}` (`abac/pdp.py:569-570`).
   `PolicyHandler` (`abac/policyhandler.py:8`) is a bare `ModelHandler`, which only requires a session.
   The only other barrier is the coarse URI check of `abac_middleware`: **any signed-in user covered by a
   broad `uri:read` / `uri:write` / `uri:delete` grant can create, change or delete rows of
   `auth.policies`**. They can insert an ALLOW for their own group on any resource, or delete a DENY. Every
   other admin CRUD was closed by `auth-model-crud-hardening`; this is the one left out, and it writes the
   rules all the others depend on.
2. **`POST /api/v1/abac/reload` cannot succeed.** It is registered unbound, as
   `add_post("/api/v1/abac/reload", PolicyHandler.reload)` (`abac/pdp.py:563`). A caller outside the
   `superuser` group gets 401. A caller inside it reaches `handler(request)` and gets
   `TypeError: missing 1 required positional argument: 'request'` → **500**. The route is excluded from the
   ABAC middleware (`abac/middleware.py:8`), so nothing else protects or rescues it.
3. **A hot reload drops every policy of a source that fails.** `PDP.reload_policies()` (`abac/pdp.py:466-519`)
   logs a storage exception and goes on to swap in an index without that source. Lost DENY policies **open**
   access, lost ALLOW policies close it, until the next successful reload.
   - For YAML the loss happens **without any exception**: `YAMLStorage.load_policies()` logs a file it cannot
     parse, or an entry it cannot read, and continues (`yaml_storage.py:57-59`, `:172-178`). Reproduced with a
     real PDP: breaking the only YAML file and reloading goes from 1 policy to 0 and returns normally.
   - Two concurrent reloads (the periodic task plus an API call) are not serialized.

### Goals

- **G1** — Reading `auth.policies` through the API, and reloading, need `policy:read` / `policy:reload`, granted by
  the shipped pack to `superuser` and `security_admin`. Creating, updating and deleting need
  `policy:create` / `policy:update` / `policy:delete`, granted to `security_admin` **only**. Without the named
  policies loaded the guard fails closed and the PDP warns at startup.
- **G2** — `POST /api/v1/abac/reload` answers 200 with the policy count to callers allowed `policy:reload`, 401 when
  not authenticated, 403 when not allowed. It never answers 500 for an authorization reason.
- **G3** — A reload is all-or-nothing. If a configured source cannot be read completely (DB error, YAML file
  or entry that does not parse), or the new index cannot be built, the evaluator keeps the index it had.
  The failure is raised (`PolicyReloadError`) and recorded in `PDP.reload_status`.
- **G4** — Reloads are serialized. A reload requested while another one runs waits for it, then runs (it reads
  fresh data; it is not skipped).
- **G5** — No change to evaluation semantics, the policy schema, `auth.policies`, the startup load path
  (`_load_policies`), or the behaviour of the other handlers that use `OwnerOrSuperuserGuard`.

### Non-Goals (explicitly out of scope)

- Per-tenant scoping of the policy CRUD (`per-tenant-policy-scoping` owns tenancy).
- Validating policy content on write.
- Failing a reload because `PolicyAdapter` **skips** a policy. A source that was read completely but holds a
  policy the adapter rejects keeps today's behaviour: that policy is skipped with a log and the rest load.
  FEAT-120 and FEAT-121 define which policies are skipped; FEAT-120 explicitly defers strict loading.
- Auto-reload after a CRUD write. Callers decide when to reload.
- Changing the startup load, including its skip when the evaluator was pre-loaded.
- Changing the registered policy routes. `/api/v1/abac/policies` without a trailing slash stays a 404, and the
  `{meta}` route stays shadowed by `{id}` (§6).
- Multi-worker propagation. Each process reloads itself; `ABAC_RELOAD_INTERVAL` stays the cross-worker mechanism.
- Creating the `security_admin` group. It is documented, not provisioned (§7).

---

## Governing Decisions

decision audit not configured in this repository

---

## 2. Architectural Design

### Overview

1. **Who may do what.** Two named policies, because the groups differ per action:

   | Named policy | Actions | Default groups |
   |---|---|---|
   | `abac_policies_admin_access` | `policy:read`, `policy:reload` | `superuser`, `security_admin` |
   | `abac_policies_write_access` | `policy:create`, `policy:update`, `policy:delete` | `security_admin` |

   `superuser` is not a default writer. By-name checks combine every policy with the same name, so a superuser who
   could write policies could add a second `users_grant_role` ALLOW for their own group and reload. That would
   undo the separation the shipped packs make for `users:grant_role` and `mfa:disenroll`. `security_admin` already
   holds `users:grant_role`, so it gains nothing it could not grant before.

   The group lists are `subjects.groups` in the YAML pack. **No new setting**: a second list would be a second
   source of truth. A deployment that wants superusers to write policies adds the group there, explicitly.

2. **The guard learns two optional attributes.** `OwnerOrSuperuserGuard.authorize_row` refuses any non-owner who is
   not a superuser *before* it evaluates the policy (`guards.py:179`), so a `security_admin` who is not a superuser
   would get 403 whatever the pack says. It also has a single `policy_name`. Add:
   - `requires_superuser: bool = True` — when `False`, the superuser check is skipped and the named policy alone
     decides. Every other step stays: session (401), the `superuser_actions` allowlist, a non-empty policy name,
     the fail-closed `policy_allows`, the audit record and the column allowlist.
   - `action_policies: Mapping[str, str] = {}` — policy name per action; an action not in it uses `policy_name`.

   The defaults keep today's behaviour for every existing handler.

3. **Guarded `PolicyHandler`.** `class PolicyHandler(OwnerOrSuperuserGuard, ModelHandler)`, following
   `PermissionHandler` (`handlers/permissions.py`) verb by verb:
   - `owner_column = None`, `requires_superuser = False`, `policy_name = "abac_policies_admin_access"`,
     `action_policies` = the three write actions → `"abac_policies_write_access"`.
   - `superuser_actions` = the four CRUD actions.
   - `privileged_columns = {"policy_id", "created_at", "updated_at"}`; `writable_by_admin` = the other `ModelPolicy`
     columns, written out (not computed), so a column added later is closed by default.
   - `head` / `get` → `policy:read`; `put` → `policy:create`; `patch` → `policy:update`; `post` → create **and**
     update (it upserts); `delete` → `policy:delete`.
   - A non-object JSON body → 400.
   - Differences from `PermissionHandler`: no `_meta_requested` branch (it can never be true here, §6), and
     `delete` answers 403, not 404: readers can already list every row, so hiding existence protects nothing.

   `ABACMixin` is not used here: its automatic map (PUT → `update`, POST → `create`) does not match `ModelHandler`
   (PUT always inserts, POST upserts), it takes one `abac_policy` per class, and it has no column allowlist.

4. **The coarse URI grant.** `abac_middleware` runs before the handler on `/api/v1/abac/policies/*` and asks the
   evaluator for `uri:read` (GET, HEAD), `uri:write` (POST, PUT, PATCH) or `uri:delete` (DELETE). The `policy:*` entries do
   not cover those, so with them alone every administrator gets 428. The pack adds a third entry,
   `abac_policies_uri_access`, for **both** groups. It only lets the request reach the guard, which decides.

5. **Pack entries** in `default_policies/auth_crud_admin_access.yaml`, all `effect: allow`, `priority: 90`,
   `enforcing: true`:

   ```yaml
   - name: abac_policies_admin_access
     resources: ["uri:/api/v1/abac/policies**", "uri:/api/v1/abac/reload"]
     actions: ["policy:read", "policy:reload"]
     subjects: {groups: ["superuser", "security_admin"]}
   - name: abac_policies_write_access
     resources: ["uri:/api/v1/abac/policies**"]
     actions: ["policy:create", "policy:update", "policy:delete"]
     subjects: {groups: ["security_admin"]}
   - name: abac_policies_uri_access
     resources: ["uri:/api/v1/abac/policies**"]
     actions: ["uri:read", "uri:write", "uri:delete"]
     subjects: {groups: ["superuser", "security_admin"]}
   ```

   **Two stars, not one.** In the evaluator (middleware, `ABACMixin`) `*` does not cross `/`: `policies*` matches
   neither `/policies/` nor `/policies/42`. `policies**` matches in the evaluator and in `policy_allows`.

6. **Required-policy registration.** `PDP.setup()` declares `abac_policies_admin_access` for `/api/v1/abac/policies` and
   `/api/v1/abac/reload`, and `abac_policies_write_access` for `/api/v1/abac/policies (writes)`. The URI entry is not
   declared: an application may grant those URIs through its own policies.

7. **Reload endpoint on FEAT-119.** New `PolicyReloadView(ABACMixin, BaseView)` with
   `abac_policy = "abac_policies_admin_access"` and one method, `@require_action("policy:reload") async def post`. The decorator
   supplies the 401 / 403 contract; nothing is re-implemented. The body only maps the outcome:
   - 200 `{"status": "ok", "reloaded": n}`;
   - `PolicyReloadError` → 503 `{"status": "stale", "error": <message>, "last_success_at": <iso|null>}`.

   Register it with **`add_post`**, as `AllowedIPHandler` is, not `add_view`: `BaseView.head()` calls `self.get()`, which
   this view does not have, so `HEAD` would answer 500 under `add_view`. With `add_post` other methods get 405.
   `PolicyHandler.reload` is removed. The route stays in the middleware exception list: the view authorizes itself.

8. **All-or-nothing, serialized reload.** In `PDP`:
   - `reload_policies()` runs under `self._reload_lock` and reads every configured source. If one fails, it records the
     failure and raises `PolicyReloadError` before touching the index, the tenant evaluators or `self._policies`.
   - An exception while adapting or building the new index is a failure too (source `"policy index"`).
   - `_periodic_reload()` keeps catching and logging; the next tick retries.

9. **Storage failure contract.** A partial read must be visible to the reload without making the startup stricter:
   - **YAML** — `YAMLStorage.reload()`, which exists for hot reload and has no caller today, becomes strict: it reads
     everything and raises `ConfigError` naming each file or entry that failed, leaving its own cached list unchanged.
     `load_policies()` keeps its tolerant behaviour, used by the startup and by `_build_tenant_evaluator` — raising
     there would drop *all* YAML policies because of one bad file.
     A directory that is missing is a failure only after an earlier successful load (`_loaded`); one that never
     existed stays an empty source.
   - **DB** — `pgStorage.load_policies()` already raises `ConfigError` on a query error. **No enabled rows is a success
     and returns `[]`.** asyncdb's `pg.query()` reports an empty result with `"Data was not found"`. In 2.16.5 (installed)
     a `return` inside its `finally` happens to overwrite it and yields `([], None)`; `pyproject.toml` only asks for
     `asyncdb>=2.8.0`, so `pgStorage` must treat that message as empty instead of relying on the accident.
     Otherwise a deployment with an empty table would answer 503 on every reload.
   - **Other storages** — `load_policies()`: only an exception is a failure; `None` and `[]` are successes.

10. **`PDP.reload_status`.** Read-only property returning a frozen `ReloadStatus`, for callers such as navigator-api, which
    reports `X-PBAC-Reload: ok|stale|failed`. It describes reloads only; the startup load does not set it.

### Expected status codes

Checked with a prototype on the real router, `abac_middleware`, PDP and evaluator, with the pack of pt. 5:

| Caller | GET `/policies/`, `/policies/42` | PUT, PATCH, POST, DELETE | POST `/reload` |
|---|---|---|---|
| anonymous | 401 | 401 | 401 |
| signed in, no URI grant | 428 (middleware) | 428 (middleware) | 403 |
| signed in, broad URI grant from the application | 403 (guard) | 403 (guard) | 403 |
| `superuser` | 200 | 403 (guard) | 200 |
| `security_admin`, not superuser | 200 | 2xx | 200 |
| any administrator, pack not loaded | 428, or 403 with an application URI grant | same | 403 |

### Component Diagram

```
HTTP /api/v1/abac/policies/… ─► abac_middleware (uri:read|write|delete) ─► PolicyHandler (OwnerOrSuperuserGuard)
                                                                             ├─ policy:read           → abac_policies_admin_access
                                                                             └─ policy:create|update|delete → abac_policies_write_access
                                                                                   └─► 403 | ModelHandler CRUD on auth.policies
HTTP POST /api/v1/abac/reload ─► PolicyReloadView (@require_action policy:reload) ─► 401 | 403 | PDP.reload_policies()
PDP._periodic_reload ──────────────────────────────────────────────────────────────────────────────┘
PDP.reload_policies: async with _reload_lock → read DB + YAML (any failure → PolicyReloadError, index untouched)
                                             → adapt → + _registered → PolicyIndex → swap_index → reload_status
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `handlers/guards.py::OwnerOrSuperuserGuard` | modifies | two optional attributes; defaults keep current behaviour |
| `abac/policyhandler.py::PolicyHandler` | modifies | guard mixin + verbs; `reload` removed |
| `abac/policyhandler.py` | extends | `PolicyReloadView` |
| `abac/mixin.py::ABACMixin`, `require_action` (FEAT-119) | uses | unchanged |
| `abac/pdp.py::PDP` | modifies | route, three `require_policy` calls, lock, all-or-nothing reload, `reload_status` |
| `abac/storages/yaml_storage.py::YAMLStorage.reload` | modifies | strict; `load_policies` stays tolerant |
| `abac/storages/pg.py::pgStorage.load_policies` | modifies | empty result is `[]` |
| `exceptions.py` | extends | `PolicyReloadError` |
| `default_policies/auth_crud_admin_access.yaml` | modifies | three entries |
| `abac/middleware.py` exceptions, `decorators.py::policy_allows`, `abac/required_policies.py` | uses | unchanged |

### Data Models

```python
# navigator_auth/abac/pdp.py
@dataclass(frozen=True)
class ReloadStatus:
    last_attempt_at: Optional[datetime] = None   # UTC
    last_success_at: Optional[datetime] = None   # UTC
    last_error: Optional[str] = None             # cleared on success
    policies: int = 0                            # count loaded by the last success
```

### New Public Interfaces

```python
class PolicyReloadError(AuthException): ...            # navigator_auth/exceptions.py, status 503

class OwnerOrSuperuserGuard:
    requires_superuser: bool = True                    # new
    action_policies: Mapping[str, str] = MappingProxyType({})   # new

class PDP:
    async def reload_policies(self) -> int             # unchanged signature; now raises PolicyReloadError
    @property
    def reload_status(self) -> ReloadStatus            # new

class PolicyReloadView(ABACMixin, BaseView):           # new, POST only
    async def post(self) -> web.Response
```

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1 Guard: policy-only path | R6 | `authorize_row` — verified: `handlers/guards.py:137` | G1, G5 | 2 attributes, 2 changed lines | ~15 |
| M2 Guarded PolicyHandler + pack + require_policy | R2 | M1; verb pattern `handlers/permissions.py`; `require_policy` — verified: `abac/required_policies.py` | G1 | attributes + 6 verbs + 3 YAML entries | ~110 |
| M3 PolicyReloadView | R2 | `require_action` — verified: `abac/mixin.py:300`; `ABACMixin.abac_policy` — `abac/mixin.py:231` | G2 | 1 small view, route swap | ~30 |
| M4 Strict reads, all-or-nothing locked reload, status | R2 | `reload_policies` — `pdp.py:466`; `YAMLStorage.reload` — `yaml_storage.py:88` | G3, G4 | lock, raise-before-swap, strict `reload`, dataclass, exception | ~95 |
| M5 Docs + CHANGELOG | R2 | `documentation/pdp.md` "Loading the admin policy packs" | all | text | ~50 |

Totals: 5 modules — reuse 4 · single change 1 · new 0 · est. new LOC ~300 (text included)

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | yes | §2 pt 2 | — |
| M2 | yes | §2 pt 3-6 | — |
| M3 | yes | §2 pt 7 | — |
| M4 | yes | §2 pt 8-10 | — |
| M5 | yes | §3 Module 5 | — |

### Module 1: Guard, policy-only path
- **Path**: `navigator_auth/handlers/guards.py`
- **Depends on**: none
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/handlers/guards.py:38
  class OwnerOrSuperuserGuard:
      #: False: the named policy alone decides the non-owner path; the caller need not be a superuser.
      requires_superuser: bool = True
      #: Policy name per action; an action absent here uses ``policy_name``.
      action_policies: Mapping[str, str] = MappingProxyType({})
  ```
- In `authorize_row`: `if self.requires_superuser and not is_superuser`, and resolve the policy name once, as
  `self.action_policies.get(action, self.policy_name)`, before the "no policy_name" refusal.
- `safe_filter` (`guards.py:403`) is not changed: `ModelHandler` hosts do not call it.

### Module 2: Guarded PolicyHandler
- **Paths**: `navigator_auth/abac/policyhandler.py`, `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml`,
  `navigator_auth/abac/pdp.py` (`setup`, the `require_policy` lines),
  `tests/unit/handlers/test_auth_crud_policy_pack.py` (it asserts exactly six policies, all held by `superuser` only).
- **Depends on**: Module 1
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/abac/policyhandler.py:8
  class PolicyHandler(OwnerOrSuperuserGuard, ModelHandler):
      """CRUD over auth.policies: readers and writers are set by two named policies."""
      owner_column: Optional[str] = None
      requires_superuser: bool = False
      policy_name: str = "abac_policies_admin_access"
      action_policies: Mapping[str, str]          # create/update/delete → "abac_policies_write_access"
      superuser_actions: frozenset[str]           # policy:read|create|update|delete
      writable_by_admin: frozenset[str]
      privileged_columns: frozenset[str]          # policy_id, created_at, updated_at
      async def _client_keys(self) -> frozenset[str]:
          """Raw body keys; 400 unless the body is a JSON object."""
      # head, get, put, patch, post, delete: authorize_row(...) first, then super()
  ```
- **Import cycle watch**: `policyhandler.py` is imported by `abac/pdp.py` and will import
  `navigator_auth.handlers.guards`, which imports `abac.audit` and `abac.policies`. It already imports
  `navigator_auth.handlers.model`, so the `handlers` package is loaded today; check both import orders in a fresh
  interpreter, as `tests/test_abac_action_mixin.py` does.

### Module 3: PolicyReloadView
- **Paths**: `navigator_auth/abac/policyhandler.py`; route in `navigator_auth/abac/pdp.py` (`setup`).
- **Depends on**: Module 2 (pack entry), Module 4 (`PolicyReloadError`, `reload_status`)
- **Interface Skeleton**:
  ```python
  # new, in navigator_auth/abac/policyhandler.py
  class PolicyReloadView(ABACMixin, BaseView):
      """POST /api/v1/abac/reload."""
      abac_policy = "abac_policies_admin_access"
      @require_action("policy:reload")
      async def post(self) -> web.Response:
          """200 with the count; 503 ``stale`` when the reload failed and the previous policies stay."""
  ```
- No "PDP missing" branch: the route only exists because `PDP.setup()` registered it, and `require_action` denies without one.

### Module 4: Reload
- **Paths**: `navigator_auth/abac/pdp.py`, `navigator_auth/abac/storages/yaml_storage.py`,
  `navigator_auth/abac/storages/pg.py`, `navigator_auth/exceptions.py`
- **Depends on**: none
- **Interface Skeleton**:
  ```python
  # new, in navigator_auth/exceptions.py
  class PolicyReloadError(AuthException):
      """A policy reload failed; the previous policies stay in force."""
      def __init__(self, source: str, cause: BaseException, status: int = 503): ...

  # modifies navigator_auth/abac/storages/yaml_storage.py:88
  async def reload(self) -> list[dict]:
      """Strict load for hot reload. Raises ConfigError naming every file or entry that failed."""

  # modifies navigator_auth/abac/storages/yaml_storage.py:105 (existing callers pass only path)
  @staticmethod
  def _parse_file(path: Path, errors: Optional[list[str]] = None) -> list[dict]:
      """Entry errors are logged as today and also appended to ``errors`` when given."""

  # modifies navigator_auth/abac/pdp.py:466
  async def reload_policies(self) -> int:
      """Reload every storage, all or nothing. Raises PolicyReloadError; the current index stays."""
  ```
- The reload calls `reload()` on a `YAMLStorage` (by `isinstance`) and `load_policies()` on anything else. This applies to both
  `self.storage` and `self.yaml_storage`: either may be a `YAMLStorage`. Do not detect it by attribute; the test stubs
  are `MagicMock`s, which have every attribute.
- The lock wraps the whole method body. `_periodic_reload` calls `reload_policies()`; do not take the lock twice.
- Read `self._registered` after the last `await`, as today, so an `add_policy` during the read is kept.
- Chain the cause (`raise … from exc`) and log it. `asyncio.CancelledError` propagates and is not recorded as a failure.
- FEAT-121 also edits `YAMLStorage._parse_file`. Implement this on top of it, or rebase.

### Module 5: Docs
- `documentation/pdp.md`:
  - the three entries in the pack table, with their routes, the group defaults and why `superuser` does not write;
  - **`security_admin` is not created by navigator-auth**: without members in that group nobody can write policies
    through the API. Say it next to the pack entry and link the seeding steps in `docs/auth_crud_authorization.rst`;
  - `*` versus `**` in `uri:` resources;
  - reload semantics: all-or-nothing, serialized, `reload_status`, 503 `stale`.
- A comment in the YAML pack with the same `security_admin` note, as `mfa_admin_access.yaml` has.
- `CHANGELOG.md` "Unreleased": one entry per defect, with the behaviour changes of §7.

---

## 4. Test Specification

### Unit / Integration Tests

The CRUD and reload tests use a real `aiohttp_client` app with `PDP.setup()`, the real evaluator and the **shipped** pack read
by `YAMLStorage`. They use registered paths: `/api/v1/abac/policies/` and `/api/v1/abac/policies/{id}`. The bare
`/api/v1/abac/policies` is a 404 that never reaches the guard, so a test on it proves nothing. Assert one exact status,
never "403 or 404".

| Test | Module | Description |
|---|---|---|
| `tests/unit/handlers/test_owner_superuser_guard.py::test_policy_only_path` | M1 | `requires_superuser=False`: a non-superuser is allowed when the policy allows, refused when it does not, when the action is not listed and when there is no policy name |
| `…::test_action_policies_select_name` | M1 | the mapped action evaluates its own policy; an unmapped one uses `policy_name` |
| `tests/test_policy_crud_guard.py::test_security_admin_reads_and_writes` | M2 | not a superuser; GET, PUT, PATCH, POST, DELETE reach the model |
| `…::test_superuser_reads_but_cannot_write` | M2 | GET 200; PUT, PATCH, POST, DELETE → 403; no write reaches the model |
| `…::test_broad_uri_grant_is_not_enough` | M2 | `staff` with an application ALLOW on `uri:/**` for every `uri:*` action → 403 from the guard on every verb |
| `…::test_no_uri_grant_is_refused` | M2 | `staff` without it → 428; anonymous → 401 |
| `…::test_superuser_cannot_escalate` | M2 | a superuser's PUT of a second `users_grant_role` ALLOW for `superuser` → 403; after a reload `users:grant_role` is still denied to them |
| `…::test_fails_closed_without_pack` | M2 | pack not loaded, application URI grant present → 403; `missing_required_policies(app)` names both policies and their routes |
| `…::test_privileged_columns_refused` | M2 | `security_admin` PUT with `policy_id` / `created_at` / `updated_at` → 403 |
| `…::test_non_object_body_400` | M2 | PUT with a JSON list → 400 |
| `tests/test_pdp_reload_endpoint.py::test_reload_by_group` | M3 | `superuser` and `security_admin` → 200 `{"status":"ok","reloaded":n}`; `staff` → 403; anonymous → 401; `reload_policies` not called for the last two |
| `…::test_reload_other_methods_405` | M3 | GET and HEAD → 405 |
| `…::test_reload_failure_503_stale` | M3 | a source fails → 503 `stale`; the next reload is still authorized |
| `tests/test_pdp_reload_atomic.py::test_db_failure_keeps_previous_index` | M4 | DB + YAML loaded; storage raises → `PolicyReloadError`; the DB policy's decision is unchanged |
| `…::test_broken_yaml_keeps_previous_index` | M4 | **real `YAMLStorage`**, a file then overwritten with invalid YAML; also an entry without `name`. A stub that raises would hide the defect |
| `…::test_yaml_directory_removed_after_load` | M4 | failure; a directory that never existed → success |
| `…::test_startup_and_tenant_load_stay_tolerant` | M4 | one broken file beside a good one: `_load_policies` and `_build_tenant_evaluator` still load the good one |
| `…::test_empty_table_is_success` | M4 | storage returns `[]`, and `pgStorage` with a connection whose `query` returns `(None, "Data was not found")`: no error, YAML and registered policies kept |
| `…::test_success_after_failure_clears_error` | M4 | `last_error` set, then `None`; `last_success_at` advances |
| `…::test_concurrent_reloads_serialize` | M4 | `load_policies` blocks on an `asyncio.Event`; the second reload starts reading only after the first swapped |
| `tests/unit/handlers/test_auth_crud_policy_pack.py` | M2 | updated: nine policies and the groups of §2 pt 1 |

Mutation check for each gate: removing `authorize_row` from one verb turns `test_broad_uri_grant_is_not_enough` red; removing the
raise-before-swap turns `test_db_failure_keeps_previous_index` red.

### Validation Contract

tests:
- tests/test_policy_crud_guard.py
- tests/test_pdp_reload_endpoint.py
- tests/test_pdp_reload_atomic.py
- tests/unit/handlers/test_owner_superuser_guard.py
- tests/unit/handlers/test_auth_crud_policy_pack.py
- tests/test_pdp_required_policies.py
- tests/test_pdp_registry_hardening.py
- tests/test_yaml_storage_double_load.py
- tests/test_tenant_sql_filtering.py
- tests/test_auth_crud_write_envelope.py
- tests/test_abac_action_mixin.py
markers: none

---

## 5. Acceptance Criteria

- [ ] AC1 — A signed-in user outside `superuser` and `security_admin` cannot read or write `auth.policies` through the API, whatever URI policies the application loads: 428 from the middleware or 403 from the guard, never a 2xx.
- [ ] AC2 — With only the shipped pack loaded, a `security_admin` who is not a superuser can read, create, update and delete policies, and a `superuser` can read them but gets 403 on every write.
- [ ] AC3 — Without the pack no verb succeeds, and the PDP logs the startup warning naming both policies and their routes.
- [ ] AC4 — `POST /api/v1/abac/reload`: `superuser` and `security_admin` → 200 with the count; other user → 403; anonymous → 401; other methods → 405.
- [ ] AC5 — A reload with a DB error, an unparseable YAML file or an unreadable YAML entry leaves every decision as it was, raises `PolicyReloadError`, and the endpoint answers 503 `stale`.
- [ ] AC6 — A reload with no enabled rows in `auth.policies` succeeds.
- [ ] AC7 — Concurrent reloads never interleave their read and swap.
- [ ] AC8 — `PDP.reload_status` reports attempt, success, error and count.
- [ ] AC9 — Startup load, tenant evaluators, evaluation results, the policy schema and the other `OwnerOrSuperuserGuard` handlers are unchanged; their existing tests pass without edits.
- [ ] AC10 — CHANGELOG and `documentation/pdp.md` describe the fixes, the pack entries and the `security_admin` requirement.
- [ ] No public symbol, file or dependency beyond §3 and §6 Edit Sites.

---

## 6. Codebase Contract

> Verified against: `dev` @ `5d12ab9` (2026-12-17), `__version__ = "0.29.3"`.

### Verified Imports

```python
from navigator.views import BaseView                                  # verified: navigator-api 4.0.1 (installed)
from navigator_auth.abac.mixin import ABACMixin, require_action       # verified: navigator_auth/abac/mixin.py:225, :300
from navigator_auth.abac.required_policies import require_policy      # verified: navigator_auth/abac/required_policies.py
from navigator_auth.exceptions import AuthException, ConfigError      # verified: navigator_auth/exceptions.py
from navigator_auth.handlers.guards import OwnerOrSuperuserGuard      # verified: navigator_auth/handlers/guards.py:38
from navigator_auth.handlers.model import ModelHandler                # verified: navigator_auth/abac/policyhandler.py:3
```

### Verified Behaviour

```python
# navigator_auth/abac/middleware.py:8      exceptions = ("/api/v1/abac/authorize", "/api/v1/abac/is_allowed", "/api/v1/abac/reload")
# navigator_auth/abac/pdp.py  authorize()  no matching policy → PreconditionFailed (428); matching DENY → AccessDenied (403)
# PolicyAdapter.METHOD_ACTION_MAP          GET, HEAD → uri:read; POST, PUT, PATCH → uri:write; DELETE → uri:delete
# navigator_auth/decorators.py:1377        async def policy_allows(policy, request, action=None, resource=None, resource_type=None, require_all=False)
# navigator_auth/handlers/guards.py:179    if not is_superuser: … refuse   (before the policy is evaluated)
# navigator_auth/handlers/__init__.py      router.add_post("/api/v1/security/allowed_ips", AllowedIPHandler, …)  — a view class on add_post
# navigator_auth/abac/storages/pg.py:18    async def load_policies(org_id=None, client_id=None)  — WHERE enabled = TRUE
# navigator_auth/abac/storages/pg.py:55    if error: raise ConfigError(...)
```

Registered policy routes, as aiohttp resolves them:

| Request path | Result |
|---|---|
| `/api/v1/abac/policies` | 404, no route |
| `/api/v1/abac/policies:meta` | 404, no route |
| `/api/v1/abac/policies/` | `{id}` route, `id=""` (the list) |
| `/api/v1/abac/policies/42` | `{id}` route |
| `/api/v1/abac/policies/:meta` | `{id}` route, `id=":meta"`; the `{meta}` route is never reached |

### Does NOT Exist (Anti-Hallucination)

- ~~Any guard, `policy_name` or `require_policy` for `PolicyHandler`~~ — none today.
- ~~A lock in `PDP`~~ around reload.
- ~~`PDP.reload_status`, `ReloadStatus`, `PolicyReloadError`, `PolicyReloadView`~~ — all new.
- ~~`OwnerOrSuperuserGuard.requires_superuser`, `.action_policies`~~ — new.
- ~~Policies named `abac_policies_*`~~ in any shipped pack.
- ~~A caller of `YAMLStorage.reload()`~~ in the package, tests or examples.
- ~~A setting listing the policy-administration groups~~ — and none is added.
- ~~A `security_admin` group created by navigator-auth~~.

### Edit Sites (Blueprint Anchors)

| File | Action | Verbatim anchor line | Verified at |
|---|---|---|---|
| `navigator_auth/handlers/guards.py` | MODIFY | `superuser_actions: frozenset[str] = frozenset({"read", "revoke", "delete"})` | `guards.py:68` |
| `navigator_auth/handlers/guards.py` | MODIFY | `if not is_superuser:` | `guards.py:179` |
| `navigator_auth/handlers/guards.py` | MODIFY | `if not self.policy_name:` | `guards.py:185` |
| `navigator_auth/abac/policyhandler.py` | MODIFY | `class PolicyHandler(ModelHandler):` | `policyhandler.py:8` |
| `navigator_auth/abac/pdp.py` | MODIFY | `self._reload_task: Optional[asyncio.Task] = None` | `pdp.py:108` |
| `navigator_auth/abac/pdp.py` | MODIFY | `async def reload_policies(self) -> int:` | `pdp.py:466` |
| `navigator_auth/abac/pdp.py` | MODIFY | `self.app.router.add_post("/api/v1/abac/reload", PolicyHandler.reload)` | `pdp.py:563` |
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `async def reload(self) -> list[dict]:` | `yaml_storage.py:88` |
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `def _parse_file(path: Path) -> list[dict]:` | `yaml_storage.py:105` |
| `navigator_auth/abac/storages/pg.py` | MODIFY | `if error:` | `pg.py:55` |
| `navigator_auth/exceptions.py` | MODIFY | `class ConfigError(AuthException):` | `exceptions.py` |
| `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml` | MODIFY | `- name: users_grant_role` | `auth_crud_admin_access.yaml:66` |
| `tests/unit/handlers/test_auth_crud_policy_pack.py`, `tests/unit/handlers/test_owner_superuser_guard.py` | MODIFY | — | — |
| `tests/test_policy_crud_guard.py`, `tests/test_pdp_reload_endpoint.py`, `tests/test_pdp_reload_atomic.py` | CREATE | — | — |
| `documentation/pdp.md`, `CHANGELOG.md` | MODIFY | — | — |

---

## 7. Implementation Notes & Constraints

Behaviour changes, all for the CHANGELOG:

- **`reload_policies()` raises.** A failure no longer drops a source silently. `_periodic_reload` already catches;
  applications that call it directly, or that route the unregistered `PEP.reload` (`guardian.py`), must handle
  `PolicyReloadError`.
- **A YAML pack broken on disk blocks reloads until it is fixed**, DB changes included. That is G3: the previous
  policies stay and `reload_status.last_error` names the file.
- **The reload endpoint** answers 200 (the dead code said 202) and 403, not 401, for a signed-in user who is not allowed.
- **Deployments that load no packs** lose the policy CRUD until they load `auth_crud_admin_access.yaml`. The startup
  warning says so.
- **Deployments without `security_admin` members** have nobody who can write policies through the API. Seed the first
  member out of band (`docs/auth_crud_authorization.rst`, "Protected groups"), or add another group to `subjects.groups`.

Other notes:

- The pack grants by group, like every other admin pack. A user who only has the `superuser` flag is refused.
- With `ABAC_TENANT_SQL_FILTERING`, FEAT-119 denies when a tenant evaluator cannot be built. During a DB outage a caller of a
  non-global tenant may therefore get 403 from the reload endpoint instead of 503.
- No new dependencies.

## Consequences

- navigator-api FEAT-180 can drop its last-good storage wrapper and its own reload lock, and use the PDP directly with
  `ABAC_RELOAD_INTERVAL` for cross-worker propagation.
- Its YAML deny on `uri:/api/v1/abac/policies*` becomes unnecessary. Check it meanwhile: with a single `*` the evaluator does
  not match `/api/v1/abac/policies/` or `/api/v1/abac/policies/{id}`, so it does not close the routes that exist.
- Its slug grants can be written through the API by `security_admin` only, not by `superuser`, unless the deployment adds
  that group to `abac_policies_write_access`.

## 8. Open Questions

- [x] Q1 — Who may read, reload and write policies? *Resolved (Jesus, PR #656 comment)*: read and reload `superuser` +
      `security_admin`; writes `security_admin` only; the lists are the pack's `subjects.groups`.
- [x] Q2 — Where does `PolicyReloadError` live? *Resolved*: `navigator_auth.exceptions`, next to the `ConfigError` the storages
      raise. `abac/errors.py` holds HTTP error factories, not exception classes.

## 9. Design Research Cross-Check

> Status: skipped (no accepted exploration document; the design was reviewed on PR #656 — triage below).

| Review finding (PR #656) | Disposition | Landed in |
|---|---|---|
| 1. An empty policy table would break reload | CONFIRM the contract; the failure does not reproduce with asyncdb 2.16.5, which returns `([], None)` | §2 pt 9, AC6 |
| 2. A broken YAML file still drops policies | CONFIRM, reproduced | §1, §2 pt 9, AC5 |
| 3. The pack alone does not pass the middleware | CONFIRM, reproduced (428) | §2 pt 4-5, AC2 |
| 4. Routes misquoted; bare path is a 404 | CONFIRM, reproduced | §4, §6 |
| Privilege escalation through policy writes | CONFIRM | §2 pt 1, `test_superuser_cannot_escalate` |
| Reuse FEAT-119 in `PolicyReloadView` | CONFIRM | §2 pt 7 |
| `policies*` versus `policies**` | CONFIRM, reproduced | §2 pt 5 |
| Groups per action, guard change, URI grant for both groups, `security_admin` not provisioned | CONFIRM | §2 pt 1-5, §3 M5, §7 |

## 10. Documentation

- **Policy**: required
- **Pages**: `documentation/pdp.md` (modify), `CHANGELOG.md` (modify).

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-16 | Juan / Claude | Initial draft, requested by navigator-api FEAT-180 rev 0.3 |
| 0.2 | 2026-12-17 | Jesus Lara / Claude | PR #656 review: groups per action, policy-only guard path, URI grant, strict YAML reload, empty table, real routes, reload on FEAT-119; FEAT-122 reserved |
