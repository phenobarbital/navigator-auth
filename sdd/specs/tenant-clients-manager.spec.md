---
type: feature
base_branch: dev
projects: [handlers, abac]
tags: [authorization, clients, model-crud, exclusions]
docs:
  policy: none
---

# Feature Specification: Shared tenant clients handler and method-aware exclusions

**Feature ID**: FEAT-133
**Date**: 2026-12-24
**Author**: Jesus Lara
**Status**: approved
**Target version**: next minor release

---

## 1. Motivation & Business Requirements

### Problem Statement

Applications built on navigator-auth each carry their own copy of a `ClientManager` view and a `Client` model over the
`clients` table of the auth schema, to serve `/api/v1/clients`. The copies have drifted (different `client_uid` type,
different set of columns), and the guard this package applies to users, groups and permissions has no counterpart for clients.

The endpoint has an unusual requirement: a login page must read a tenant's branding **before** anyone is authenticated,
while writes belong to superusers. The per-app exclude list cannot express that, because it matches the path only: an
excluded path is excluded for every method.

### Goals

1. One `ClientManager` and one tenant client model in this package, which applications register with a single call.
2. Anonymous `GET` on the collection, limited to public columns and to two filters; creation and update for superusers; no deletion.
3. An authentication exclusion can be limited to HTTP methods, and every reader of the exclude list honours it.
4. Existing exclusions, and applications that do not register the handler, behave exactly as before.

### Non-Goals (explicitly out of scope)

- Changing the OAuth2 `Client` model, its storage or its migrations.
- Creating the tenant columns (`branding`, `subdomain_prefix`, ...): the base `clients` table is platform-owned.
- Writing OAuth2 client settings or `client_secret` through this endpoint (§8 Q3).
- Moving the applications' organization-to-client mapping handler here.
- Deferred: a method suffix in the `ROUTES_EXCLUDED` setting — worth it when an operator needs a method-limited exclusion without code.
- Deferred: a wider set of readable columns for superusers — worth it when an administration page needs a non-public column.

---

## Governing Decisions

Decision audit is not configured in this repository.

---

## 2. Architectural Design

### Overview

`ClientManager` is composed like `GroupManager`: `OwnerOrSuperuserGuard` + `GuardedModelViewHooks` + `ModelHandler`, with
`owner_column = None`. It differs from the other guarded handlers in four points:

- **Reads.** The collection `GET` is public. `GET /{id}` needs an authenticated user. `:meta` and `HEAD` keep the superuser rule of the hooks.
- **Projection.** Every response with rows, of reads **and** writes, goes through `redact_rows` with `public_columns`.
- **Input.** Only `subdomain_prefix` and `client_slug` are accepted as filters, and their values and the `{id}` segment are
  validated before they reach the model. Any other query parameter is ignored.
- **Delete.** Always `405`.

The handler is opt-in: `setup_handlers` does not register it. `ClientManager.configure(app)` adds the routes, declares the
policy with `require_policy` and registers the `GET` exclusion. It is the call the applications already make on their own copy.

Method-limited exclusions live in a second application key, `AUTH_EXCLUDE_METHODS_KEY`, mapping a pattern to its methods.
The existing list stays a list of strings, because many backends append to it directly. One function, `is_excluded`,
replaces the four copies of the matching loop.

### Component Diagram

```text
ClientManager.configure(app) ──→ exclude_methods(app, path, GET) ──→ app[AUTH_EXCLUDE_METHODS_KEY]
                                                                             │
AuthHandler.verify_exceptions ─────┐                                         ▼
BaseAuthBackend.verify_exceptions ─┼──→ is_excluded(request) ──→ app[AUTH_EXCLUDE_LIST_KEY] (every method)
abac_middleware ───────────────────┤
decorators._is_path_excluded ──────┘

GET  /api/v1/clients       → excluded → ClientManager.get → redact_rows(public_columns)
PATCH /api/v1/clients/{id} → authenticated → authorize_row("client:update") → clients_admin_access
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `OwnerOrSuperuserGuard`, `GuardedModelViewHooks`, `ModelHandler` | extends | Same MRO as `GroupManager`. |
| `redact_rows` | calls | Single projection for reads and writes. |
| `AuthHandler.add_exclude_list` | extended | New optional `methods` argument. |
| `auth_crud_admin_access.yaml` | extended | New policy `clients_admin_access`. |

### Behaviour

| Request | Anonymous | Authenticated | Superuser + policy | No PDP |
|---|---|---|---|---|
| `GET /api/v1/clients` | 200, public columns | 200, public columns | 200, public columns | 200 |
| `GET /api/v1/clients/{id}` | 401 | 200, public columns | 200, public columns | 200 when authenticated |
| `PUT`, `POST`, `PATCH` | 401 | 403 | allowed within the write allowlist | 403 |
| `DELETE` | 401 | 405 | 405 | 405 when authenticated |

### Data Models

`TenantClient`, see Module 2.

### New Public Interfaces

`ClientManager`, `TenantClient`, `exclude_methods`, `is_excluded`, see §3.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1 | R7 | `AuthHandler.add_exclude_list` verified: `navigator_auth/auth.py:1583`. Does NOT Exist `navigator_auth.exclusions`, query: `grep -rn "exclude_methods" navigator_auth` | G3, G4, AC1–AC3 | Two functions; four loops replaced by a call | ~60 |
| M2 | R7 | `Client` (pattern) verified: `navigator_auth/models.py:319`, `AUTH_GROUP_MODEL` (pattern) verified: `navigator_auth/conf.py:154`. Does NOT Exist `TenantClient`, query: `grep -rn "TenantClient" navigator_auth` | G1, AC4 | One model, one setting | ~60 |
| M3 | R7 | `OwnerOrSuperuserGuard` verified: `navigator_auth/handlers/guards.py:39`, `GuardedModelViewHooks` verified: `navigator_auth/handlers/guard_hooks.py:18`, `redact_rows` verified: `navigator_auth/handlers/redaction.py:88`. Does NOT Exist `navigator_auth/handlers/clients.py`, query: `grep -rn "ClientManager" navigator_auth` | G1, G2, AC5–AC12 | One class | ~130 |
| M4 | R6 | `groups_admin_access` (pattern) verified: `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml:18` | G2, AC13 | One policy entry | ~15 |
| M5 | R6 | `Guarded surfaces` table verified: `docs/auth_crud_authorization.rst:14` | G1, AC14 | Documentation | ~0 |

Totals: 5 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 2 · new 3 · deferred 2 · est. new LOC 265

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | no | Signatures and semantics fixed below | Authentication path; needs judgement. |
| M2 | yes | Columns, types and defaults fixed below | |
| M3 | no | Contracts fixed below | Security-sensitive. |
| M4 | yes | Policy fixed below | |
| M5 | yes | Content fixed below | |

### Module 1: Method-aware exclusions

- **Path**: `navigator_auth/exclusions.py` (new), `navigator_auth/conf.py`, `navigator_auth/auth.py`, `navigator_auth/backends/abstract.py`, `navigator_auth/abac/middleware.py`, `navigator_auth/decorators.py`, `tests/unit/test_exclusions.py` (new)
- **Responsibility**: Store method-limited exclusions and decide in one place whether a request is excluded.
- **Depends on**: none
- **Interface Skeleton**:

```python
# navigator_auth/conf.py  (after AUTH_EXCLUDE_LIST_KEY, verified: navigator_auth/conf.py:55)
AUTH_EXCLUDE_METHODS_KEY = "auth_exclude_methods"

# navigator_auth/exclusions.py  (new)
def exclude_methods(app: web.Application, path: str, methods: Iterable[str]) -> None:
    """Exclude ``path`` (fnmatch glob) from authentication for ``methods`` only.

    Methods are upper-cased and added to those already registered for the path. GET does not
    imply HEAD. Works before and after AuthHandler.setup().

    Raises:
        ValueError: ``methods`` is empty, or is a plain string.
    """

def is_excluded(request: web.Request) -> bool:
    """True when the path matches the exclude list, or a method-limited entry for this method."""

# navigator_auth/auth.py
def add_exclude_list(self, path: str, methods: Optional[Iterable[str]] = None) -> None:  # verified: navigator_auth/auth.py:1583
    """Without ``methods``, exclude every method, as today. With it, delegate to exclude_methods."""

def remove_exclude_list(self, path: str) -> None:  # verified: navigator_auth/auth.py:1593
    """Remove the path from the list and from the method-limited entries; no-op when absent."""
```

`AuthHandler.verify_exceptions`, `BaseAuthBackend.verify_exceptions`, `abac_middleware` and `_is_path_excluded` call
`is_excluded` and keep everything else they do, including the `"exclude_list"` mark.

### Module 2: Tenant client model

- **Path**: `navigator_auth/models.py`, `navigator_auth/conf.py`
- **Responsibility**: Describe a `clients` row as a tenant, including the OAuth2 columns the migrations add.
- **Depends on**: none
- **Interface Skeleton**:

```python
# navigator_auth/conf.py  (next to AUTH_GROUP_MODEL, verified: navigator_auth/conf.py:154)
AUTH_TENANT_CLIENT_MODEL = config.get("AUTH_TENANT_CLIENT_MODEL", fallback="navigator_auth.models.TenantClient")

# navigator_auth/models.py  (before ClientAccess, verified: navigator_auth/models.py:361)
class TenantClient(Model):
    """A tenant: the ``clients`` table seen by the platform, not by the OAuth2 server."""
    client_id: int                      # primary key, db_default="auto"
    client_uid: Union[str, UUID]        # default_factory: str(uuid4()); deployments use VARCHAR or UUID
    client: str
    client_name: str                    # required
    client_secret: str                  # secret=True
    client_type: str                    # default "public"
    description: str
    auth_backends: Optional[list]
    attributes: Optional[dict]
    client_slug: str
    subdomain_prefix: str
    branding: Optional[dict]
    slideshow: Optional[list]
    client_logo_uri: str
    policy_uri: str
    redirect_uris: Optional[list]
    default_scopes: Optional[list]
    allowed_grant_types: Optional[list]
    token_endpoint_auth_method: Optional[str]
    registration_source: Optional[str]  # default "static"
    enforce_access_gate: Optional[bool] # default False
    user_id: Optional[int]
    is_active: bool                     # default True
    created_at: datetime                # default datetime.now (the callable)
    updated_at: datetime                # default datetime.now (the callable)
    expiration_date: Optional[datetime]
    created_by: Optional[str]

    def __post_init__(self) -> None:
        """Fill ``client`` from client_name, and ``client_slug`` from client, when missing."""

    class Meta:  # name "clients", schema AUTH_DB_SCHEMA, strict True, connection None, frozen False
        ...
```

### Module 3: ClientManager

- **Path**: `navigator_auth/handlers/clients.py` (new), `tests/unit/handlers/test_client_manager.py` (new), `tests/test_clients_endpoint.py` (new)
- **Responsibility**: Serve `/api/v1/clients` with public collection reads and superuser writes.
- **Depends on**: Module 1 (`exclude_methods`), Module 2 (`TenantClient`, `AUTH_TENANT_CLIENT_MODEL`)
- **Interface Skeleton**:

```python
# navigator_auth/handlers/clients.py  (new)
class ClientManager(OwnerOrSuperuserGuard, GuardedModelViewHooks, ModelHandler):
    """Tenant clients: public collection reads, superuser writes, no deletion."""
    model = TenantClient
    model_name: str = AUTH_TENANT_CLIENT_MODEL
    name: str = "Clients"
    pk: str = "client_id"
    action_object: str = "client"
    owner_column: Optional[str] = None
    policy_name: str = "clients_admin_access"
    superuser_actions = frozenset({"client:read", "client:create", "client:update"})
    credential_columns = frozenset({"client_secret"})
    public_columns = frozenset({
        "client_id", "client", "client_name", "client_slug", "subdomain_prefix",
        "is_active", "auth_backends", "attributes", "branding", "slideshow",
    })
    public_filters: frozenset[str] = frozenset({"subdomain_prefix", "client_slug"})
    writable_by_admin = frozenset({
        "client_name", "description", "client_slug", "subdomain_prefix", "is_active", "auth_backends",
        "attributes", "branding", "slideshow", "client_logo_uri", "policy_uri",
    })
    creatable_by_admin = writable_by_admin | frozenset({"client"})
    privileged_columns = frozenset({"client_id", "client_uid", "client_secret", "user_id", "created_at", "created_by"})

    @classmethod
    def configure(cls, app: Any = None, path: str = "/api/v1/clients", **kwargs) -> None:
        """Register the routes, the GET exclusion of the collection and the required policy."""

    def get_parameters(self) -> list:
        """Return [args, meta, qp, fields] with qp reduced to public_filters.

        Raises:
            web.HTTPBadRequest: a filter value does not fully match [A-Za-z0-9._-]{1,254}, or a
                non-empty {id} is not made of ASCII digits only.
        """

    async def _pre_get(self, *args, **kwargs) -> bool:
        """Collection: public. With an id: any authenticated user (401 otherwise). :meta: superuser rule."""

    async def _model_response(self, response: Any, fields: Optional[list] = None,
                              headers: Optional[dict] = None, status: int = 200) -> web.Response:
        """Serialize only public_columns, intersected with ``fields``; empty results keep the base behaviour."""

    async def _put_response(self, result: Any, status: int = 200, fields: Optional[list] = None) -> web.Response:
        """Project the created row(s) before the base response."""

    async def _post_response(self, result: Any, status: int = 200, fields: Optional[list] = None) -> web.Response:
        """Project the written row(s) before the base response."""

    async def _patch_response(self, result: Any, status: int = 202) -> web.Response:
        """Project the updated row(s) before the base response."""

    async def _patch_created_by(self, value: Any, column: Any, **kwargs) -> Any:
        """Raise NotSet: an update never changes the creator."""

    async def delete(self) -> web.Response:
        """Raise web.HTTPMethodNotAllowed."""
```

### Module 4: Policy

- **Path**: `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml`, `tests/unit/handlers/test_auth_crud_policy_pack.py`
- **Responsibility**: Ship `clients_admin_access` in a pack the applications already load.
- **Depends on**: none
- **Interface Skeleton**: no symbols. The entry: effect `allow`, resources `uri:/api/v1/clients*`, actions `client:read`,
  `client:create`, `client:update`, group `superuser`, priority 90, enforcing. The pack test counts ten policies.

### Module 5: Documentation

- **Path**: `docs/auth_crud_authorization.rst`, `CHANGELOG.md`
- **Responsibility**: Add the surface to the table, document method-limited exclusions and how an application migrates.
- **Depends on**: Module 3
- **Interface Skeleton**: no symbols. The migration steps are those of §7.

---

## 4. Test Specification

### Unit Tests

| Test | Module | Description |
|---|---|---|
| `test_method_limited_exclusion` | M1 | GET excluded; HEAD, POST, PUT, PATCH and DELETE not; a sibling or child path not. |
| `test_plain_exclusion_unchanged` | M1 | A list entry still excludes every method. |
| `test_registration_order_and_removal` | M1 | Registered before `AuthHandler.setup()` it survives; removal clears both forms; an empty or string `methods` raises `ValueError`. |
| `test_every_reader_honours_methods` | M1 | The four readers agree for an excluded and a non-excluded method. |
| `test_tenant_client_model` | M2 | Accepts str and UUID `client_uid`, fills `client` and `client_slug`, generates `client_uid`. |
| `test_public_projection` | M3 | Rows as model and as dict; `?fields=client_secret`; PUT, POST and PATCH responses: only public columns. |
| `test_filters_and_id_validated` | M3 | Unknown filters ignored; malformed filter value or id answers 400 before any model call, for GET, POST and PATCH. |
| `test_write_envelope` | M3 | `client_id`, `client_secret` and OAuth2 columns in a payload answer 403; PATCH leaves `created_by` alone. |
| `test_delete_not_allowed` | M3 | 405 for a superuser. |

### Integration Tests

| Test | Description |
|---|---|
| `tests/test_clients_endpoint.py` | Real auth and ABAC middlewares, real PDP with the shipped pack, stubbed model operations: the whole §2 Behaviour table, a request authorized by a sessionless backend (writes 401), and an app that still excludes the whole path (anonymous writes refused). |

### Validation Contract

tests:
- tests/unit/test_exclusions.py
- tests/unit/test_exclude_list_mutations.py
- tests/unit/test_exclude_provider.py
- tests/unit/test_is_authenticated_exclude.py
- tests/unit/handlers/test_client_manager.py
- tests/unit/handlers/test_auth_crud_policy_pack.py
- tests/unit/handlers/test_guard_model_view_hooks.py
- tests/test_clients_endpoint.py
- tests/test_abac_middleware_order.py
- tests/test_abac_middleware_404.py
markers: none

### Test Data / Fixtures

Stub `ConnectionHandler` and the model operations, so no test opens a database connection. Build the PDP from the real
YAML pack, as `tests/unit/handlers/test_auth_crud_policy_pack.py` parses it.

---

## 5. Acceptance Criteria

- [ ] AC1 A method-limited exclusion lets only those methods through, in all four readers.
- [ ] AC2 Existing exclusions behave as before for every method, and backends still append strings to the list.
- [ ] AC3 `exclude_methods` works before and after `AuthHandler.setup()`.
- [ ] AC4 `TenantClient` reads rows with either `client_uid` type; the OAuth2 `Client` model is unchanged.
- [ ] AC5 An anonymous collection `GET` answers 200 with only public columns.
- [ ] AC6 `client_secret` appears in no response, of any verb, for any role or parameter.
- [ ] AC7 Only `subdomain_prefix` and `client_slug` filter, and no unvalidated query value or id reaches the model.
- [ ] AC8 `GET /{id}` without a session answers 401.
- [ ] AC9 A superuser with the policy can create and update within the allowlist; any other user gets 403 and an anonymous one 401.
- [ ] AC10 `DELETE` never reaches the database.
- [ ] AC11 Without a PDP, reads work and writes answer 403.
- [ ] AC12 An application that does not call `ClientManager.configure` gets no new route and no new exclusion.
- [ ] AC13 `clients_admin_access` is in `auth_crud_admin_access.yaml` and is declared with `require_policy`.
- [ ] AC14 The surface, method-limited exclusions and the migration are documented.
- [ ] AC15 The Validation Contract passes, and no public symbol, file or dependency exists beyond §3, §6 and §7.

---

## 6. Codebase Contract

### Verified Imports

```python
from navigator_auth.conf import AUTH_EXCLUDE_LIST_KEY, AUTH_DB_SCHEMA       # verified: navigator_auth/conf.py:55, navigator_auth/models.py:17
from navigator_auth.abac.required_policies import require_policy             # verified: navigator_auth/abac/required_policies.py:19
from navigator_auth.handlers.guards import OwnerOrSuperuserGuard             # verified: navigator_auth/handlers/guards.py:39
from navigator_auth.handlers.guard_hooks import GuardedModelViewHooks        # verified: navigator_auth/handlers/guard_hooks.py:18
from navigator_auth.handlers.handler import ModelHandler                     # verified: navigator_auth/handlers/handler.py:4
from navigator_auth.handlers.redaction import redact_rows                    # verified: navigator_auth/handlers/redaction.py:88
from navigator.views.model import NotSet                                     # verified: navigator_auth/handlers/users/user.py:4
from navigator.applications.base import BaseApplication                      # installed navigator-api, views/abstract.py:24
```

### Existing Class Signatures

```python
# navigator_auth/handlers/guards.py
async def acting_user(self) -> tuple[int, bool]:                                       # line 115; raises 401 without a session
async def authorize_row(self, action, owner_id, *, not_found_on_deny=False, payload=None, creating=False) -> bool:  # line 144
# navigator_auth/handlers/guard_hooks.py
async def _pre_get(self, *args, **kwargs) -> bool:                                     # line 60; superuser rule when owner_column is None
async def head(self) -> web.Response:                                                  # line 119
async def _pre_put / _pre_post / _pre_patch(self, *args, **kwargs) -> bool:            # lines 127, 133, 149
# navigator_auth/handlers/redaction.py
def redact_rows(rows, public_columns, fields=None) -> Any:                             # line 88; keeps the list or scalar shape
# navigator-api ModelView (3.2.2 and 4.0.1 read)
def get_parameters(self):                                                              # returns [args, meta, qp, fields]; get, put, post and patch call it
async def _model_response(self, response, fields=None, headers=None, status=200)
async def _put_response(self, result, status=200, fields=None)
async def _post_response(self, result, status=200, fields=None)
async def _patch_response(self, result, status=202)
def configure(cls, app=None, path=None, **kwargs)                                      # adds {path}/{id:.*} and {path}{meta:(:.*)?}
```

### Integration Points

| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| `is_excluded` | `AuthHandler.verify_exceptions` | function call | `navigator_auth/auth.py:1693` |
| `is_excluded` | `BaseAuthBackend.verify_exceptions` | function call | `navigator_auth/backends/abstract.py:472` |
| `is_excluded` | `abac_middleware` | function call | `navigator_auth/abac/middleware.py:44` |
| `is_excluded` | `_is_path_excluded` | function call | `navigator_auth/decorators.py:16` |
| `ClientManager` | `GroupManager` | same composition | `navigator_auth/handlers/groups.py:41` |

### Does NOT Exist (Anti-Hallucination)

- ~~`navigator_auth.exclusions`~~, ~~`exclude_methods`~~, ~~`is_excluded`~~ — created by M1 (query: `grep -rn "exclude_methods" navigator_auth`, empty).
- ~~`TenantClient`~~, ~~`AUTH_TENANT_CLIENT_MODEL`~~ — created by M2 (query: `grep -rn "TenantClient" navigator_auth`, empty).
- ~~`navigator_auth/handlers/clients.py`~~ — created by M3 (query: `grep -rn "ClientManager" navigator_auth`, empty). `handlers/client_access.py` is the OAuth2 access gate, unrelated.
- ~~A projection of write responses in `ModelView`~~ — `_put_response`, `_post_response` and `_patch_response` serialize the whole row.
- ~~`strict = False` tolerating undeclared columns~~ — the model constructor raises `TypeError` for one in both modes.

### Edit Sites (Blueprint Anchors)

Verified against: `f2a68fd`

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/exclusions.py` | CREATE | — | — | — |
| `navigator_auth/handlers/clients.py` | CREATE | — | — | — |
| `tests/unit/test_exclusions.py` | CREATE | — | — | — |
| `tests/unit/handlers/test_client_manager.py` | CREATE | — | — | — |
| `tests/test_clients_endpoint.py` | CREATE | — | — | — |
| `navigator_auth/conf.py` | MODIFY | `AUTH_EXCLUDE_LIST_KEY = "auth_exclude_list"` | `navigator_auth/conf.py:55` | 1 |
| `navigator_auth/conf.py` | MODIFY | `AUTH_PERMISSION_MODEL = config.get("AUTH_PERMISSION_MODEL", fallback=None)` | `navigator_auth/conf.py:159` | 1 |
| `navigator_auth/models.py` | MODIFY | `class ClientAccess(Model):` | `navigator_auth/models.py:361` | 1 |
| `navigator_auth/auth.py` | MODIFY | `    def add_exclude_list(self, path: str) -> None:` | `navigator_auth/auth.py:1583` | 1 |
| `navigator_auth/auth.py` | MODIFY | `    def remove_exclude_list(self, path: str) -> None:` | `navigator_auth/auth.py:1593` | 1 |
| `navigator_auth/auth.py` | MODIFY | `        for pattern in request.app.get(AUTH_EXCLUDE_LIST_KEY, ()):` | `navigator_auth/auth.py:1693` | 1 |
| `navigator_auth/backends/abstract.py` | MODIFY | `        for pattern in request.app.get(AUTH_EXCLUDE_LIST_KEY, ()):` | `navigator_auth/backends/abstract.py:472` | 1 |
| `navigator_auth/abac/middleware.py` | MODIFY | `    for pattern in request.app.get(AUTH_EXCLUDE_LIST_KEY, ()):` | `navigator_auth/abac/middleware.py:44` | 1 |
| `navigator_auth/decorators.py` | MODIFY | `def _is_path_excluded(request: web.Request) -> bool:` | `navigator_auth/decorators.py:16` | 1 |
| `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml` | MODIFY | `  - name: users_grant_role` | `navigator_auth/abac/default_policies/auth_crud_admin_access.yaml:66` | 1 |
| `tests/unit/handlers/test_auth_crud_policy_pack.py` | MODIFY | `        assert len(parsed) == 9` | `tests/unit/handlers/test_auth_crud_policy_pack.py:69` | 1 |
| `docs/auth_crud_authorization.rst` | MODIFY | `   * - ``/api/v1/permissions``` | `docs/auth_crud_authorization.rst:70` | 1 |
| `CHANGELOG.md` | MODIFY | `# Unreleased` | `CHANGELOG.md:1` | 1 |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow

- `handlers/groups.py` for the composition, `handlers/redaction.py` for projection. Google-style docstrings, strict type hints.
- Validate at the handler, in `get_parameters`, because `get`, `put`, `post` and `patch` all call it. Use `re.fullmatch` with `re.ASCII`.

### Known Risks / Gotchas

- **Setup order**: `AuthHandler.setup()` replaces `app[AUTH_EXCLUDE_LIST_KEY]` (`navigator_auth/auth.py:1362`), and applications register their views before it. It must not reset `AUTH_EXCLUDE_METHODS_KEY`.
- **An excluded GET is authenticated on a best-effort basis**: the middleware evaluates a bearer token when there is one and ignores a bad one; it does not read a session cookie. The collection must therefore not depend on the session, and everybody gets the same public columns.
- **Path still in `ROUTES_EXCLUDED`**: reads work and the guard refuses anonymous writes. A superuser can write only with a bearer token, not with a session cookie, and the ABAC middleware skips the path. The entry must be removed.
- **Model columns**: rows come from `SELECT *`, and a column the model does not declare makes the row raise. An application with extra columns points `AUTH_TENANT_CLIENT_MODEL` to its own model.
- **`fields` projection**: `redact_rows` returns empty rows when only non-public columns are asked for. That is the existing contract of the redaction module.
- **navigator-api versions**: 3.2.2 and 4.0.1 project differently in `_model_response`; the override does not depend on either.
- **POST is an upsert** in the base class and records the caller in `created_by`; use PUT to create and PATCH to update.
- **Policy on the route**: with the ABAC middleware active, a superuser also needs a `uri:write` grant on `/api/v1/clients/**`, as for the other guarded routes.

### Application migration

1. Raise the `navigator-auth` floor to the release with this feature. Enable the PDP if the application does not have one, and load the updated `auth_crud_admin_access.yaml`; without both, writes answer 403.
2. Replace the local `ClientManager` import; the `ClientManager.configure(app, "/api/v1/clients")` call stays.
3. Remove `/api/v1/clients` from `ROUTES_EXCLUDED` in every environment, in the same deployment as step 2.
4. Check that the login page loads anonymously, and that a superuser can update `branding` and `slideshow`.

### External Dependencies

None added.

### Worktree Strategy

One feature worktree.

- **Module graph**: M3 → M1 (imports `exclude_methods`), M3 → M2 (imports `TenantClient`), M5 → M3 (documents it). M1, M2 and M4 have no edge between them.
- **Shared files**: `navigator_auth/conf.py` (M1 and M2).
- **Exclusive resources**: none.
- **Cross-feature dependencies**: none.

---

## Consequences

Decision audit is not configured in this repository.

---

## 8. Open Questions

- [x] Q1 Must an application without a PDP be able to write clients? — *Resolved by Jesus Lara, 2026-12-24*: no. Applications that write clients enable the PDP; without it the endpoint stays read-only (AC11).
- [x] Q2 May `attributes` and `auth_backends` be public? — *Resolved by Jesus Lara, 2026-12-24*: yes, both stay in `public_columns`.
- [x] Q3 Does anyone set OAuth2 columns (`redirect_uris`, `client_type`, ...) through this endpoint? — *Resolved by Jesus Lara, 2026-12-24*: no, not through this endpoint; they are refused.
- [x] Q4 Who may write, and is deletion allowed? — *Resolved in discussion*: superusers create clients, everyone including anonymous users reads, and DELETE is closed.

---

## 9. Design Research Cross-Check

Status: skipped (no accepted exploration document; `reviewer` is `none` in `sdd/config.json`).

---

## 10. Documentation

- **Policy**: `none` — no wiki page; Module 5 extends `docs/auth_crud_authorization.rst`.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-24 | Jesus Lara | Initial draft |
| 0.2 | 2026-12-24 | Jesus Lara | Open questions resolved; approved |
| 0.3 | 2026-12-24 | Jesus Lara | §7: corrected how an excluded path treats credentials; no design change |
