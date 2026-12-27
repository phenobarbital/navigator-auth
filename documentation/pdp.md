# Policy-Based Access Control

Completar el desarrollo de la lógica ABAC/PBAC de navigator-auth (https://www.nextlabs.com/products/cloudaz-policy-platform/what-is-policy-based-access-control-pbac/, https://www.researchgate.net/publication/359386645_Policy-Based_Access_Controls) con los siguientes cambios estructurales:
- migrar `class Environment` de datamodel Model a fast pydantic BaseModel, garantizando los default factory pero cubriendo mas variables del environment como segmento del dia (mañana, tarde, noche), horas laborales (leyendo de una configuracion -en navigator_auth.conf- que permita definir hora de inicio y cierre)
- Permitir el parser de policies basadas en YAML (actualmente se definen via JSON) o via código Policy:
```
policy = Policy(
    'only_for_jesus',
    effect=PolicyEffect.ALLOW,
    description="This resource will be used only for Jesus between 9 at 24 monday to saturday",
    subject=['jlara@trocglobal.com'],
    resource=["urn:uri:/private/"],
    environment={
        "hour": list(chain(range(9, 24), range(1))),
        "day_of_week": range(1, 6)
    }
)
pdp.add_policy(policy)
```
- crear un policy storage basado en YAML (usando yaml-rs) buscando un archivo en POLICY_STORAGE_DIR que por defecto sería BASE_DIR / env / policies
- verificar que los decoradores (navigator_auth/abac/decorators.py) soportan class-based views y metodos (evaluar el codigo de los decoradores en navigator_auth/decorators.py que ya soportan ambos modos)
- Aprovechar que estamos integrando Rust, para crear al ABAC/PBAC un modulo para el PEP que permita entregar una lista de archivos y "filtrarlos" eficientemente en base a las reglas de protección del ABAC/PBAC
- Tambien un modulo para la evaluación rápida de recursos (resources) posiblemente usando cython o Rust
- Dejar definidas una serie de ready-to-use Policies para un faster deployment del ABAC/PBAC

¿qué buscamos?, ya por fin implementar ABAC/PBAC para permitir filtrado granular de servicios, tanto a nivel de backend (definir qué tools, MCP services definitions, que agentes o bots tiene acceso el usuario) como a nivel de frontend (que un API Rest permita enviar el usuario y un servicio y se tome la decisión si el usuario en las condiciones PBAC actuales tiene o no acceso al recurso).

---

## Auth-model policy pack (FEAT-105)

*(English addendum; the notes above are the original planning brief and are
unchanged.)*

`navigator_auth/abac/default_policies/auth_model_admin_access.yaml` ships three
policies that govern the **admin path** of the generic model CRUD surfaces.
Nothing loads it automatically; see "Loading the admin policy packs" below.

| Policy | Resource | Actions | Subjects |
|---|---|---|---|
| `user_identities_admin_access` | `uri:/api/v1/user_identity*`, `uri:/api/v1/user/identities*` | `identity:read`, `identity:revoke`, `identity:delete` | group `superuser` |
| `user_accounts_admin_access` | `uri:/api/v1/user_accounts*` | `account:read`, `account:delete` | group `superuser` |
| `partner_keys_admin_access` | `uri:/api/v1/partner/tokens*` | `partner:read`, `partner:create`, `partner:revoke`, `partner:delete` | group `superuser` |

All three are `allow`, `enforcing`, priority 90 (below `admin_full_access`).

**A missing policy removes access, it never grants it.** The handlers call
`navigator_auth.decorators.policy_allows(policy, request, action=...)`, which
fails closed: no PDP on the application, an undeclared policy name or a policy
that raises while evaluating all yield a denial (with a reason, recorded in
the `AuditLog`). Consequences:

- identities / accounts: owners keep working with no policy (ownership is code,
  not policy); only the cross-user superuser path needs the pack;
- partner keys: with no pack nobody can use the surface, superusers included.

The handler also enforces its own action envelope (`superuser_actions`): an
action outside it is refused even if a policy would allow it, so a widened
policy file cannot widen a handler.

`policy_allows(policy, request, action=None, resource=None, resource_type=None,
require_all=False) -> (allowed, reason, response)` is public and usable by any
handler whose decision depends on request-time data (such as a row's owner).


## Loading the admin policy packs

The built-in admin handlers depend on three packs from
`navigator_auth/abac/default_policies/`. None of them is loaded automatically:
load the ones you need through the PDP's storage — the policy table of the DB
storage, or YAML files read by a `YAMLStorage` the application passes in:

```python
from navigator_auth.conf import POLICY_STORAGE_DIR
from navigator_auth.abac.storages.yaml_storage import YAMLStorage

pdp = PDP(storage=storage, yaml_storage=YAMLStorage(directory=POLICY_STORAGE_DIR))
```

| Pack | Policies | Routes |
|---|---|---|
| `auth_crud_admin_access.yaml` | `users_admin_access`, `groups_admin_access`, `user_groups_admin_access`, `group_permissions_admin_access`, `permissions_admin_access`, `users_grant_role`, `abac_policies_admin_access`, `abac_policies_write_access`, `abac_policies_uri_access` | `/api/v1/users`, `/api/v1/users/{id}/role`, `/api/v1/groups`, `/api/v1/user_groups`, `/api/v1/usergroups`, `/api/v1/group_permissions`, `/api/v1/permissions`, `/api/v1/abac/policies/`, `/api/v1/abac/policies/{id}`, `POST /api/v1/abac/reload` |
| `auth_model_admin_access.yaml` | `user_identities_admin_access`, `user_accounts_admin_access`, `partner_keys_admin_access` | `/api/v1/user_identity`, `/api/v1/user/identities`, `/api/v1/user_accounts`, `/api/v1/partner/tokens` |
| `mfa_admin_access.yaml` | `mfa_admin_access` | `DELETE /auth/mfa/{user_id}` (only with `AUTH_BASIC_2FA_ENABLED`) |

- **`POLICY_STORAGE_DIR` is only a setting.** It names a directory (default
  `BASE_DIR/env/policies`); nothing reads it unless the application passes a
  `YAMLStorage` over it, as above. Copying a pack there is not enough on its
  own.
- **A pre-loaded evaluator skips storage.** When the `PolicyEvaluator` given to
  the PDP already holds policies loaded elsewhere (e.g. through
  `PolicyLoader`), `PDP.on_startup` reads neither the DB nor the YAML storage;
  load the packs through that same path instead.
- **A name is a group of policies.** `policy_allows(name)` / `check_access(name)`
  evaluate every policy called exactly `name`, from any source (DB, YAML,
  registered). Access is granted when one of them allows the request and no
  DENY of the group applies to it — an applicable DENY wins:
  - a DENY `ResourcePolicy` vetoes only when it applies (resource, action,
    subject and conditions all match); one that does not apply is ignored;
  - `name_negated`, the DENY that `PolicyAdapter` derives from `!` resources,
    vetoes when the resource is excluded — the `resource=` given to the check
    or, without one, the request path. It never grants;
  - legacy policies (`Policy`, `ObjectPolicy`, ...) and `ResourcePolicy`
    subclasses that override `evaluate` / `is_allowed` decide through their
    response, as before; in a group, a DENY-effect one that answers DENY
    vetoes, since "not applicable" cannot be told apart (fail closed).

  With a single policy the decision is unchanged. Before 0.29.3 only the last
  policy loaded with the name was evaluated, so a YAML `allow` could replace a
  same-name DB `deny`, and `!` exclusions were ignored by these checks.
- **Keep names unique anyway.** The PDP logs a WARNING when the same name is
  loaded more than once (`Policy name '…' is loaded more than once`).
- **Missing policies are reported at startup.** `setup_handlers()` declares the
  policy each admin route evaluates
  (`navigator_auth.abac.required_policies.require_policy`), and
  `PDP.on_startup` logs one WARNING per declared policy that is not loaded,
  naming the routes that need it.
- **A missing policy denies, it never errors.** Those requests answer 403 (or
  404 where a row probe must not be confirmed). From 0.26.0 to 0.29.2 a
  missing policy answered 500 instead (`'method' object is not iterable` in
  the decorators' policy lookup).
- `users_grant_role` is held by `security_admin`, not `superuser`: with the
  pack loaded a plain superuser is still refused role changes and changes to
  protected groups, by design.


## Policy administration

The policy administration entries in `auth_crud_admin_access.yaml` separate
read and reload access from policy writes:

| Policy | Actions | Default groups |
|---|---|---|
| `abac_policies_admin_access` | `policy:read`, `policy:reload` | `superuser`, `security_admin` |
| `abac_policies_write_access` | `policy:create`, `policy:update`, `policy:delete` | `security_admin` |
| `abac_policies_uri_access` | `uri:read`, `uri:write`, `uri:delete` | `superuser`, `security_admin` |

The URI policy only lets a request pass `abac_middleware`; the named read or
write policy still decides whether the handler accepts it. The grants use
`uri:/api/v1/abac/policies/**`: the slash before `**` covers the registered
list and item subtree without granting sibling paths such as
`/api/v1/abac/policies-export`.

These are group-membership checks, not checks of the `is_superuser` flag. The
package does not create `security_admin` or add members to it. Seed the first
member out of band using [Protected groups](../docs/auth_crud_authorization.rst#protected-groups).
Without a member, nobody can write policies through the API. A deployment may
explicitly add another group to `abac_policies_write_access`, but granting
plain superusers write access weakens the separation of duties: a writer can
create an ALLOW for their own group and reload it. If the pack is absent,
policy CRUD and reload fail closed and startup logs the missing named grants.

After changing a policy, publish the complete new snapshot explicitly:

```console
$ curl -X POST -b session.cookie https://auth.example/api/v1/abac/reload
{"status": "ok", "reloaded": 42}
```

An unauthenticated caller receives 401, an authenticated caller without
`policy:reload` receives 403, and methods other than POST receive 405. A
middleware URI denial on policy CRUD may return 428 before the named guard is
reached. A source or index failure returns 503 while the previous snapshot
continues serving decisions:

```json
{"status": "stale", "error": "YAML storage: ...", "last_success_at": "2026-12-17T09:30:00+00:00"}
```

Reloads are serialized; a concurrent reload waits and then reads fresh data.
Cancellation propagates without publishing or changing status. The read-only
`PDP.reload_status` exposes `last_attempt_at`, `last_success_at`, `last_error`
and the last successful `policies` count. A source that fails at startup is
recorded in `last_attempt_at` and `last_error` until a reload succeeds; a
successful startup leaves the record empty. YAML files skipped at startup are
only logged.

A custom storage must raise from `load_policies()` when its source cannot be
read. Returning cached rows or an empty list instead makes the reload look
successful, and an empty list removes the policies in force.

Direct callers of
`PDP.reload_policies()` (including applications that expose the otherwise
unregistered `PEP.reload`) must handle `PolicyReloadError`.

Hot reload treats each source atomically. An empty, comment-only, null or
malformed YAML document is an error; use an explicit `policies: []` to clear a
pack. Fix every reported file or entry and POST reload again to recover. Until
that succeeds, DB changes are also withheld and the last published policies
remain active.

With tenant SQL filtering enabled, cold tenant evaluators use the published
snapshot rather than rereading storage. DB or YAML edits therefore become
visible to shared and tenant decisions only after a successful reload. Each
worker has its own PDP; configure `ABAC_RELOAD_INTERVAL` or reload every worker
so all processes publish the change.


## Restrictions on stored policies

The engine decides on resource, action, subject, tenant and a fixed set of environment keys: `hour`, `dow`,
`is_business_hours`, `is_weekend`, `day_segment` and `is_manager`. It does not evaluate `context`, `conditions` (other than
`is_manager` on a `resource` policy) or `scopes`.

A policy from the DB or YAML that carries one of those restrictions is handled so that it never grants more than written:

| Effect | What happens | Log |
|---|---|---|
| ALLOW | Not loaded. Nobody gets the access it granted. | ERROR |
| DENY | Loaded **without** the restriction, so it denies more than written. | ERROR |
| ALLOW with `day_of_week` | Loaded; `day_of_week` is read as `dow`. | none |

An ALLOW with an environment key or value the engine does not enforce is skipped in the same way.

### Fields a YAML policy accepts

```yaml
policies:
  - name: reports_team
    policy_type: policy        # resource (default), policy, file or object
    effect: allow
    resources: ["uri:/reports/*"]
    actions: ["uri:read"]
    subjects:
      groups: [reports]
      roles: [analyst]
      exclude_users: [bob]
    org_id: 5                  # optional; without it the policy applies to every tenant
    client_id: 3
```

The subject fields are `groups`, `users`, `roles`, `exclude_groups` and `exclude_users`. Exclusions win: a user named in
`exclude_users`, or belonging to an `exclude_groups` group, never matches. Otherwise the policy applies when the user is in
one of `groups`, is one of `users`, or has one of `roles`. The example above therefore covers members of `reports` and
holders of `analyst`, except `bob`.

Object policies (`policy_type: object`) read `objects` and `type`. A bare object name becomes `<type>:<name>`, so
`type: widget` with `objects: [w1]` covers `widget:w1`; `type:pattern` strings and URNs are kept as written. `type`
defaults to `object`.

`org_id` and `client_id` set the tenant. Both default to `1`, the unrestricted tenant, so a policy without them applies to
every tenant. The flat form written by `YAMLStorage.save_policy` (`resource`, `groups`, `subject`, `context`,
`environment`) is read too.

An ALLOW whose subjects cannot be read fails closed: an unknown subject field, or a blank one when no other subject is
included, skips the ALLOW and logs an ERROR, so nobody gets the access it granted. A DENY with the same problem stays
active. A policy with no subjects at all still means everyone. Unknown top-level keys are ignored; they are not reported
as errors.

### Before upgrading

The upgrade can remove access, so list the candidates first. The query only reads:

```sql
SELECT name, policy_type, effect, context, conditions, scopes, environment
FROM auth.policies
WHERE enabled = TRUE
  AND (COALESCE(context::jsonb, '{}') NOT IN ('{}', 'null')
       OR COALESCE(conditions::jsonb, '{}') NOT IN ('{}', 'null')
       OR COALESCE(scopes::jsonb, '[]') NOT IN ('[]', 'null')
       OR COALESCE(environment::jsonb, '{}') NOT IN ('{}', 'null'));
```

- The query lists candidates, not certain failures: a row whose `environment` only has supported keys is fine. The ERROR
  lines logged at startup are authoritative.
- Rewrite the restriction as something the engine enforces. A `context` of `{"username": "alice"}` becomes the policy's
  subject (`users: [alice]`); a department restriction becomes a group (`groups: [<department>]`).
- `PolicyLoader` (and `PolicyEvaluator.load_from_file` / `load_from_directory`, which use it) applies the same check to YAML
  files. An ALLOW with a restriction the engine does not enforce (a `conditions.context` or `conditions` entry other than a
  boolean `is_manager`, `scopes`, or an unsupported environment key) is not loaded, and an ERROR is logged. A DENY is loaded
  without that restriction, and an ERROR is logged. On an ALLOW, `day_of_week` is read as `dow`.


## Unauthenticated requests and system paths

`abac_middleware` does **not** block unauthenticated requests: it logs
`Access to <path> is not Authenticated.` and hands the request to the handler,
which decides (a protected view raises 401, a static route answers 404 for a
missing file). System paths (`/.env`, `/etc/`, `/logs/`, key and config
files...) never get that far: `protected_paths_middleware` refuses them first,
whatever the policies say, and logs one warning per host that keeps probing.
See [protected-paths.md](protected-paths.md).
