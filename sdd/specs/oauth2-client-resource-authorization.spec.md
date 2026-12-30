---
type: feature
base_branch: dev
projects: []
tags: [oauth2, resource-indicators, device-grant, dcr, audit, identity]
docs:
  policy: required
  pages: [wiki/oauth2/oauth-clients.md]
  api_modules: [navigator_auth.backends.oauth2.backend, navigator_auth.abac.context, navigator_auth.identities]
---

# Feature Specification: OAuth2 client authorization for protected resources

**Feature ID**: FEAT-152
**Date**: 2026-12-30
**Author**: Jesus Lara
**Status**: approved
**Target version**: 1.2.0

## 1. Motivation & Business Requirements

### Problem Statement

A resource server needs to know which client Navigator authorized for its tenant and target.
An audience alone can reflect a request. The browser consent store combines permissions by client,
device grants omit the target, and refresh and machine tokens have their own issuance paths.
Operators lack an audit trail to migrate existing clients. External sessions can also expose
provider identifiers where consumers expect a local account.

This specification carries forward the [reviewed proposal](../proposals/oauth2-client-resource-authorization.proposal.md)
and [research](../state/FEAT-152/). The remote ID ledger reserved FEAT-152 for this slug in
`056d544`. The three ai-parrot issues below track separate consumer work.

### Goals

1. **G1** Authorize a client for an exact resource within its tenant and prove that decision at
   every mint site. Support live withdrawal checks for ai-parrot `issue:5a354ef8d09f`.
2. **G2** Preserve resource-specific consent through browser, device and refresh flows. Enable
   retirement of `PARROT_AUTH_DEVICE_CLIENTS` for `issue:b61844f4c23d`.
3. **G3** Give operators atomic provisioning, selective revocation and safe audit records during
   the transition from audit to enforcement.
4. **G4** Give consumers a reliable local integer ID when one exists for `issue:fb0475cfb6dd`.

### Non-Goals (explicitly out of scope)

- No ai-parrot changes, replacement of `Identity.id`, HTTP client administration, multi-target tokens
  or change to the existing audience markers. Offline validation cannot observe immediate withdrawal.
- Deferred: moving `OAUTH_INTROSPECTION_RESOURCES` into the registry — justified once the registry has run
  in `enforce` in production, so one table defines a resource for both purposes.
- Deferred: letting a dynamic registration request name its resources — justified only if a deployment
  needs per-client resources for self-registered clients, which the ceiling does not give.
- Deferred: per-resource scope ceilings — justified when two resources of one tenant need different scopes
  for the same client. Per-resource user consent is required independently of these ceilings.

---

## 2. Architectural Design

### Overview

An audience selects a service. A signed authorization decision proves that the issuing server
checked this client for this tenant and service. A user's consent is a separate condition for a
delegated grant. The issuer verifies consent. The service validates the signed decision against its own expected tenant and target.

### Component Diagram

```
CLI → PostgreSQL tenant registry ← policy ← authenticated client + effective grant
         ↓ withdrawal                 ↓
browser / device → approval → Redis grant → mint + index → signed access token
                                  ↑                           ↓
                             refresh                 validated bearer context
                                                         ↓ optional
operator / gate / provider → safe audit event      live policy + JTI check
```

### Integration Points

| Boundary | Contract |
|---|---|
| Operator → registry | The existing admin connection provisions registrations and resources. The application reads permissions. |
| Provider → policy | Evaluate on initial authorization, consent, device request and approval, every exchange, machine grant and refresh. Recheck under the issuance lock. |
| Provider → storage | Preserve PKCE, client authentication, scope ceilings, gate, owner, MFA, generation, replay receipts, rotation, absolute deadlines and JTI checks. |
| Provider → consumer | Keep the exact audience shape and add one signed claim. Never infer permission from a client ID, host header, session, introspection caller registration or audience alone. |
| Consumer → ai-parrot | Require proof for the configured resource and tenant and test two clients. Send the target from CLI and UI before retiring the device exception. Replace ID guessing with the accessor. These are separate downstream releases. |

### Data Models

**PostgreSQL.** Append `oauth2/003_oauth_resources.sql` using the migration schema placeholder.
Require recorded 002 and its actual table. Preserve 001/002 checksums and data. Check constraints,
indexes and grants on fresh install, upgrade and reapply. Use parameterized data and quoted schema
names. Include both new relations in the SELECT-only runtime grant and verification path.
Keep admin mutation privileges separate.

| Relation | Required fields and invariants |
|---|---|
| `oauth_resources` | `resource_id` bigint PK, `tenant_id` integer FK to `clients.client_id`, `uri` text with deterministic byte comparison, `name` nonblank text, `is_active` default true, `allow_device` default false, `cleanup_pending` default false. Unique `(tenant_id, uri)` and `(tenant_id, resource_id)`. Owner and URI immutable. |
| `oauth_client_resources` | `tenant_id`, `oauth_client_id`, `resource_id`, `status` in `granted`, `denied`, `revoking`, `actor` and `changed_at` (UTC). PK on registration and resource. Index tenant/resource for withdrawal. Composite FKs to the resource and registration within that tenant. Add the referenced unique pair `(client_id, oauth_client_id)` on `oauth_clients`. Never confuse the public UID with either integer. |

Resolve clients from the current registration. Resource rows are never supplied by a caller.
Use the same HTTPS restrictions as the introspection registry, with strict parsing of host and
port. Reject whitespace, controls, userinfo, query, fragment, wildcard and ambiguous authority.
Require the advertised spelling, including path and escaping. Metadata removes trailing slashes,
so reject a trailing slash at provisioning with the expected spelling. Compare exactly at use.
Reject duplicate tenant/URI entries and invalid configuration at startup. Keep foreign introspection's
independent tenant, confidential-caller and exact-audience checks.

**Redis.** Keep client references UID-only. Extend the authorization-code and refresh envelopes
with `tenant_id`, `resource_consent` (Boolean, initially false) and `device_origin` (distinct from
`public_device`). Use version 3 for new writes. Require explicit keys, including nulls. Read v2
only with its complete original field set. Mark it legacy, with no resource consent. Never invent
expiry, MFA, generation, origin or lineage. Unsupported versions remain unusable and corrupt records
follow the retryable storage path. Use identical version-aware decoding on both sides of the consume comparison.
Deploy dual readers on all workers before enabling v3 writes. Use the same two-stage rollout
for pending device records and consent storage. If a reader-only release is unavailable, drain
issuance and approval traffic while upgrading all workers together. Never roll back to a writer that discards provenance.

Extend `OauthDeviceCode` with the target and tenant, immutable in both CAS implementations.
Add tenant, exact target and device origin to JTI records, using the JTI extracted from the signed
token. Maintain separate sorted-set indexes per tenant, client UID and target for JTIs and refresh
handles. Use collision-safe tuple encoding and absolute expiry scores. Avoid raw URIs in key names.
Keep handles inside the protected token store. Update each record and indexes atomically, prune
expired entries and never shorten a sibling's TTL. Keep code-reuse indexes independent.

Use one Redis hash per local user and registration for consent. Each field identifies the exact
target or a disjoint no-target sentinel. Each value is one `OauthGrant` with its own scopes,
target, tenant, grant time and revocation state. Update only the selected field. Preserve the
user-to-client index. Read the old single value only for the no-target bucket. Migrate once
atomically, remove the old value and prevent a revoked grant from reappearing. List one entry
per active bucket with an additive `resource` field. DELETE by client still revokes all buckets
and related refresh chains. Serialize approval and revocation with the same user lock.

### Decision rules and errors

- `OAUTH_RESOURCE_ENFORCEMENT` accepts `off`, `audit` (1.2 default), `enforce` (next major default).
  `off` skips the new policy. `audit` records proposed denials separately from lookup failures and
  preserves otherwise valid issuance. Neither mode emits proof. Existing denials apply in every mode.
- `OAUTH_DCR_ALLOWED_RESOURCES` is a JSON array of exact `{"tenant_id": 1, "resource": "https://service.example/api"}`
  entries, default `[]`. Apply the current configuration to existing registrations on every check.
  Reload all workers together on changes. Never snapshot rights at registration. Ignore any request
  attempt to assign tenant or rights. Static clients need a granted row. DCR needs ceiling membership
  and no explicit denial. A grant cannot widen the ceiling. Check active same-tenant records,
  registration source and device permission. When an owner is available, targeted DCR also requires
  an enabled, functioning user gate and a positive decision. Deny in enforce if both switches are off.
  At device initiation defer only the user check until the owner is known.
- For a targetless request retain the role marker alone and omit proof. Distinguish omission from
  empty or repeated supplied parameters before flattening input. In enforce mode use `invalid_request`
  for duplicates and `invalid_target` for empty, malformed, disallowed, changed or newly introduced
  targets. Omission on exchange or refresh inherits the stored target. Keep existing stricter errors.
  When compatibility allows a newly introduced target, it never inherits consent. Refresh cannot
  change its stored audience. Reject legacy targeted grants without provenance in enforce with
  `invalid_grant` and require fresh authorization. Never upgrade an old grant by registry lookup.
- Authenticate and validate the callback before issuing redirect errors. Keep state, no-store,
  gate denials, PKCE, owner and scope error semantics. Use HTTP 400 at token endpoints for target
  errors, safe local errors on untrusted redirects and a local refusal on the verification page.
  Registry unavailability in enforce returns `503 temporarily_unavailable` before consuming a
  code, approved device or refresh. Never fall back to audit. Keep failures of mandatory stores
  fail-closed in all modes. Log reason codes only.

### Approval and issuance

1. On authorize, skip only an unrevoked matching bucket whose scopes contain the requested set,
   unless `prompt=consent`. Prompt once per new resource. Show the registered name and exact URI
   in escaped text on both pages. In compatibility modes label unknown resources as unregistered.
   Never store approval for a target that was redacted, hidden or not fully displayed.
2. On consent GET validate the client, callback and session. Store an unguessable short-lived
   one-use handle via the existing flow store, namespaced separately from upstream flows. Bind
   session, local owner, tenant, UID, redirect, response type, scopes, target including absence,
   state, nonce and PKCE. The form carries the handle and CSRF token. Check submitted values against
   the server snapshot, consume via `getdel` and use only that snapshot. Reject missing, expired,
   replayed or altered approvals. Preserve denial behavior and safe redirect validation. Do not
   let a direct POST substitute for a reviewed form. Keep distinct handles per tab.
3. For device review add tenant and target to the existing session-bound decision nonce. Retain
   origin, expiry, user-code, polling interval, backoff and CAS checks. Only the winning approval
   publishes a carrier and writes consent. Bind the carrier to that same stored target. Confirm
   device permission again on exchange and refresh even for a confidential client. Never trust
   a request-supplied device-origin flag.
4. Validate again immediately before issuing. Acquire the user-generation transaction first for
   user grants. Reuse its connection. Machine grants use a bounded transaction on the auth pool.
   Take shared transaction advisory locks for the tenant/resource then registration pair, using
   stable domain-separated keys. Admin mutations take the corresponding exclusive lock in that
   order, including for a DCR pair with no binding row. Read authoritative state **after** acquiring
   locks. Avoid a second pool checkout under a user lock. Use the same transaction for the final
   gate read. Hold through Redis publication. For approved device polling, move the consume CAS
   inside this protected exchange before consuming the carrier. Avoid reacquiring the user lock.
5. Sign and index before returning any token. Keep the existing code receipt, rotation and
   compensation paths. On partial failure return no credentials, invalidate material already
   written and report a safe failure. Never retry a consumed code as unused. A failure before
   consumption leaves the grant retryable. Never hold a lock while waiting for a browser or audit sink.

### New Public Interfaces

For checked, targeted issuance only, build `resource_authorization` from the current policy decision,
with exactly `tenant_id` (positive integer, excluding booleans) and `resource` (exact URI). Strip
untrusted values of this reserved claim before adding it. Use the same builder for code/device,
refresh, and machine issuance. Require `["user", uri]` for a delegated token or `["app", uri]` for
machine credentials. A refresh rechecks all current restrictions, preserves origin and only narrows
scope. Never copy authorization evidence from the parent token.

`bearer_context_from_claims` consumes validated claims. Expose `resource_authorized` (strict Boolean),
`tenant_id` and `resource` in its immutable mapping. On absent or malformed proof, inconsistent token
kind or different audience return false and null target fields. Never overwrite the app's tenant
selection. Consumers compare with their configured tenant and URI, verify issuer, signature,
expiry, token kind, client and scope, and reject missing proof when required.

`Oauth2Provider.check_resource_token` additionally checks current registration, policy, gate where
applicable, device origin and JTI revocation against the indexed record. Require matching client,
subject, tenant and target. Missing state, unavailable stores or an unchecked token cannot pass.
Offline verification attests only to issuance time. Use this live check per request where immediate
withdrawal is required. Do not widen foreign introspection or grant access to existing protected routes.

### Withdrawal and operations

Commit a durable denial (`revoking`) or inactive resource with cleanup pending under the admin
lock **before** Redis cleanup. Acknowledge the policy change separately from cleanup. All online
checks deny while pending. Drain only the affected indexes in bounded batches, verifying record
ownership before marking JTIs revoked through expiry and invalidating every matching refresh
descendant. Include null-user machine tokens. Resource deactivation covers DCR pairs without rows
via a resource-level index of pairs maintained on issuance. Remove expired or completed entries.
Use a bounded cleanup batch with a retry-safe cursor and verify that the durable pending state
still belongs to the same withdrawal before clearing it. On failure preserve pending state, report only confirmed counts, return a nonzero exit and retry by
repeating the command. Finalize to `denied` or clear pending only after success. Block rebinding
during cleanup. A new approval or rebind cannot restore a revoked token. No Redis keyspace scan.
Legacy unindexed tokens cannot prove permission and expire according to their existing lifetime.

Only the administrator may change registry state. All commands use `navauth oauth2`, the existing admin DSN resolution and positive `--tenant`.
Use `--resource URI` for targets and `--client-uid UID` to select a registration.

| Command | Behavior |
|---|---|
| `resource create` | Require `--name` and URI. Enable device flow only with `--allow-device`. |
| `resource list` / `resource deactivate` | List tenant records or deactivate one URI and report cleanup. |
| `client create` | Preserve existing flags. Repeated `--resource` binds atomically in the insert transaction. Print a generated secret once after commit. |
| `client list` / `client show` / `client deactivate` | Scope reads and mutations by tenant. Omit secrets and their hashes. Retain existing deactivation semantics for issued tokens. |
| `client bind-resource` / `client unbind-resource` | Check exact owner and target, enforce DCR ceiling, persist explicit denials and run withdrawal even for implicit DCR access. |

### Audit and local identity

Use one frozen OAuth event family independent of user-required events. Emit after durable outcomes,
once at the outer endpoint for tokens (including delegated device exchange). Project before any
listener, logger or sink. Include UTC time, event, server-resolved tenant where known and controlled
outcome. Bound text and list lengths. Treat unknown client identifiers as untrusted. Never log raw
requests, exception details, credentials, codes, authorization headers, secrets, callback parameters
or provider data. Strip userinfo, query and fragment before keyed fingerprinting. Store resource IDs
for known targets and bounded keyed fingerprints for unknown targets and redirects. Use a dedicated
deployment secret `OAUTH_AUDIT_FINGERPRINT_KEY`. When unavailable omit fingerprints and signal
degraded projection without exposing the input. Reject unsafe projection fields.

| Event | Additional fields | Emitted by |
|---|---|---|
| Client registered | client UID, source, type, grant types, scopes, redirect fingerprints, actor or source IP | CLI, `register` |
| Client changed or deactivated | client UID, changed field names, actor | CLI |
| Unused DCR client reaped | client UID, age | `reap_unused_dcr_clients` |
| Resource created, changed or deactivated | resource ID, actor | CLI |
| Binding granted or removed | client UID, resource ID, actor, revocation outcome and counts | CLI |
| Access gate granted or revoked | local user, client UID, actor | access-gate handlers |
| Consent granted or revoked | local user, client UID, scopes, target | `consent`, `revoke_grant`, device verification |
| Token issued (opt-in) | grant type, client UID, optional local user, scopes, target, JTI, mode | all mint sites |
| Issuance refused | grant type, client UID if known, target, reason | all issuance paths |
| Would be refused or lookup unavailable | client UID, target, grant type, reason | policy evaluation in `audit` |
| Foreign introspection answered | caller UID, token client UID if known, target, result | `introspect` |

Enable these classes by default with the global audit system. Only successful issuance is controlled
by `OAUTH_AUDIT_ISSUANCE` (default false). Preserve gate and refusal events when it is off. For CLI
use the authenticated database principal or a system identity. Share the application audit owner
even if login auditing is off. Keep the existing SQL/document shape with a structured safe JSON
message and typed rule, bounded fields for Influx and filtered OTLP attributes. Never use targets
or JTIs as metric labels. Send the same safe record to logger and subscribers. Use bounded writes,
failure counters and shutdown draining. Report audit loss without leaking data or reversing a
committed mutation. Flag disabled audit or sustained drops as an incomplete rollout assessment.

`navigator_auth.identities.local_user_id` returns a positive local integer or `None`. Publish
`user_id` from the resolved record before any provider merge, reassert it after merging and
preserve `Identity.id`. Normalize Basic, Troc including impersonation, and external sessions
including SAML. Ignore numeric provider IDs, partner names, arbitrary inbound `user_id`, guest UUIDs
and booleans. Never synthesize a user or relax an existing failed login. Require trusted local
resolution for old ambiguous sessions, otherwise return `None` and require a new login.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: Tenant registry and policy | R7 | `_introspection_registry` — verified: `navigator_auth/backends/oauth2/backend.py:217`. Does NOT Exist `oauth_client_resources` (query: `rg 'oauth_client_resources' navigator_auth tests`) | G1, AC4 | migration, checks and decision | ~240 |
| M2: Consent and credential storage | R7 | `save_grant_token` — verified: `navigator_auth/backends/oauth2/code_backend.py:520`. Does NOT Exist `revoke_resource_tokens` (query: `rg 'revoke_resource_tokens' navigator_auth tests`) | G2, AC2, AC7 | grant codecs, CAS and indexes | ~310 |
| M3: Redacted OAuth audit | R7 | `AuditLog` — verified: `navigator_auth/abac/audit.py:470`. Does NOT Exist `log_oauth` (query: `rg 'log_oauth' navigator_auth tests`) | G3, AC5 | event, projection and producers | ~245 |
| M4: Operator and registration lifecycle | R7 | `insert_oauth_client` — verified: `navigator_auth/backends/oauth2/provisioning.py:111`. Does NOT Exist `bind_resource` (query: `rg 'bind_resource' navigator_auth tests`) | G3, AC4, AC7 | commands and cleanup | ~245 |
| M5: Browser and device consent | R7 | `device_verification` — verified: `navigator_auth/backends/oauth2/backend.py:4218`. Does NOT Exist `resource_consent` (query: `rg 'resource_consent' navigator_auth tests`) | G2, AC1, AC2 | bound approval and carrier | ~190 |
| M6: Issuance and live verification | R7 | `_resource_audience` — verified: `navigator_auth/backends/oauth2/backend.py:1391`. Does NOT Exist `check_resource_token` (query: `rg 'check_resource_token' navigator_auth tests`) | G1, AC1, AC3, AC7 | mint decisions and proof | ~240 |
| M7: Local session identity | R7 | `validate_user_info` — verified: `navigator_auth/backends/external.py:1362`. Does NOT Exist `def local_user_id` (query: `rg 'def local_user_id' navigator_auth tests`) | G4, AC6 | trusted accessor and mapping | ~65 |

Totals: 7 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 0 · new 7 · deferred 3 · est. new LOC 1535

Each estimate covers the missing behavior only. Changes to existing handlers, models and stores
stay at their current sites. The only new production files are the migration and two focused
OAuth2 modules. Tests in §4 belong to the module indicated there.

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | No | 003, read-only role, exact typed lookup | Cross-tenant constraints and lock semantics |
| M2 | No | v2/v3 reader, hash buckets, target index | Multi-store concurrency and recovery |
| M3 | No | Frozen event, allowlisted sink projection | Redaction at every failure boundary |
| M4 | No | Existing parser and exit codes, durable withdrawal | Admin and Redis failure ordering |
| M5 | No | Session-bound one-use approval, immutable device target | Browser and polling races |
| M6 | No | Three mints, one proof, live verification | Credential and policy transitions |
| M7 | Yes | Exact accessor and trusted producer rules below, existing session types, no new error response | — |

The following skeletons name changed or new interfaces. Methods are grouped by their owning class
in the text. Existing signatures in §6 are the source of truth for unchanged parameters.

### Module 1: Tenant registry and policy

- **Path**: `navigator_auth/migrations/sql/oauth2/003_oauth_resources.sql`,
  `navigator_auth/backends/oauth2/resources.py`,
  `navigator_auth/conf.py`,
  `navigator_auth/migrations/access.py`,
  `navigator_auth/migrations/checks.py`,
  `docs/migrations/README.md`,
  `tests/unit/migrations/test_oauth_clients_sql.py`,
  `tests/unit/migrations/test_oauth2_sql.py`,
  `tests/test_oauth2_resource_policy.py`
- **Depends on** — existing migration catalog and client registration model.
- **Responsibility** — validate settings and canonical resources, resolve same-tenant bindings and
  device policy. Select only required fields. The final gate query on the issuance connection must
  match the active-status predicate in §6. Use explicit lookups for implicit DCR access.
- **Interface Skeleton**

```python
class ResourceDecision(BaseModel):  # verified: navigator_auth/backends/oauth2/models.py:27
    """Frozen server decision. Only checked, allowed, targeted decisions can produce proof."""
    tenant_id: int | None
    client_uid: str
    resource: str | None
    resource_id: int | None
    name: str | None
    allowed: bool
    checked: bool
    reason: str

async def authorize_resource(conn: Any, client: OAuthClient, *, resource: str | None,
                             user_id: int | None, device: bool, stage: str) -> ResourceDecision:
    """Check trusted UID, tenant, origin, ceiling and gate. Distinguish outage from denial."""  # verified: navigator_auth/backends/oauth2/models.py:72

async def check_prerequisites(conn: Any, file: MigrationFile) -> None:  # verified: navigator_auth/migrations/checks.py:194
    """Reject 003 before successful 002. Never modify data on prerequisite failure."""

async def check_postconditions(conn: Any, file: MigrationFile) -> None:  # verified: navigator_auth/migrations/checks.py:368
    """Reject incomplete tables, tenant keys, constraints or indexes before recording success."""
```

Validate mode, ceiling format and canonical URI at configuration. Return an unchecked decision
in off mode. In audit mode record policy outcomes but never issue evidence. In enforce mode set
`checked` only on a complete lookup with a valid target. A matching decision alone never replaces
consent verification at the caller.

Use a closed set of internal stages (authorize, consent, device request, approval, exchange,
refresh, machine, live). Only a device request before owner identification may defer its user
gate. An authorization request can check the target first and finish the user check after login.
Never take the stage from a request parameter. Reuse the read-only relation path in
`navigator_auth/migrations/access.py` and preserve the existing table privilege list.

### Module 2: Consent and credential storage

- **Path**: `navigator_auth/backends/oauth2/models.py`,
  `navigator_auth/backends/oauth2/code_backend.py`,
  `tests/test_oauth2_grant_serialization.py`,
  `tests/conftest.py`,
  `tests/test_oauth2_resource_storage.py`
- **Depends on** — existing Redis stores. Independent of M1's SQL implementation.
- **Responsibility** — implement the §2 models and persistence rules, including v2 decoding,
  alias-free target indexes, CAS immutability and idempotent cleanup. Preserve the existing
  two-argument grant lookup as the no-target lookup. Update test doubles to use the same semantics.
- **Interface Skeleton**

```python
async def save_grant(self, grant) -> bool:  # verified: navigator_auth/backends/oauth2/code_backend.py:432
    """Atomically update one validated bucket and its user index without losing sibling grants."""

async def get_grant(self, user_id: int, client_id: str, *, resource: str | None = None):  # verified: navigator_auth/backends/oauth2/code_backend.py:443
    """Return only the exact bucket. Missing, revoked or unreadable consent never permits a skip."""

async def revoke_grant(self, user_id: int, client_id: str) -> bool:  # verified: navigator_auth/backends/oauth2/code_backend.py:456
    """Withdraw every bucket including legacy state and report persistence errors."""

async def list_grants(self, user_id: int) -> list:  # verified: navigator_auth/backends/oauth2/code_backend.py:470
    """Expand the authenticated user's active grants by resource."""

async def revoke_resource_tokens(self, tenant_id: int, resource: str,
                                 *, client_uid: str | None) -> tuple[int, int]:
    """AccessTokenStorage. Verify ownership and return confirmed JTI and refresh counts.
    None selects resource deactivation. Raise RuntimeError on incomplete cleanup for safe retry.
    """  # verified: navigator_auth/backends/oauth2/code_backend.py:490
```

Keep `save_token`, `save` and `save_grant_token` signatures. Require success of every mandatory
index write, including machine and device credentials. Use the existing Redis transaction and
watch patterns for consistency. Never treat a shortened TTL or corrupt record as successful
revocation. Preserve client-wide consent revocation and separate code-reuse behavior.

### Module 3: Redacted OAuth audit

- **Path**: `navigator_auth/auth.py`,
  `navigator_auth/abac/audit.py`,
  `navigator_auth/events/types.py`,
  `navigator_auth/events/dispatcher.py`,
  `navigator_auth/handlers/client_access.py`,
  `navigator_auth/conf.py`,
  `tests/test_oauth2_resource_audit.py`
- **Depends on** — existing event registry, audit sinks and application startup/cleanup.
- **Responsibility** — own the safe projection and event transport in §2. Register the new
  family alongside existing events, widen dispatcher typing, preserve user-only listeners.
  Wire gate grants, rejection and withdrawal here. M4–M6 own their own call sites.
- **Interface Skeleton**

```python
class OAuthAuditEvent(LifecycleEvent):  # verified: navigator_auth/events/types.py:8
    """Frozen keyword-only event. Only validated, bounded fields from the event table may leave projection."""
    event: str
    tenant_id: int | None
    fields: tuple[tuple[str, str | int | bool], ...]

async def log_oauth(self, event: OAuthAuditEvent) -> None:  # verified: navigator_auth/abac/audit.py:470
    """AuditLog. Revalidate safe fields, bound writes and count failures without logging driver text."""

def publish(app: Any, event: AuthUserEvent | OAuthAuditEvent) -> None:  # verified: navigator_auth/events/dispatcher.py:120
    """Publish only the safe typed event to matching listeners without altering the request outcome."""
```

Normalize bounded lists to unambiguous JSON inside the safe field tuple. Use inherited trace
context. Reject raw URI fields and forbidden keys at construction and before delivery.
The HTTP and CLI producers share one projection. A CLI process closes its own sink before exit.

### Module 4: Operator and registration lifecycle

- **Path**: `navigator_auth/backends/oauth2/resource_admin.py`,
  `navigator_auth/migrations/cli.py`,
  `navigator_auth/backends/oauth2/provisioning.py`,
  `navigator_auth/backends/oauth2/client_backend.py`,
  `navigator_auth/backends/oauth2/backend.py`,
  `wiki/oauth2/oauth-clients.md`,
  `tests/test_oauth2_resource_admin.py`
- **Depends on** — M1 registry, M2 cleanup and M3 projection.
- **Responsibility** — implement the command table, DCR tenant assignment and lifecycle audit.
  Source actor identity from the admin connection. Perform all writes with tenant predicates.
  Adapt reaping in each deleting tier to project only rows actually removed. PostgreSQL uses
  DELETE RETURNING for UID, tenant and age. Preserve public integer counts and existing eligibility.
- **Interface Skeleton**

```python
def build_parser() -> argparse.ArgumentParser:  # verified: navigator_auth/migrations/cli.py:24
    """Validate mutually exclusive operations, positive tenant and required target selectors."""

async def run_resource_command(conn: Any, args: argparse.Namespace) -> int:
    """Use admin transactions. Return 0 on success, 2 on failure or pending cleanup, 3 for configuration.
    Redact errors and never expose stored secrets. Retry pending work without undoing a denial.
    """

async def insert_oauth_client(conn: Any, client: OAuthClient) -> int:  # verified: navigator_auth/backends/oauth2/provisioning.py:111
    """Return the registration PK inside the caller transaction, including all requested bindings."""

async def register(self, request: web.Request):  # verified: navigator_auth/backends/oauth2/backend.py:1800
    """Never honor client-controlled rights, preserve DCR defaults and audit only confirmed registration."""

async def reap_unused_dcr_clients(self, request: web.Request = None) -> int:  # verified: navigator_auth/backends/oauth2/backend.py:1877
    """Emit safe per-deletion evidence and return the actual count without changing eligibility."""
```

### Module 5: Browser and device consent

- **Path**: `navigator_auth/backends/oauth2/backend.py`,
  `navigator_auth/assets/templates/oauth/consent.html`,
  `navigator_auth/assets/templates/oauth/device_consent.html`,
  `tests/test_oauth2_mcp_conformance.py`,
  `tests/test_oauth2_3lo_example.py`,
  `tests/test_oauth2_access_gate.py`,
  `tests/test_oauth2_unknown_resource_owner.py`,
  `tests/test_oauth2_compliance_review.py`,
  `tests/test_device_verification.py`,
  `tests/test_oauth2_introspection_device_integration.py`,
  `tests/test_oauth2_resource_consent.py`
- **Depends on** — M1 decision, M2 storage and M3 events.
- **Responsibility** — bind approvals to the displayed request and issue codes carrying only the
  approved scope and target. Keep the existing POST field names for compatibility checks.
  Add a distinct browser approval handle. Preserve accessibility, autoescaping and device warnings.
- **Interface Skeleton** — methods of `Oauth2Provider`.

```python
async def authorize(self, request: web.Request):  # verified: navigator_auth/backends/oauth2/backend.py:1916
    """Validate redirects first. Check policy, gate and exact consent before skipping review."""

async def consent(self, request: web.Request):  # verified: navigator_auth/backends/oauth2/backend.py:2151
    """Bind GET to a session snapshot. Refuse missing or mismatched approval with no grant write."""

async def device_authorization(self, request: web.Request):  # verified: navigator_auth/backends/oauth2/backend.py:4098
    """Validate the device target, client, scopes and PKCE before storing the pending code."""

async def device_verification(self, request: web.Request):  # verified: navigator_auth/backends/oauth2/backend.py:4218
    """Require the original owner, session, origin, nonce and immutable target before publishing a decision."""

async def list_grants(self, request):  # verified: navigator_auth/backends/oauth2/backend.py:3741
    """List only this owner's active target-specific grants, preserving existing fields."""

async def revoke_grant(self, request):  # verified: navigator_auth/backends/oauth2/backend.py:3764
    """Withdraw the owner's entire registration grant and associated refresh chains. Audit the outcome."""
```

### Module 6: Issuance and live verification

- **Path**: `navigator_auth/backends/oauth2/backend.py`,
  `navigator_auth/abac/context.py`,
  `tests/test_resource_route_oauth_token.py`,
  `tests/test_oauth2_resource_evidence.py`
- **Depends on** — M1 decisions, M2 persistence, M3 events and M5 carriers.
- **Responsibility** — move approved device consumption under the issuance transaction and pass a
  fresh decision to the common proof builder at all three mint sites. Retain the true grant type
  for audit. Validate the token's own proof without deriving it from a session or request header.
- **Interface Skeleton**

```python
async def token_request(self, request):  # verified: navigator_auth/backends/oauth2/backend.py:2660
    """Preserve endpoint errors and no-store headers. Never return credentials on an index failure."""

async def check_resource_token(self, request: web.Request, claims: Mapping[str, Any], *,
                               tenant_id: int, resource: str) -> bool:
    """Oauth2Provider. Require already validated claims, exact signed evidence and live permission.
    Return false on mismatch, revocation or unavailable policy. Never authenticate raw JWT input here.
    """  # verified: navigator_auth/backends/oauth2/backend.py:390

def bearer_context_from_claims(payload: Mapping[str, Any]) -> MappingProxyType:  # verified: navigator_auth/abac/context.py:86
    """Project immutable verified target facts. Default to false and None for absent or invalid evidence."""

async def introspect(self, request: web.Request):  # verified: navigator_auth/backends/oauth2/backend.py:3846
    """Keep the caller's existing limited projection. Audit foreign outcomes without logging token data."""
```

### Module 7: Local session identity

- **Path**: `navigator_auth/identities.py`,
  `navigator_auth/backends/external.py`,
  `navigator_auth/backends/token.py`,
  `navigator_auth/backends/oauth2/backend.py`,
  `navigator_auth/backends/basic.py`,
  `navigator_auth/backends/troc.py`,
  `tests/test_oauth2_local_session_identity.py`
- **Depends on** — existing local lookup and session construction.
- **Responsibility** — populate the trusted local field on resolved identities, including the
  impersonation subject. Remove inbound aliases before session creation. Retain a server-set local
  resolution marker in serialized session data to distinguish legacy or partner-only identities.
  Include the OAuth provider's direct owner serialization. Set `local_user_resolved` only from a
  trusted lookup and strip this reserved field from all provider, partner and extra attributes.
  Guest and unmapped partner sessions lack this marker. Require re-login for ambiguous legacy sessions.
- **Interface Skeleton**

```python
def local_user_id(user: Any) -> int | None:  # verified: navigator_auth/identities.py:185
    """Return the verified local positive integer from a trusted session object or mapping.
    Reject booleans, strings, unresolved sessions and provider IDs. Never fall back to id.
    """

async def validate_user_info(self, request: web.Request, user_id: Any, userdata: Any, token: str) -> dict:  # verified: navigator_auth/backends/external.py:1362
    """Resolve the account first, protect local fields through the merge and preserve login failures."""
```

## Worktree Strategy

**Isolation** — per-spec. One feature worktree based on published `origin/dev`, with task sub-worktrees.
M1, M2, M3 and M7 have no design dependencies. M4 → M1/M2/M3 for provisioning, withdrawal and audit.
M5 → M1/M2/M3 for policy, storage and audit. M6 → M1/M2/M3/M5 for decisions, indexes, events and
approved carriers. These are ten dependency edges. Serialize overlapping edits to `conf.py` (M1/M3)
and `backend.py` (M4/M5/M6/M7). Give the shared fixture file to M2. Keep migration application,
runtime grants and tests mutating shared external state `parallel: false`. Use isolated database
schemas and Redis namespaces. No unmerged feature prerequisite or dependency on ai-parrot.

---

## 4. Test Specification

### Unit Tests

Each row names a new test file under `tests/` and its required behavior groups.

| Test | Module | Description |
|---|---|---|
| `test_oauth2_resource_policy.py` | M1 | Verify 003 prerequisites and constraints, read-only grants, exact URI and configuration errors, duplicate/empty targets, two tenants, inactive clients, device permission, explicit deny precedence and gate-off DCR. |
| `test_oauth2_resource_storage.py` | M2 | Exercise v2 completeness, v3 round trips, concurrent bucket updates, old consent, device CAS in both stores, index expiry, rotation and interrupted selective cleanup. |
| `test_oauth2_resource_audit.py` | M3 | Capture all sink families and dispatched events, nested disallowed fields, redaction canaries, operator attribution, disabled login audit, opt-in issuance, overflow, transport failure and drain. |
| `test_oauth2_resource_admin.py` | M4 | Exercise commands, invalid selectors, tenant mismatch, insert rollback, one-time secret display, status codes, explicit DCR denial, repeated unbind, deactivation and reaper counts. |
| `test_oauth2_resource_consent.py` | M5 | Verify per-target scope subsets and prompt, concurrent tabs, missing or tampered approval, escaped display, unknown targets, device owner/nonce, concurrent approval and denial. |
| `test_oauth2_resource_evidence.py` | M6 | Check all modes at all mint sites, signed JTI, target inheritance, machine subject, evidence shape and type, forged context inputs, device permission after rotation, outage before consume, receipt cleanup and online checks. |
| `test_oauth2_local_session_identity.py` | M7 | Cover Basic, Troc, OAuth session creation, impersonation, SAML and external records, numeric provider collisions, partner name, guests, unresolved and legacy sessions, serialization, failed login and unchanged id. |

### Integration Tests

| Test | Description |
|---|---|
| Migration and CLI | Run the managed upgrade on disposable PostgreSQL from clean and 002 states, twice. Include an alternate schema and runtime role. Verify forbidden writes, tenant FK rejection, rollback and status. Update tests pinning the two-file catalog. Verify CLI output has no stored credential. |
| Browser → resource | Drive real aiohttp routes, cookie and CSRF, render GET before POST, redeem with PKCE and validate signed claims in bearer context. Compare two clients and repeat after refresh and ceiling withdrawal. Preserve upstream redirect handling and no-target behavior. |
| Device → resource | Request, review and approve in the same bound session. Race polls, validate one winner, refresh on public and confidential paths. Withdraw device permission between stages and verify denial before consumption. |
| Withdrawal under load | Barrier-controlled Redis/PostgreSQL test with two issuers, CLI unbind and a concurrent refresh. Assert every returned credential predates the denial and is revoked, or issuance fails. Cover clients in two tenants, two targets, two owners, machine JTIs, DCR without rows, cleanup crash and retry. |
| Audit and session | Capture safe registration through revocation, declined consent, denied issuance, gate and foreign introspection. Assert no duplicate device success. Compare SSO login plus restored session with an anonymous session. |

### Validation Contract

tests:
- tests/unit/migrations/test_access.py
- tests/unit/migrations/test_checks.py
- tests/unit/migrations/test_catalog.py
- tests/unit/migrations/test_docs_index.py
- tests/unit/migrations/test_cli_oauth_client.py
- tests/unit/migrations/test_oauth_clients_sql.py
- tests/unit/migrations/test_oauth2_sql.py
- tests/test_oauth2_clients_table.py
- tests/test_oauth2_dcr.py
- tests/test_oauth2_access_gate.py
- tests/test_oauth2_grants_revoke.py
- tests/test_oauth2_grant_serialization.py
- tests/test_oauth2_compliance_review.py
- tests/test_oauth2_code_reuse.py
- tests/test_oauth2_code_redemption.py
- tests/test_oauth2_unknown_resource_owner.py
- tests/test_oauth2_mcp_conformance.py
- tests/test_oauth2_3lo_example.py
- tests/test_device_authorization.py
- tests/test_device_code_storage.py
- tests/test_device_verification.py
- tests/test_device_token_polling.py
- tests/test_oauth2_refresh.py
- tests/test_oauth2_introspection_device_integration.py
- tests/test_oauth2_resource_introspection.py
- tests/test_resource_route_oauth_token.py
- tests/test_oauth2_owner_recheck.py
- tests/test_oauth2_pkce.py
- tests/test_oauth2_client_auth_policy.py
- tests/test_oauth2_scope_enforcement.py
- tests/test_oauth2_upstream_idp.py
- tests/test_saml_sp.py
- tests/test_oauth2_session_user_decoding.py
- tests/test_audit_backends.py
- tests/test_audit_otel.py
- tests/test_login_failure_audit.py
- tests/test_troctoken_claims.py
markers: none

### Test Data / Fixtures

Use synthetic users, a shared URI across tenants, A and B in one tenant, separate machine and
public clients, PKCE, deterministic clocks, disposable PostgreSQL and Redis and in-memory sink spies.
Update `tests/conftest.py` and local doubles for bucket keys and nonce round trips. Retain the
legacy-reader assertions when extending grant serialization tests. Exercise real approval screens
in the existing browser helpers and keep the original denial, owner and gate assertions. The
contract lists existing files for selection before decomposition. Require all seven new files
above as task tests and together at feature validation. A skipped database race is missing evidence.
No live provider, production secret or external connector is required for these checks.

## 5. Acceptance Criteria

- [ ] **AC1** (`issue:71b0abdbf12e`) With A and B allowed, enforce rejects targetless → A and A → B exchanges with `invalid_target`. Omitting the target retains A. Cover code, device and refresh, including legacy grants without consent provenance.
- [ ] **AC2** (`issue:32d7f836e020`) Approve A/read in the browser and B/write on a device. A/write prompts again, A/read skips, and client-wide revoke clears both. Test legacy consent, concurrent writes, forced consent and altered submissions.
- [ ] **AC3** (`issue:d630ec948cdc`) Verify signed evidence and bearer context for code, device, refresh and machine tokens. Preserve user/app audiences. Test rotation, device permission withdrawal, malformed proof, wrong tenant, no target, off, audit and registry outage.
- [ ] **AC4** (`issue:f69b04f269ef`) Two tenants share a URI. A binding in one never authorizes the other. Test inactive resources, empty and reduced DCR ceilings, explicit unbind, gate disabled, and attempted rebind outside the ceiling.
- [ ] **AC5** (`issue:bfb76f9a8b1b`) Check every sink and error path for sensitive userinfo, query values, codes and tokens. Verify lifecycle and refusal defaults, audit-only denials, reaper identity and successful issuance opt-in.
- [ ] **AC6** (`issue:02cab07fc508`) Local and mapped SSO users including SAML return the local integer despite a different provider ID. Numeric provider IDs never substitute for missing local IDs. Guests return `None`. Preserve `Identity.id`.
- [ ] **AC7** (`issue:8d00523c39a1`) Unbind A during issuance. Online checks reject A across users, rotated refresh chains and machine JTIs. B stays valid. Test retry, rebind, deactivation, legacy records and the offline expiry window.

- [ ] **AC8** Upgrade, reapply and alternate-schema privileges pass. CLI provisioning is atomic.
  Invalid or cross-tenant selectors cannot change state. Audit mode produces actionable safe
  records. Off and audit never produce positive proof, including on renewal.
- [ ] **AC9** A rendered approval is session-bound and single use. A valid device grant yields
  the correct audience through polling and renewal. One concurrent exchange succeeds. Registry
  failure in enforce leaves unconsumed grants usable after recovery.
- [ ] **AC10** Existing selection, new tests and integration scenarios in §4 pass. Maintain
  no-target and client-wide behavior, preserve foreign introspection limits and document the
  intentional approval and migration changes. No new public interfaces, dependencies or files
  outside §§3, 6 and 7. Update the wiki and migration catalog documentation in §10.

---

## 6. Codebase Contract

Verified against `35ed46d6459c43c11db4cec7da4d6f47fc4ba3e7` on dev. All paths are repository-relative.
Recheck before edits. §3 defines additions. Existing callables below retain their base signatures
unless explicitly extended by the module skeletons.

### Verified Imports

```python
from aiohttp import web  # verified: navigator_auth/backends/oauth2/backend.py:42
from pydantic import BaseModel, ConfigDict, Field, field_validator  # verified: navigator_auth/backends/oauth2/models.py:27
from navigator_eventbus.lifecycle import LifecycleEvent  # verified: navigator_auth/events/types.py:8
from navigator_auth.migrations.checks import qualified  # verified: navigator_auth/backends/oauth2/provisioning.py:11
from .models import OAuthClient  # verified: navigator_auth/backends/oauth2/client_backend.py:25
from ...identity.flow_store import IdentityFlowStore  # verified: navigator_auth/backends/oauth2/backend.py:179
from ...mfa.security import advisory_user_lock  # verified: navigator_auth/backends/oauth2/backend.py:139
from ...middlewares.csrf import csrf_form_token  # verified: navigator_auth/backends/oauth2/backend.py:117
from types import MappingProxyType  # verified: navigator_auth/abac/context.py:3
```

Relative imports above assume the existing OAuth2 package. Its only package export is
`Oauth2Provider` at `navigator_auth/backends/oauth2/__init__.py:1`. Use the defining module for
models. `navigator_auth/identities.py:5` uses datamodel, distinct from the OAuth2 Pydantic models.

### Existing Class Signatures

Declarations below are extracted from the base revision, with multiline whitespace collapsed.

| Verified at | Owner | Current declaration |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py:217` | module | `def _introspection_registry(raw: Any) -> dict[str, tuple[int, str]]:` |
| `navigator_auth/backends/oauth2/backend.py:287` | module | `def validate_resource_uri(resource: str) -> bool:` |
| `navigator_auth/backends/oauth2/backend.py:390` | module | `class Oauth2Provider(BaseAuthBackend):` |
| `navigator_auth/backends/oauth2/backend.py:538` | Oauth2Provider | `async def on_startup(self, app: web.Application):` |
| `navigator_auth/backends/oauth2/backend.py:1082` | Oauth2Provider | `async def _user_generation(self, request: web.Request, user_id: int) -> AsyncIterator[tuple[Any, int]]:` |
| `navigator_auth/backends/oauth2/backend.py:1391` | Oauth2Provider | `def _resource_audience(self, marker: str, resource: Optional[str]):` |
| `navigator_auth/backends/oauth2/backend.py:1436` | Oauth2Provider | `def _gate_applies(self, client) -> bool:` |
| `navigator_auth/backends/oauth2/backend.py:1447` | Oauth2Provider | `async def _gate_permits(self, request: web.Request, client, user_id) -> bool:` |
| `navigator_auth/backends/oauth2/backend.py:1800` | Oauth2Provider | `async def register(self, request: web.Request):` |
| `navigator_auth/backends/oauth2/backend.py:1877` | Oauth2Provider | `async def reap_unused_dcr_clients(self, request: web.Request = None) -> int:` |
| `navigator_auth/backends/oauth2/backend.py:1916` | Oauth2Provider | `async def authorize(self, request: web.Request):` |
| `navigator_auth/backends/oauth2/backend.py:2101` | Oauth2Provider | `async def _issue_code( self, request, client, user_obj: OauthUser, redirect_uri: str, scope: str, state: str, code_challenge: Optional[str] = None, code_challenge_method: Optional[str] = None, resource: Optional[str] = None, ):` |
| `navigator_auth/backends/oauth2/backend.py:2151` | Oauth2Provider | `async def consent(self, request: web.Request):` |
| `navigator_auth/backends/oauth2/backend.py:2660` | Oauth2Provider | `async def token_request(self, request):` |
| `navigator_auth/backends/oauth2/backend.py:2749` | Oauth2Provider | `async def _handle_authorization_code(self, payload, request, *, device_origin: bool = False):` |
| `navigator_auth/backends/oauth2/backend.py:2955` | Oauth2Provider | `async def _issue_code_tokens( self, client, auth_code, session_claims: dict, resource: Optional[str], *, device_origin: bool, issuance_id ) -> dict:` |
| `navigator_auth/backends/oauth2/backend.py:3123` | Oauth2Provider | `def _signed_jti(access_token: str, fallback: str) -> str:` |
| `navigator_auth/backends/oauth2/backend.py:3142` | Oauth2Provider | `async def _handle_client_credentials(self, payload, request):` |
| `navigator_auth/backends/oauth2/backend.py:3227` | Oauth2Provider | `async def _handle_refresh_token(self, payload, request):` |
| `navigator_auth/backends/oauth2/backend.py:3416` | Oauth2Provider | `async def _handle_device_code(self, payload, request):` |
| `navigator_auth/backends/oauth2/backend.py:3741` | Oauth2Provider | `async def list_grants(self, request):` |
| `navigator_auth/backends/oauth2/backend.py:3764` | Oauth2Provider | `async def revoke_grant(self, request):` |
| `navigator_auth/backends/oauth2/backend.py:3793` | Oauth2Provider | `async def _authorized_resource( self, request: web.Request, caller: OAuthClient, claims: Mapping[str, Any], ) -> str \| None:` |
| `navigator_auth/backends/oauth2/backend.py:3846` | Oauth2Provider | `async def introspect(self, request: web.Request):` |
| `navigator_auth/backends/oauth2/backend.py:4098` | Oauth2Provider | `async def device_authorization(self, request: web.Request):` |
| `navigator_auth/backends/oauth2/backend.py:4218` | Oauth2Provider | `async def device_verification(self, request: web.Request):` |
| `navigator_auth/backends/oauth2/backend.py:4480` | Oauth2Provider | `async def _approve_device_code(self, dc, user_obj, scopes, client, request):` |
| `navigator_auth/backends/oauth2/code_backend.py:58` | module | `def _dump_grant(grant: Any) -> str:` |
| `navigator_auth/backends/oauth2/code_backend.py:65` | module | `def _load_grant(model: Any, raw: str, field: str, expected: str) -> Any:` |
| `navigator_auth/backends/oauth2/code_backend.py:204` | AuthorizationCodeStorage | `async def consume_with_receipt(self, code: str, expected: Any, issuance_id: str) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:300` | RefreshTokenStorage | `async def save_token(self, token):` |
| `navigator_auth/backends/oauth2/code_backend.py:365` | RefreshTokenStorage | `async def revoke_chain(self, refresh_token: str) -> None:` |
| `navigator_auth/backends/oauth2/code_backend.py:421` | module | `class GrantStorage:` |
| `navigator_auth/backends/oauth2/code_backend.py:432` | GrantStorage | `async def save_grant(self, grant) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:443` | GrantStorage | `async def get_grant(self, user_id: int, client_id: str):` |
| `navigator_auth/backends/oauth2/code_backend.py:456` | GrantStorage | `async def revoke_grant(self, user_id: int, client_id: str) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:470` | GrantStorage | `async def list_grants(self, user_id: int) -> list:` |
| `navigator_auth/backends/oauth2/code_backend.py:490` | module | `class AccessTokenStorage:` |
| `navigator_auth/backends/oauth2/code_backend.py:512` | AccessTokenStorage | `async def save(self, record) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:520` | AccessTokenStorage | `async def save_grant_token(self, record) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:550` | AccessTokenStorage | `async def revoke_code_family(self, user_id: int, client_id: str, issuance_id: str) -> None:` |
| `navigator_auth/backends/oauth2/code_backend.py:631` | AccessTokenStorage | `async def revoke(self, jti: str, ttl: Optional[int] = None) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:657` | AccessTokenStorage | `async def is_revoked(self, jti: str) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:694` | MemoryDeviceCodeStorage | `def _valid_replacement(expected, replacement) -> bool:` |
| `navigator_auth/backends/oauth2/code_backend.py:831` | RedisDeviceCodeStorage | `async def compare_and_set_device(self, expected, replacement) -> bool:` |
| `navigator_auth/backends/oauth2/models.py:72` | module | `class OAuthClient(BaseModel):` |
| `navigator_auth/backends/oauth2/models.py:235` | module | `class _GrantEnvelope(BaseModel):` |
| `navigator_auth/backends/oauth2/models.py:250` | module | `class OauthAuthorizationCode(_GrantEnvelope):` |
| `navigator_auth/backends/oauth2/models.py:309` | module | `class OauthRefreshToken(_GrantEnvelope):` |
| `navigator_auth/backends/oauth2/models.py:358` | module | `class OauthGrant(BaseModel):` |
| `navigator_auth/backends/oauth2/models.py:381` | module | `class OauthAccessTokenRecord(BaseModel):` |
| `navigator_auth/backends/oauth2/models.py:441` | module | `class OauthDeviceCode(BaseModel):` |
| `navigator_auth/backends/oauth2/client_backend.py:186` | PostgresClientStorage | `async def get_client( self, client_id: str, request: Optional[web.Request] = None ) -> Optional[OAuthClient]:` |
| `navigator_auth/backends/oauth2/client_backend.py:337` | PostgresClientStorage | `async def reap_unused_dcr_clients( self, ttl: int, *, is_used=None, request: Optional[web.Request] = None, ) -> int:` |
| `navigator_auth/backends/oauth2/client_access.py:382` | PostgresClientAccessStorage | `async def check(self, user_id, client_uid, request=None):` |
| `navigator_auth/backends/oauth2/provisioning.py:38` | module | `def build_static_client( *, tenant_id: int, client_name: str, scopes: Sequence[str], redirect_uris: Sequence[str] = (), grant_types: Sequence[str] = ("authorization_code", "refresh_token"), public: bool = False, user_id: Optional[int] = None, enforce_access_gate: bool = False, ) -> OAuthClient:` |
| `navigator_auth/backends/oauth2/provisioning.py:111` | module | `async def insert_oauth_client(conn: Any, client: OAuthClient) -> int:` |
| `navigator_auth/backends/oauth2/dcr.py:191` | module | `def validate_registration( req: dict, policy: str, allowlist: list, allow_public: bool = True, ) -> ClientRegistrationRequest:` |
| `navigator_auth/backends/idp/__init__.py:477` | IdentityProvider | `def create_token( self, data: dict = None, issuer: str = None, expiration: int = None, audience: str = None, ) -> tuple:` |
| `navigator_auth/mfa/security.py:136` | module | `async def advisory_user_lock(db_pool: Any, user_id: int, *, timeout: Optional[float] = None) -> AsyncIterator[Any]:` |
| `navigator_auth/identity/flow_store.py:24` | IdentityFlowStore | `async def set(self, key: str, payload: dict, ttl: int) -> None:` |
| `navigator_auth/identity/flow_store.py:33` | IdentityFlowStore | `async def getdel(self, key: str) -> Optional[dict]:` |
| `navigator_auth/abac/context.py:86` | module | `def bearer_context_from_claims(payload: Mapping[str, Any]) -> MappingProxyType:` |
| `navigator_auth/abac/audit.py:470` | module | `class AuditLog:` |
| `navigator_auth/abac/audit.py:984` | AuditLog | `async def aclose(self) -> None:` |
| `navigator_auth/events/types.py:23` | module | `class AuthUserEvent(LifecycleEvent):` |
| `navigator_auth/events/dispatcher.py:57` | AuthEvents | `def publish(self, event: AuthUserEvent) -> None:` |
| `navigator_auth/events/dispatcher.py:120` | module | `def publish(app: Any, event: AuthUserEvent) -> None:` |
| `navigator_auth/handlers/client_access.py:142` | ClientAccessHandler | `async def post(self):` |
| `navigator_auth/handlers/client_access.py:199` | ClientAccessHandler | `async def delete(self):` |
| `navigator_auth/auth.py:247` | AuthHandler | `async def auth_startup(self, app):` |
| `navigator_auth/auth.py:319` | AuthHandler | `async def on_cleanup(self, app):` |
| `navigator_auth/identities.py:185` | module | `class Identity(BaseModel):` |
| `navigator_auth/backends/abstract.py:182` | BaseAuthBackend | `async def create_user(self, userdata) -> Identity:` |
| `navigator_auth/backends/abstract.py:200` | BaseAuthBackend | `def get_userdata(self, user: dict, **kwargs) -> dict:` |
| `navigator_auth/backends/basic.py:463` | BasicAuth | `async def open_session( self, request: web.Request, user: dict, extra: Optional[dict] = None, expiration: Optional[int] = None, ) -> dict:` |
| `navigator_auth/backends/external.py:1362` | ExternalAuth | `async def validate_user_info(self, request: web.Request, user_id: Any, userdata: Any, token: str) -> dict:` |
| `navigator_auth/backends/troc.py:226` | TrocToken | `async def authenticate(self, request):` |
| `navigator_auth/backends/troc.py:290` | TrocToken | `async def _impersonate(self, request: web.Request, claims: dict, userid: int):` |
| `navigator_auth/backends/troc.py:410` | TrocToken | `async def auth_middleware( self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]], ) -> web.StreamResponse:` |
| `navigator_auth/backends/token.py:98` | TokenAuth | `async def authenticate(self, request):` |
| `navigator_auth/backends/noauth.py:55` | NoAuth | `async def authenticate(self, request):` |
| `navigator_auth/backends/saml/sp.py:191` | AbstractSAMLBackend | `async def auth_callback(self, request: web.Request) -> web.Response:` |
| `navigator_auth/migrations/catalog.py:62` | module | `def discover(sets: Iterable[str] \| None = None) -> tuple[MigrationFile, ...]:` |
| `navigator_auth/migrations/cli.py:24` | module | `def build_parser() -> argparse.ArgumentParser:` |
| `navigator_auth/migrations/cli.py:152` | module | `async def _create_oauth_client(conn: Any, args: argparse.Namespace) -> int:` |
| `navigator_auth/migrations/cli.py:247` | module | `async def run(args: argparse.Namespace, *, connect: Callable[[str], Awaitable[Any]] \| None = None) -> int:` |
| `navigator_auth/migrations/checks.py:194` | module | `async def check_prerequisites(conn: Any, file: MigrationFile) -> None:` |
| `navigator_auth/migrations/checks.py:368` | module | `async def check_postconditions(conn: Any, file: MigrationFile) -> None:` |
| `navigator_auth/migrations/access.py:119` | module | `async def grant_runtime_access(conn: Any, migration_set: str, role: str) -> None:` |
| `navigator_auth/migrations/access.py:175` | module | `async def missing_runtime_access(conn: Any, migration_set: str, role: str) -> list[str]:` |

### Integration Points

| New component | Connects to | Via | Verified at |
|---|---|---|---|
| Registry | SQL ownership | Tenant `client_id`, registration `oauth_client_id`, public `client_uid` | `navigator_auth/migrations/sql/oauth2/002_oauth_clients.sql:28` |
| Settings | Existing DCR and gate defaults | `OAUTH_DCR_POLICY`, `OAUTH_DCR_ALLOWED_SCOPES`, `OAUTH_DCR_GATE_NEW_CLIENTS`, `OAUTH_DCR_DEFAULT_CLIENT_ID`, `OAUTH_ACCESS_GATE_ENABLED` | `navigator_auth/conf.py:1144`, `navigator_auth/conf.py:1160`, `navigator_auth/conf.py:1163`, `navigator_auth/conf.py:1166`, `navigator_auth/conf.py:1188` |
| Tenant identity | `OAuthClient` | `client_id: str`, `client_pk: Optional[int]`, `tenant_id: Optional[int]`. Deny missing tenant on a checked target. | `navigator_auth/backends/oauth2/models.py:86` |
| Gate | Current active predicate | Read matching local owner and UID on held connection. Existing PostgreSQL get checks out another connection. | `navigator_auth/backends/oauth2/client_access.py:366`, `navigator_auth/backends/oauth2/client_access.py:382` |
| Target policy | Registry URI and introspection | Metadata strips trailing slash. Foreign introspection matches exactly. | `navigator_auth/backends/oauth2/metadata.py:179`, `navigator_auth/backends/oauth2/backend.py:3793` |
| Grant extensions | v2 loader and existing target | Required field set, `resource: Optional[str]`, `public_device: bool`, existing rotation | `navigator_auth/backends/oauth2/code_backend.py:65`, `navigator_auth/backends/oauth2/models.py:274`, `navigator_auth/backends/oauth2/models.py:321`, `navigator_auth/backends/oauth2/backend.py:3382` |
| Approval | Existing scope skip and upsert | Browser, device and client-wide revoke | `navigator_auth/backends/oauth2/backend.py:2020`, `navigator_auth/backends/oauth2/backend.py:2229`, `navigator_auth/backends/oauth2/backend.py:4535`, `navigator_auth/backends/oauth2/backend.py:3778` |
| Device state | Nonce record and comparison | Bind target on write and read, then move polling CAS | `navigator_auth/backends/oauth2/backend.py:4371`, `navigator_auth/backends/oauth2/backend.py:4405`, `navigator_auth/backends/oauth2/backend.py:3529` |
| Exchange | Match even when stored target is absent | Check before code consumption, including internal carrier delegation | `navigator_auth/backends/oauth2/backend.py:2838`, `navigator_auth/backends/oauth2/backend.py:2897`, `navigator_auth/backends/oauth2/backend.py:3552` |
| Proof | Role and target | Three independent calls to `create_token`. Signer replaces caller JTI. | `navigator_auth/backends/oauth2/backend.py:2986`, `navigator_auth/backends/oauth2/backend.py:3191`, `navigator_auth/backends/oauth2/backend.py:3345`, `navigator_auth/backends/idp/__init__.py:510` |
| Online check | Revocation | Existing sweep only matches UID and user. Reuse JTI revocation markers. | `navigator_auth/backends/oauth2/backend.py:1586`, `navigator_auth/backends/oauth2/code_backend.py:631` |
| Audit | Login writer condition and primary sink | Acquire and drain independently of login switches. Project before sink transport. | `navigator_auth/auth.py:284`, `navigator_auth/auth.py:332`, `navigator_auth/abac/audit.py:197`, `navigator_auth/abac/audit.py:740` |
| OAuth session | Direct owner serialization | Set local identity before encoding the resolved owner | `navigator_auth/backends/oauth2/backend.py:849`, `navigator_auth/backends/oauth2/backend.py:898` |
| Local ID | External fallback and delegated SAML | Read the local row before merge. Anonymous and partner IDs are not account proof. | `navigator_auth/backends/external.py:1400`, `navigator_auth/backends/external.py:1411`, `navigator_auth/backends/saml/sp.py:318`, `navigator_auth/backends/noauth.py:58`, `navigator_auth/backends/token.py:127` |

### Does NOT Exist (Anti-Hallucination)

The following searches returned no matches on the base commit. Each missing behavior needs
the minimal domain logic specified in §3. Standard library URI, JSON and HMAC functions, SQL
constraints, Redis transactions and the declared frameworks cover primitives only. No declared
dependency implements Navigator's grant rules, CLI, event projection or session provenance.

- M1 — `oauth_client_resources` (migration, checks and decision). Query `rg 'oauth_client_resources' navigator_auth tests`.
- M2 — `revoke_resource_tokens` (grant codecs, CAS and indexes). Query `rg 'revoke_resource_tokens' navigator_auth tests`.
- M3 — `log_oauth` (event, projection and producers). Query `rg 'log_oauth' navigator_auth tests`.
- M4 — `bind_resource` (commands and cleanup). Query `rg 'bind_resource' navigator_auth tests`.
- M5 — `resource_consent` (bound approval and carrier). Query `rg 'resource_consent' navigator_auth tests`.
- M6 — `check_resource_token` (mint decisions and proof). Query `rg 'check_resource_token' navigator_auth tests`.
- M7 — `def local_user_id` (trusted accessor and mapping). Query `rg 'def local_user_id' navigator_auth tests`.

### Edit Sites (Blueprint Anchors)

Verified against `35ed46d`. Occurrences use `grep -Fc` with the literal anchor. CREATE rows follow
the module ownership in §§3–4. M1 owns the SQL and catalog tests, M2 the shared doubles and codec
tests, M5 the browser and device doubles, and M6 the resource-route test.

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/conf.py` | MODIFY | `OAUTH_DCR_ALLOWED_SCOPES: list[str] = [s.strip() for s in _oauth_dcr_allowed_raw.split(",") if s.strip()]` | `navigator_auth/conf.py:1160` | 1 |
| `navigator_auth/migrations/access.py` | MODIFY | `async def grant_runtime_access(conn: Any, migration_set: str, role: str) -> None:` | `navigator_auth/migrations/access.py:119` | 1 |
| `navigator_auth/migrations/checks.py` | MODIFY | `OAUTH_CLIENTS_FILE = ("oauth2", "002_oauth_clients.sql")` | `navigator_auth/migrations/checks.py:23` | 1 |
| `navigator_auth/migrations/cli.py` | MODIFY | `def build_parser() -> argparse.ArgumentParser:` | `navigator_auth/migrations/cli.py:24` | 1 |
| `docs/migrations/README.md` | MODIFY | `## Adding a migration` | `docs/migrations/README.md:115` | 1 |
| `navigator_auth/backends/oauth2/provisioning.py` | MODIFY | `async def insert_oauth_client(conn: Any, client: OAuthClient) -> int:` | `navigator_auth/backends/oauth2/provisioning.py:111` | 1 |
| `navigator_auth/backends/oauth2/models.py` | MODIFY | `class _GrantEnvelope(BaseModel):` | `navigator_auth/backends/oauth2/models.py:235` | 1 |
| `navigator_auth/backends/oauth2/code_backend.py` | MODIFY | `class GrantStorage:` | `navigator_auth/backends/oauth2/code_backend.py:421` | 1 |
| `navigator_auth/backends/oauth2/client_backend.py` | MODIFY | `class PostgresClientStorage(ClientStorage):` | `navigator_auth/backends/oauth2/client_backend.py:178` | 1 |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `class Oauth2Provider(BaseAuthBackend):` | `navigator_auth/backends/oauth2/backend.py:390` | 1 |
| `navigator_auth/abac/context.py` | MODIFY | `def bearer_context_from_claims(payload: Mapping[str, Any]) -> MappingProxyType:` | `navigator_auth/abac/context.py:86` | 1 |
| `navigator_auth/assets/templates/oauth/consent.html` | MODIFY | `<h1>Authorize Access</h1>` | `navigator_auth/assets/templates/oauth/consent.html:5` | 1 |
| `navigator_auth/assets/templates/oauth/device_consent.html` | MODIFY | `<h2>Requested access</h2>` | `navigator_auth/assets/templates/oauth/device_consent.html:9` | 1 |
| `navigator_auth/auth.py` | MODIFY | `async def auth_startup(self, app):` | `navigator_auth/auth.py:247` | 1 |
| `navigator_auth/abac/audit.py` | MODIFY | `class AuditLog:` | `navigator_auth/abac/audit.py:470` | 1 |
| `navigator_auth/events/types.py` | MODIFY | `class AuthUserEvent(LifecycleEvent):` | `navigator_auth/events/types.py:23` | 1 |
| `navigator_auth/events/dispatcher.py` | MODIFY | `class AuthEvents:` | `navigator_auth/events/dispatcher.py:21` | 1 |
| `navigator_auth/handlers/client_access.py` | MODIFY | `class ClientAccessHandler(web.View, CorsViewMixin):` | `navigator_auth/handlers/client_access.py:53` | 1 |
| `navigator_auth/identities.py` | MODIFY | `class Identity(BaseModel):` | `navigator_auth/identities.py:185` | 1 |
| `navigator_auth/backends/external.py` | MODIFY | `async def validate_user_info(self, request: web.Request, user_id: Any, userdata: Any, token: str) -> dict:` | `navigator_auth/backends/external.py:1362` | 1 |
| `navigator_auth/backends/token.py` | MODIFY | `class TokenAuth(BaseAuthBackend):` | `navigator_auth/backends/token.py:56` | 1 |
| `navigator_auth/backends/basic.py` | MODIFY | `class BasicAuth(BaseAuthBackend):` | `navigator_auth/backends/basic.py:78` | 1 |
| `navigator_auth/backends/troc.py` | MODIFY | `class TrocToken(BaseAuthBackend):` | `navigator_auth/backends/troc.py:96` | 1 |
| `wiki/oauth2/oauth-clients.md` | MODIFY | `# OAuth2 clients and tenant ownership` | `wiki/oauth2/oauth-clients.md:6` | 1 |
| `tests/unit/migrations/test_oauth_clients_sql.py` | MODIFY | `def test_002_is_discovered_after_001() -> None:` | `tests/unit/migrations/test_oauth_clients_sql.py:38` | 1 |
| `tests/unit/migrations/test_oauth2_sql.py` | MODIFY | `async def test_oauth2_completion_live() -> None:` | `tests/unit/migrations/test_oauth2_sql.py:81` | 1 |
| `tests/test_resource_route_oauth_token.py` | MODIFY | `async def _issue(env, scope: str = SCOPE, resource: Optional[str] = None) -> dict:` | `tests/test_resource_route_oauth_token.py:352` | 1 |
| `tests/test_oauth2_mcp_conformance.py` | MODIFY | `async def _leg_consent(provider, params: dict):` | `tests/test_oauth2_mcp_conformance.py:441` | 1 |
| `tests/test_oauth2_grant_serialization.py` | MODIFY | `async def test_all_writers_store_envelope_v2():` | `tests/test_oauth2_grant_serialization.py:143` | 1 |
| `tests/test_oauth2_3lo_example.py` | MODIFY | `async def _login_and_get_tokens(client: TestClient, example: ModuleType) -> dict:` | `tests/test_oauth2_3lo_example.py:143` | 1 |
| `tests/test_oauth2_access_gate.py` | MODIFY | `class TestConsentEndpointIsGated:` | `tests/test_oauth2_access_gate.py:295` | 1 |
| `tests/test_oauth2_unknown_resource_owner.py` | MODIFY | `async def _wired(provider, user_from_id, params=None, action=None):` | `tests/test_oauth2_unknown_resource_owner.py:131` | 1 |
| `tests/test_oauth2_compliance_review.py` | MODIFY | `async def test_authorize_validates_target_before_redirecting(provider):` | `tests/test_oauth2_compliance_review.py:205` | 1 |
| `tests/conftest.py` | MODIFY | `class MemoryGrantStorage:` | `tests/conftest.py:212` | 1 |
| `tests/test_device_verification.py` | MODIFY | `class _MemGrantStorage:` | `tests/test_device_verification.py:66` | 1 |
| `tests/test_oauth2_introspection_device_integration.py` | MODIFY | `class _MemGrantStorage:` | `tests/test_oauth2_introspection_device_integration.py:98` | 1 |
| `navigator_auth/migrations/sql/oauth2/003_oauth_resources.sql` | CREATE | — | — | — |
| `navigator_auth/backends/oauth2/resources.py` | CREATE | — | — | — |
| `navigator_auth/backends/oauth2/resource_admin.py` | CREATE | — | — | — |
| `tests/test_oauth2_resource_policy.py` | CREATE | — | — | — |
| `tests/test_oauth2_resource_storage.py` | CREATE | — | — | — |
| `tests/test_oauth2_resource_audit.py` | CREATE | — | — | — |
| `tests/test_oauth2_resource_admin.py` | CREATE | — | — | — |
| `tests/test_oauth2_resource_consent.py` | CREATE | — | — | — |
| `tests/test_oauth2_resource_evidence.py` | CREATE | — | — | — |
| `tests/test_oauth2_local_session_identity.py` | CREATE | — | — | — |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow

- Keep application paths asynchronous. Validate data at each boundary, use frozen, explicit
  projections and typed models where established. Reuse existing CSRF, code-reuse and gate rules.
- Follow the target semantics of [RFC 8707 §2](https://www.rfc-editor.org/rfc/rfc8707.html#section-2)
  with this deployment's single-target policy. Preserve the consent limits in
  [RFC 9700 §4.14.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2).
- Use transaction-scoped [PostgreSQL advisory locks](https://www.postgresql.org/docs/current/explicit-locking.html#ADVISORY-LOCKS)
  and deterministic lock order. SQL and Redis are independent durability boundaries.
  Treat partially completed withdrawal as denied. Use bounded retries and no global scan.
- Keep secret-bearing input out of all audit transports, including tracing and exceptions.
  Apply the [OWASP logging exclusions](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude).

### Known Risks / Gotchas

| Risk | Required mitigation |
|---|---|
| Old writers discard fields | Upgrade registry first. Stage readers across all nodes, drain old writers, then enable new writes and approval forms. Require fresh review for in-flight forms without a handle. Preserve old no-target operation. |
| No durable client registration | Memory and Redis clients can lack a registration PK or tenant. In audit report unavailable binding. In enforce require authoritative same-tenant registration before any positive decision. Never infer a tenant from user input. |
| Mixed enforcement | Start in audit, inspect sanitized denials, provision exact targets and bindings, enable DCR gate and ceiling, exercise each grant then switch issuers together. Require downstream evidence after renewed login and rotation pass. Monitor until old access tokens expire. |
| Rollback | Revert to audit only as an explicit operational change coordinated with consumers. It stops producing proof. Never restore withdrawn bindings, disable existing validators, reinterpret legacy grants or reverse migrations to recover service. |
| Offline validation | Signed evidence remains readable until expiry. Only live checks observe withdrawal and current policy. Test full token lifetime boundaries and clock tolerance. |
| Cross-store concurrency | A client removal must not race a successful credential publication. Use locked authoritative reads, idempotent indexes and a durable cleanup state. On service loss surface the pending state and retain denial. |
| Sensitive audit values | Exercise known, unregistered and malformed URIs, identifiers, redirect query strings and driver errors. Use fingerprints only for correlation. Operators reconcile unknown targets with trusted client metadata before authorizing them. |

### External Dependencies

No new packages. Reuse the repository's existing Redis and PostgreSQL integrations through
`navigator_auth/backends/oauth2/code_backend.py:26` and `navigator_auth/backends/oauth2/provisioning.py:8`.
Telemetry continues to use the existing optional extra.

| Package | Version | Reason |
|---|---|---|
| aiohttp | >=3.9.5 | Handler and response contracts, `pyproject.toml:42` |
| asyncdb | >=2.8.0 | Existing runtime database pool, `pyproject.toml:51` |
| navigator-eventbus | >=0.4.1 | Lifecycle events, `pyproject.toml:55` |
| pydantic | >=2.12.5 | Grant and decision models, `pyproject.toml:57` |

## 8. Open Questions

All eight answers below are carried forward from proposal §5. No unresolved design questions remain.

### Original owner decisions

- [x] **Where is the list of resources a client may use registered?** — *Resolved*: resource registry tables
  (`oauth_resources` and `oauth_client_resources`).
  *Resolves claims*: C4
- [x] **How do self-registered clients get resources?** — *Resolved*: a deployment ceiling, empty by default.
  *Resolves claims*: C9
- [x] **How does enforcement roll out?** — *Resolved*: `OAUTH_RESOURCE_ENFORCEMENT = off | audit | enforce`;
  `audit` in 1.2, `enforce` by default in the next major; ai-parrot trusts the evidence only under `enforce`.
  *Resolves claims*: C1

### Resolved during review

- [x] **Evidence (C6).** Include signed tenant and resource evidence on successful targeted issuance
  under enforcement. Provide a live check for services requiring immediate withdrawal.
- [x] **Legacy consent (C2).** Require fresh consent per client and resource. Old records cover
  only requests without a target.
- [x] **Unbinding (C1).** Revoke access tokens and refresh chains for the affected pair. Offline
  verifiers observe expiration unless they also consult live state.
- [x] **Local identity (C8).** SAML uses external resolution. Anonymous users have no local account.
  Return a local integer only when resolved, otherwise `None`.
- [x] **Audit defaults (C7).** Enable lifecycle, refusal and would-be refusal events by default.
  Record successful issuance only when enabled.

## 9. Design Research Cross-Check

Status: skipped (proposal status is `review` and `sdd/config.json` sets `reviewer` to `none`).

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

## 10. Documentation

- **Policy**: required
- Update `wiki/oauth2/oauth-clients.md` with the registry, CLI examples, operator identity,
  exact target matching, static versus dynamic grants, opt-in device permission, gate precedence,
  the three modes and defaults, migration and rollback order, incident cleanup, audit key handling,
  safe event examples, legacy consent migration, live checks and offline expiry limits.
- Update `docs/migrations/README.md` with the 003 entry, prerequisites, read-only access and
  upgrade checks. Keep `tests/unit/migrations/test_docs_index.py:12` passing.
- Document `navigator_auth.backends.oauth2.backend.Oauth2Provider.check_resource_token`,
  `navigator_auth.abac.context.bearer_context_from_claims` and `navigator_auth.identities.local_user_id`.
  Include expected tenant and resource comparison, no-proof rejection, nullable IDs and the
  coordinated ai-parrot migration. Keep secrets and real credentials out of examples.

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-30 | Codex | Draft from the FEAT-152 proposal and seven resolved design findings. |
