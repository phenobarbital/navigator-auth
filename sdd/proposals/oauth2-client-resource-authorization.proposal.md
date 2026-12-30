---
id: FEAT-152
title: Bind OAuth2 clients to registered resources, carry the resource in the device grant, and audit client lifecycle and issuance
slug: oauth2-client-resource-authorization
type: feature
mode: enrichment
status: discussion
source:
  kind: inline
  jira_key: null
  jira_url: null
  fetched_at: 2026-12-30
  summary_oneline: Bind OAuth2 clients to registered resources, carry resource in the device grant, audit client lifecycle and issuance
overall_confidence: medium
base_branch: dev
projects: []
tags: [oauth2, resource-indicators, device-grant, dcr, audit, identity]
research_state: sdd/state/FEAT-152/
created: 2026-12-30
updated: 2026-12-30
---

# FEAT-152 — Client-to-resource authorization, device-grant resources and OAuth2 audit

> **Mode**: enrichment
> **Confidence**: medium
> **Source**: `inline`
> **Audit**: [`sdd/state/FEAT-152/`](../state/FEAT-152/)

---

## 0. Origin

The full source is at `sdd/state/FEAT-152/source.md`.

> Write a proposal for the changes navigator-auth needs so that three critical ai-parrot issues
> (FEAT-1089) can be closed, including the audit and the registration nuances of OAuth clients.

The three ai-parrot issues:

| Issue | Problem seen from the resource server | State in ai-parrot |
|---|---|---|
| `issue:5a354ef8d09f` | A delegated token is accepted without proof that its client may use the resource | Open. The owner decided the proof must come from navigator-auth |
| `issue:b61844f4c23d` | Device logins get 401 on every protected route, because device tokens carry `aud="user"` | Worked around with a host list of client ids (`PARROT_AUTH_DEVICE_CLIENTS`) |
| `issue:fb0475cfb6dd` | SSO users get 401, because `user.id` is the provider's account id | Fixed locally by preferring `user_id` |

**Initial signals** (extracted, not interpreted):
- Verbs: "bind", "audit", "register" → new capability, not a bug in existing behavior.
- Named entities: `resource` (RFC 8707), device grant (RFC 8628), dynamic client registration (RFC 7591), `auth.oauth_clients`, `AuditLog`.
- Acceptance criteria provided: no. Three owner decisions were given (§5).

---

## 1. Synthesis Summary

navigator-auth accepts any well-formed `resource` from any client and binds it into the token audience, so
the audience proves only what the client asked for, not what it was allowed to ask for. The device grant has
no `resource` at all, and consent, grant records and the consent page ignore it. Nothing in the OAuth2
backend reaches the audit log: registrations, consents, issued tokens and refusals leave at most a log line.
This proposal adds a resource registry with client bindings, enforces it on every issuance path behind an
`off | audit | enforce` setting, carries `resource` through the device grant, gives resource servers
evidence they can check, and audits the client lifecycle and issuance. It also fixes the contract for the
local user id on session users. Confidence is medium: the gaps are confirmed in code, but the evidence
format for resource servers and the treatment of existing consents are still open.

---

## 2. Codebase Findings

> All entries are grounded in the findings at `sdd/state/FEAT-152/findings/`. All paths are on `dev` at
> version 1.1.2.

### 2.1 Localization

| # | Path | Symbol | Lines | Role | Evidence |
|---|------|--------|-------|------|----------|
| 1 | `navigator_auth/backends/oauth2/backend.py` | `validate_resource_uri` | 287-300 | The only check on a resource indicator: URI format | F001 |
| 2 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider.authorize` | 1966-1968, 2015-2035 | Accepts the resource; skips consent on scopes alone | F001, F002 |
| 3 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider._handle_authorization_code` | 2826-2845 | Matches the token request's resource to the code's | F001 |
| 4 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider._handle_client_credentials` | 3181-3194 | Takes the resource straight off the request | F001 |
| 5 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider._handle_refresh_token` | 3348-3384 | Re-mints with the stored resource, no re-check | F001 |
| 6 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider.device_authorization` | 4098-4215 | Device request: no resource parameter | F003 |
| 7 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider._approve_device_code` | 4480-4502 | Builds the device carrier code without a resource | F003 |
| 8 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider._handle_device_code` | 3501-3507 | Refuses any resource on the device token request | F003 |
| 9 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider.register` | 1800-1876 | Dynamic registration; one log line as its only trace | F005 |
| 10 | `navigator_auth/backends/oauth2/backend.py` | `_introspection_registry`, `Oauth2Provider._authorized_resource` | 217-284, 3793-3844 | Existing config-only binding of a resource server to its resource | F006 |
| 11 | `navigator_auth/backends/oauth2/models.py` | `OauthGrant`, `OauthDeviceCode`, `OAuthClient` | 358-373, 441-481, 72-110 | Records that lack a resource | F002, F003, F004 |
| 12 | `navigator_auth/migrations/sql/oauth2/002_oauth_clients.sql` | `oauth_clients` | 28-49 | Client table: no relation to resources | F004 |
| 13 | `navigator_auth/backends/oauth2/provisioning.py`, `navigator_auth/migrations/cli.py` | `build_static_client`, `build_parser` | 38-158, 46-58 | The only operator command: `navauth oauth2 client create` | F004 |
| 14 | `navigator_auth/abac/audit.py` | `AuditLog` | 470-1009 | Audit sinks for decisions and logins; unused by OAuth2 | F007 |
| 15 | `navigator_auth/events/types.py` | `AuthUserEvent` | 23-90 | Typed events, all requiring a `user_id` | F007 |
| 16 | `navigator_auth/abac/context.py` | `bearer_context_from_claims` | 86-113 | Request-local facts a resource server reads in-process | F008 |
| 17 | `navigator_auth/backends/external.py` | `ExternalAuth.validate_user_info` | 1403-1423 | Publishes the local id as `user_id`; `id` stays the provider's | F009 |
| 18 | `navigator_auth/assets/templates/oauth/consent.html` | `consent.html` | 6-30 | Carries the resource in a hidden input; never shows it | F002 |

### 2.2 Constraints Discovered

- **The audience is a request echo.** Every issuance path binds the requested resource into `aud` after a
  format check. *Implication*: a resource server that checks `aud` learns nothing about the client's right
  to that resource; the binding must be enforced where the token is minted. *Evidence*: F001

- **Consent is keyed by user, client and scopes.** A user who consented to a client for one resource is
  silently treated as having consented for every other resource. *Implication*: grant records and the
  consent-skip must include the resource, and the page must show it. *Evidence*: F002

- **The device grant rejects resources.** The carrier code has no resource, and the token step refuses a
  resource that does not match it. *Implication*: device tokens can never be audience-bound today; the
  resource has to enter at `device_authorization` and be shown to the user at verification. *Evidence*: F003

- **Dynamic registration is anonymous and open by default.** It never accepts a tenant from the request and
  uses deployment ceilings for scopes and redirect URIs. *Implication*: a self-registered client cannot be
  trusted to name its own resources; its resources must come from a deployment ceiling. *Evidence*: F005, F011

- **A resource registry exists only for introspection callers, in configuration.** It needs a restart to
  change and names the resource server, not the clients allowed to reach it. *Implication*: the new registry
  must not contradict it; the two should share one definition of a resource. *Evidence*: F006

- **Deactivating a client does not revoke its tokens.** *Implication*: removing a binding needs an explicit
  rule for tokens already issued. *Evidence*: F011

- **`AuditLog` has no generic event entry point and events require a user.** It records decisions and
  logins; typed events derive from `AuthUserEvent`. *Implication*: client-lifecycle audit needs a new event
  family and a new audit record shape, not just new call sites. *Evidence*: F007

- **Tokens already carry client facts as claims.** `client_type` was added so resource servers can refuse
  public clients. *Implication*: adding one more claim follows an accepted pattern and does not break
  existing consumers. *Evidence*: F008

- **`Identity.id` differs by backend.** It is the local id on BasicAuth and the provider's account id on
  external backends. *Implication*: changing `id` is a breaking change; the safe fix is to guarantee
  `user_id`. *Evidence*: F009

### 2.3 Recent History (Relevant)

| Commit | Message | Relevance |
|--------|---------|-----------|
| `af51e88` | feat(oauth2-for-mcp-agents): TASK-044 — OAuth 2.1 / Claude conformance hardening | Introduced resource indicators (FEAT-095) |
| `cc49e2e` | fix(oauth2-outbound-identity): resolve the FEAT-142 ledger findings | Introspection resource registry (FEAT-142) |

No commit since relates clients to resources. *Evidence*: F010

---

## 3. Probable Scope

### What's New

- **Resource registry** — two tables in a new `oauth2` migration. `auth.oauth_resources`: exact HTTPS URI,
  owning tenant, name, active flag, and whether the device grant may target it. `auth.oauth_client_resources`:
  one row per client and resource, with who granted it and when, and a status. *If not built*: there is
  nothing to enforce against, and `issue:5a354ef8d09f` stays open.

- **One authorization check on every issuance path** — a single helper answers "may this client get a token
  for this resource?" and is called by `authorize`, the consent submission, the code exchange, the refresh
  grant, `client_credentials` and the device grant. A refusal is `invalid_target`. *If not built*: one
  unguarded path is enough to mint the token the others refuse.

- **`OAUTH_RESOURCE_ENFORCEMENT = off | audit | enforce`** — `audit` issues the token and records the request
  that `enforce` would refuse. Version 1.2 ships with `audit`; the next major defaults to `enforce`.
  *If not built*: enforcement breaks every client that sends `resource` today, including the ai-parrot MCP
  mounts, on upgrade.

- **Evidence for resource servers** — a token minted under `enforce` after a passed check carries a claim
  saying so, and `bearer_context_from_claims` publishes it with the resource. A public function answers the
  same question from the registry for a resource server that wants a per-request check. *If not built*:
  ai-parrot cannot tell a checked token from one minted under `off` or `audit`, and cannot close its issue.

- **`resource` in the device grant** — accepted and checked at `device_authorization`, stored on the device
  code, shown on the verification page, copied to the carrier code and bound into `aud`. Only resources that
  allow the device grant qualify. *If not built*: device tokens stay `aud="user"`, and ai-parrot keeps its
  host-listed workaround for `issue:b61844f4c23d`.

- **Consent that names the resource** — the consent and device verification pages show the resource's
  registered name and URI; `OauthGrant` records the resources consented to; the consent-skip requires the
  requested resource to be among them. *If not built*: one consent keeps covering every resource the client
  is bound to.

- **Deployment ceiling for self-registered clients** — `OAUTH_DCR_ALLOWED_RESOURCES`, empty by default,
  lists the resources any dynamically registered client may request. The registration request never names
  resources. The per-user access gate still applies. *If not built*: MCP connectors that self-register can
  get no resource token under `enforce`.

- **Operator commands for clients and resources** — `navauth oauth2 resource create | list | deactivate`,
  `navauth oauth2 client list | show | deactivate | bind-resource | unbind-resource`, and `--resource` on
  `client create`. *If not built*: bindings can only be made by hand-written SQL, which leaves no audit
  record.

- **OAuth2 audit records** — see the table below. *If not built*: there is no record of who registered or
  bound a client, and no evidence from `audit` mode to drive the rollout.

- **A guaranteed local user id** — every backend publishes the local `auth.users.user_id` as `user_id` on
  the session user, with a documented accessor; `Identity.id` is unchanged. *If not built*: each consumer
  keeps guessing between `id` and `user_id`, as ai-parrot did in `issue:fb0475cfb6dd`.

**Audit records proposed** (none exists today, F007). No record ever contains a token, secret or code.

| Event | Recorded fields | Emitted by |
|---|---|---|
| Client registered | client uid, tenant, source (`static` or `dcr`), type, grant types, scopes, redirect URIs, actor or source IP | CLI, `register` |
| Client changed or deactivated | client uid, changed fields, actor | CLI |
| Unused self-registered client reaped | client uid, age | `reap_unused_dcr_clients` |
| Resource created, changed or deactivated | resource URI, tenant, actor | CLI |
| Binding granted or removed | client uid, resource, actor, tokens revoked | CLI |
| Access gate granted or revoked | user, client uid, actor | access-gate handlers |
| Consent granted or revoked | user, client uid, scopes, resource | `consent`, `revoke_grant`, device verification |
| Token issued | grant type, client uid, user, scopes, resource, `jti`, enforcement mode | all issuance paths |
| Issuance refused | grant type, client uid, reason (`invalid_target`, `invalid_scope`, gate, …) | all issuance paths |
| Would be refused (`audit` mode) | client uid, resource, grant type | the authorization check |
| Foreign introspection answered | caller uid, token client uid, resource, result | `introspect` |

### What Changes

- **`navigator_auth/backends/oauth2/backend.py`::`Oauth2Provider.authorize`** — check the binding next to
  the format check; include the resource in the consent-skip. *Evidence*: F001, F002
- **`…/backend.py`::`_handle_authorization_code`, `_handle_refresh_token`, `_handle_client_credentials`** —
  call the same check before minting; a refresh re-checks, so a removed binding stops renewals. *Evidence*: F001
- **`…/backend.py`::`device_authorization`, `_approve_device_code`, `_handle_device_code`, `device_verification`** —
  accept, store, show and carry the resource. *Evidence*: F003
- **`…/backend.py`::`_issue_code_tokens`** — add the evidence claim. *Evidence*: F008
- **`…/backend.py`::`register`** — apply the resource ceiling and emit the audit record. *Evidence*: F005
- **`navigator_auth/backends/oauth2/models.py`::`OauthGrant`, `OauthDeviceCode`** — add the resource
  fields. *Evidence*: F002, F003
- **`navigator_auth/abac/context.py`::`bearer_context_from_claims`** — publish the resource and the evidence
  flag. *Evidence*: F008
- **`navigator_auth/abac/audit.py`::`AuditLog`** — a record shape and entry point for OAuth2 events.
  *Evidence*: F007
- **`navigator_auth/events/types.py`** — an event family that does not require a user. *Evidence*: F007
- **`navigator_auth/migrations/cli.py`::`build_parser`**, **`…/provisioning.py`** — the new commands.
  *Evidence*: F004
- **`navigator_auth/assets/templates/oauth/consent.html`** and the device verification template — show the
  resource. *Evidence*: F002
- **`navigator_auth/backends/external.py`** and the other backends — guarantee `user_id`. *Evidence*: F009
- **`wiki/oauth2/oauth-clients.md`** — document resources, bindings, the mode setting and the upgrade steps.
  *Evidence*: F011

### What's Untouched (Non-Goals)

- No change in ai-parrot. Its follow-up is listed below, for its own repository.
- `Identity.id` keeps its current value on every backend.
- The token format stays compatible: one added claim; `aud` keeps its `["user", resource]` shape.
- No HTTP admin API for OAuth2 clients; operators use the CLI.
- Deferred: moving `OAUTH_INTROSPECTION_RESOURCES` into the registry — justified once the registry has run
  in `enforce` in production, so one table defines a resource for both purposes.
- Deferred: letting a dynamic registration request name its resources — justified only if a deployment
  needs per-client resources for self-registered clients, which the ceiling does not give.
- Deferred: per-resource scope ceilings — justified when two resources of one tenant need different scopes
  for the same client.

### Patterns to Follow

- Ceilings for self-registered clients are deployment settings, as `OAUTH_DCR_ALLOWED_SCOPES` is. *Evidence*: F005
- Exact-URI rules for resources: HTTPS, no userinfo, query, fragment or wildcard, as `_introspection_registry`
  enforces. *Evidence*: F006
- Client facts for resource servers travel as claims and are republished by `bearer_context_from_claims`,
  as `client_type` is. *Evidence*: F008
- Static provisioning goes through `build_static_client` and `insert_oauth_client` on an admin connection.
  *Evidence*: F004

### Integration Risks

- **Existing clients have no bindings.** Under `enforce`, each one that sends `resource` is refused.
  *Mitigation*: ship `audit` first; the "would be refused" records list exactly the bindings to create.
  *Evidence*: F001
- **Existing consents predate resources.** Treating them as covering no resource re-prompts every user once;
  treating them as covering all keeps the gap for old grants. *Mitigation*: decide in the spec (§5).
  *Evidence*: F002
- **A removed binding leaves live tokens.** Access tokens stay valid until they expire. *Mitigation*: revoke
  the client's tokens for that resource when a binding is removed, as the access-gate revocation already
  cascades; decide in the spec (§5). *Evidence*: F011
- **URI comparison.** Resource metadata strips a trailing slash; the check must compare the same canonical
  form everywhere or valid clients are refused. *Evidence*: F006
- **Audit volume.** A record per issued token is far more traffic than today's audit log carries.
  *Mitigation*: a setting to switch issuance records off, as login successes have. *Evidence*: F007
- **Backends not read.** SAML and NoAuth were not checked for a local `user_id`. *Evidence*: F009

### What ai-parrot can do afterwards

| ai-parrot issue | Delivered here | Follow-up in ai-parrot |
|---|---|---|
| `issue:5a354ef8d09f` | Enforced bindings and the evidence claim | Require the evidence in `navigator_request_identity`; add the authorized-versus-unauthorized client test; close the issue |
| `issue:b61844f4c23d` | `resource` in the device grant | Send `resource` from the CLI and UI; retire `PARROT_AUTH_DEVICE_CLIENTS` |
| `issue:fb0475cfb6dd` | Guaranteed `user_id` | Replace its attribute-order heuristic with the documented accessor |

---

## 4. Confidence Map

| ID | Claim | Evidence | Confidence | Reasoning |
|----|-------|----------|------------|-----------|
| C1 | No issuance path relates the client to the requested resource | F001 | high | Each path read directly |
| C2 | Consent, grant records and the consent page ignore the resource | F002 | high | Code and template read directly |
| C3 | The device grant cannot produce an audience-bound token | F003 | high | Request, carrier and token step read directly |
| C4 | The client registry has no relation to resources and one CLI command | F004 | high | Table, model and parser read directly |
| C5 | No OAuth2 code path writes to the audit log | F007 | high | No reference to it under `backends/oauth2/` |
| C6 | An evidence claim is compatible with existing consumers | F008 | medium | Follows the `client_type` precedent; consumers outside this repository were not surveyed |
| C7 | The existing `AuditLog` sinks can carry OAuth2 records with a new record shape | F007 | medium | Sinks are generic, but only decision and login records exist today |
| C8 | Guaranteeing `user_id` on every backend is non-breaking | F009 | medium | True for the backends read; SAML and NoAuth unread |
| C9 | A deployment ceiling is enough for self-registered MCP clients | F005 | medium | Matches the scope ceiling; not tested against a real connector |
| C10 | The registry can later absorb the introspection setting | F006 | low | Same URI rules, but that setting also binds a tenant and a caller; not designed here |

Distribution: **5** high, **4** medium, **1** low. The low claim supports only a deferred item.

---

## 5. Open Questions

### Resolved (during proposal phase)

- [x] **Where is the list of resources a client may use registered?** — *Resolved*: resource registry tables
  (`oauth_resources` plus a client-to-resource binding table), not a column on the client.
  *Resolves claims*: C4
- [x] **How do self-registered clients get resources?** — *Resolved*: a deployment ceiling, empty by default.
  *Resolves claims*: C9
- [x] **How does enforcement roll out?** — *Resolved*: `OAUTH_RESOURCE_ENFORCEMENT = off | audit | enforce`;
  `audit` in 1.2, `enforce` by default in the next major; ai-parrot trusts the evidence only under `enforce`.
  *Resolves claims*: C1

### Unresolved (defer to spec)

- [ ] **What form does the evidence for resource servers take?** — *Owner*: tbd. *Blocks claims*: C6
  *Plausible answers*: a) a claim set at mint, republished in the bearer context · b) a registry lookup per
  request · c) both — the claim for the common case, the lookup for servers that must see a removed binding
  at once (proposed).
- [ ] **Do consents given before this change cover any resource?** — *Owner*: tbd. *Blocks claims*: C2
  *Plausible answers*: a) none — every user is asked once more per client and resource (proposed) ·
  b) all resources the client is bound to at upgrade.
- [ ] **Does removing a binding revoke tokens already issued for it?** — *Owner*: tbd. *Blocks claims*: C1
  *Plausible answers*: a) yes, access and refresh tokens (proposed) · b) refresh tokens only; access tokens
  expire on their own.
- [ ] **Do SAML and NoAuth publish a local `user_id`?** — *Owner*: spec author, by reading the code.
  *Blocks claims*: C8
- [ ] **Is every issued token audited, or only refusals and lifecycle changes by default?** — *Owner*: tbd.
  *Blocks claims*: C7
  *Plausible answers*: a) lifecycle and refusals always, issuance behind a setting that is off by default
  (proposed) · b) everything, always.

---

## 6. Recommended Next Step

**`/sdd-spec FEAT-152`** — *Rationale*: the gaps are confirmed in code (C1–C5) and the three structural
decisions are made. The open questions are choices between named alternatives that a spec can settle.

### Alternatives

- **`/sdd-brainstorm FEAT-152`** — if the evidence format for resource servers needs a wider comparison
  before it is fixed.
- **Split into two features** — the guaranteed `user_id` and the OAuth2 audit records do not depend on the
  registry and could ship first.

---

## 7. Research Audit

| Artifact | Path |
|----------|------|
| State checkpoints | `sdd/state/FEAT-152/state.json` |
| Source (raw) | `sdd/state/FEAT-152/source.md` |
| Research plan | `sdd/state/FEAT-152/research_plan.json` |
| Findings (digests) | `sdd/state/FEAT-152/findings/F001-*.md` … `F011-*.md` |
| Synthesis (JSON) | `sdd/state/FEAT-152/synthesis.json` |

**Budget consumed** (profile `default`, run sequentially):
- Files read: 16 / 40
- Grep calls: 14 / 25
- Git calls: 3 / 10
- Truncated: **no**

**Not done**: the plan gate was skipped, the citation probe ran inline on the lines read rather than through
the probe agent, and no expert consultation ran.

**Mode determination**: `auto` → `enrichment` (the request asks for new capability).

---

## 8. Provenance

| Field | Value |
|-------|-------|
| Generated by | `/sdd-proposal`, run by hand from an ai-parrot session |
| Schema versions | state=1.0, synthesis=1.0, research_plan=1.0 |
| Operator | Jesus Lara, with Claude |
