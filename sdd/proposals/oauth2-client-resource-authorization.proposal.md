---
id: FEAT-152
title: Bind OAuth2 clients to registered resources, carry the resource in the device grant, and audit client lifecycle and issuance
slug: oauth2-client-resource-authorization
type: feature
mode: enrichment
status: review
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

The OAuth2 provider can mint a token for a requested resource without verifying client permission.
The device grant cannot carry that target, and consent records cannot distinguish scopes by resource.
FEAT-152 introduces tenant-scoped permissions, resource-specific consent and signed authorization
evidence for all grant types. It also defines revocation, redacted audit events and a local user ID
contract for session consumers. (F001–F009)

The rollout starts in `audit` mode. Only `enforce` can produce authorization evidence. The design
decisions are resolved in §5. Confidence remains medium pending integration tests with ai-parrot,
storage and audit sinks.

---

## 2. Codebase Findings

> All entries are grounded in the findings at `sdd/state/FEAT-152/findings/`. All paths are on `dev` at
> version 1.1.2, reviewed at commit `1caa4a5`.

### 2.1 Localization

| # | Path | Symbol | Lines | Role | Evidence |
|---|------|--------|-------|------|----------|
| 1 | `navigator_auth/backends/oauth2/backend.py` | `validate_resource_uri` | 287-302 | Checks URI structure and permits userinfo and queries | F001 |
| 2 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider.authorize` | 1966-1968, 2015-2035 | Accepts the resource; skips consent on scopes alone | F001, F002 |
| 3 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider._handle_authorization_code` | 2826-2845 | Compares targets only when the code already has one | F001 |
| 4 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider._handle_client_credentials` | 3172-3195 | Builds machine claims and mints for the requested resource | F001 |
| 5 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider._handle_refresh_token` | 3327-3384 | Builds fresh user claims and reuses the stored target without checking permission | F001 |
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
| 17 | `navigator_auth/backends/external.py` | `ExternalAuth.validate_user_info` | 1403-1423 | May fall back to a provider ID when the local field is missing | F009 |
| 18 | `navigator_auth/assets/templates/oauth/consent.html` | `consent.html` | 6-30 | Carries the resource in a hidden input; never shows it | F002 |
| 19 | `navigator_auth/backends/oauth2/code_backend.py` | `GrantStorage.save_grant` | 432-441 | Overwrites one consent per user and client | F002 |
| 20 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider._issue_code_tokens` | 2955-3045 | Mints code and device tokens and records their JTIs | F008 |
| 21 | `navigator_auth/backends/oauth2/models.py` | `OauthAccessTokenRecord` | 381-398 | Stores a JTI without its target | F008 |
| 22 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider._revoke_client_jtis` | 1566-1596 | Filters on client and user only | F008 |
| 23 | `navigator_auth/backends/oauth2/dcr.py` | `validate_redirect_uri` | 139-172 | Admits query parameters and userinfo | F005 |
| 24 | `navigator_auth/backends/oauth2/backend.py` | `Oauth2Provider._gate_applies` | 1436-1445 | Gate depends on global and client flags | F005 |
| 25 | `navigator_auth/backends/saml/sp.py` | `AbstractSAMLBackend.auth_callback` | 311-318 | Delegates identity resolution to ExternalAuth | F009 |
| 26 | `navigator_auth/backends/noauth.py` | `NoAuth.authenticate` | 55-65 | Creates a guest with a random identifier | F009 |
| 27 | `navigator_auth/backends/oauth2/client_backend.py` | `PostgresClientStorage.reap_unused_dcr_clients` | 337-384 | Returns a count without identifiers for audit | F005 |
| 28 | `navigator_auth/backends/oauth2/models.py` | `OauthRefreshToken` | 309-342 | Stores resource and public-device status | F003 |

### 2.2 Constraints Discovered

- **The audience does not prove permission.** Code exchange accepts a new target when the code has
  none. Refresh uses its stored target. Machine and refresh tokens are minted independently from
  code and device tokens. Each path needs an authorization decision and consistent evidence. (F001, F008)

- **Consent is stored per user and client.** The current save overwrites the previous scope list.
  Resource-specific scopes must survive both browser and device writes. (F002, F003)

- **The device grant rejects resources.** The carrier code has no resource, and the token step refuses a
  resource that does not match it. *Implication*: device tokens can never be audience-bound today; the
  resource has to enter at `device_authorization` and be shown to the user at verification. *Evidence*: F003

- **Dynamic registration is anonymous and open by default.** It never accepts a tenant from the request and
  limits scopes and optionally restricts redirect URIs. *Implication*: a self-registered client cannot be
  trusted to name its own resources; its resources must come from a deployment ceiling. *Evidence*: F005, F011

- **A resource registry exists only for introspection callers, in configuration.** It needs a restart to
  change and names the resource server, not the clients allowed to reach it. *Implication*: the new registry
  must not contradict it; the two should share one definition of a resource. *Evidence*: F006

- **Deactivating a client does not revoke its tokens.** *Implication*: removing a binding needs an explicit
  rule for tokens already issued. *Evidence*: F011

- **`AuditLog` has no generic event entry point and events require a user.** It records decisions and
  logins; typed events derive from `AuthUserEvent`. *Implication*: client-lifecycle audit needs a new event
  family and a new audit record shape, not just new call sites. *Evidence*: F007

- **Access-token records lack the target.** The current revocation sweep matches user and client.
  Targeted withdrawal requires a resource index covering machine credentials too. (F008)

- **Session identifiers differ by backend.** External resolution can fall back to a provider ID.
  SAML delegates to that flow. NoAuth creates a guest UUID without a local account. (F009)

### 2.3 Recent History (Relevant)

| Commit | Message | Relevance |
|--------|---------|-----------|
| `af51e88` | feat(oauth2-for-mcp-agents): TASK-044 — OAuth 2.1 / Claude conformance hardening | Introduced resource indicators (FEAT-095) |
| `cc49e2e` | fix(oauth2-outbound-identity): resolve the FEAT-142 ledger findings | Introspection resource registry (FEAT-142) |

No commit since relates clients to resources. *Evidence*: F010

---

## 3. Probable Scope

### What's New

#### Resource registry and authorization

Add `auth.oauth_resources` and `auth.oauth_client_resources` in an `oauth2` migration. Each resource has
an immutable owner tenant and exact HTTPS URI, a display name, an active flag and a device-grant flag.
Enforce uniqueness on `(tenant_id, URI)` and one binding per client registration and resource. Record
binding status, actor and time. Enforce tenant equality on writes and reads. An identical URI in another
tenant confers no rights. Without the registry, an audience still only identifies the requested target. (F004, F006)

One authorization helper evaluates the server-resolved client, tenant, target and grant origin at
authorization, consent submission, device request and approval, code or device exchange, refresh and
client credentials. Recheck immediately before minting. Require active registrations and resources,
and require device permission for device grants and their descendants, including confidential clients.
In `enforce`, refuse a disallowed target with `invalid_target`. Preserve existing gate denial
responses. On registry outage, fail closed before consuming the grant or minting a token. Existing authentication, grant, redirect, gate,
scope, PKCE and replay checks still apply in every mode. (F001, F003, F005)

| Client source | Effective resource permission in enforce mode |
|---|---|
| Static | Require an active explicit binding in the client's tenant. Missing or removed bindings deny access. |
| Dynamic (DCR) | The server assigns the tenant. Require the exact tenant and URI in the current `OAUTH_DCR_ALLOWED_RESOURCES` ceiling, empty by default. Never accept either from the registration body. |

For DCR, the ceiling grants access without provisioning individual rows. An explicit unbind persists a
denial that overrides the ceiling. Rebinding clears that denial only within the current ceiling.
Check the ceiling at issuance and refresh for existing clients too. Registration must not snapshot
permissions. Require a successful per-user gate check for resource-bound DCR grants in `enforce`.
Deny these grants if both gate switches are off or the gate is unavailable. Report a disabled gate
during rollout. Without these rules, a stale registration could retain withdrawn permissions. (F005, F006)

Add the operator commands `navauth oauth2 resource create | list | deactivate` and
`navauth oauth2 client list | show | deactivate | bind-resource | unbind-resource`. Include
`--resource` on `client create`. Validate the tenant and create the static client and bindings in one
transaction. Otherwise operators need direct SQL and lose the lifecycle audit trail. (F004, F011)

#### Consent and grant continuity

Store consented scopes by `(local user_id, client_uid, resource)`, with a separate bucket for no target.
Use the same storage contract for browser and device approvals. Atomic updates must preserve other targets.
Skip consent only for an unrevoked grant covering the requested scopes **on that target** and honor
`prompt=consent`. List the scopes for each resource. Keep client-wide revocation across every bucket
and associated refresh chain. An independent list of resources and scopes would combine rights the
user never approved. See [RFC 9700 §4.14.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2).
(F001, F002, F003)

Show the registered name and exact URI on both approval pages. In audit mode, label unknown targets
as unregistered and safely display only a validated, non-sensitive target. Bind the approval to the
server-validated request. Reject changes to client, resource or scopes between display and submission.
Never credit an undisplayed or redacted target with resource-specific consent.

Accept `resource` at `device_authorization`. Store it on the pending device code, show it at verification
and copy it into the approved carrier. Preserve target, consent provenance and device origin through
refresh rotation. Otherwise device tokens cannot replace the ai-parrot client list. (F003)

Omitting `resource` at exchange uses the stored value. Under `enforce`, a supplied value must
exactly match the code, device carrier or refresh token. Reject an added or changed target with
`invalid_target` even for a client allowed both resources. Reject malformed, empty or repeated
targets. Refresh may only narrow scopes. A grant without a target can still produce a marker-only
token, which never proves resource authorization.

Legacy consents cover only the no-target bucket. Prompt again once per client and resource. Mark new
resource grants with verifiable consent provenance. Under `enforce`, require fresh authorization for
old targeted codes and refresh chains lacking that provenance. A registry match alone cannot upgrade
an old grant. This protects the transition from `off` or `audit`. (F001, F002, F008)

#### Rollout and evidence for resource servers

| `OAUTH_RESOURCE_ENFORCEMENT` | New resource-policy checks | Signed evidence |
|---|---|---|
| `off` | Preserve existing issuance behavior without consulting the new policy. | Absent |
| `audit` (1.2 default) | Evaluate the policy, record would-be denials and allow otherwise valid requests. Distinguish lookup errors from denials. | Absent |
| `enforce` (next major default) | Require current permission and applicable resource consent for a targeted token. | Present only after success |

Compatibility modes preserve existing rejections. In `audit`, report attempts to add or change a
target even when compatibility allows issuance. New records must preserve the approved target
in every mode. If compatibility permits an unapproved target, the resulting chain
cannot carry proof or later qualify for a checked token without new authorization. Audit enables operators
to prepare bindings before enforcement without treating observed requests as approvals. (F001, F002)

All three mint sites use a common evidence builder with a fresh decision. Add a signed
`resource_authorization` claim containing `tenant_id` and the exact `resource` URI. Derive
`resource_authorized`, `tenant_id` and `resource` in `bearer_context_from_claims` only from a validated token
with well-formed evidence matching its audience. Absent or malformed evidence grants no assurance.
Consumers must check issuer, expected tenant, client, audience, scopes and token type. A positive flag
alone cannot distinguish tenants sharing a URI. (F006, F008)

| Mint site | Audience for a targeted token | Decision |
|---|---|---|
| `_issue_code_tokens` | `["user", resource]` | Check the approved code or device carrier and its origin. |
| `_handle_refresh_token` | `["user", resource]` | Reevaluate the stored grant and current policy on every rotation. Never copy old evidence. |
| `_handle_client_credentials` | `["app", resource]` | Check the authenticated client's target without user consent. |

Expose an optional live check for a validated token and the server's expected tenant and target.
Check current policy and revocation as well as signed evidence. Fail closed on unavailable state.
The lookup cannot promote a token issued without evidence. Without consistent proof, ai-parrot
cannot distinguish checked tokens after refresh or retire its device workaround safely. (F001, F008)

#### Selective revocation

Persist tenant, client UID and target with access-token JTIs and refresh records. Maintain a
target-specific index covering all users, rotations and machine JTIs with no user. Index before
returning tokens and expire entries with the credentials. Serialize issuance with unbinding or
use equivalent version checks so an in-flight mint cannot escape revocation. (F008, F011)

On unbind, deny future grants for that pair under enforcement and revoke all its indexed access
tokens and refresh chains. Apply the same cleanup to affected pairs on resource deactivation.
Preserve other resources and tenants. Make cleanup retryable, report partial failures and count
only confirmed revocations. Block rebinding until cleanup succeeds. Rebinding must never restore
revoked credentials. Records without a provable target cannot be selectively revoked. Require reauthorization for legacy
targeted refreshes and allow unindexed access tokens to expire without evidence. (F001, F008)

Offline JWT validation can only establish authorization at mint time. Services requiring immediate
withdrawal must use the live check on every request. Without the index the existing user/client
cascade cannot isolate a single resource or reliably cover machine tokens.

#### Local identity

Publish the integer `auth.users.user_id` as `user_id` on each locally resolved session user.
Expose a documented accessor returning that value or `None` for guests or unresolved identities. Derive it from the local record before
merging provider data. Never substitute a provider identifier, even a numeric one, or a guest UUID.
Keep `Identity.id` unchanged and preserve existing login failures. Otherwise consumers must guess
which identifier to use for local data. (F009)

#### OAuth2 audit

Enable lifecycle, consent, gate, refusal, would-be refusal and foreign introspection records by
default. Successful issuance is separately configurable and **off by default**. Disabling issuance
events must never suppress the other classes. Without refusal records operators cannot assess
rollout readiness. (F005, F007)

Project events through one allowlist before dispatch, logging, export or persistence. Use registered
resource IDs for known targets and a bounded keyed fingerprint for unregistered values. Strip URI
userinfo, omit query values and fragments, and fingerprint redirect URIs instead of retaining raw
paths. Never include request bodies, tokens, secrets, codes, raw exception text or arbitrary field
values. Use enumerated reasons and changed field names only. Follow
[OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude).
(F001, F005, F007)

Every event includes a timestamp and the server-resolved tenant when known. Use the safe projections
above for every target and redirect. Record system actors explicitly where there is no user.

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

### What Changes

| Area | Required changes | Evidence |
|---|---|---|
| OAuth2 provider | Apply the policy at each decision point above. Share evidence construction across all three mint sites. | F001, F003, F008 |
| Grant and token storage | Extend `OauthGrant`, `OauthDeviceCode`, `OauthRefreshToken` and `OauthAccessTokenRecord`. Update `GrantStorage`, grant listing, revocation and indexing. | F002, F003, F008 |
| Registration and CLI | Extend `build_parser` and static provisioning. Apply the server tenant and current ceiling to DCR. Return deleted UIDs and ages from the reaper for audit while preserving the public count. | F004, F005 |
| Bearer context and audit | Extend `bearer_context_from_claims` and `AuditLog`. Support typed OAuth2 events without a mandatory user. | F007, F008 |
| Approval pages | Show and bind the target on browser and device consent. | F002, F003 |
| Session users | Resolve local IDs consistently across local and external backends, including SAML. Handle anonymous sessions explicitly. | F009 |
| Operator documentation | Update `wiki/oauth2/oauth-clients.md` with provisioning, upgrade, audit, revocation and evidence examples. | F011 |

### What's Untouched (Non-Goals)

- No change in ai-parrot. Its follow-up is listed below, for its own repository.
- `Identity.id` keeps its current value on every backend.
- Keep existing `user` and `app` audience markers and their targeted list forms. Add one optional claim.
- No HTTP admin API for OAuth2 clients; operators use the CLI.
- Deferred: moving `OAUTH_INTROSPECTION_RESOURCES` into the registry — justified once the registry has run
  in `enforce` in production, so one table defines a resource for both purposes.
- Deferred: letting a dynamic registration request name its resources — justified only if a deployment
  needs per-client resources for self-registered clients, which the ceiling does not give.
- Deferred: per-resource scope ceilings — justified when two resources of one tenant need different scopes
  for the same client. Per-resource user consent is required independently of these ceilings.

### Patterns to Follow

- Ceilings for self-registered clients are deployment settings, as `OAUTH_DCR_ALLOWED_SCOPES` is. *Evidence*: F005
- Exact-URI rules for resources: HTTPS, no userinfo, query, fragment or wildcard, as `_introspection_registry`
  enforces. *Evidence*: F006
- Client facts for resource servers travel as claims and are republished by `bearer_context_from_claims`,
  as `client_type` is. *Evidence*: F008
- Static provisioning goes through `build_static_client` and `insert_oauth_client` on an admin connection.
  *Evidence*: F004

### Integration Risks

- **Upgrade order.** Install tables and new grant readers first. Run `audit`, review denials and
  lookup errors, then provision resources and bindings. Resolve DCR ceiling and gate configuration
  before enabling enforcement across issuers. Require reauthorization for legacy targeted grants.
  Switch consumers to required proof only after issuance and refresh tests pass. (F001, F005, F008)
- **Target comparison.** Register the exact URI advertised by protected resource metadata. Validate
  the canonical spelling at registration, then compare exactly throughout. Never silently equate
  distinct paths or trailing slashes at exchange. (F006)
- **Revocation visibility.** Measure the remaining offline exposure using the maximum access-token
  lifetime. Exercise cleanup retries and concurrent issuance before enabling enforcement. (F008)
- **Audit delivery.** Bound queues and writes, report lost events without exposing their payloads,
  and verify every configured sink before relying on audit data for rollout. (F007)

### Acceptance criteria for the specification

Each row resolves a proposal finding and describes the regression tests required during implementation.

| ID | Ledger issue | Required behavior |
|---|---|---|
| AC1 | `issue:71b0abdbf12e` | With A and B allowed, enforce rejects targetless → A and A → B exchanges with `invalid_target`. Omitting the target retains A. Cover code, device and refresh, including legacy grants without consent provenance. |
| AC2 | `issue:32d7f836e020` | Approve A/read in the browser and B/write on a device. A/write prompts again, A/read skips, and client-wide revoke clears both. Test legacy consent, concurrent writes, forced consent and altered submissions. |
| AC3 | `issue:d630ec948cdc` | Verify signed evidence and bearer context for code, device, refresh and machine tokens. Preserve user/app audiences. Test rotation, device permission withdrawal, malformed proof, wrong tenant, no target, off, audit and registry outage. |
| AC4 | `issue:f69b04f269ef` | Two tenants share a URI. A binding in one never authorizes the other. Test inactive resources, empty and reduced DCR ceilings, explicit unbind, gate disabled, and attempted rebind outside the ceiling. |
| AC5 | `issue:bfb76f9a8b1b` | Check every sink and error path for sensitive userinfo, query values, codes and tokens. Verify lifecycle and refusal defaults, audit-only denials, reaper identity and successful issuance opt-in. |
| AC6 | `issue:02cab07fc508` | Local and mapped SSO users including SAML return the local integer despite a different provider ID. Numeric provider IDs never substitute for missing local IDs. Guests return `None`. Preserve `Identity.id`. |
| AC7 | `issue:8d00523c39a1` | Unbind A during issuance. Online checks reject A across users, rotated refresh chains and machine JTIs. B stays valid. Test retry, rebind, deactivation, legacy records and the offline expiry window. |

### What ai-parrot can do afterwards

| ai-parrot issue | Delivered here | Follow-up in ai-parrot |
|---|---|---|
| `issue:5a354ef8d09f` | Enforced bindings and the evidence claim | Validate proof and expected tenant and target in `navigator_request_identity`. Test allowed and denied clients through refresh before closing. |
| `issue:b61844f4c23d` | `resource` in the device grant | Send `resource` from the CLI and UI. Retire `PARROT_AUTH_DEVICE_CLIENTS` after verifying enforced device issuance and rotation. |
| `issue:fb0475cfb6dd` | Local ID accessor | Use the accessor and handle `None` without falling back to provider IDs. |

---

## 4. Confidence Map

| ID | Claim | Evidence | Confidence | Reasoning |
|----|-------|----------|------------|-----------|
| C1 | No issuance path relates the client to the requested resource | F001 | high | Each path read directly |
| C2 | Consent does not display the resource or scope permissions by target | F002 | high | Code and template read directly |
| C3 | The device grant cannot produce an audience-bound token | F003 | high | Request, carrier and token step read directly |
| C4 | The client registry has no relation to resources and one CLI command | F004 | high | Table, model and parser read directly |
| C5 | No OAuth2 code path writes to the audit log | F007 | high | No reference to it under `backends/oauth2/` |
| C6 | An evidence claim is compatible with existing consumers | F008 | medium | Follows the `client_type` precedent; consumers outside this repository were not surveyed |
| C7 | The existing `AuditLog` sinks can carry OAuth2 records with a new record shape | F007 | medium | Sinks are generic, but only decision and login records exist today |
| C8 | SAML delegates to external resolution and NoAuth creates a guest | F009 | high | Both backend paths verified. A guest has no local account. |
| C9 | A tenant-scoped ceiling with gate approval supports self-registered MCP clients | F005 | medium | Matches the scope ceiling; not tested against a real connector |
| C10 | The registry can later absorb the introspection setting | F006 | low | Same URI rules, but that setting also binds a tenant and a caller; not designed here |

Distribution: **6** high, **3** medium, **1** low. The low claim supports only a deferred item.

---

## 5. Open Questions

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

No unresolved proposal questions remain. Implementation and integration tests are pending.

---

## 6. Recommended Next Step

**`/sdd-spec FEAT-152`** should carry AC1–AC7 into the specification, including the upgrade sequence,
cross-tenant tests, revocation races and the contract consumed by ai-parrot.

---

## 7. Research Audit

| Artifact | Path |
|----------|------|
| State checkpoints | `sdd/state/FEAT-152/state.json` |
| Source (raw) | `sdd/state/FEAT-152/source.md` |
| Research plan | `sdd/state/FEAT-152/research_plan.json` |
| Findings (digests) | `sdd/state/FEAT-152/findings/F001-*.md` … `F011-*.md` |
| Synthesis (JSON) | `sdd/state/FEAT-152/synthesis.json` |

The original research used the `default` profile and ran sequentially.

- Files read: 16 / 40
- Grep calls: 14 / 25
- Git calls: 3 / 10
- Truncated: **no**

The initial run skipped the plan gate and expert consultation. The review checked citations inline.

**Mode determination**: `auto` → `enrichment` (the request asks for new capability).

---

## 8. Provenance

| Field | Value |
|-------|-------|
| Generated by | `/sdd-proposal`, run by hand from an ai-parrot session |
| Schema versions | state=1.0, synthesis=1.0, research_plan=1.0 |
| Operator | Jesus Lara, with Claude |
| Review revision | Codex, 2026-12-30. Updated findings and synthesis after review against `1caa4a5`. See AC1–AC7 for ledger traceability. |
