---
type: feature
base_branch: dev
projects: [oauth2, identity]
tags: [oauth2-client, identity-vault, pkce, device-grant, token-introspection, mcp]
docs:
  policy: required
  pages: [wiki/oauth2/outbound-identity.md, wiki/oauth2/resource-introspection.md]
  api_modules: [navigator_auth.oauth2, navigator_auth.identity.store]
---

# Feature Specification: Shared outbound OAuth2 manager, identity grants and resource server introspection

**Feature ID**: FEAT-142
**Date**: 2026-12-27
**Author**: Jesus Lara (drafted with Codex)
**Status**: approved
**Target version**: unreleased

## 1. Motivation & Business Requirements

### Problem Statement

AI-Parrot manages delegated credentials for tools. Navigator already links external accounts and refreshes grants. A shared database alone still leaves two implementations of client requests, account replacement, refresh serialization and error handling. A separate interoperability issue affects incoming MCP requests. A confidential resource server cannot introspect an access token issued to a public PKCE client using its own credentials under the same-client restriction.

### Goals

1. **Phase 1**. Move the reusable `StandardOAuth2Manager` into navigator-auth. Provide a supported import for async consumers, descriptor-driven authorization code with S256, device authorization, refresh and remote revocation.
2. **Phase 2**. Give applications a public IdentityStore API for durable grants, account choice, renewal and disconnect. Preserve existing login and linked accounts. Ensure one refresh owner across workers.
3. **Phase 3**. Let explicitly registered confidential resource servers introspect foreign OAuth access tokens for their exact audience. Preserve normal same-client and refresh-token rules.

### Non-Goals (explicitly out of scope)

- Deferred: AI-Parrot adoption, including its import shim, channel mapping, events, UI, PBAC, MCP discovery and cache settings. A consumer release follows publication of this API.
- Deferred: conversion of provider-specific login implementations such as MSAL and vendor-specific Jira site discovery. This release shares generic operations and exposes hooks.
- Deferred: dynamic registration of resource servers, a new token issuer, changes to DCR privileges, new grants for machine impersonation and changes to JWT signing or JWKS.

## Governing Decisions

Decision audit not configured in this repository.

## 2. Architectural Design

### Overview

This is **navigator-auth/FEAT-142**. All edit sites and ID reservations belong to navigator-auth. A separate AI-Parrot adoption spec uses the AI-Parrot ledger.

The outbound client acts for a local user authorizing an external service. The inbound authorization server issues Navigator tokens. The two directions have distinct clients, endpoints and token stores. Never send an inbound bearer token to a downstream provider.

### Component Diagram

```text
Trusted application (authenticated user, channel binding, permission decision)
  -> navigator_auth.oauth2.StandardOAuth2Manager
       -> IdentityFlowStore (temporary authorization transaction)
       -> external provider (code or device grant, refresh, revoke)
       -> IdentityStore (sealed persistent credential, exact account)
                         ^ shared account lock and refresh logic
       ExternalAuth -----+

Public PKCE client -> Navigator authorization server -> access token for R
Resource server R -> POST /oauth2/introspect using R's own credentials
                  -> client registry + audience policy + live token and owner checks
```

### Integration Points

| Existing component | Integration type | Contract |
|---|---|---|
| AI-Parrot, reference snapshot `388a90444e` | Extract upstream | Port the reusable behavior in `parrot/auth/oauth2/descriptor.py:163-409`, `oauth2_base.py:415-578,858-914` and `oauth2/device_code.py:85-183` under its core source root. No imports from Parrot, no external path or dependency at runtime. |
| ExternalAuth | Share | Preserve login redirects, browser binding, session projection, link flows and provider overrides. Extract common form construction and token normalization from generic link exchange/refresh for reuse by the manager. Keep login and identity scopes distinct. |
| Identity Vault | Extend | Replace the need for downstream private SQL and cipher calls. Keep account selection in the application via an explicit account reference. |
| Oauth2Provider | Extend | Add one opt-in branch at the existing confidential-client introspection boundary. No new endpoint. |

### Data Models

- `OAuth2ProviderDescriptor` is a strict, frozen Pydantic model. Required fields are `provider_id`, `display_name`, `authorization_url`, `token_url` and `default_scopes`. Optional fields are `client_type` (confidential by default or public), `pkce` (required by default, optional still sends S256, none only for an explicitly configured confidential provider), `revoke_url`, `device_authorization_url`, `extra_authorize_params`, `identity_probe` and `post_exchange`. A probe accepts `url`, `account_id_path`, optional `display_name_path` and `email_path` with dotted JSON paths and non-negative list indexes. Resolve hook names against a caller-supplied mapping of async callables only. Keep UI, toolkit, channel and PBAC descriptor fields in the consumer adapter.
- The manager receives credentials separately from deployment configuration. Public clients omit the secret. Reject embedded secrets, duplicate IDs, unknown hooks, invalid endpoints and overrides of protocol fields before network I/O. Load pre-parsed mappings, including mappings from the host's YAML loader. Preserve YAML support without adding a parser dependency. Restrict provider URLs to configured HTTPS endpoints without userinfo or fragments. Disable automatic redirects on back-channel calls. Validate the configured callback URI and use it unchanged.
- `TokenResponse` remains the internal normalized token. Keep raw tokens, verifier, state, secrets and device code out of logs, exceptions, events, public status and metadata. Application callbacks receive the verified account ID and an allowlisted metadata mapping. Trusted in-process grant retrieval alone may expose the credential. Never persist `raw`. Preserve granted scopes, absolute UTC expiry and rotation. Reject unusable responses before writing.
- A delegated grant belongs to one local user, a fixed provider registration and a verified external account. Allocate a distinct provider ID per issuer/client/tenant binding and purpose. Never alias login and tool grants implicitly. The host resolves the local owner and tenant from authenticated context. A channel ID, caller-submitted tenant or email alone cannot select an account. If multiple accounts exist, the host retains the selected reference and passes it explicitly. Switching A to B leaves A untouched until explicitly disconnected.
- `OAUTH_INTROSPECTION_RESOURCES` is an operator-only JSON list of records with `client_uid` (nonempty string), `tenant_id` (positive integer) and `resource` (exact absolute HTTPS URI). Default empty. Validate at provider setup, including settings overrides. Reject malformed, duplicate or conflicting entries, wildcards, userinfo, query and fragment. Bind one resource and tenant per introspecting client. Compare exact strings, including trailing slash. Changing the list requires restarting workers. No DCR input, request parameter or token claim can register a resource server.

### New Public Interfaces

Stable imports are `from navigator_auth.oauth2 import StandardOAuth2Manager, OAuth2ProviderDescriptor, OAuth2ClientError` and the existing `from navigator_auth.identity.store import IdentityStore`. The client works with a caller-owned aiohttp session outside an AuthHandler or web application. A supplied session must be dedicated to the provider, with no ambient authorization or cookies. The manager never closes caller-owned resources. User approvals, scopes and account selection remain explicit inputs. AI-Parrot will need an adapter for its current constructor.

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: Outbound manager | R7 | IdentityFlowStore.getdel verified: `navigator_auth/identity/flow_store.py:33`. Does NOT Exist `StandardOAuth2Manager` (query: `rg 'class StandardOAuth2Manager' navigator_auth`) | Goal 1, AC 1–3 | Shared client, descriptor and device polling | ~430 |
| M2: Grant lifecycle | R7 | IdentityStore.refresh_lock verified: `navigator_auth/identity/store.py:270`. Does NOT Exist `save_delegated_grant` (query: `rg 'def save_delegated_grant' navigator_auth`) | Goal 2, AC 4–6 | Public account operations, shared refresh and manager binding | ~210 |
| M3: Resource introspection | R7 | Oauth2Provider.introspect verified: `navigator_auth/backends/oauth2/backend.py:3638`. Does NOT Exist `OAUTH_INTROSPECTION_RESOURCES` (query: `rg OAUTH_INTROSPECTION_RESOURCES navigator_auth`) | Goal 3, AC 7–9 | Policy validation, authorization and response projection | ~145 |

Totals: 3 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 0 · new 3 · deferred 3 · est. new LOC 785

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | no | S256, one-use state, typed failures and device flow below | Security review of callback and secret handling |
| M2 | no | Exact-account lookup and locked writes | Atomicity across consumers and failure recovery |
| M3 | no | Same-client default, foreign resource policy and response matrix | Cross-client disclosure boundary |

### Module 1: Outbound manager

- **Path**: `navigator_auth/oauth2.py`, `navigator_auth/backends/external.py`, `tests/test_outbound_oauth2.py`, `wiki/oauth2/outbound-identity.md`
- **Depends on**: existing flow store, PKCE and token types. M2 integrates durable writes before release.
- **Responsibility**: extract the reusable protocol operations and common normalization. Keep provider-specific login callbacks separate. Use the existing S256 helper with a fresh cryptographically random verifier per attempt. Limit authorization transactions to ten minutes or provider expiry, whichever is earlier. Use stable `OAuth2ClientError.code` values `configuration`, `invalid_state`, `access_denied`, `invalid_grant`, `invalid_response`, `temporary`, `persistence` and `relink_required`. Only `temporary` permits a retry when the operation is safe to repeat. Require a caller-established session or channel binding independent of the returned state. Web linking retains browser proof. A messaging link must establish a verified continuation in the browser or use the device flow.
- **Interface Skeleton** (final contract including M2 persistence):

```python
class OAuth2ProviderDescriptor(BaseModel):
    """Validate the §2 mapping strictly and report field names without input values."""

class OAuth2ClientError(Exception):
    """Expose a stable code and retryable flag without token or response material."""
    code: str
    retryable: bool

class StandardOAuth2Manager:
    """Run delegated authorization against a trusted provider for a verified local user."""

    def __init__(self, descriptor: OAuth2ProviderDescriptor, *, client_id: str,
                 client_secret: str | None, redirect_uri: str, session: ClientSession,
                 flows: IdentityFlowStore, store: IdentityStore,
                 hooks: Mapping[str, Callable[[TokenResponse], Awaitable[dict]]] | None = None) -> None:
        """Reject contradictory public/secret settings and unknown hook names before use."""

    async def create_authorization_url(self, *, user_id: int, binding: str,
                                       scopes: Sequence[str] | None = None,
                                       resource: str | None = None) -> tuple[str, str]:
        """Bind state to owner, browser or channel, registration, URI, scopes and optional resource."""

    async def handle_callback(self, *, user_id: int, binding: str, state: str, code: str | None) -> dict:
        """Consume once, validate the binding, exchange with PKCE and return masked saved metadata."""

    async def start_device_authorization(self, *, user_id: int, binding: str,
                                         scopes: Sequence[str] | None = None) -> dict:
        """Return handle, verification URI, user code, expiry and interval without device credentials."""

    async def complete_device_authorization(self, handle: str, *, user_id: int, binding: str) -> dict:
        """Poll at most once per due interval and persist a successful grant exactly once."""

    async def refresh_identity_tokens(self, refresh_token: str) -> TokenResponse:
        """Exchange under the shared account guard and distinguish invalid_grant from temporary failure."""
```

Use a dedicated flow key namespace. Atomically consume callback state with `getdel` before exchange. Reject missing, expired, wrong-provider, owner or binding, reused and malformed state. Send form-encoded requests with bounded timeouts. Never retry a consumed code. Restrict requested scopes to approved ones. If a resource is supplied, use the same validated value in both requests. Verify stable account identity from the trusted probe or registered hook. A missing ID fails linking. For a denied callback pass `code=None` and consume the bound state without exchange. Treat provider errors and callback denial as terminal for that state. Return only account ID, provider, display data, scopes and expiry on completion.

For device grants, require an advertised/configured endpoint. Use an opaque random handle and an atomic claim while polling. Keep the provider expiry fixed, restore pending records only within the remaining TTL and never replay a completed grant. Return `pending` with interval, `completed` with masked metadata, `denied` or `expired`. Default to five seconds, increase by five seconds on each `slow_down`, back off on transport failures and stop on terminal errors. Device PKCE is provider-specific. Add the descriptor boolean `device_pkce` (default false). When true, use S256 at device authorization and the saved verifier at polling. Omit these parameters otherwise.

### Module 2: Grant lifecycle

- **Path**: `navigator_auth/identity/store.py`, `navigator_auth/identity/refresh.py`, `navigator_auth/oauth2.py`, `tests/unit/identity/test_delegated_grants.py`
- **Depends on**: Module 1
- **Responsibility**: expose grant operations over the current vault. Consolidate renewal into the existing reread-under-lock path. Keep the existing public refresh helper compatible with ExternalAuth callers.
- **Interface Skeleton** (add methods to the named classes):

```python
class IdentityStore:  # verified: navigator_auth/identity/store.py:242
    async def save_delegated_grant(self, user_id: int, provider: str, token: TokenResponse,
                                   *, metadata: Mapping[str, str]) -> UserIdentity:
        """Save the verified account atomically, seal credentials and reject ambiguous or missing bindings."""

    async def disconnect_grant(self, user_id: int, provider: str, provider_user_id: str) -> bool:
        """Disable and clear only the matching delegated credential under the account lock."""

class StandardOAuth2Manager:
    async def get_valid_token(self, *, user_id: int, account_id: str, leeway: int = 60) -> TokenResponse:
        """Return a live credential to a trusted caller or fail without switching accounts."""

    async def revoke(self, *, user_id: int, account_id: str) -> dict:
        """Disconnect locally and report the best-effort remote revocation result separately."""
```

- Use `get_for_provider_account` for reads. Route mutation through the same provider/user/account lock used by `refresh_linked_identity`. Split out the shared guarded operation if necessary, with exactly one guard acquisition per operation. Keep `ExternalAuth.refresh_guard` for current callers and use the same `IdentityStore.refresh_lock` key for the manager. Do not acquire another connection while the bound connection is available. Preserve existing login-specific scope handling.
- Recheck identity ID, owner, provider, external account, enabled status and grant version after waiting. Reject stale writes on disconnect or rebind. A newly authorized grant replaces credentials for its exact account, dropping omitted old secrets. A refresh retains existing refresh token and scopes when omitted and persists any rotated value before returning. Reject a changed account or broader scope. Only allow display fields and validated provider metadata keys, including Jira cloud/site identifiers and O365 grant origin. Reuse the existing vault and schema. Never write plaintext credentials to an application cache.
- A live token is returned without provider I/O. Treat authoritative `invalid_grant` as relink required for that exact grant. Preserve durable state on timeout, 429, 5xx or malformed responses, surface a typed error and avoid blind refresh retries after an ambiguous rotation. A failed durable write never reports success. If rotation succeeded upstream but cannot be committed, signal recovery or relink and never return the uncommitted secret.
- For disconnect, snapshot the old credential in memory and commit local removal before attempting [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html) under the same bounded guard. Prefer the refresh token. Report `local` as disconnected/already_disconnected and `remote` as confirmed/failed/skipped. Do not contact the provider on failed local commit. Never restore the grant on remote failure. Distinguish provider-wide revocation semantics in documentation.

### Module 3: Resource server introspection

- **Path**: `navigator_auth/conf.py`, `navigator_auth/backends/oauth2/backend.py`, `tests/test_oauth2_resource_introspection.py`, `wiki/oauth2/resource-introspection.md`
- **Depends on**: existing OAuth client registry and live access-token index. Independent of Modules 1 and 2.
- **Interface Skeleton**:

```python
class Oauth2Provider(BaseAuthBackend):  # verified: navigator_auth/backends/oauth2/backend.py:314
    async def introspect(self, request: web.Request):  # verified: navigator_auth/backends/oauth2/backend.py:3638
        """Authenticate the caller and constrain foreign token disclosure to the registered resource."""

    async def _authorized_resource(self, request: web.Request, caller: OAuthClient,
                                   claims: Mapping[str, Any]) -> str | None:
        """Return the exact registered resource only after tenant, token and audience checks."""
```

Keep the original endpoint, authentication methods and order of caller authentication. [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html) permits an authorization policy. Apply the following decision table.

| Condition | Result |
|---|---|
| Public caller, unknown client or invalid secret | Existing 401 `invalid_client` |
| Authenticated caller with missing or duplicate token | 400 `invalid_request` |
| Caller owns the token | Existing access/refresh behavior with all current checks |
| Foreign refresh token, opaque token, first-party token, app-only token or unregistered resource | 200 with only `{"active": false}` |
| Foreign user access token with any missing, stale or mismatched evidence | Same inactive response |
| Foreign live delegated token satisfying every condition below | 200 with the limited active projection |

1. Authorize the foreign branch only for a statically provisioned confidential client with a verified secret, exact registered UID and positive matching tenant. Look up the token client separately by signed `client_id`. Its current tenant must equal the caller's and the registration's. Missing tenant fails closed, including DCR clients without an assigned tenant. DCR may originate the token but can never confer introspection rights. Honor disabled public-client policy.
2. Require a verified access JWT from the configured issuer with valid time claims, OAuth user ID, client ID and JTI. Require Navigator's signed `aud` array with the `user` marker and the exact registered resource as the sole resource URI. Reject bare markers, missing resource, prefixes, wildcard matching, extra audiences and `app` tokens. Never trust a request-provided resource or a token type hint to grant access.
3. Check live access-token record by JTI against owner, source client, scope, validity and revocation. Retain the existing generation and active-owner checks. Fail closed if stores or owner resolution fail. Check the caller and audience before a foreign owner lookup. No positive introspection cache in the authorization server.
4. Return only `active`, `iss`, `aud`, `sub`, original `client_id`, verified `tenant_id`, `scope`, `exp` and `token_type` for foreign success. Never substitute the introspector UID for the original client. Omit profile, groups, internal keys, raw credentials and refresh data. Set `Cache-Control: no-store`. Record outcome and caller without tokens or secrets. The resource server still validates audience, scope and policy per operation. Its own cache determines the end-to-end delay after revocation.

## 4. Test Specification

### Unit Tests

| Test | Module | Description |
|---|---|---|
| `test_outbound_descriptor` | M1 | Import public API without Parrot, validate mapping, hook, endpoint, credential and scope restrictions. |
| `test_outbound_code_binding` | M1 | Public and confidential forms, exact resource in both legs, S256, mismatched and expired state, concurrent callbacks and redaction. |
| `test_outbound_device_poll` | M1 | Virtual clock, pending, slow down, timeout, denial, expiry and simultaneous polls. |
| `test_delegated_account_isolation` | M2 | Two owners, accounts A/B, disabled account, replacement and provider mismatch. |
| `test_delegated_rotation` | M2 | Shared guard, reread, retained or rotated refresh token, invalid grant, failed write and concurrent disconnect. |
| `test_delegated_disconnect` | M2 | Local commit failure, no revoke endpoint, remote timeout, refresh preference and idempotence. |
| `test_resource_registration` | M3 | Empty policy, invalid config, DCR caller and cross-tenant mismatch. |
| `test_foreign_token_projection` | M3 | Decision table, exact claims, invalid issuer, audience confusion, revoked JTI, disabled user, generation change, missing store and unavailable backend. |

### Integration Tests

- `test_delegated_round_trip` uses a controlled provider and the real flow and vault adapters with isolated Redis and PostgreSQL fixtures. Exercise code and device entry points, restart the manager, refresh the same account from two workers and disconnect. Assert one provider refresh and an unreadable disconnected credential. Include a simultaneous existing identity refresh caller using the same account guard.
- `test_public_pkce_resource_introspection` exercises the existing issuer, a public client requesting resource R, R's confidential identity and an unrelated client. Verify immediate inactive after revocation, strict tenant boundaries, no extra claims and unchanged own-client results with an empty registry. Use an isolated test issuer. No live SaaS calls.

### Validation Contract

tests:
- tests/test_outbound_oauth2.py
- tests/unit/identity/test_delegated_grants.py
- tests/test_oauth2_resource_introspection.py
- tests/test_oauth2_introspection.py
- tests/test_oauth2_pkce.py
- tests/unit/identity/test_identity_refresh.py
- tests/unit/identity/test_link_flow.py
markers: none

### Test Data / Fixtures

Create synthetic user IDs 41/42, tenants 1/2, stable account IDs A/B, an operator-provisioned resource and unrelated confidential client. Generate ephemeral credentials in fixtures. Use existing pytest/aiohttp conventions, a controlled clock, isolated data and log capture. No production DSNs or recorded grants. A skipped database concurrency case is outstanding coverage.

## 5. Acceptance Criteria

- [ ] AC 1. A clean navigator-auth installation imports the manager and descriptor without AI-Parrot. Existing generic identity linking and login tests pass.
- [ ] AC 2. Valid authorization codes succeed once with the exact callback, owner, scopes, binding and resource. Invalid or reused state never persists a grant.
- [ ] AC 3. Device polling respects [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html), hides provider credentials and cannot complete twice.
- [ ] AC 4. Consumers use only public APIs for connect, read, renew and disconnect. One user's selection never deletes or substitutes a different account.
- [ ] AC 5. Concurrent workers observe the same committed rotation. Disconnect, invalid grant, stale refresh and transient failures have the specified distinct outcomes.
- [ ] AC 6. Local removal remains effective after failed remote revocation. No tokens in public responses, descriptor errors, telemetry or plaintext persistent caches.
- [ ] AC 7. Existing same-client, refresh and caller authentication behavior passes unchanged with defaults.
- [ ] AC 8. Only a registered resource receives the limited projection for an active user grant to its exact audience and tenant. All other foreign cases are inactive.
- [ ] AC 9. A source-to-test mapping for each module accounts for §6 behavior and intentional changes. All §4 suites pass including integration cases, docs in §10 exist and public symbols, dependencies and files stay within §§3, 6 and 7.

## 6. Codebase Contract

Verified against navigator-auth dev `0a548bb2640e313d6ac7ff4b8d87e64045ad1692`. Paths in this contract are relative to that repository.

### Verified Imports

```python
from navigator_auth.identity import TokenResponse, IdentityFlowStore  # verified: navigator_auth/identity/__init__.py:6,8
from navigator_auth.identity.store import IdentityStore  # verified: navigator_auth/identity/store.py:242
from navigator_auth.backends.oauth2.models import OAuthClient  # verified: navigator_auth/backends/oauth2/models.py:72
from navigator_auth.backends.oauth2.pkce import generate_challenge  # verified: navigator_auth/backends/oauth2/pkce.py:50
from aiohttp import ClientSession  # verified: pyproject.toml:42
from pydantic import BaseModel  # verified: pyproject.toml:57
```

### Existing Class Signatures

| Verified site | Existing contract and reuse |
|---|---|
| `navigator_auth/identity/flow_store.py:24`, `navigator_auth/identity/flow_store.py:33` | `async set(self, key: str, payload: dict, ttl: int) -> None` and `async getdel(self, key: str) -> Optional[dict]` provide temporary single-use transactions. |
| `navigator_auth/identity/types.py:124` | `TokenResponse.from_oauth_response(cls, payload: dict, scopes: Optional[list] = None) -> TokenResponse`. Validate before conversion and pass actual granted scopes. |
| `navigator_auth/backends/external.py:541`, `navigator_auth/backends/external.py:566`, `navigator_auth/backends/external.py:914`, `navigator_auth/backends/external.py:932` | Browser binding and existing generic `exchange_code_for_tokens(self, request: web.Request, flow: dict)` and `refresh_identity_tokens(self, refresh_token: str)`. Preserve signatures and return TokenResponse. |
| `navigator_auth/identity/store.py:270`, `navigator_auth/identity/store.py:399`, `navigator_auth/identity/store.py:548`, `navigator_auth/identity/store.py:614` | `refresh_lock(self, provider, user_id, provider_user_id, *, timeout=None)` is an async context manager. Reuse sealing in `save_linked_identity`, exact lookup via `get_for_provider_account(self, user_id, provider, provider_user_id)`, guarded `update_tokens(self, identity, token)`. |
| `navigator_auth/identity/refresh.py:9`, `navigator_auth/backends/external.py:1032` | `async refresh_linked_identity(store, backend, identity, *, leeway=None)` returns row and token. `refresh_guard` serializes existing callers. Share the guarded refresh core, retaining current helper arguments and result. |
| `navigator_auth/backends/oauth2/backend.py:377`, `navigator_auth/backends/oauth2/backend.py:3638` | `configure(self, app)` installs routes. `async introspect(self, request: web.Request)` authenticates and currently enforces same-client ownership before owner revalidation. |

### Integration Points

- `navigator_auth/models.py:77` defines UserIdentity. Its existing metadata, encrypted columns and account binding are sufficient. Keep `get_by_provider` at `navigator_auth/identity/store.py:528` out of account-bound paths because it selects the newest grant.
- `navigator_auth/backends/oauth2/client_backend.py:38` retrieves clients by public ID. The database mapping at `navigator_auth/backends/oauth2/client_backend.py:211` separates client UID, internal PK and tenant. DCR uses a configured tenant at `navigator_auth/backends/oauth2/backend.py:1767`.
- `navigator_auth/backends/oauth2/backend.py:211` validates base resource syntax. Apply the stricter operator policy in §2. `navigator_auth/backends/oauth2/backend.py:1311` constructs audiences. User and machine issuance at lines 2838 and 3043 use distinct markers.
- `navigator_auth/backends/idp/__init__.py:508` verifies issuer and signature. Introspection must separately enforce exact resource matching. `navigator_auth/backends/oauth2/models.py:345` identifies user claims. `navigator_auth/backends/oauth2/code_backend.py:618` provides `async get(self, jti: str)` for the live record. Retain the revocation check at line 657 and owner and generation checks in `navigator_auth/backends/oauth2/backend.py:613` and `navigator_auth/backends/oauth2/backend.py:1007`.

### AI-Parrot source and regression map (read-only)

Use the [reference snapshot](https://github.com/phenobarbital/ai-parrot/tree/388a90444e06265fafad4daa1ddf79db15d6e535) as the donor. These are **source references**, never edit sites, submodules or runtime dependencies. The paths in both tables start at the AI-Parrot repository root. Consult the linked code before decomposing the corresponding module. For a local checkout, resolve the sibling from the main navigator-auth checkout, even when working in a linked worktree.

```bash
nav_main=$(git worktree list --porcelain | sed -n '1s/^worktree //p')
donor="$nav_main/../ai-parrot"
revision=388a90444e06265fafad4daa1ddf79db15d6e535
git -C "$donor" show "$revision:packages/ai-parrot/src/parrot/auth/oauth2/descriptor.py" | sed -n '163,409p'
```

If the sibling is unavailable, use the pinned links. If neither source is accessible, report the missing reference before recreating behavior. Check for changes on the consumer branch, particularly propagation of `resource` in the token request. The separate AI-Parrot compatibility draft `ai-parrot/FEAT-1089` targets Navigator 1.0. It is not a prerequisite or a reservation for this extraction.

For each implementation task, cite the source method and test in its blueprint and state whether it is ported, replaced by an existing Navigator API, or retained downstream. Document the reason for any behavioral change. Run the adapted tests inside navigator-auth with AI-Parrot absent. Do not copy entire modules, vendor fixtures or create a second grant store.

#### Implementation

| Module | AI-Parrot source at `388a90444e` | Required disposition |
|---|---|---|
| M1 | [`packages/ai-parrot/src/parrot/auth/oauth2/descriptor.py:45–162`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/src/parrot/auth/oauth2/descriptor.py#L45-L162) | Port descriptor validation, secret rejection, named hooks and duplicate-ID checks. Accept pre-parsed mappings. Keep file loading and UI fields in the host. |
| M1 | [`packages/ai-parrot/src/parrot/auth/oauth2/descriptor.py:163–332`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/src/parrot/auth/oauth2/descriptor.py#L163-L332) | Extract StandardOAuth2Manager, _exchange_code, _refresh_request, _discover_identity, _post_exchange and _revoke_remote. Reuse form and failure classification behavior. Add resource binding, typed errors and redaction. |
| M1 | [`packages/ai-parrot/src/parrot/auth/oauth2/descriptor.py:333–435`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/src/parrot/auth/oauth2/descriptor.py#L333-L435) | Port device start/complete and _json_path, including array indexes. Replace channel-specific persistence with M2. Keep the provider registry and toolkit factory below this block in AI-Parrot. |
| M1 | [`packages/ai-parrot/src/parrot/auth/oauth2_base.py:415–578`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/src/parrot/auth/oauth2_base.py#L415-L578) | Port per-call scope isolation and callback flow. Replace duplicated PKCE calculation with generate_challenge and separate GET/DELETE with IdentityFlowStore.getdel. Preserve binding and add browser proof. |
| M1 | [`packages/ai-parrot/src/parrot/auth/oauth2/device_code.py:85–186`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/src/parrot/auth/oauth2/device_code.py#L85-L186) | Adapt request_device_authorization, request_device_token and poll_device_token to single-step polling. Preserve errors and timing. Keep CLI prompts in AI-Parrot. |
| M1 | [`packages/ai-parrot/src/parrot/auth/jira_oauth.py:195–261`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/src/parrot/auth/jira_oauth.py#L195-L261) | Compatibility example only. Adapt the Atlassian hook at the consumer boundary. Preserve verified account, site selection and audience parameters. Never import JiraOAuthManager. |
| M2 | [`packages/ai-parrot/src/parrot/auth/oauth2_base.py:620–711`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/src/parrot/auth/oauth2_base.py#L620-L711) | Preserve durable-first writes and caller-visible failure. Use the existing IdentityStore instead of reproducing the plaintext Redis token cache. |
| M2 | [`packages/ai-parrot/src/parrot/auth/oauth2_base.py:782–914`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/src/parrot/auth/oauth2_base.py#L782-L914) | Port rotation and transient error semantics. Use one Navigator guard instead of a second Redis lock. Local-first disconnect in §3 is an intentional ordering change. |
| M2 | [`packages/ai-parrot-server/src/parrot/services/identity_credential_sink.py:67–264`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot-server/src/parrot/services/identity_credential_sink.py#L67-L264) | Reuse the stale-account checks and metadata contract. Replace private SQL with public vault operations. Do not copy deletion of sibling accounts. |
| M2 | [`packages/ai-parrot/src/parrot/auth/o365_oauth.py:224–272`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/src/parrot/auth/o365_oauth.py#L224-L272) | Check expiry conversion, account ID and grant_origin handling. Keep Office-specific claims and legacy migration in the host. |
| M3 | [`packages/ai-parrot-server/src/parrot/mcp/oauth_server.py:247–358`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot-server/src/parrot/mcp/oauth_server.py#L247-L358) | ExternalOAuthValidator.validate_token and get_token_info are the consuming contract. Fixed resource credentials, audience membership, active and original client identity must work. Do not port the five-minute cache. |
| M3 | [`packages/ai-parrot-server/src/parrot/mcp/principal_guard.py:75–175`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot-server/src/parrot/mcp/principal_guard.py#L75-L175) | Check resolve_tenant and resolve_principal against the active projection. Preserve sub as the user, never derive the tenant from client_id. |

#### Tests to adapt

| Module | AI-Parrot source at `388a90444e` | Required disposition |
|---|---|---|
| M1 | [`packages/ai-parrot/tests/unit/auth/test_standard_oauth2_manager.py:120–284`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/tests/unit/auth/test_standard_oauth2_manager.py#L120-L284) | Adapt exchange, probe, rotation, remote revoke, error classification and public-client fixtures. Omit toolkit registry setup. |
| M1 | [`packages/ai-parrot/tests/unit/auth/test_oauth2_descriptor.py:20–64`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/tests/unit/auth/test_oauth2_descriptor.py#L20-L64) | Preserve mapping validation, secret rejection and hook semantics. Check YAML equivalence at the host. |
| M1 | [`packages/ai-parrot/tests/auth/test_oauth2_scope_propagation.py:117–157`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/tests/auth/test_oauth2_scope_propagation.py#L117-L157) | Keep simultaneous scope requests isolated. Reject reserved extra parameters before authorization. |
| M1 | [`packages/ai-parrot/tests/auth/test_device_code_engine.py:27–117`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/tests/auth/test_device_code_engine.py#L27-L117) | Reuse the virtual clock, slow_down, expiry, cancellation and terminal error cases. |
| M1 | [`packages/ai-parrot/tests/unit/auth/test_oauth2_descriptor_device.py:63–156`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/tests/unit/auth/test_oauth2_descriptor_device.py#L63-L156) | Adapt the device configuration and start/poll tests beginning at these nodes. |
| M1/M2 | [`packages/ai-parrot/tests/unit/auth/test_oauth2_principal_keys.py:64–125`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/tests/unit/auth/test_oauth2_principal_keys.py#L64-L125) | Preserve callback ownership and durable-first failure assertions. Keep channel events downstream. |
| M2 | [`packages/ai-parrot/tests/unit/auth/test_oauth2_refresh_legacy.py:114–241`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot/tests/unit/auth/test_oauth2_refresh_legacy.py#L114-L241) | Adapt invalid grant, transient and concurrent refresh cases. Reverse the old remote-first assertion explicitly for AC 6. |
| M2 | [`packages/ai-parrot-server/tests/unit/test_identity_credential_sink.py:107–194`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot-server/tests/unit/test_identity_credential_sink.py#L107-L194) | Adapt round-trip and selected-row tests. Replace provider-wide deletion with assertions that B survives disconnect of A. |
| M3 | [`packages/ai-parrot-server/tests/mcp/test_prm_metadata.py:85–98`](https://github.com/phenobarbital/ai-parrot/blob/388a90444e06265fafad4daa1ddf79db15d6e535/packages/ai-parrot-server/tests/mcp/test_prm_metadata.py#L85-L98) | Reuse the foreign audience rejection scenario. Exercise the real Navigator handler with separate caller and token client in addition to the mocked consumer. |

### Does NOT Exist (Anti-Hallucination)

| Gap | Empty search on the base | Why reuse alone is insufficient |
|---|---|---|
| M1 StandardOAuth2Manager and descriptor | `rg 'class StandardOAuth2Manager' navigator_auth`, `rg 'class OAuth2ProviderDescriptor' navigator_auth` | ExternalAuth expects browser requests. The issuer's ClientStorage manages registrations. aiohttp provides HTTP and MSAL specializes in Microsoft. Neither covers a provider-neutral outbound grant workflow. |
| M2 save_delegated_grant | `rg 'def save_delegated_grant' navigator_auth` | Existing vault primitives and PostgreSQL locks do not expose this public delegated grant contract with exact-account replacement and disconnect. |
| M3 OAUTH_INTROSPECTION_RESOURCES | `rg OAUTH_INTROSPECTION_RESOURCES navigator_auth` | JWT verification and URI parsing cannot establish operator authorization to inspect another client's token. |

Checked Python standard library capabilities, existing aiohttp, Redis and PostgreSQL operations and declared dependencies in `pyproject.toml:39-60`. None implements these three complete contracts with one setting or call-site change.

### Edit Sites (Blueprint Anchors)

Verified against `0a548bb` using exact line counts. Indentation is omitted in the table for readability.

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/oauth2.py` | CREATE | — | — | — |
| `navigator_auth/backends/external.py` | MODIFY | `async def exchange_code_for_tokens(self, request: web.Request, flow: dict) -> "TokenResponse":` | `navigator_auth/backends/external.py:914` | 1 |
| `navigator_auth/identity/store.py` | MODIFY | `class IdentityStore:` | `navigator_auth/identity/store.py:242` | 1 |
| `navigator_auth/identity/refresh.py` | MODIFY | `async def refresh_linked_identity(` | `navigator_auth/identity/refresh.py:9` | 1 |
| `navigator_auth/conf.py` | MODIFY | `OAUTH_INTROSPECT_INCLUDE_ABAC_SCOPES = config.getboolean("OAUTH_INTROSPECT_INCLUDE_ABAC_SCOPES", fallback=False)` | `navigator_auth/conf.py:974` | 1 |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `async def introspect(self, request: web.Request):` | `navigator_auth/backends/oauth2/backend.py:3638` | 1 |
| `tests/test_outbound_oauth2.py` | CREATE | — | — | — |
| `tests/unit/identity/test_delegated_grants.py` | CREATE | — | — | — |
| `tests/test_oauth2_resource_introspection.py` | CREATE | — | — | — |
| `wiki/oauth2/outbound-identity.md` | CREATE | — | — | — |
| `wiki/oauth2/resource-introspection.md` | CREATE | — | — | — |

## 7. Implementation Notes & Constraints

### Patterns to Follow

Keep aiohttp I/O async, isolate transport helpers from web callbacks and avoid import cycles with ExternalAuth. Use typed, redacted errors. Follow [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html), [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) and [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html). The MCP consumer owns [resource discovery and authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization). No shared client secret in public clients.

### Known Risks / Gotchas

- Never run two independent refresh implementations over the same grant during migration. Switch each provider to one owner after draining old workers. Test legacy login and identity linking independently of new connections.
- Do not infer identity or access from unverified ID token contents. Direct probe results and hooks must be bound to the configured provider and token. Treat descriptor loading as privileged configuration.
- Roll out M3 with an empty registry, provision one confidential resource client per resource and tenant, then enable registrations explicitly. To roll back, remove entries and restart workers. Consumers must evict positive decisions on policy changes. Same-client tokens retain their existing contract.
- Rollback of M1–M2 must preserve sealed grants and use a single compatible writer. No startup DDL, table-wide cleanup, token export or automatic transfer of login credentials.

### External Dependencies

No new dependency. Reuse aiohttp >=3.9.5 and pydantic >=2.12.5 declared at `pyproject.toml:42` and `pyproject.toml:57`, plus the existing vault, flow store and client storage. Keep YAML decoding at the host boundary.

### Worktree Strategy

Isolation: per-spec. One navigator-auth worktree from origin/dev. M1 precedes M2 in the shared manager file. M3 has no code dependency on M1–M2. Integrate and run all checks before releasing the three phases. Graph: 3 modules, 1 edge (M1 → M2). Exclusive edits to the manager belong to M1 then M2.

## Decisions

Navigator owns the reusable client, grant lifecycle and resource registration policy. Consumers own application-specific permissions, toolkit discovery, channel binding and UI. Foreign introspection is disabled by default.

## Consequences

Decision audit not configured in this repository.

## 8. Open Questions

- [x] Where does the manager live? `navigator_auth.oauth2.StandardOAuth2Manager` is the canonical implementation and downstream import.
- [x] How is a selected account represented? Consumers supply the verified external account ID on each lookup. No implicit latest-account selection or sibling deletion.
- [x] Can a public client introspect another client's token? No. A public client may obtain the user token, while a separately registered confidential resource server authenticates the introspection request.
- [x] Does this reserve an AI-Parrot feature? No. All IDs, tasks and commits for this spec belong to navigator-auth alone.

## 9. Design Research Cross-Check

Skipped. Direct request with no accepted exploration document or completed intake rounds. The repository reviewer setting is `none`. Evidence comes from the two codebases and the standards linked above.

## 10. Documentation

- **Policy**: required
- **Pages**
  - `wiki/oauth2/outbound-identity.md` — create with public imports, descriptor mapping and YAML host example, hook registration, device flow, account selection, errors, lifecycle and the AI-Parrot migration sequence.
  - `wiki/oauth2/resource-introspection.md` — create with operator registration, PKCE client and resource roles, response matrix, revocation latency, tenant isolation, rollback and a redacted example.
- **API modules**: `navigator_auth.oauth2`, `navigator_auth.identity.store`.

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-27 | Codex | Draft for navigator-auth, phases 1–3 |
