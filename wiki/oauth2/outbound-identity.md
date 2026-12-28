---
title: Outbound OAuth2 client and delegated grants
summary: Link a local user to an external provider, keep the grant in the Identity Vault and renew or disconnect it per account.
---

# Outbound OAuth2 client and delegated grants

## Purpose

Use `StandardOAuth2Manager` when your application acts for a local user at an external
service. It is the outbound direction only; Navigator's own authorization server is a
different component and its tokens are never sent to a downstream provider.

## Public API

- [`StandardOAuth2Manager`](ref:navigator_auth.oauth2) — authorization code with S256, device authorization, refresh, read and revoke.
- [`OAuth2ProviderDescriptor`](ref:navigator_auth.oauth2) — strict provider configuration without credentials.
- [`OAuth2ClientError`](ref:navigator_auth.oauth2) — stable `code` and `retryable` attributes.
- [`IdentityStore`](ref:navigator_auth.identity.store) — `save_delegated_grant`, `disconnect_grant`, `refresh_lock`, `masked`.

Import the supported names from the package:

```python
from navigator_auth.oauth2 import (
    OAuth2ClientError,
    OAuth2ProviderDescriptor,
    StandardOAuth2Manager,
)
from navigator_auth.identity.store import IdentityStore
```

## Configuration & Parameters

### Descriptor

`OAuth2ProviderDescriptor` is a strict, frozen Pydantic model. Unknown keys are rejected, and
validation errors name the field but never echo its value.

| Field | Required | Default | Rule |
|---|---|---|---|
| `provider_id` | yes | — | Non-blank. One value per issuer, client and tenant binding. |
| `display_name` | yes | — | Shown by the host. |
| `authorization_url` | yes | — | Absolute HTTPS URL, no userinfo, no fragment. |
| `token_url` | yes | — | Absolute HTTPS URL, no userinfo, no fragment. |
| `default_scopes` | yes | — | Non-empty. Requested scopes must be a subset of it. |
| `client_type` | no | `confidential` | `confidential` or `public`. |
| `pkce` | no | `required` | `required`, `optional` (S256 is still sent) or `none`. `none` with `client_type: public` is refused. |
| `revoke_url` | no | `None` | HTTPS. Enables the remote RFC 7009 call on disconnect. |
| `device_authorization_url` | no | `None` | HTTPS. Required before `start_device_authorization`. |
| `device_pkce` | no | `false` | When true, device authorization sends S256 and polling sends the saved verifier. |
| `extra_authorize_params` | no | `{}` | Must not contain `client_id`, `client_secret`, `redirect_uri`, `response_type`, `scope`, `state`, `code_challenge`, `code_challenge_method` or `resource`. |
| `identity_probe` | one of probe or hook | `None` | `url` (HTTPS), `account_id_path`, optional `display_name_path` and `email_path`. Dotted JSON paths; integer segments index lists. |
| `post_exchange` | one of probe or hook | `None` | Name of an async callable supplied in `hooks`. |

A descriptor never carries `client_id`, `client_secret` or `redirect_uri`. Those are passed
to the manager separately, so deployment configuration never holds credentials.

The manager refuses to start when neither `identity_probe` nor `post_exchange` is set, when a
public client is given a secret, when a confidential client has none, when `redirect_uri` is not
HTTPS, or when `post_exchange` names a hook that is missing or not an async function. These
checks raise `OAuth2ClientError` with code `configuration`.

### Host YAML mapping

The package does not parse YAML. The host loads its own file and passes the mappings to
`load_descriptors`, which validates each one and refuses a repeated `provider_id`:

```python
import yaml

from navigator_auth.oauth2 import load_descriptors

with open(path, encoding="utf-8") as handle:
    descriptors = load_descriptors(yaml.safe_load(handle) or [])
```

A provider entry for a public client with a probe:

```yaml
- provider_id: acme-tools
  display_name: Acme
  authorization_url: https://idp.example.com/authorize
  token_url: https://idp.example.com/token
  default_scopes: [read]
  client_type: public
  revoke_url: https://idp.example.com/revoke
  device_authorization_url: https://idp.example.com/device
  identity_probe:
    url: https://idp.example.com/me
    account_id_path: id
    display_name_path: name
    email_path: email
```

Treat descriptor loading as privileged configuration. Any value the probe or hook returns is trusted
only for the provider the descriptor names.

### Manager

```python
import os

import aiohttp
from navigator_auth.identity.flow_store import IdentityFlowStore
from navigator_auth.oauth2 import StandardOAuth2Manager

manager = StandardOAuth2Manager(
    descriptor,
    client_id=os.environ["ACME_CLIENT_ID"],
    client_secret=None,  # public client: no secret
    redirect_uri="https://app.example.com/callback",
    session=session,  # dedicated aiohttp.ClientSession for this provider
    flows=IdentityFlowStore(redis_pool),  # redis.asyncio ConnectionPool
    store=identity_store,  # the application's IdentityStore
    hooks=hooks,  # optional: {"<post_exchange name>": async callable}
)
```

The caller owns the aiohttp session. Use one session per provider, with no ambient
cookies or authorization headers, because the manager sends its own. The manager never closes
the session or the store. Back-channel requests use a 30 second timeout and never follow redirects.

Confidential clients pass the secret as `client_secret`; it is sent only to the token,
device and revocation endpoints and never logged. Public clients pass `None`.

## Usage Examples

### Authorization code with a browser binding

The binding is an opaque value from the authenticated browser session. The manager stores its
SHA-256 digest with the one-time state, so the callback must present the same binding and
the same local user.

```python
url, state = await manager.create_authorization_url(
    user_id=user.id,
    binding=session_binding,
    scopes=["read"],
    resource="https://resource.example.com/api",  # optional RFC 8707 indicator
)
# keep session_binding and state in the browser session, then redirect the browser to url

summary = await manager.handle_callback(
    user_id=user.id,
    binding=session_binding,
    state=state,
    code=request_query.get("code"),  # None when the user denied consent
)
# summary == {"provider": "acme-tools", "account_id": "external-account", "display_name": ...,
#             "email": ..., "scopes": ["read"], "expires_at": ...}
```

The state expires after ten minutes and is consumed by the first callback, even when that
callback fails. Scopes are a subset of `default_scopes`; passing `scopes=[]` sends an empty scope.

### Device flow

The device grant needs no browser on the same machine. Show the user code and the verification
URI, then poll at the returned interval.

```python
started = await manager.start_device_authorization(user_id=user.id, binding=channel_binding)
# show started["user_code"] and started["verification_uri"] (or verification_uri_complete)

while True:
    result = await manager.complete_device_authorization(
        started["handle"], user_id=user.id, binding=channel_binding
    )
    if result["status"] == "pending":
        await asyncio.sleep(result["interval"])
        continue
    break  # "completed", "denied" or "expired"
```

`start_device_authorization` returns `handle`, `verification_uri`, `user_code`, `expires_in`
(the provider's value capped at ten minutes), `interval` (default five seconds) and optionally
`verification_uri_complete`. The provider's `device_code` is never returned.

Each `complete_device_authorization` call polls the provider at most once per due interval; an
earlier call returns `pending` without contacting the provider. A `slow_down` response adds five
seconds to the interval. Transport failures and 429 or 5xx responses return `pending` with a
longer wait. `completed` carries the same fields as a callback summary. The handle is spent after
`completed`, `denied` or `expired`, and after any raised error except an owner or binding mismatch,
which leaves it usable by its real owner.

### Account selection, refresh and revocation

Every read or write of a stored grant names the external account explicitly:

```python
token = await manager.get_valid_token(user_id=user.id, account_id="external-account")
access_token = token.access_token  # use in memory only; never log, store or return it

outcome = await manager.revoke(user_id=user.id, account_id="external-account")
# {"local": "disconnected", "remote": "confirmed"}
```

`get_valid_token` returns the stored credential without provider I/O while it is valid for
`leeway` seconds (default 60). Otherwise it refreshes under the account guard, using one provider
request, and persists any rotated refresh token before returning it.

### Error handling

Provider, grant and input failures raise `OAuth2ClientError`. Read `code` and `retryable`; the message
never contains tokens, codes, verifiers or device codes. A Redis failure in the flow store is not
wrapped and reaches the caller as raised.

| `code` | Meaning | `retryable` | What the caller should do |
|---|---|---|---|
| `configuration` | Invalid descriptor, constructor, binding, scope or redirect input. | `False` | Fix the configuration or request. Do not retry as-is. |
| `invalid_state` | Callback state unknown, expired, reused or bound to another user or binding; device handle not matched. | `False` | Start a new authorization. |
| `access_denied` | The callback arrived without a code, meaning the user declined. | `False` | Show the denial. |
| `invalid_grant` | The provider rejected the authorization code. | `False` | Start a new authorization. |
| `invalid_response` | The provider, probe or hook returned an unusable response, including a missing or non-scalar account ID. | `False` | Report the failure; do not guess an account. |
| `temporary` | Provider unreachable or timed out, 429 or 5xx, or the account lock is busy. | `True` from `get_valid_token`, `revoke` and `start_device_authorization`, except after a refresh that timed out. | Retry later. Never retry a callback or a spent device code. |
| `persistence` | The grant could not be stored, or a rotated token could not be saved. | `False` | Treat as failed. Do not report success. |
| `relink_required` | No grant for this account, or the provider rejected the stored grant. | `False` | Ask the user to link the account again. |

A `temporary` error from a callback or from the probe after a successful code exchange is
reported with `retryable=False`, because the code is spent. Device polls that hit a temporary
provider failure return `pending` instead of raising.

### Hook registration

When the account ID is not available from a probe, register an async hook. The manager calls it
with the normalized `TokenResponse` after the code or device exchange.

```python
from navigator_auth.identity.types import TokenResponse


async def resolve_account(token: TokenResponse) -> dict:
    """Return the verified external account ID and display fields."""
    profile = await fetch_profile(token.access_token)  # host-owned call
    return {"account_id": profile["id"], "display_name": profile["name"]}


manager = StandardOAuth2Manager(
    descriptor,  # post_exchange: resolve_account
    client_id=os.environ["ACME_CLIENT_ID"],
    client_secret=None,
    redirect_uri="https://app.example.com/callback",
    session=session,
    flows=flows,
    store=identity_store,
    hooks={"resolve_account": resolve_account},
)
```

The hook must return a mapping. `account_id` (or `provider_user_id`) must be a non-blank string or an
integer; otherwise the operation fails with `invalid_response`. A hook result overrides a probe's
account ID. Only the allowlisted metadata keys `display_name`, `email`, `cloud_id`, `site_url`,
`grant_origin`, `tenant_id` and `user_principal_name` are stored; the rest are dropped.
An exception other than `OAuth2ClientError` raised by the hook becomes `invalid_response`.

## Gotchas

- **Explicit account only.** There is no "latest account" fallback. `get_valid_token` and `revoke` fail with `relink_required` for an unknown account and never switch to another one.
- **Switching accounts leaves the old one linked.** Linking account B replaces credentials only for B. Account A stays linked until it is disconnected explicitly.
- **One refresh owner.** Renewal takes the same per-account guard as `refresh_linked_identity`, which is `IdentityStore.refresh_lock`: a Postgres advisory lock keyed by provider, local user and external account. Workers that share one database therefore take turns on the same grant. The wait is bounded by `IDENTITY_REFRESH_LOCK_TIMEOUT` (default 30 seconds), after which the call fails with a retryable `temporary` error. The lock is not a substitute for a shared database: workers on separate databases do not coordinate.
- **Spent credentials are terminal.** A callback state is consumed before the exchange, so any later failure in that callback is terminal. A device code survives pending and temporary provider answers; it is spent once the provider issues a token, and a failure after that point is terminal.
- **Local disconnect first.** `revoke` removes the local grant under the account lock, then makes a best-effort RFC 7009 call with the refresh token (or the access token when no refresh token exists). `local` is `disconnected` or `already_disconnected`; `remote` is `confirmed`, `failed` or `skipped`. A failed remote call never restores the grant, and a failed local commit never contacts the provider. Remote revocation is provider-wide: depending on the provider it can end the grant at the provider for every application that holds it, not only this copy.
- **`relink_required` versus `temporary`.** `relink_required` means this grant is no longer usable and the user must link again. `temporary` means the same grant may work later. Do not relink on `temporary`.
- **Delegated grants stay apart from linked identities.** A saved grant is marked. The newest-wins
  lookup, the credential endpoint and login account matching skip it, and a grant and a linked identity
  never overwrite each other. Use a `provider_id` that is not a login backend name.
- **Cancellation.** A cancelled refresh waits until the rotated token is stored. A device poll
  cancelled before the provider answers leaves the flow usable; one cancelled after it waits until
  the grant is stored.
- **Scope changes.** A refresh may not add permissions. Case, resource prefixes and the OpenID scopes
  `openid`, `profile`, `email` and `offline_access` are ignored.
- **Duplicate grant writes are refused.** If an exact account matches more than one stored row, `IdentityStore.save_delegated_grant` raises `NoDataFound` and stores nothing. The manager reports that save as `persistence`.
- **One implementation per grant during migration.** Never let two refresh implementations run over the same grant. Test legacy login and identity linking separately from the new connections.

### AI-Parrot migration sequence

This repository ships no AI-Parrot adapter. A consumer that moves an existing AI-Parrot integration
onto the manager should use this order:

1. Write an adapter that accepts the AI-Parrot constructor and builds a `StandardOAuth2Manager` from it. Keep the old call sites on the adapter.
2. Drain the old workers so no process still refreshes the grants of the provider being moved.
3. Switch one provider at a time to the manager, and make the manager the only refresh owner for that provider.
4. Verify legacy login and identity linking for that provider before moving the next one.

## Related

- [OAuth clients](oauth-clients.md) — the inbound authorization server's client registry.
- [Resource server introspection](resource-introspection.md) — validating Navigator tokens at a resource.
