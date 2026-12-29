---
title: Entra resource bearer
summary: Accept Microsoft Entra access tokens issued for your API on routes that opt in.
---

# Entra resource bearer

## Purpose

Use Entra resource bearer authentication when an API route accepts a delegated
Microsoft Entra access token issued for that API. It verifies the token and
maps its trusted `(tid, oid)` identity to one existing, enabled Navigator
user. It does not create an account or identity link, create a session, or
call Microsoft Graph.

## Public API

- [`allow_entra_bearer`](ref:navigator_auth.decorators) — mark a route for Entra resource tokens
- [`allow_basic_apikeys`](ref:navigator_auth.decorators) — mark a route for an API key sent as the Basic password
- [`EntraResourceAuth`](ref:navigator_auth.backends.entra_resource) — the verifier

## Configuration & Parameters

Configure these settings before enabling a marked route. Values that take a
list are trimmed comma-separated values. With no `ENTRA_RESOURCE_AUDIENCES`,
the resource verifier is disabled.

| Setting | Default | Meaning and validation when enabled |
|---|---|---|
| `ENTRA_RESOURCE_AUDIENCES` | empty | Accepted audiences. Use an Application ID URI such as `api://<application-id>` for v1 tokens and an API client GUID for v2 tokens. Each value must be a supported URI or GUID. |
| `ENTRA_RESOURCE_TENANTS` | `AZURE_ADFS_TENANT_ID` when it is a GUID; otherwise empty | Exactly one tenant GUID. Aliases such as `common` and multiple tenants are refused. |
| `ENTRA_RESOURCE_SCOPE` | `user_impersonation` | The one delegated scope required in `scp`; it must be one nonempty scope token. |
| `ENTRA_RESOURCE_CLIENT_IDS` | empty | Allowed delegated client GUIDs. An empty list permits any client that otherwise passes token verification. |
| `JWKS_CACHE_TTL` | `3600` | Positive seconds to reuse a JWKS document. |
| `JWKS_KID_REFRESH_MIN_SECONDS` | `60` | Positive minimum seconds between JWKS refreshes caused by an unknown `kid`. |
| `APIKEY_ROTATION_GRACE_HOURS` | `168` | Default predecessor grace period for API-key rotation; an integer from `0` through `720`. |

Register the resource audience that matches the token version: v1 tokens use
the Application ID URI and v2 tokens use the resource application's client
GUID. Do not configure a tenant, application registration, or deployment
scope supplied by this package; the consuming application owns those values.

Roll out in this order:

1. Run `navauth self upgrade` **before deploying** this release, so migrations
   `010` and `011` are applied. The new code reads those columns even when no
   route opts in: without `011`, Azure token-exchange logins fail with `400`.
2. Have users re-link legacy Azure identities that have no verified tenant
   evidence. Such links cannot authenticate resource tokens.
3. Configure the resource settings and enable the route marker.

The resource credential middleware runs before configured authentication
backend middleware. It selects a marked resource credential once; normal
authentication, CSRF, security headers, and ABAC then run with that verified
identity. A selected credential that fails is not retried through a cookie or
another credential.

### App registration

In the Entra application that represents your API:

1. Expose an API: set the Application ID URI and add the delegated scope named in
   `ENTRA_RESOURCE_SCOPE`.
2. Choose the token version (`accessTokenAcceptedVersion` in the manifest) and
   list the matching audience in `ENTRA_RESOURCE_AUDIENCES`.
3. Grant each calling client that delegated scope, and list its client ID in
   `ENTRA_RESOURCE_CLIENT_IDS` to refuse any other client.

### Why a token is refused

The response is always `401 entra_invalid`. The log line
`Entra resource token refused: reason=<reason>` names the cause:

| Reason | Check |
|---|---|
| `disabled` | No audience for this token version, no single tenant, or the user is not active |
| `malformed` | Not a JWT, unsupported `ver`, or a claim of the wrong type |
| `signature` | Not `RS256`, missing or unknown `kid`, or a bad signature |
| `time` | Expired, not yet valid, or `exp`/`nbf` missing |
| `tenant`, `issuer`, `audience`, `client`, `scope` | That claim does not match the configuration |
| `unlinked` | No single enabled Azure identity is bound to `(tid, oid)` |

## Usage Examples

Mark a handler and read the projected local user and the verified Entra claim
subset. The mechanism is `AUTH_MECHANISM_ENTRA`; `entra_claims` contains only
`tid`, `oid`, `scp`, `appid`, and `preferred_username`.

```python
from aiohttp import web

from navigator_auth.conf import AUTH_MECHANISM_ENTRA, AUTH_MECHANISM_KEY
from navigator_auth.decorators import allow_entra_bearer


@allow_entra_bearer()
async def reports(request: web.Request) -> web.Response:
    assert request[AUTH_MECHANISM_KEY] == AUTH_MECHANISM_ENTRA
    return web.json_response(
        {
            "user_id": request["userdata"]["user_id"],
            "tenant": request["entra_claims"]["tid"],
        }
    )
```

Navigator OAuth2 server tokens can also authenticate a marked resource route.
Declare the route's permitted scopes with `requires_scopes`; this preserves the
OAuth2 scope checks in addition to the route marker.

A token whose audience is only `user` needs no further setup. A token bound to a
resource (audience `["user", "<resource>"]`) is accepted only when `<resource>`
is listed in `RESOURCE_ROUTE_AUDIENCES`, a comma-separated list of **this
application's own** resource URIs. It is empty by default, so every bound token
is refused with `401`. `OAUTH_INTROSPECTION_RESOURCES` lists other servers and
grants nothing here.

| Condition | Status | Code | Message |
|---|---:|---|---|
| The Entra token is malformed, untrusted, has an invalid audience, tenant, client, scope, signature, or unlinked identity | 401 | `entra_invalid` | `Invalid Entra credential` |
| JWKS retrieval or identity storage is unavailable | 503 | `unavailable` | `Authentication temporarily unavailable` |

## Gotchas

- `@allow_entra_bearer()` permits only Entra resource Bearers; it does not
  permit an API key. Add `@allow_basic_apikeys()` when the same route also
  accepts an API key in the Basic password.
- Only delegated user tokens are accepted. App-only tokens and multi-tenant
  acceptance are not supported.
- Re-linking is an interactive trusted Azure sign-in or link operation; a
  resource token never creates or repairs an identity link.

## Related

- [API keys](api-keys.md) — Basic-password API keys and staged key rotation.
