---
title: API keys
summary: Open a resource to API keys, manage and expire keys, and read their usage record.
---

# API keys

## Purpose

An API key authorizes a single request. It cannot log in, and it opens no
session. Resources reject API keys unless they opt in explicitly.

## Public API

- [`allow_apikeys`](ref:navigator_auth.decorators) — opens a function or view to API keys.
- [`AllowAPIKeysMixin`](ref:navigator_auth.decorators) — the same for class-based views.
- [`APIKeyAuth`](ref:navigator_auth.backends.api) — validates keys.
- [`APIKeyHandler`](ref:navigator_auth.handlers.apikeys) — `/api/v1/api_keys`.

## Configuration & Parameters

### Key lifetime

New keys accept a `duration_days` request value. It is an integer from 90 to
730 days, defaults to 180 days, and cannot be changed after creation. These
are fixed limits, not deployment settings. Keys that existed when the
expiration migration ran expire 180 days after that upgrade.

### Request audit record

Every non-excluded request that presents an API key writes an `apikey_usage`
record through the configured `NAVAUTH_AUDIT_BACKEND` after the handler returns; a
refusal is recorded before its response is returned. The default audit backend
is `influx`; use `log` for the Python logger, or a supported asyncdb driver
with its required audit configuration. A failed audit write is logged and does
not change the request response.

The audit message contains `outcome`, HTTP `status`, `user_id`, `device_id`,
`key_name`, method, path, host, client IP, reverse-DNS `remote_host`, direct
peer, forwarded chain, and user agent. Reverse DNS is best effort, takes at
most 0.5 seconds, and is empty when it cannot be resolved. The key value,
device token, and query string are never recorded.

Set `ALLOWED_IP_TRUSTED_PROXIES` to the exact reverse-proxy IPs whose
forwarding headers are trusted when calculating the audited client IP. Without
it, the direct peer is used. Configure it as a comma-separated IP list and
restart workers after changing it.

### Management policy

Users manage their own keys without a policy. A superuser needs the default
`api_keys_admin_access` policy to read, create, revoke, and rotate keys of
another user. A custom replacement policy must allow the `apikey:rotate`
action for an administrator to rotate another user's key. The management
endpoints require a cookie or bearer session;
they do not accept API keys.

### API key as the Basic password

An opted-in resource can accept an API key as the password in an
`Authorization: Basic` credential. Mark that function or class-based view
with `@allow_basic_apikeys()` or `AllowBasicAPIKeysMixin`; this marker is
independent of `@allow_apikeys()` and permits only the Basic-password
transport.

Use this transport only over HTTPS. Basic encoding is not encryption: the
password is the API key and must never cross an unencrypted connection. The
Basic username is ignored and may be empty. For example, the following sends
an ignored username and a key as the password:

```bash
curl --user 'ignored:<api_key>' https://<auth-host>/reports
```

On a Basic-key route, malformed Basic credentials and unknown, revoked, or
mismatched key passwords return `401` with `apikey_invalid`; an expired key
returns `401 apikey_expired`. The selected Basic credential never falls back to
a cookie, another credential, or anonymous access. On an unmarked route,
Basic keeps its ordinary login behavior instead of being read as an API key.

### Rotating a key

Rotate a live key with a cookie or first-party bearer session. The endpoint
creates a successor for the same owner and returns its `api_key` and `jwt` only
in this `201` response. The optional JSON body accepts:

| Field | Range | Default |
|---|---|---|
| `name` | 1 to 60 characters | |
| `duration_days` | 90 to 730 | the predecessor's value |
| `grace_hours` | 0 to 720 | `APIKEY_ROTATION_GRACE_HOURS` (168) |

Run `navauth self upgrade` (migration `010`) before deploying: rotation needs the
`rotated_from` column.

```http
POST /api/v1/api_keys/<device_id>/rotate
Authorization: Bearer <session-or-bearer-token>
Content-Type: application/json

{"name": "reporting-next", "grace_hours": 24}
```

The response includes the new `device_id`, `rotated_from`, `api_key`, `jwt`, and
`previous_expires_at`. During a nonzero grace period, the predecessor works
until the earlier of its existing expiry and the grace deadline. With
`grace_hours: 0`, the predecessor is revoked immediately. A predecessor is
spent after one successor, even if that successor is later revoked or expires.

Store the returned key and new `device_id` before replacing the caller's
credential. Device-specific policies or inventories must be updated for the
new device ID. If the response is lost, do not retry the predecessor: it may
already have a successor and returns `409 apikey_not_rotatable`. Rotate the
successor instead.

### API key as a Bearer JWT

An API key can be sent as `Authorization: Bearer <jwt>` for clients that cannot
send a custom header or query parameter. Create and rotate responses return the
`jwt` beside `api_key`; each is shown only in that response.
The JWT is checked against the same API-key row and uses the same route opt-in
and refusal codes. Its usage record has `transport=bearer`.
`X-API-KEY` takes precedence over `?apikey=`, which takes precedence over the
bearer JWT when a request presents more than one form.
The token's `exp` is the row's `expires_at`; revocation and rotation grace also
apply to it. The row stores the `jti`, not the JWT itself.

The JWT is also accepted in `X-API-KEY` and, on a route marked with `@allow_basic_apikeys()`, as the Basic password.
It is refused in `?apikey=` with `401 apikey_invalid`, because URLs end up in access logs. Only the opaque key may be
sent there.

| Part | Value |
|---|---|
| Header | `alg` `HS256`, `typ` `apikey+jwt` |
| Claims | `user_id`, `device_id`, `jti`, `exp`, `aud` `apikey` |

### Responses and routes

| Condition | Status | Code | Message |
|---|---:|---|---|
| A key is used on a route that did not opt in | 403 | `apikey_not_allowed` | `API Key: not allowed on this resource` |
| A key is malformed, unknown, or revoked | 401 | `apikey_invalid` | `API Key: Invalid Token` |
| A key is expired | 401 | `apikey_expired` | `API Key expired` |
| The key owner is missing or disabled | 403 | `user_disabled` | `User account is disabled` |
| A Basic credential on a Basic-key route is malformed, unknown, revoked, or mismatched | 401 | `apikey_invalid` | `API Key: Invalid Token` |
| The rotation body has an unknown field or a value out of range | 400 | none | `{"error":"..."}` |
| The key to rotate does not exist, or the caller may not rotate it | 404 | none | `{"error":"Not Found"}` |
| The key store failed during rotation; nothing changed | 503 | none | `API key store unavailable` |
| A key is revoked, expired, or already has a successor when rotated | 409 | `apikey_not_rotatable` | `{"error":"apikey_not_rotatable"}` |
| A key is sent to `/api/v1/login` | 403 | none in the response | `Access Denied`; with `X-Auth-Method: APIKeyAuth`, `API Keys cannot be used to log in` |
| The device JWT of an API-key row, live or revoked, is used as a bearer token | 401 | `device_token_disabled`; a route marked with `@allow_basic_apikeys()` or `@allow_entra_bearer()` answers `401 token_revoked` instead | `Device tokens are no longer accepted`; `Token has been revoked` with `token_revoked` |
| An API-key JWT is forged, has another `jti` than its row, its row has no JWT, or it is sent in `?apikey=` | 401 | `apikey_invalid` | `API Key: Invalid Token` |

| Route | Verb | Result |
|---|---|---|
| `/api/v1/api_keys` | `GET` | Lists the caller's keys, or a superuser's selected `?user_id=` keys, without credential columns. |
| `/api/v1/api_keys` | `PUT`, `POST` | Creates a key; `api_key` and `jwt` are returned only in the `201` response. |
| `/api/v1/api_keys/{device_id}` | `GET` | Returns one key without credential columns. |
| `/api/v1/api_keys/{device_id}` | `DELETE` | Marks the key revoked; the row remains. |
| `/api/v1/api_keys/{device_id}` | `PATCH` | Returns `405`; key lifetime and other fields are immutable. |

## Usage Examples

### Open a function or class-based view

```python
from aiohttp import web

from navigator_auth.decorators import AllowAPIKeysMixin, allow_apikeys


@allow_apikeys()
async def report(request: web.Request) -> web.Response:
    return web.json_response({"user_id": request["userdata"]["user_id"]})


class ReportView(AllowAPIKeysMixin, web.View):
    async def get(self) -> web.Response:
        return web.json_response({"user_id": self.request["userdata"]["user_id"]})
```

### Create, call, and revoke a key

Set `AUTH_DEVICE_API_KEY` first: exactly 32 ASCII bytes, shared with no other
setting. It encrypts the keys, so creating or using one fails without it, and
changing it invalidates every key already issued. Keys issued before 1.0.0 were
encrypted with `AUTH_TOKEN_SECRET` and must be created again.

First create the database columns before serving this code. Otherwise every
API-key request fails closed with `503`:

```bash
navauth self upgrade
```

Create a key with a normal session credential. The returned `api_key` is shown
only once; store it in the caller's secret store.

```http
PUT /api/v1/api_keys
Authorization: Bearer <session-or-bearer-token>
Content-Type: application/json

{"name": "reporting", "duration_days": 180}
```

Call an opted-in resource with the key in the preferred header:

```bash
curl https://auth.example.test/reports \
  -H 'X-API-KEY: <api_key>'
```

`?apikey=<api_key>` is also accepted where query parameters are available, but
the header is preferred because URLs commonly end up in proxy logs.

The same opted-in resource can accept the returned JWT as a bearer credential:

```bash
curl https://auth.example.test/reports \
  -H 'Authorization: Bearer <jwt>'
```

The route needs the same `@allow_apikeys()` or `AllowAPIKeysMixin` opt-in.

Revoke the key when it is no longer needed. Revocation takes effect on the
next request:

```http
DELETE /api/v1/api_keys/<device_id>
Authorization: Bearer <session-or-bearer-token>
```

## Gotchas

- API keys no longer log in or return a session cookie. The bearer JWT is a
  resource credential, not a login token.
- An API key no longer opens every route. Mark each allowed function or view
  with `@allow_apikeys()` or `AllowAPIKeysMixin`; `@apikey_required()` also
  marks its handler. A subclass of an opened view is open too.
- API-key requests have no session. Handlers must use `request.user` and
  `request["userdata"]`, not `get_session()`. `allowed_groups` and other
  session-reading decorators refuse API-key requests.
- The device JWT previously stored with an API-key row no longer works as a
  bearer credential, with no grace period. Existing device JWTs without an
  API-key row are unchanged.
- Keys expire after their configured lifetime; existing keys receive the
  180-day upgrade lifetime. Create a replacement instead of attempting to
  extend a key.
- Keys created before this release have no JWT. Rotate a key to get one.
- Run `navauth self upgrade` before deploying this release: it adds
  `auth.api_keys.jti`. Without the column every API-key request, in any form,
  fails closed with `503`.
- The JWT is signed with a key derived from `AUTH_DEVICE_API_KEY`; changing
  that setting invalidates every JWT together with every key.
- Never delete rows from `auth.api_keys`; use the `DELETE` endpoint, which
  sets `revoked` and preserves the audit trail.
- Put `@allow_apikeys()` outermost, unless decorators above it preserve
  attributes with `functools.wraps`; otherwise the opt-in marker is hidden and
  the route remains closed.

## Related

- [Invalidate user sessions](session-invalidation.md) — revokes a user's API keys with other credentials.
- [`AuditLog`](ref:navigator_auth.abac.audit) — receives the `apikey_usage` records.
