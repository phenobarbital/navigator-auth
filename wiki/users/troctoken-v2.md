---
title: TrocToken v2
summary: Wire contract, key provisioning, rotation and cutover for TrocToken 1.0.0.
---

# TrocToken v2

## Purpose

TrocToken v2 is the only partner credential accepted by navigator-auth 1.0.0. It has two uses:

- **Login tickets.** A superuser calls `POST /api/v2/user/gen_token/{userid}` to get a single-use ticket for one active local user. The ticket is sent once to `/api/v1/login` and opens an impersonation session as that user, not a normal login. The session is time-limited, carries the superuser as its actor and cannot be refreshed. See Impersonation below.
- **Access tokens.** A partner issuer holding an `access` key creates a token for one authorized user. Protected routes accept it until it expires or its key is withdrawn. Access tokens are reusable and are never accepted at login.

Each credential is an AES-256-GCM JWE bound to one issuer, one subject and one purpose. Holders of a symmetric key can issue credentials, so provision keys only to trusted issuers and validators.

The token travels in the `auth` query parameter, as before: `GET /api/v1/login?auth=<ticket>` at login and `?auth=<token>` on a protected route. One `Authorization: TrocToken <token>` header is accepted as well. A request uses one of the two, never both.

Every TrocToken v1 credential is refused: RNCryptor hex tokens, tokens issued with `GET`, and tokens sent in `X-Token`. The refusal does not depend on whether the token is well formed, recent or unused. There is no dual reader, no grace period and no fallback to the previous format. Existing non-TrocToken authentication flows are unchanged.

## Breaking changes

Partners and operators must migrate before the first v2 deployment. Each row lists what was removed and what replaces it.

| Removed in 1.0.0 | What happens now | Replacement |
|---|---|---|
| `GET` and `HEAD /api/v2/user/gen_token/{userid}` | Not routed. | `POST` on the same path. It returns JSON with `token`, `expires_at` and `duration`, and no URI. The ticket opens an impersonation session. |
| `redirect_uri` with the token in the header | `403`. | `redirect_uri` belongs to the link form: `/api/v1/login?auth=<ticket>&redirect_uri=<target>`. |
| `X-Token` header | A TrocToken request that also sends `X-Token` gets `403`. | `?auth=<token>` or the `Authorization: TrocToken <token>` header. |
| RNCryptor hex credentials and the CFB cipher branch | Rejected with `401`. | Compact JWE with `enc=A256GCM`. |
| `CYPHER_TYPE` | Removed. There is no cipher setting. | None. The profile is closed to A256GCM. |
| `PARTNER_KEY` | Retired. It grants no authority and is read only to refuse a new secret equal to it. | `TROCTOKEN_KEYRING` for TrocToken, `AUTH_TOKEN_SECRET` for partner JWTs. |
| `TROCTOKEN_REQUIRE_JTI` | Removed. `jti` is always required. | None. |
| `AUTH_TOKEN_SECRET` fallback | No fallback. Partner JWT consumers fail closed when the setting is missing or shares a value with another secret. | Set `AUTH_TOKEN_SECRET` to its own value. |
| Device credentials encrypted with `AUTH_TOKEN_SECRET` | Device API keys and device credentials fail closed when `AUTH_DEVICE_API_KEY` is missing, not 32 ASCII bytes, or shares a value with another secret. | Set `AUTH_DEVICE_API_KEY` to its own 32 ASCII bytes. |
| Cipher injection into `TrocTokenStrategy` and `troctoken_middleware` | The strategy takes a `TrocTokenCodec`. The middleware builds its codec from `TROCTOKEN_KEYRING`. | Pass no cipher. Configure the keyring. |
| `user_fn` receives decrypted text | `user_fn(claims, request)` receives the projected claims dict (`iss`, `aud`, `purpose`, `sub`, `iat`, `exp`, `jti` and any allowed display fields). It must return the active user whose `user_id` equals `sub`. | Update the resolver to read `claims["sub"]`. |

## Public API

- [`TrocTokenCodec`](ref:navigator_auth.libs.troctoken) — issues login tickets and opens credentials.
- [`TrocToken`](ref:navigator_auth.backends.troc) — login backend and access middleware.
- [`troctoken_middleware`](ref:navigator_auth.middlewares.troc) — standalone access validator.

## Configuration & Parameters

### Settings

| Setting | Effect |
|---|---|
| `TROCTOKEN_KEYRING` | Secret JSON document with the key ring, described below. Parsed once at startup. Required when the TrocToken backend is enabled. The standalone middleware reads it when it is constructed. |
| `TROCTOKEN_ISSUE_BUDGET` | Per-process issuance allocation, a positive integer from `1` to `4294967295`. Unset means issuance is disabled. When TrocToken is enabled, an invalid value fails startup. |
| `TROCTOKEN_MAX_AGE` | Lifetime of a credential in seconds, from `1` to `300`. Default `300`. When TrocToken is enabled, a value outside that range fails startup. |
| `TROCTOKEN_ALLOWED_CLAIMS` | Comma-separated display claims that may reach the session. Default `firstName,lastName,timestamp`. Only these three can ever be projected, so any other name has no effect. A value already in the user record is never replaced. |
| `AUTH_TOKEN_SECRET` | Signs partner JWTs. Required, with no fallback, and independent of every other secret. |
| `AUTH_DEVICE_API_KEY` | Encrypts device API keys. Exactly 32 ASCII bytes, shared with no other setting. |

### Key ring document (`TROCTOKEN_KEYRING`)

The document has exactly three members: `audience` (nonempty string), `local_issuer` (nonempty string, reserved for Navigator and restricted to `login`) and `keys` (1 to 64 records). Unknown members and duplicate JSON members are refused. Each record has:

| Field | Rule |
|---|---|
| `kid` | ASCII `[A-Za-z0-9_-]{1,64}`, unique in the deployment and never recycled. |
| `issuer` | The one issuer this key belongs to. |
| `purpose` | `login` or `access`. |
| `state` | `active`, or `retiring` with `issue_cutoff` and `accept_until` (integer UTC seconds, `issue_cutoff < accept_until <= issue_cutoff + 330`). |
| `key` | Canonical unpadded base64url of exactly 32 bytes. Equal bytes under two `kid` values, or equal to a configured secret, are refused. |
| `subjects` | A list of positive local user IDs. Required for every external issuer. Optional for the local issuer. |

There must be exactly one `active` key for each issuer and purpose pair. A retiring key has no effect after `accept_until`. A key with no entry is denied.

Example (synthetic values from `tests/test_troctoken_iat.py`, not real keys):

```json
{
  "audience": "navigator-auth-test",
  "local_issuer": "navigator-test",
  "keys": [
    {
      "kid": "test-login-1",
      "issuer": "navigator-test",
      "purpose": "login",
      "state": "active",
      "key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    },
    {
      "kid": "test-access-1",
      "issuer": "partner-test",
      "purpose": "access",
      "state": "active",
      "key": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8",
      "subjects": [42]
    }
  ]
}
```

## Wire contract

The format is the [JWE Compact Serialization](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.1) with [direct encryption](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.5) and [A256GCM](https://www.rfc-editor.org/rfc/rfc7518.html#section-5.3). The profile is closed, with no negotiation, compression or remote key lookup.

1. **Framing.** The ASCII input is at most 4096 characters and has exactly five dot-separated segments, `protected..iv.ciphertext.tag`. The encrypted-key segment is empty. Every other segment is canonical unpadded base64url. The IV is 12 bytes and the tag is 16 bytes. The ciphertext is not empty. Invalid UTF-8, duplicate JSON members and non-finite numbers are refused.
2. **Protected header.** Exactly `alg` = `dir`, `enc` = `A256GCM`, `typ` and `kid`. `typ` is `troctoken-v2` for a login or access credential, or `troctoken-v2-imp` for an impersonation ticket (see Impersonation). A replica that does not know `troctoken-v2-imp` refuses those tickets, so every replica must run this release before the first ticket is issued. The AAD is the ASCII bytes of the original protected segment. The `kid` selects one configured key. Authentication happens before any claim is trusted or any store is reached.
3. **Claims.** The plaintext is a JSON object with `iss`, `aud`, `purpose`, `sub`, `iat`, `exp` and `jti`:
   - `iss`, `aud` and `purpose` must match the trusted key record and the configured audience.
   - `sub` is a canonical positive decimal user ID string in the signed 64-bit range.
   - `iat` and `exp` are integers. Booleans are refused.
   - `iat <= now + 30`, `iat < exp <= iat + TROCTOKEN_MAX_AGE` and `now < exp`. No skew is tolerated after expiry.
   - `jti` is 16 random bytes, canonical unpadded base64url.
   - A retiring key refuses any ticket with `iat` beyond its `issue_cutoff` plus 30 seconds.
4. **Nonce.** Each encryption uses a fresh random 96-bit IV. The issuance budget keeps each key below the NIST SP 800-38D limit of 2^32 invocations.
5. **Replay.** The local issuer spends a login `jti` once, in Redis, before any session is created. The replay key covers the profile version, issuer, purpose and `jti`, but not `kid`, so rotation does not reset replay protection.

### Synthetic vector

This login ticket is the synthetic vector `LOGIN_VECTOR` from `tests/test_troctoken_iat.py`. Its key is the synthetic `LOGIN_KEY` shown in the key ring example above. The claims are `iss` `navigator-test`, `aud` `navigator-auth-test`, `purpose` `login`, `sub` `42`, `iat` `1800000000` and `exp` `1800000300`. It opens only with the `login` purpose, and only at a clock between `iat - 30` and `exp`. The test suite freezes the clock at `1800000010`.

```text
eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoidHJvY3Rva2VuLXYyIiwia2lkIjoidGVzdC1sb2dpbi0xIn0..-eYFs-SjUbtKebRf.imIRThUHmFg9MHryzOHAOR9Xmsmn7Vy_b9XqLes3p5i1ql50ZXGAlL7FYYtoJxz56fbTgv4AETwv_a5QiBeChl7FzJD6HsJBx6faXCiDxNrk4nzUuIgAgE-bz4_4mwL902j1_aj_UMSEUYXtO7CJ4ulvXvaRCyXN3tth5lT4ev8mGobhT1_k5tUVuEEze4B3D6I.wQ_BiPQAVTCNeQuBqzvNxg
```

Decoded protected header: `{"alg":"dir","enc":"A256GCM","typ":"troctoken-v2","kid":"test-login-1"}`.

## Usage Examples

### 1. Issue an impersonation ticket (superuser)

The caller must hold an authenticated superuser session. Replace the placeholder with that session's cookie. The subject is the path segment `42`, a synthetic user ID. The JSON body is optional; `duration` is the session length in seconds.

```bash
curl -s -X POST "https://navigator.example.com/api/v2/user/gen_token/42" \
  -H "Cookie: <superuser-session-cookie>" \
  -H "Content-Type: application/json" \
  -d '{"duration": 3600}'
```

Response (`200`, `Cache-Control: no-store`):

```json
{"token": "<compact-jwe-login-ticket>", "expires_at": 1800000300, "duration": 3600}
```

The caller never chooses the issuer, purpose or key. Hand the ticket to the superuser's login flow promptly. `expires_at` is when the ticket itself stops working: it is valid for `TROCTOKEN_MAX_AGE` seconds at most and works once. It is not the end of the session, which is set by `duration` when the ticket is redeemed (see Impersonation).

### 2. Exchange the ticket for a session

```bash
curl -s "https://navigator.example.com/api/v1/login?auth=<compact-jwe-login-ticket>"
```

`GET` and `POST` both work with `?auth=`. With `&redirect_uri=<target>` the answer is a redirect to the target, with the session `token` and its `type` in the query, instead of JSON. The target must pass the trusted-redirect gate (`AUTH_TRUSTED_DOMAINS`); an untrusted one falls back to `AUTH_REDIRECT_URI`, and an empty one uses `TROCTOKEN_REDIRECT_URI`.

An impersonation ticket opens an impersonation session, described in the Impersonation section. The same ticket can instead be sent in a header, by `POST` only:

```bash
curl -s -X POST "https://navigator.example.com/api/v1/login" \
  -H "Authorization: TrocToken <compact-jwe-login-ticket>" \
  -H "X-Auth-Method: TrocToken"
```

`X-Auth-Method` is optional. If present, its value must be `TrocToken`. A URL that carries a ticket can end up in access logs and browser history: the ticket works once and for `TROCTOKEN_MAX_AGE` seconds at most, and log pipelines should redact `auth`. The response is the usual successful login JSON. It includes `token` and the expiry fields used by every login backend, and it is sent with `Cache-Control: no-store`. A ticket can be spent only once.

### 3. Access a protected route with an access token

```bash
curl -s "https://navigator.example.com/api/v1/protected/resource?auth=<compact-jwe-access-token>"
```

The path is a placeholder for a route your deployment protects; navigator-auth does not serve it. The `Authorization: TrocToken <token>` header is accepted too. `?auth=` is read only when the request has no `Authorization` header, and it is removed from the query before the request reaches the handler. Access tokens can be reused until they expire or their key is withdrawn. A login ticket sent to a protected route is refused.

### Status codes

| Status | When |
|---|---|
| `400` | `gen_token` only: the JSON body is not an object, or `duration` is not an integer from `60` to `28800`. Booleans are refused. |
| `401` | A presented TrocToken credential is malformed, has the wrong framing or header, has an unknown or retired `kid`, has the wrong purpose, fails authentication, has an unauthorized or inactive subject, is expired, or was already used. An impersonation ticket also gets `401` when its actor is no longer an active superuser or its target is a superuser. The response does not say which check failed. |
| `403` | The transport is forbidden: `X-Token`, `redirect_uri` with the token in the header, the token in both `?auth=` and the header, a repeated or empty `auth` parameter, a conflicting or duplicate selector, a `GET` login with the token in the header, or `?auth=` at login with no TrocToken backend enabled. Also on `gen_token`: a caller whose session is not a superuser session, and a target that is missing, inactive or a superuser. Also: a protected standalone route with no credentials (`Missing credentials`). |
| `503` | The identity store, the replay store or the key service is unavailable, or issuance is unavailable (no active key, budget exhausted, or no codec). The response carries no credentials. |

## Impersonation

A superuser can act as one active user for a fixed time. There is no separate endpoint for this: `gen_token` issues an impersonation ticket, and redeeming it at `/api/v1/login` opens the session. Nothing in the settings changes the default or the maximum duration.

### Issuing

- The caller needs a session whose user info has `superuser` true. A request that comes from an OAuth2 client token or from an impersonated session gets `403`.
- The optional JSON body has one field, `duration`, an integer number of seconds from `60` to `28800`. The default is `3600`.
- The target must exist, be active and not be a superuser. Otherwise the answer is `403`.
- The response carries `token`, `expires_at` (when the ticket expires) and `duration` (the session length requested).

### Redeeming

`GET` or `POST /api/v1/login` with the ticket opens the session, over the same transports as any login ticket (`?auth=`, the `Authorization: TrocToken` header on `POST`, and `redirect_uri`). The session deadline is `duration` seconds from the moment the ticket is redeemed. It is never longer than the session store's maximum age, so the shorter of the two applies. The target's own session, if any, is not read, changed or shortened.

Before the session is opened, the actor is checked again: it must still be an active superuser at redemption, and the target must still be active and not a superuser. A failed check answers `401` and the ticket is not spent.

### What the session and token carry

- The session key (`session["id"]` under the default `SESSION_KEY`) is `impersonation:{sid}`, where `sid` is a new random id. It is not the username. The session id is `sid`.
- `session["impersonator"]` is `{"user_id": <actor id>, "username": <actor username>}`, and `session["auth_method"]` is `"impersonation"`.
- The JWT carries the target's `user_id` and username. Its `act` claim is `{"sub": "<actor id>"}`, and its lifetime is the session deadline.
- No refresh token is issued. The impersonated login does not load the target's vault and gets no refresh binding.

### What is refused

- Every endpoint that uses `first_party_only` answers `403` to an impersonated request, with the reason "Not available while impersonating".
- The OAuth2 `authorize`, consent and device verification endpoints answer `403` to an impersonated request.
- The OAuth2 grant list and revoke endpoints, SAML assertion issuing and `PUT /api/v2/user/in_session` answer `403` to an impersonated request. `GET /auth/basic/check_credentials` answers `401` to an impersonation token and to a revoked one. `in_session` also refuses OAuth2 client tokens. `in_session` also accepts, for every session, only the keys listed in `AUTH_SESSION_WRITABLE_KEYS` (comma separated, empty by default); keys that carry identity or authorization and keys starting with `_` are refused even when listed.
- Superusers cannot be targets. `gen_token` answers `403` and redemption answers `401`.
- Endpoints that do not use `first_party_only` do not refuse impersonation. Applications must check `session["impersonator"]` (or the `act` claim) themselves before any sensitive action of their own, and must read the target's identity from `user_id` and username, not from `session["id"]`.

**Superuser detection is limited.** A user counts as a superuser when the user data has `superuser` or `is_superuser` set to `true`, or a `groups` list that contains `superuser`. A target is also refused when the user table has `is_superuser` or `auth.user_groups` makes it a member of the active `superuser` group, whatever the mapping; if that lookup fails, the request gets `503`. The actor checks read only the user data of the session or login. The default `AUTH_USER_MAPPING` in `navigator_auth/conf.py` maps `superuser` from `is_superuser` and has no `groups` key, so with the default mapping an actor needs the flag. The `gen_token` caller check reads only the `superuser` key, so a caller who is a superuser only through `is_superuser` or `groups` is refused at issuance.

### Ending the session

- At its deadline the session expires and the bearer token stops working. A bearer token whose session is gone answers `401` with the code `session_ended`.
- `POST /api/v1/logout` with the impersonation session cookie deletes the session.
- With a bearer token, logout revokes that token and keeps the session. Send `end_session=true` (query string or body) to delete the session as well.
- `POST /api/v1/users/sessions/revoke` for either the target or the actor deletes the impersonation session.

### Audit

- Issuance is logged with the actor, the target and the duration.
- A successful redemption is logged as "impersonation opened" with the same three values. A refused redemption is logged as a warning naming the actor and the target.
- A `UserImpersonated` event is published on success. It carries `actor_user_id`, `duration` and the target's allow-listed user fields. A failure to publish is only logged, so the event is not a guarantee.

### Behaviour change

Before this release, every `gen_token` ticket opened an ordinary login. The session had the store's normal lifetime (`SESSION_TIMEOUT`), and the login response carried a refresh token. Now every ticket opens an impersonation session: it ends at its deadline, it has no refresh token, and it names the superuser as its actor. Any consumer that used these tickets as normal logins must change. The response also gained the `duration` field.

## Operations

### Provisioning checklist

- [ ] Generate each key independently with a CSPRNG, as 32 bytes, for each environment, issuer, purpose and generation. Never derive, truncate, pad or import a legacy secret.
- [ ] Give every `kid` a unique value in the deployment. Do not reuse retired IDs.
- [ ] Refuse key bytes that are reused under a different `kid`, or that equal `AUTH_TOKEN_SECRET`, `AUTH_DEVICE_API_KEY`, `SECRET_KEY`, the recovery secret or a legacy secret. Record each generation in the provisioning inventory.
- [ ] Set `AUTH_TOKEN_SECRET` and `AUTH_DEVICE_API_KEY` as separate values. Both must differ from every key in `TROCTOKEN_KEYRING`.
- [ ] Give every external issuer a non-empty `subjects` list of local user IDs.
- [ ] Allocate `TROCTOKEN_ISSUE_BUDGET` for each process from the deployment inventory and record it. Every start needs a fresh allocation, including restarts.
- [ ] Inject `TROCTOKEN_KEYRING` from the secret manager. Do not store it in a repository, log, error or configuration dump.
- [ ] Distribute partner keys only to authenticated partners, out of band.

### Planned v2 rotation

- [ ] Quiesce the affected cohort and drain issuance.
- [ ] Mark the previous healthy key as `retiring` and set `issue_cutoff` (the last permitted issue time) and `accept_until` (`issue_cutoff + 300 + 30` at most). Its tickets stop at `accept_until`.
- [ ] Add the new key as `active`. Each issuer and purpose keeps exactly one active key.
- [ ] Switch the immutable snapshot on every instance and restart them together. Block traffic while the snapshots differ.
- [ ] Reissue credentials with the new active key only.
- [ ] Keep consumed `jti` values. Do not clear replay state during the switch.
- [ ] After `accept_until`, remove the retiring entry.

### Emergency v2 rotation

- [ ] Fence the affected cohort first.
- [ ] Remove the compromised `kid` and its bytes at once, with no overlap.
- [ ] Revoke derivative credentials (see the next checklist).
- [ ] Exclude stale workers, old snapshots and in-flight responses before reopening. This is a coordinated restart, not an instant cache flush.
- [ ] Test this procedure in staging before it is needed.

`test_planned_rotation_drill` and `test_emergency_rotation_drill` in `tests/test_troctoken_jti.py` check both procedures at key-ring level against a real replay store. They also show that a replica left on the old snapshot still honors withdrawn keys. They do not replace the staging drill, which covers the traffic fence, the restart and revocation.

### Derivative revocation

Withdrawing a key does not end sessions or credentials already issued. Operators must complete both steps.

- [ ] Call `POST /api/v1/users/sessions/revoke` for every affected user. It revokes sessions, indexed JWTs, refresh bindings, OAuth grants and device credentials, and it may send notifications. See [Invalidate user sessions](session-invalidation.md).
- [ ] Repeat the call until it returns `200`. A `503` means at least one user was only partly revoked.
- [ ] Reissue partner JWTs and device credentials that used a shared secret.
- [ ] Check that cookies, indexed JWTs and refresh credentials fail on every replica.
- [ ] Handle unindexed credentials, independent verifiers and trusted-device grants separately.
- [ ] Keep affected surfaces closed until the evidence is complete.

### Release gates

Do not reopen traffic until every gate passes:

- [ ] Every worker and integration reports the approved release and secret generation.
- [ ] Positive v2 checks pass, and negative checks show that v1 credentials are refused.
- [ ] Every revocation is accounted for.
- [ ] Partner readiness is confirmed out of band.
- [ ] Performance is reported: p50 and p95 for 10,000 valid 256-byte and 1 KiB payloads on documented hardware. The target is p95 below 1 ms for local opening, excluding I/O. Report full login separately.
  - Local opening: `python scripts/troctoken_bench.py codec`. Reference run on an Intel Xeon E-2276M (12 CPUs, Python 3.11.15): 256 bytes p50 33 µs, p95 46 µs; 1 KiB p50 42 µs, p95 59 µs.
  - Full login: `TROCTOKEN_BENCH_COOKIE=<superuser-session-cookie> python scripts/troctoken_bench.py login --url <staging-url> --userid <test-user-id>`. Run it against staging; each sample spends one unit of the issuance budget and opens a session.
- [ ] The release owner records containment, credential replacement, revocation verification, partner readiness and a rollback drill. Evidence references go in the restricted incident system only.

If a gate fails, keep the affected traffic closed.

### Safe rollback

- [ ] Roll back only to a known safe v2 build that runs with the current keys.
- [ ] Or keep the feature disabled by leaving the TrocToken backend off.
- [ ] Never downgrade to v1.
- [ ] Never restore revoked key material or credentials from backup.

## Gotchas

- **A fresh budget per process start.** `TROCTOKEN_ISSUE_BUDGET` is held in memory and is not persisted. A restart does not restore spent units, so each start needs a new allocation from the provisioning system. An unset budget disables issuance. Every call that reaches encryption uses one unit, even if it fails afterwards.
- **No fork after start.** An issuer forked after startup refuses to issue. Start the process, then let it serve.
- **Key withdrawal does not end sessions.** Removing or retiring a key stops new credentials from that key, but existing sessions and derived credentials keep working. Use the revocation workflow above.
- **Replay state survives rotation.** A ticket spent before a key switch cannot be used again after it, because replay is keyed by issuer, purpose and `jti`, not by `kid`.
- **Retiring keys end at a fixed time.** Enforcement uses the stored `accept_until` on every read. Stale replicas that still hold the old entry must be fenced.
- **Display claims only.** Only `firstName`, `lastName` and `timestamp` reach the session, and only when allowed. A claim never grants a role or permission.

## Related

- [Invalidate user sessions](session-invalidation.md) — revokes sessions and derived credentials.
