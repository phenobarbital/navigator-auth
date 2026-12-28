---
type: feature
base_branch: dev
projects: [auth-backends, handlers, migrations, events]
tags: [impersonation, jwt, troctoken, audit, eventbus, security]
docs:
  policy: required
  pages: [wiki/users/impersonation.md, wiki/users/troctoken-v2.md, wiki/users/session-invalidation.md, wiki/events/auth-events.md]
---

# Feature Specification: Audited, short-lived user impersonation

**Feature ID**: FEAT-149
**Date**: 2026-12-29
**Author**: Jesus Lara
**Status**: draft
**Target version**: next minor

---

## 1. Motivation & Business Requirements

### Problem Statement

Support staff need to see what a user sees. FEAT-146 made the `gen_token` login ticket safe: it opens an isolated,
capped session that names the actor. Three gaps remain:

- the impersonation leaves no durable audit entry, only a log line and an event that may be lost;
- one impersonation cannot be ended by itself, only by revoking every credential of the user or the actor;
- there is no bearer token that administrative tools can use at once, without the login step and a stored session.

This feature adds a second kind of token to the existing endpoint, a short-lived JWT, and puts both kinds behind one
database record that is written before the token exists and can be ended at any time.

### Goals
- G1. `gen_token` negotiates the kind: `troctoken` (default, 1 h session by default) or `jwt` (15 min by default, 1 h maximum).
- G2. Only members of a configurable group list can issue; the default is `superuser,security_admin`.
- G3. Every impersonation, of either kind, is recorded in an audit table before its token exists. No record, no token.
- G4. The impersonation JWT has its own issuer, names the actor and the record, carries no session id, and works only while its record is live. Its session is built in memory on each request and never stored.
- G5. An impersonation can be ended at any time: logout, session revocation, or `DELETE` by `impersonation_id`.
- G6. `ImpersonationStarted` and `ImpersonationEnded` are published without the token or the session id. AuditLog is one of their listeners.
- G7. An application can attach its `EventBus` and receive these events in other processes, with identifiers only.

### Non-Goals (explicitly out of scope)
- A new issuing endpoint.
- Ordinary logins, refresh tokens, OAuth2 tokens, access-purpose TrocTokens and external issuers.
- Changes to `navigator-session`.
- Changing which endpoints FEAT-146 refuses while impersonating (`first_party_only` and others).
- `DjangoAuth`: its middleware judges bearers by itself and refuses the new issuer.
- Deferred: a separate audit table next to the live record — a retention or access rule that one row cannot meet.
- Deferred: a cache of the record lookup — measured load from impersonated requests.
- Deferred: an endpoint or screen that lists impersonations — a consumer that cannot query the table.
- Deferred: an audit row for each impersonated request — a compliance rule that needs actions, not sessions.
- Deferred: publishing `ImpersonationEnded` on natural expiry — a listener that cannot use `expires_at`.
- Deferred: moving other `navigator-auth` reactions to events — the user's follow-up idea; this feature sets the pattern.

---

## Governing Decisions

---

## 2. Architectural Design

### Overview

**Issuing.** `POST /api/v2/user/gen_token/{userid}` accepts `kind` next to `duration`. The handler checks that the caller may
impersonate the target, inserts the record, creates the token and answers. A failure after the insert ends the record with
the reason `issue_failed` and answers `503`. The `jwt` kind does not need the TrocToken backend or its key ring.

| | `troctoken` (default) | `jwt` |
|---|---|---|
| Result | single-use login ticket | bearer token, usable at once |
| Duration | 3600 s by default, 60..28800 | 900 s by default, 60..3600 |
| Session | stored, isolated, capped (FEAT-146) | in memory, per request |
| Starts | when the ticket is redeemed | when the token is issued |

**Who may impersonate whom.** One rule, read from the database: the actor belongs to `AUTH_IMPERSONATION_GROUPS`, and the target
belongs neither to those groups nor to `superuser`. For `superuser` the stored `is_superuser` flag counts as membership. The rule
runs at issue, at ticket redemption and on every request of the `jwt` kind, so a demoted actor or a promoted target loses access
at the next request. Refusing targets in the issuer groups is the provisional answer to §8 Q1.

**The record.** `{schema}.impersonations` has one row per impersonation. It is both the audit entry and the live state:

| State | Condition |
|---|---|
| opened | `started_at` is null: a ticket waiting to be redeemed |
| live | started, not ended, `expires_at > now()` |
| ended | `ended_at` is set, with `ended_by` and `end_reason` |
| expired | `expires_at <= now()` and never ended; the row does not change and no event is published |

**The JWT request.** The main middleware decodes a bearer as today. Only when the issuer does not match does it try the
impersonation issuer, so ordinary requests cost nothing more. It then reads the record, loads both users, applies the rule and
builds a `SessionData` in memory, placed in the request before anything can call `get_session`. Anything that does not match
is `401 session_ended`; an unreadable database is `503`. `APIKeyAuth` runs earlier and today answers `401` to any foreign issuer
(reproduced); it must leave such a bearer to the main middleware, which still refuses unknown issuers.

**Ending.** The database row is ended first, then the stored sessions of the `troctoken` kind are deleted. Redemption does the
opposite check: it re-reads the record after its session is registered, so an ending that runs in between always wins.

**Events.** The record functions publish them, right after the row changes: `ImpersonationStarted` when it starts and
`ImpersonationEnded` when a started impersonation is ended explicitly. The row is the guarantee; the event is the notification,
delivered at most once.

### Component Diagram
```
gen_token ──→ impersonation_allowed ──→ open_impersonation ──→ token ──→ start_impersonation (jwt)
                                              │                              │
login (ticket) ──→ _impersonate ──────────────┼──→ start_impersonation ──────┤
                                              ▼                              ▼
                                      auth.impersonations            ImpersonationStarted
                                              ▲                              │
request (jwt) ──→ _impersonated_request ──────┤                              ├──→ AuditLog
                                              │                              ├──→ application listeners
logout, DELETE, sessions/revoke               │                              └──→ EventBus "auth.*"
      └──→ SessionRevoker.revoke_impersonations ──→ end_impersonations ──→ ImpersonationEnded
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `UserSession.gen_token` | modifies | kind, rule, record, response |
| `TrocTokenCodec` | modifies | the ticket carries the record id (`imp`) |
| `TrocToken._impersonate` | modifies | starts the record; same rule |
| `AuthHandler._auth_middleware` | modifies | accepts the issuer in both decode sites |
| `APIKeyAuth.get_token_info` | modifies | declines a foreign issuer |
| `AuthHandler.api_logout`, `UserSession.logout` | modifies | end the record |
| `SessionRevoker.revoke_impersonations` | extends | ends records, or one record |
| `IdentityProvider.create_token` / `decode_token` | uses | both already accept an issuer |
| `AuthEvents`, `EventRegistry.attach_bus` | extends | bus forwarding |
| `AuditLog.log` | uses | through a listener |

### Data Models
```sql
-- navigator_auth/security_state/sql/003_impersonations.sql
-- No foreign keys: rows outlive the users they name. Additive and idempotent.
CREATE TABLE IF NOT EXISTS {schema}.impersonations (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind            text        NOT NULL CHECK (kind IN ('troctoken', 'jwt')),
    actor_user_id   bigint      NOT NULL,
    target_user_id  bigint      NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    expires_at      timestamptz NOT NULL,
    ended_at        timestamptz,
    ended_by        bigint,
    end_reason      text
);
-- plus one partial index on actor_user_id and one on target_user_id, WHERE ended_at IS NULL
```

JWT claims: `iss` = `urn:Navigator:impersonation`, `user_id`, the username attribute and the user property of the target,
`SESSION_KEY` = `impersonation:{id}`, `impersonation_id`, `impersonated_by` (actor user id), `act` = `{"sub": "<actor id>"}`,
`jti`, `iat`, `exp`. No `SESSION_ID`, no refresh token.

Session data of a JWT request: `get_userdata(target)` plus `SESSION_KEY` = `impersonation:{id}`, `impersonator` =
`{"user_id", "username"}`, `impersonation_id` and `auth_method` = `"impersonation"`: the same keys FEAT-146 stores.

| Event | Own fields (besides the target's user snapshot) |
|---|---|
| `ImpersonationEvent` (base, never published itself) | `impersonation_id`, `kind`, `actor_user_id` |
| `ImpersonationStarted` | `expires_at` |
| `ImpersonationEnded` | `end_reason`, `ended_by`; its snapshot has only `user_id` |

`end_reason` is one of `logout`, `deleted`, `revoked`, `issue_failed`, `login_failed`.

### New Public Interfaces
```
POST /api/v2/user/gen_token/{userid}      {"kind": "jwt", "duration": 900}      (both optional)
  200 {"impersonation_id", "token", "token_type", "expires_at", "duration",
       "actor": {"user_id", "username"}, "subject": {"user_id", "username"}}
  400 invalid kind or duration · 403 rule refused · 503 record, token or identity store unavailable

DELETE /api/v2/user/gen_token/{impersonation_id}
  200 {"impersonation_id", "status": "ended"}, also when it had already ended or expired
  403 caller not in the issuer groups, or impersonating · 404 unknown or malformed id · 503 not fully ended: repeat the call

Setting  AUTH_IMPERSONATION_GROUPS   comma separated, default "superuser,security_admin"
Python   app["auth"].events.attach_bus(bus)   → "auth.ImpersonationStarted", "auth.ImpersonationEnded"
```

`token_type` is the bearer scheme for `jwt` and `TrocToken` for `troctoken`. `expires_at` is the expiry of the token itself, in epoch
seconds; for a ticket that is the ticket, not its session. Every answer carries `Cache-Control: no-store`.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: impersonation record | R7 | `record_invalidation` pattern — verified: `navigator_auth/security_state/invalidation.py:51`. Nothing records impersonations: Does NOT Exist `auth.impersonations` (query: `grep -rniE "auth\.impersonations\|impersonation_id" navigator_auth`) | G2, G3, G5 | 1 table, 1 model, 5 functions, 1 membership check, 2 settings | ~140 |
| M2: event types | R7 | `AuthUserEvent` — verified: `navigator_auth/events/types.py:24`. Does NOT Exist `ImpersonationStarted` (query: `grep -rn "class Impersonation" navigator_auth`) | G6 | 3 dataclasses | ~30 |
| M3: bus forwarding | R5 | `EventRegistry.attach_bus` and `subscribe(forward_to_bus=, bus_serializer=)` — `pyproject.toml:55` | G7 | one adapter method | ~20 |
| M4: issue and end endpoints | R7 | `IdentityProvider.create_token` — verified: `navigator_auth/backends/idp/__init__.py:477`. Does NOT Exist `DELETE /api/v2/user/gen_token` (query: `grep -n "gen_token" navigator_auth/handlers/__init__.py`) | G1, G2, G3, G5 | kind parsing, one handler, one route | ~100 |
| M5: ticket redemption | R2 | `TrocToken._impersonate` — verified: `navigator_auth/backends/troc.py:290` | G2, G3, G5 | call sites only | ~25 |
| M6: JWT requests and logout | R7 | `decode_token(issuer=)` — verified: `navigator_auth/backends/idp/__init__.py:536`. Does NOT Exist a middleware path without a stored session (query: `grep -rn "SessionData(" navigator_auth/auth.py`) | G4, G5 | one private method, call sites | ~100 |
| M7: revocation | R2 | `SessionRevoker.revoke_impersonations` — verified: `navigator_auth/handlers/recovery/revoke.py:153` | G5 | keyword arguments and one call | ~40 |
| M8: audit listener | R2 | `AuditLog.log` — verified: `navigator_auth/abac/audit.py:626` | G6 | one private listener | ~25 |

Totals: 8 modules — reuse 3 · stdlib/platform 0 · dependency 1 · single change 0 · new 4 · deferred 6 · est. new LOC 480

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | yes | DDL, states and signatures in §2 and below | |
| M2 | yes | fields in §2 | |
| M3 | yes | prefix, serializer and channels fixed below | |
| M4 | yes | order of steps, status codes and response in §2 | |
| M5 | no | | the order against a concurrent ending needs review |
| M6 | no | | security-critical middleware |
| M7 | yes | order and failure names fixed below | |
| M8 | yes | message, rule and status fixed below | |

### Module 1: Impersonation record
- **Path**: `navigator_auth/security_state/impersonation.py`, `navigator_auth/security_state/sql/003_impersonations.sql`, `navigator_auth/security_state/migrations.py`, `navigator_auth/security_state/active.py`, `navigator_auth/conf.py`, `tests/test_impersonation_tokens.py`
- **Responsibility**: the table, the rule of who may impersonate whom, and every change of a record with its event.
- **Depends on**: Module 2 (publishes `ImpersonationStarted` and `ImpersonationEnded`)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/conf.py:449
  AUTH_IMPERSONATION_GROUPS: frozenset[str]   # config, default "superuser,security_admin"
  IMPERSONATION_ISSUER = "urn:Navigator:impersonation"   # constant, not a setting

  # modifies navigator_auth/security_state/active.py:30
  async def is_stored_member(app: Any, user_id: int, groups: Collection[str]) -> bool:
      """Tell whether the stored user belongs to one of the active groups.

      The ``is_superuser`` flag counts as membership of ``superuser``. Generalises the SQL of
      ``is_stored_superuser``, which delegates to it until Module 5 removes its last caller.

      Raises:
          IdentityStoreUnavailable: The store could not be read (fail closed).
      """

  # new navigator_auth/security_state/impersonation.py
  JWT_DEFAULT_DURATION, JWT_MIN_DURATION, JWT_MAX_DURATION = 900, 60, 3600

  class Impersonation(BaseModel):
      """One row of the impersonations table. ``live`` is computed by the database clock."""
      id: str
      kind: Literal["troctoken", "jwt"]
      actor_user_id: int
      target_user_id: int
      expires_at: datetime
      started: bool
      live: bool

  async def impersonation_allowed(app: Any, actor_id: int, target_id: int) -> bool:
      """Apply the §2 rule from the database. Raises IdentityStoreUnavailable (fail closed)."""

  async def open_impersonation(app: Any, *, kind: str, actor_id: int, target_id: int, ttl: int) -> str:
      """Insert the audit row, not started, expiring in ``ttl`` seconds, and return its id.

      Raises:
          SecurityStateError: No id came back. The caller must not create a token.
      """

  async def start_impersonation(app: Any, impersonation_id: str, *, ttl: int, user: Mapping[str, Any]) -> bool:
      """Start an open, unexpired, never started record for ``ttl`` seconds and publish ImpersonationStarted.

      ``user`` is the ``user_fields`` snapshot of the target. Returns False when the record cannot start.

      Raises:
          SecurityStateError: The database failed.
      """

  async def get_impersonation(app: Any, impersonation_id: str) -> Optional[Impersonation]:
      """Return the record, or None when it is unknown or the id is not a UUID. Raises SecurityStateError."""

  async def end_impersonations(
      app: Any, *, reason: str, ended_by: Optional[int], impersonation_id: Optional[str] = None, user_id: Optional[int] = None
  ) -> list[Impersonation]:
      """End one record, or every record where ``user_id`` is actor or target. Exactly one selector is required.

      Only unexpired records that have not ended change, so repeating the call is safe and publishes nothing.
      Publishes ImpersonationEnded for each ended record that had started.

      Raises:
          SecurityStateError: The database failed.
          ValueError: None or both selectors were given.
      """
  ```

### Module 2: Event types
- **Path**: `navigator_auth/events/types.py`, `navigator_auth/events/__init__.py`
- **Responsibility**: the three events, registered in `EVENT_TYPES` and exported. `UserImpersonated` stays until Module 5 removes its last use.
- **Depends on**: none
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/events/types.py:75
  @dataclass(frozen=True, kw_only=True)
  class ImpersonationEvent(AuthUserEvent):  # verified: navigator_auth/events/types.py:24
      """Base of the impersonation events; subscribe to it to receive both. The user fields are the target's."""
      impersonation_id: str
      kind: str
      actor_user_id: int

  class ImpersonationStarted(ImpersonationEvent):
      """An impersonation became usable. There is no event when it expires: use ``expires_at``."""
      expires_at: datetime

  class ImpersonationEnded(ImpersonationEvent):
      """A started impersonation was ended before its expiry."""
      end_reason: str
      ended_by: Optional[int] = None
  ```

### Module 3: Bus forwarding
- **Path**: `navigator_auth/events/dispatcher.py`
- **Responsibility**: let the application forward the impersonation events to its `EventBus`.
- **Depends on**: Module 2 (`ImpersonationEvent`)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/events/dispatcher.py:44
  def attach_bus(self, bus: "EventBus") -> None:
      """Forward impersonation events to ``bus`` as ``auth.<EventClass>``.

      The payload is ``to_dict()`` without the target's name and e-mail fields: ``user_id`` is the only user field.
      A second call replaces the bus and does not duplicate the subscription. Call it before or after startup.
      A failing bus is logged by the registry and never affects the request.
      """
  ```

### Module 4: Issue and end endpoints
- **Path**: `navigator_auth/handlers/users/session.py`, `navigator_auth/handlers/__init__.py`, `navigator_auth/libs/troctoken.py`
- **Responsibility**: negotiate the kind, issue, and end by id; the ticket carries the record id.
- **Depends on**: Module 1 (record functions), Module 7 (`revoke_impersonations` by id)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/handlers/users/session.py:137
  @first_party_only()
  async def gen_token(self, request: web.Request):
      """Issue an impersonation token of the requested kind.

      Order: caller's group, body, target (active, §2 rule), ``open_impersonation``, token, ``start_impersonation`` (jwt only).
      The caller is checked before the body is read. The log line names id, kind, actor, target and duration, never the token.
      A failure after the record exists ends it with ``issue_failed`` and answers 503.
      """

  @staticmethod
  async def _impersonation_request(request: web.Request) -> tuple[str, int]:   # replaces _impersonation_duration, line 179
      """Return kind and duration of the body, or refuse with 400. Each kind has its own default and bounds."""

  @first_party_only()
  async def end_token(self, request: web.Request):
      """End one impersonation by id. Any member of the issuer groups may do it; the record keeps who did."""

  async def logout(self, request: web.Request):   # line 466: also ends the record of an impersonated session

  # modifies navigator_auth/libs/troctoken.py:67
  def issue_impersonation(self, user_id: int, actor_id: int, duration: int, impersonation_id: str) -> tuple[str, int]:
      """As today, plus the record id in the ``imp`` claim. ``_impersonation_claims`` requires a canonical UUID there."""
  ```
  `"impersonation_id"` joins `_RESERVED_SESSION_KEYS`. The ticket record opens with `ttl=TROCTOKEN_MAX_AGE`.

### Module 5: Ticket redemption
- **Path**: `navigator_auth/backends/troc.py`, `navigator_auth/backends/abstract.py` (one comment), `navigator_auth/events/types.py`, `navigator_auth/security_state/active.py`
- **Responsibility**: start the record when the ticket opens its session; remove `UserImpersonated` and `is_stored_superuser`, which have no callers left.
- **Depends on**: Module 4 (`imp` claim, last other caller of `is_stored_superuser`)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/backends/troc.py:290
  async def _impersonate(self, request: web.Request, claims: dict, userid: int):
      """Open the capped session of an actor who may impersonate the target.

      Order: users, ``impersonation_allowed``, spend the ticket, ``start_impersonation``, session, cap and index,
      ``get_impersonation``. A record that cannot start is ``InvalidAuth``. A record that is no longer live after the
      session is indexed was ended meanwhile: the session is dropped and the login fails.
      The session data and the JWT carry ``impersonation_id``; the JWT keeps the ordinary issuer.
      Any failure after the start drops the session and ends the record with ``login_failed``.
      """
  ```
  `"imp"` joins `_EXPECTED_CLAIMS`.

### Module 6: JWT requests and logout
- **Path**: `navigator_auth/auth.py`, `navigator_auth/backends/api.py`
- **Responsibility**: authenticate the impersonation JWT without a stored session, and end it on logout.
- **Depends on**: Module 1 (`get_impersonation`, `impersonation_allowed`, `IMPERSONATION_ISSUER`), Module 7
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/auth.py:2478 and :2501, in an `except InvalidIssuer` around each decode
  async def _impersonated_request(self, request: web.Request, token: str) -> bool:
      """Authenticate a bearer of the impersonation issuer. Returns False for any other issuer.

      Checks: signature and expiry; a live record of kind ``jwt``; the record's target and actor equal to the claims;
      both users active; ``impersonation_allowed``. Then sets ``SESSION_OBJECT`` and ``SESSION_REQUEST_KEY`` to an
      unchanged in-memory ``SessionData``, ``request.user``, and the same request keys as an ordinary bearer.
      It never calls ``get_session``, ``new_session`` or ``remember``, and runs no login callback.
      On an excluded route the caller swallows a refusal: the request goes on without a user.

      Raises:
          web.HTTPUnauthorized: ``session_ended``; a check failed.
          web.HTTPServiceUnavailable: The record or a user could not be read (fail closed).
      """

  # modifies navigator_auth/auth.py:429
  async def api_logout(self, request: web.Request) -> web.Response:
      """As today, and a logout of an impersonation ends its record with ``logout``, by the actor.

      Impersonation JWT: only the record ends; the cookie session and every other session stay untouched.
      Ticket session, by bearer or cookie: the record ends and its own session is deleted.
      A record that could not be ended answers 503, never 202.
      """

  # modifies navigator_auth/backends/api.py:232
  # get_token_info: InvalidIssuer returns False. The main middleware judges that bearer and still refuses unknown issuers.
  ```

### Module 7: Revocation
- **Path**: `navigator_auth/handlers/recovery/revoke.py`
- **Responsibility**: one place that ends records and deletes ticket sessions, for one record or for a user.
- **Depends on**: Module 1 (`end_impersonations`)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/handlers/recovery/revoke.py:153
  async def revoke_impersonations(
      self, request, user_id: int, failures: Optional[list[str]] = None, *,
      impersonation_id: Optional[str] = None, reason: str = "revoked", ended_by: Optional[int] = None,
  ) -> int:
      """End the impersonations of a user, as target or actor, or only ``impersonation_id``. Never raises.

      The database comes first, then Redis. With an id, only sessions whose stored ``impersonation_id`` matches are
      deleted and removed from the index; rows are read as raw bytes and decoded with ``_decode_row``.
      ``ended_by`` defaults to the id of ``request.user``. Without an application or ``authdb`` the database step is skipped.
      A database failure adds ``"impersonation_records"`` to ``failures``; the Redis step still runs.

      Returns:
          The number of sessions deleted, as today.
      """
  ```

### Module 8: Audit listener
- **Path**: `navigator_auth/auth.py`
- **Responsibility**: record both events in AuditLog when `ENABLE_AUDIT_LOG` is on.
- **Depends on**: Module 2 (`ImpersonationEvent`)
- **Interface Skeleton**:
  ```python
  # subscribed in setup() after navigator_auth/auth.py:1735; auth_startup (line 284) also resolves the AuditLog when auditing is on
  async def _audit_impersonation(self, event: ImpersonationEvent) -> None:
      """Write one record: status ALLOW, rule ``auth.impersonation.started`` or ``.ended``, the actor as subject.

      The message has the impersonation id, kind, actor, target, and the end reason. No name, e-mail, token or session id.
      A failure is logged by type and never reaches the request.
      """
  ```

---

## 4. Test Specification

### Unit Tests
| Test | Module | Description |
|---|---|---|
| `test_open_fails_closed` | M1 | no id returned, or a database error, raises |
| `test_record_states` | M1 | opened, live, ended and expired; a second start and a second end change nothing |
| `test_end_requires_one_selector` | M1 | none or both raises `ValueError` |
| `test_rule_matrix` | M1 | flag, group, inactive group, custom list, target in the issuer groups, store failure |
| `test_events_follow_the_record` | M1 | Started once; Ended only for started records; no event on expiry |
| `test_event_fields` | M2 | both events reach a listener of the base; no token or session id field |
| `test_attach_bus_ids_only` | M3 | channel names; no name or e-mail; a second call does not duplicate |
| `test_gen_token_kinds` | M4 | default kind, bounds of each kind, invalid kind, response fields, no key ring needed for `jwt` |
| `test_no_record_no_token` | M4 | `create_token` and the codec are not called when the insert fails |
| `test_end_token_status_codes` | M4 | 200, repeated 200, 403, 404, 503 |
| `test_ticket_requires_imp` | M4 | a missing or malformed `imp` claim is refused |
| `test_impersonated_request_refusals` | M6 | ended, expired, wrong kind, mismatched actor or target, demoted actor, promoted target, disabled user, store down |
| `test_audit_listener` | M8 | one record per event; a failing AuditLog does not propagate |

### Integration Tests
| Test | Description |
|---|---|
| `test_jwt_sees_what_the_user_sees` | `BasicAuth`, `APIKeyAuth` and `TrocToken` installed: the session data matches the target's own login and names the actor |
| `test_jwt_stores_nothing` | no session, index or cookie appears, also when a handler writes to the session; the live rows of actor and target keep their bytes |
| `test_jwt_beside_admin_cookie` | the request is the target's, and the administrator's session is unchanged |
| `test_jwt_is_refused_where_ticket_sessions_are` | `first_party_only`, `gen_token` and OAuth2 consent answer 403; the target's vault is not available |
| `test_jwt_on_excluded_route` | an excluded route sees the impersonated user, or nobody once it has ended |
| `test_every_ending_works_for_both_kinds` | logout by bearer and by cookie, `DELETE`, and `sessions/revoke` for actor and target: next request 401, one Ended event |
| `test_logout_keeps_the_users_session` | `end_session=true` with an impersonation JWT leaves the target's own session alive |
| `test_end_during_redemption` | an ending between the start and the index leaves no usable session |
| `test_unknown_issuer_is_still_401` | with and without `APIKeyAuth` |

### Validation Contract

tests:
- tests/test_impersonation_tokens.py
- tests/test_troctoken_impersonation.py
- tests/test_troctoken_jti.py
- tests/test_troctoken_claims.py
- tests/test_session_invalidation.py
- tests/test_jwt_issuer.py
- tests/test_oauth2_userinfo_logout.py
- tests/unit/test_first_party_only.py
- tests/unit/events/test_dispatcher.py
markers: none

### Test Data / Fixtures

The `live` fixture of `tests/test_troctoken_impersonation.py:318` starts an application on PostgreSQL and Redis with one superuser and
one normal user. The new file needs the same with `APIKeyAuth` added and a third user who is only in `security_admin`.

---

## 5. Acceptance Criteria

- [ ] AC1. Without `kind`, `gen_token` issues a ticket with a 3600 s session; `jwt` defaults to 900 s and refuses more than 3600 s (G1)
- [ ] AC2. A `security_admin` can issue both kinds and redeem a ticket; changing `AUTH_IMPERSONATION_GROUPS` changes who can (G2)
- [ ] AC3. A target who is a superuser or belongs to the issuer groups is refused at issue, redemption and each JWT request (G2)
- [ ] AC4. The row exists before the token; when it cannot be written the answer is 503 and no token was created (G3)
- [ ] AC5. The JWT has the claims of §2, no session id and no refresh token (G4)
- [ ] AC6. JWT requests write no session, index or cookie, and never change a live session of the actor or the target (G4)
- [ ] AC7. The JWT works with `APIKeyAuth` installed; an unknown issuer is still refused with 401 (G4)
- [ ] AC8. After any ending of §2, the next request of either kind answers 401; the row has who, when and why (G5)
- [ ] AC9. Logout never answers 202 while the impersonation is still usable (G5)
- [ ] AC10. Each start and each explicit ending publishes one event, without token or session id, and AuditLog records it (G6)
- [ ] AC11. An attached `EventBus` receives both events without names or e-mail; without one nothing changes (G7)
- [ ] The tests of the Validation Contract pass
- [ ] The pages of §10 exist and describe both kinds
- [ ] No public symbol, file or dependency beyond §3, §6 and §7

---

## 6. Codebase Contract

Verified by reading `dev` at `403c56b`.

### Verified Imports
```python
from navigator_session import SESSION_ID, SESSION_KEY, SESSION_OBJECT, SessionData, get_session   # navigator_session/__init__.py
from navigator_session.conf import SESSION_REQUEST_KEY   # navigator_session/__init__.py imports it from .conf
from navigator_auth.events.dispatcher import AuthEvents, new_trace, publish   # navigator_auth/events/dispatcher.py
from navigator_auth.events.types import AuthUserEvent, EVENT_TYPES, user_fields   # navigator_auth/events/types.py
from navigator_auth.security_state.store import SecurityStateError   # navigator_auth/security_state/invalidation.py:6
from navigator_auth.exceptions import IdentityStoreUnavailable, InvalidAuth, InvalidIssuer, UserNotFound   # navigator_auth/exceptions.py
from navigator_auth.handlers.recovery.revoke import SessionRevoker   # tests/test_troctoken_impersonation.py:33
from navigator_eventbus.lifecycle import EventRegistry   # navigator_auth/events/dispatcher.py:8
```

### Existing Class Signatures
```python
# navigator_auth/backends/idp/__init__.py
async def user_from_id(self, uid: int, *, conn: Any = None) -> Identity:   # line 139; UserNotFound, IdentityStoreUnavailable
def create_token(self, data: dict = None, issuer: str = None, expiration: int = None, audience: str = None) -> tuple:   # line 477; (jwt, refresh, exp, scheme)
def decode_token(self, code: str, issuer: str = None, audience=None):   # line 536; [tenant, payload]; InvalidIssuer; expiry is checked first, leeway 30 s

# navigator_auth/backends/abstract.py
async def create_user(self, userdata) -> Identity:   # sets no id: callers set usr.id and the username
def get_userdata(self, user: dict, **kwargs) -> dict:   # line 200; {AUTH_SESSION_OBJECT: {...}}

# navigator_auth/security_state/
async def is_stored_superuser(app: Any, user_id: int) -> bool:   # active.py:30
async def record_invalidation(conn, *, actor_user_id, target_user_id, reason, outcome, detail) -> None:   # invalidation.py:51

# navigator_auth/events/dispatcher.py
def subscribe(self, event_type, callback, *, where=None) -> str:   # line 34
def publish(app: Any, event: AuthUserEvent) -> None:   # module function; returns at once without subscribers

# navigator_eventbus/lifecycle/registry.py (0.4.1)
def subscribe(self, event_type, callback, *, where=None, forward_to_bus=False, bus_serializer=None) -> str:   # line 146
def attach_bus(self, bus, *, channel_prefix=None, serializer=None) -> None:   # line 188; channel "{prefix}.{EventClass}"

# navigator_auth/abac/audit.py
async def log(self, answer: Any, status: str, user: Any, *, tenant=None, context=None) -> None:   # line 626

# navigator_auth/handlers/recovery/handler.py
PasswordRecoveryHandler.session_revoker()   # SessionRevoker, as used in navigator_auth/handlers/session_invalidation.py
```

### Integration Points
| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| `open_impersonation` | `authdb` | `fetchval … RETURNING id` | `navigator_auth/security_state/invalidation.py:51` |
| `_impersonated_request` | `impersonator_of` | `request["userdata"]["act"]` | `navigator_auth/decorators.py:484` |
| `_audit_impersonation` | `AuditLog.log` | same lookup as `_audit_entra_resource` | `navigator_auth/auth.py:2400` |
| `_audit_impersonation` | `AuthEvents.subscribe` | as `UserCreated` in `setup()` | `navigator_auth/auth.py:1761` |
| `revoke_impersonations` | `sessions/revoke`, password reset | already called by `revoke_user` and `purge_user_sessions` | `navigator_auth/handlers/recovery/revoke.py:153` |

### Does NOT Exist (Anti-Hallucination)
- ~~`auth.impersonations`~~ and ~~`navigator_auth.security_state.impersonation`~~ — nothing records impersonations today
- ~~`ImpersonationStarted`~~, ~~`ImpersonationEnded`~~, ~~`ImpersonationEvent`~~ — only `UserImpersonated` exists (`events/types.py:75`)
- ~~`AuthEvents.attach_bus`~~ — only the registry has it; no bus is attached anywhere in this package
- ~~`DELETE /api/v2/user/gen_token`~~ — only `POST` is routed (`handlers/__init__.py:101`)
- ~~a middleware path without a stored session~~ — `auth.py` never builds a `SessionData` itself
- ~~`AuditLog.log_impersonation`~~ — use `AuditLog.log`
- ~~`AUTH_IMPERSONATION_GROUPS`~~ — `AUTH_PROTECTED_GROUPS` (`conf.py:968`) protects group edits and is not reused
- ~~a session id in `ImpersonationEvent`~~ — must not be added: the `impersonation_id` is not the session id of a ticket session

### Edit Sites (Blueprint Anchors)

Verified against: `403c56b`

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/conf.py` | MODIFY | `AUTH_SESSION_REVOKE_MAX_USERS = config.getint(` | `conf.py:449` | 1 |
| `navigator_auth/security_state/active.py` | MODIFY | `async def is_stored_superuser(app: Any, user_id: int) -> bool:` | `active.py:30` | 1 |
| `navigator_auth/security_state/migrations.py` | MODIFY | `_MIGRATION_FILES = (` | `migrations.py:14` | 1 |
| `navigator_auth/security_state/impersonation.py` | CREATE (M1) | — | — | — |
| `navigator_auth/security_state/sql/003_impersonations.sql` | CREATE (M1) | — | — | — |
| `navigator_auth/events/types.py` | MODIFY | `class UserImpersonated(AuthUserEvent):` | `types.py:75` | 1 |
| `navigator_auth/events/types.py` | MODIFY | `        UserImpersonated,` | `types.py:90` | 1 |
| `navigator_auth/events/__init__.py` | MODIFY | `from .types import (` | `__init__.py:4` | 1 |
| `navigator_auth/events/dispatcher.py` | MODIFY | `    def configure(self, block: Optional[dict]) -> None:` | `dispatcher.py:44` | 1 |
| `navigator_auth/libs/troctoken.py` | MODIFY | `    def issue_impersonation(self, user_id: int, actor_id: int, duration: int) -> tuple[str, int]:` | `troctoken.py:67` | 1 |
| `navigator_auth/libs/troctoken.py` | MODIFY | `    def _impersonation_claims(self, claims: dict, issuer: str, purpose: str) -> dict:` | `troctoken.py:122` | 1 |
| `navigator_auth/handlers/users/session.py` | MODIFY | `    async def gen_token(self, request: web.Request):` | `session.py:137` | 1 |
| `navigator_auth/handlers/users/session.py` | MODIFY | `    async def _impersonation_duration(request: web.Request) -> int:` | `session.py:179` | 1 |
| `navigator_auth/handlers/users/session.py` | MODIFY | `    async def logout(self, request: web.Request):` | `session.py:466` | 1 |
| `navigator_auth/handlers/users/session.py` | MODIFY | `        "impersonator",` | `session.py:51` | 1 |
| `navigator_auth/handlers/__init__.py` | MODIFY | `    router.add_post("/api/v2/user/gen_token/{userid:.*}", usr.gen_token)` | `__init__.py:101` | 1 |
| `navigator_auth/backends/troc.py` | MODIFY | `    async def _impersonate(self, request: web.Request, claims: dict, userid: int):` | `troc.py:290` | 1 |
| `navigator_auth/backends/troc.py` | MODIFY | `_EXPECTED_CLAIMS: frozenset = frozenset(` | `troc.py:43` | 1 |
| `navigator_auth/backends/troc.py` | MODIFY | `from ..events.types import UserImpersonated` | `troc.py:24` | 1 |
| `navigator_auth/backends/abstract.py` | MODIFY | `it publishes UserImpersonated.` | `abstract.py:361` | 1 |
| `navigator_auth/backends/api.py` | MODIFY | `                _, payload = self._idp.decode_token(token)` | `api.py:232` | 1 |
| `navigator_auth/auth.py` | MODIFY | `            _, payload = self._idp.decode_token(code=token)` followed by `        except Forbidden as err:` | `auth.py:2501` | 1 with context |
| `navigator_auth/auth.py` | MODIFY | `                    _, payload = self._idp.decode_token(code=token)` followed by `                    if (` | `auth.py:2478` | 1 with context |
| `navigator_auth/auth.py` | MODIFY | `                _, claims = self._idp.decode_token(code=token)` | `auth.py:452` | 1 |
| `navigator_auth/auth.py` | MODIFY | `        self.events.configure(AUTH_EVENT_SUBSCRIBERS)` | `auth.py:1735` | 1 |
| `navigator_auth/auth.py` | MODIFY | `        if login_failures or login_successes:` | `auth.py:284` | 1 |
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | `    async def revoke_impersonations(self, request, user_id: int, failures: Optional[list[str]] = None) -> int:` | `revoke.py:153` | 1 |
| `tests/test_impersonation_tokens.py` | CREATE (M1) | — | — | — |

Existing tests that change with the code: `tests/test_troctoken_impersonation.py`, `tests/test_troctoken_jti.py` (both replace `is_stored_superuser`) and
`tests/test_session_invalidation.py`.

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- Write with `fetchval … RETURNING`, never `execute`: asyncdb's `execute` does not raise on a database error. To return several rows, aggregate them to JSON in the same statement.
- Compare times in SQL with `now()`, not in Python: the database clock decides.
- Fail closed: an unreadable record, group or user is 503, never "allowed".
- Log ids and exception types only.
- The base class `ImpersonationEvent` exists so that one subscription gets both events (G6).

### Known Risks / Gotchas
- **`APIKeyAuth` refuses the new issuer today.** Reproduced with its real middleware: an ordinary token passes and the same token with the new issuer gets 401. Without the `api.py` change, G4 fails in every application that installs that backend.
- **Attaching to a live session.** A `get_session(request, payload)` call with this token's user would reach the target's stored session. The branch must set `SESSION_OBJECT` before any such call, also when the request already loaded the administrator's session from a cookie.
- **A handler that writes to the session** marks it as changed. `save_session` returns False for a row that is not stored, and sets no cookie; covered by a test because it depends on `navigator-session`.
- **The jti index is not used for this JWT.** The record is read on every request, so ending the record is enough; indexing would add a second source of truth. This replaces the `index_token` change named in the proposal.
- **Cost.** An impersonated JWT request makes four small reads: the record, two users and the rule.
- **Ticket sessions do not re-check the rule on each request**, as in FEAT-146: a demoted actor keeps a ticket session until it expires or is ended. Revoking the actor ends it.
- **Applications that validate Navigator JWTs themselves** refuse the new issuer. That is the safe default; document it.
- **After `attach_bus`, a subscriber in `AUTH_EVENT_SUBSCRIBERS` with `forward_to_bus: true` starts forwarding too**, with the full payload of its events, names and e-mail included. Document it.
- **Bus delivery is not drained on shutdown**; an event published in the last moments can be lost. The row remains.
- **`UserImpersonated` can be removed**: it is not in `main` or in any tag.
- **Tickets issued by a `dev` build before this change** have no `imp` claim and are refused. They live 300 s at most.

### External Dependencies
| Package | Version | Reason |
|---|---|---|
| `navigator-eventbus` | `>=0.4.1` | already declared; `attach_bus` and per-subscription serializer |
| `navigator-session` | `>=1.2.0` | already declared; `SessionData` |
| `pydantic` | `>=2.12.5` | already declared; record model |

---

## Worktree Strategy

- **Isolation**: one feature worktree for FEAT-149; each task gets its own sub-worktree inside it.
- **Module dependency graph**: M1 → M2 (publishes its events) · M3 → M2 (`ImpersonationEvent`) · M7 → M1 (`end_impersonations`) · M4 → M1 and M7 (record functions, end by id) · M5 → M4 (`imp` claim; removes what M4 stops using) · M6 → M1 and M7 (record functions, logout) · M8 → M2 (`ImpersonationEvent`).
- **Can run at the same time**: M1, M3 and M8 after M2; M4 and M6 after M7.
- **Shared files**: `navigator_auth/auth.py` (M6, M8), `navigator_auth/events/types.py` (M2, M5), `navigator_auth/security_state/active.py` (M1, M5), `tests/test_impersonation_tokens.py` (all).
- **Exclusive resources**: none. The new table is created at startup by `setup_security_state_tables`.
- **Cross-feature dependencies**: FEAT-146 is merged (`6b5b3e7`). FEAT-148 is in progress and shares only `wiki/users/session-invalidation.md`.

---

## 8. Open Questions

- [ ] **Q1. Can a `security_admin` impersonate another member of the issuer groups?** — *Owner: Jesus Lara*. The spec refuses it (option a, recommended). Option b refuses superusers only, and would change one line of `impersonation_allowed` and AC3.
- [x] Should FEAT-149 build on PR #736 after it merges? — *Resolved in proposal*: merged
- [x] Who may issue, besides superusers? — *Resolved in proposal*: exactly, a configurable group list with superuser + security_admin by default
- [x] How long does the JWT live? — *Resolved in proposal*: a) 15 minutes by default (option a also sets the 1 hour maximum)
- [x] How is an impersonation ended, and does natural expiry need an event? — *Resolved in proposal*: a) logout, session revocation, or `DELETE` by `impersonation_id`; no event on natural expiry
- [x] Must other processes receive the events now? — *Resolved in proposal*: b) my idea is a follow up for using events inside of navigator-auth (read as: forward these events now; wider use is a follow-up)

---

## 9. Design Research Cross-Check

> Status: skipped (`reviewer` is `none` in `sdd/config.json`, and the proposal status is `discussion`)

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

---

## 10. Documentation

- **Policy**: `required`
- **Pages**:
  - `wiki/users/impersonation.md` — create: both kinds, who may use them, the record, ending, the JWT claims and what applications must check
  - `wiki/users/troctoken-v2.md` — update: response, issuer groups, record, events; point to the new page
  - `wiki/users/session-invalidation.md` — update: revocation ends impersonation records
  - `wiki/events/auth-events.md` — update: the new events, `attach_bus` and the payload difference
- **API modules**:
  - `navigator_auth.security_state.impersonation`
  - `navigator_auth.events`

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-29 | Jesus Lara | Initial draft from the FEAT-149 proposal |
