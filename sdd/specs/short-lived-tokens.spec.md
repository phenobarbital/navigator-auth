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
**Status**: approved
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
- Changes to ordinary login issuance, refresh tokens, OAuth2 tokens, access-purpose TrocTokens and external issuers.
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

- Both credentials require a committed audit row before minting. The database decides whether either may still be used, even when Redis cleanup fails.
- Preserve FEAT-146 isolation and endpoint restrictions. Only the main Navigator authentication path may establish an impersonated identity. Ordinary tokens and external issuers keep their validation rules.
- The row is durable. Events, AuditLog and bus delivery are best effort after commit. No notification can grant access or undo revocation.

---

## 2. Architectural Design

### Overview

**Issuing.** `POST /api/v2/user/gen_token/{userid}` accepts `kind` next to `duration`. The handler checks that the caller may
impersonate the target and commits an open row before minting. Only a successful start makes a JWT usable.
A failure after insert withholds the credential, attempts to end the row with `issue_failed` and answers `503`.
The `jwt` kind requires neither TrocToken nor its key ring.

| | `troctoken` (default) | `jwt` |
|---|---|---|
| Result | single-use login ticket | bearer token, usable at once |
| Duration | 3600 s by default, 60..28800 | 900 s by default, 60..3600 |
| Session | stored, isolated, capped (FEAT-146) | in memory, per request |
| Starts | when the ticket is redeemed | when the token is issued |

**Who may impersonate whom.** Require a first-party user session for POST and DELETE. Check the actor's current
membership in `AUTH_IMPERSONATION_GROUPS` before parsing the body or looking up an id. Only an active, existing
actor may act for a distinct active, existing target. Reject targets in the issuer groups or `superuser` (decided in
§8 Q1). Count stored `is_superuser` as membership only for `superuser`. Preserve FEAT-146's additional veto
when `_check_superuser` sees elevated privileges in the fresh target mapping, even if the stored flag is false.
Session claims alone can never grant issuer privileges.

Recheck both accounts and the rule at issue, ticket redemption and every authenticated impersonation request,
including ticket cookies and bearers. Never use cached active status as proof. A loss of eligibility denies the next
request. Explicit revocation permanently ends the record.

**The record.** `{schema}.impersonations` has one row per impersonation. It is both the audit entry and the live state:

| State | Condition |
|---|---|
| opened | neither started nor ended, unexpired, awaiting JWT activation or ticket redemption |
| live | started, not ended, `expires_at > now()` |
| ended | `ended_at` is set, with immutable reason and attribution, regardless of expiry |
| expired | `expires_at <= now()` and never ended. No update or event |

**Authentication.** Use the existing IdP for both JWT profiles. Only `InvalidIssuer` on the ordinary path
permits trying the dedicated issuer. Never weaken issuer checks globally. `APIKeyAuth` may defer only a
verified impersonation bearer to the main middleware. A dedicated JWT gets a fresh in-memory `SessionData`.
A redeemed ticket needs its original capped session as well as the row. Validate before exposing either identity,
including on resource and excluded routes. An invalid credential cannot select a different session (§3 M6).

**Ending.** End the database row before removing ticket state from Redis. Reject an ended row even when the
session still exists. A retry completes cleanup without changing the original outcome. Redemption checks the
row again after indexing, before returning the session. A concurrent ending always wins.

**Events.** Publish once per committed transition returning a changed row. Start on activation, end only for a
previously started row explicitly closed before expiry. No event for rollback, an unchanged row, an unredeemed
ticket's cancellation or natural expiry. Notification order and delivery across processes are not guaranteed.

### Component Diagram
```
gen_token ──→ impersonation_allowed ──→ open_impersonation ──→ token ──→ start_impersonation (jwt)
                                              │                              │
login (ticket) ──→ _impersonate ──────────────┼──→ start_impersonation ──────┤
                                              ▼                              ▼
                                      {schema}.impersonations         ImpersonationStarted
                                              ▲                              │
bearer or ticket cookie ──→ validate record ───┤                              ├──→ AuditLog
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
| `AuthHandler._auth_middleware` | modifies | both decode sites, ticket cookie and bearer checks |
| `APIKeyAuth.check_credentials` | modifies | narrow handoff for the dedicated issuer in middleware only |
| `Oauth2Provider`, `JWTStrategy` | modifies | refuse impersonation in standalone token consumers |
| `AuthHandler.api_logout`, `UserSession.logout` | modifies | end the selected record |
| `SessionRevoker.revoke_impersonations` | extends | end by user or id, reuse existing session indexes |
| `IdentityProvider.create_token` / `decode_token` | reuses | explicit issuer, existing key selection, redact decode logging |
| `protected_groups` | extends | protect changes to every configured issuer group |
| `AuthEvents.subscribe` | reuses | one local listener calls `EventBus.emit` |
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
    end_reason      text CHECK (end_reason IN ('logout', 'deleted', 'revoked', 'issue_failed', 'login_failed')),
    CHECK (actor_user_id > 0 AND target_user_id > 0 AND actor_user_id <> target_user_id),
    CHECK (expires_at > created_at),
    CHECK (started_at IS NULL OR (created_at <= started_at AND started_at < expires_at)),
    CHECK ((ended_at IS NULL AND end_reason IS NULL AND ended_by IS NULL)
        OR (ended_at IS NOT NULL AND end_reason IS NOT NULL
            AND ended_at >= coalesce(started_at, created_at)))
);
CREATE INDEX IF NOT EXISTS impersonations_actor_open_idx
    ON {schema}.impersonations (actor_user_id, expires_at) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS impersonations_target_open_idx
    ON {schema}.impersonations (target_user_id, expires_at) WHERE ended_at IS NULL;
```

**Dedicated JWT profile.** Require exact `iss = urn:Navigator:impersonation`, positive bigint `user_id` (target)
and `impersonated_by` (actor), `act = {"sub": "<canonical actor id>"}`, canonical UUID strings `impersonation_id`
and `jti`, `SESSION_KEY = impersonation:{impersonation_id}`, and the configured username and user property for
the same target. Reject booleans as ids, conflicting aliases, tenant prefixes, missing or unexpected claims,
including `SESSION_ID`, `client_id`, `aud`, scopes and refresh credentials. Mint only from trusted values.
Reject a configured ordinary issuer equal to the dedicated issuer.

Require integer `iat` and finite numeric `exp`. The IdP encodes `iat` to whole seconds and `exp` with fractional
seconds. Check `60 <= floor(exp) - iat <= 3600` and `iat <= now < exp` without the ordinary 30 s grace.
The SQL deadline must also be live. Compare claims with the row and the freshly loaded identities before use.
Issue and consume only within one trusted Navigator deployment. Independently deployed relying parties must
refuse this profile. See [RFC 8725 §3.12](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.12)
and [RFC 7519 §4.1.4](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4).

**Request data.** Build from `get_userdata(target)` with the isolated `SESSION_KEY`, `impersonator` containing
actor `user_id` and `username`, `impersonation_id`, `auth_method = "impersonation"` and encoded target `user`.
Never merge arbitrary claims. A ticket retains its separate random session id, `impersonation:{sid}` identity,
ordinary issuer and `act`. Its session and bearer must agree on the audit id, actor, target and session identity.

| Event | Own fields (besides the target's user snapshot) |
|---|---|
| `ImpersonationEvent` (base, never published itself) | `impersonation_id`, `kind`, `actor_user_id` |
| `ImpersonationStarted` | `expires_at` |
| `ImpersonationEnded` | `end_reason`, `ended_by`; its snapshot has only `user_id` |

`end_reason` is one of `logout`, `deleted`, `revoked`, `issue_failed`, `login_failed`.

### New Public Interfaces
```
POST /api/v2/user/gen_token/{userid}      {"kind": "jwt", "duration": 900}      (both optional)
  200 {"impersonation_id": "2b715c9a-7fea-4631-8b47-c00599fc985a", "token": "<redacted>",
       "token_type": "Bearer", "expires_at": 1800000900, "duration": 900,
       "actor": {"user_id": 17, "username": "support"}, "subject": {"user_id": 42, "username": "customer"}}
  400 invalid kind or duration · 401 unauthenticated · 403 forbidden · 503 store or issuance unavailable

DELETE /api/v2/user/gen_token/{impersonation_id}
  200 {"impersonation_id": "<uuid>", "status": "ended"} also for an ended or expired row after cleanup
  401 unauthenticated · 403 forbidden · 404 unknown or malformed id · 503 incomplete, safe to retry

Setting  AUTH_IMPERSONATION_GROUPS   comma separated, default "superuser,security_admin"
Python   app["auth"].events.attach_bus(bus)   → "auth.ImpersonationStarted", "auth.ImpersonationEnded"
```

Keep the existing ticket response keys. `token_type` is the IdP scheme for `jwt` and `TrocToken` for a ticket.
`duration` is the requested lifetime or default. Return integer epoch seconds in `expires_at` using the ticket
codec's expiry or `expiry_fields` on the JWT's effective deadline (the earlier of the signed and stored limits).
The ticket's redemption window is separate from its eventual session lifetime. Send `Cache-Control: no-store`
on success and error. Never include a refresh credential or accept tokens in the query string for the JWT path.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: impersonation record | R7 | `record_invalidation` pattern — verified: `navigator_auth/security_state/invalidation.py:51`. Does NOT Exist `auth.impersonations` (query: `rg -n 'impersonation_id' navigator_auth`) | G2, G3, G5 | table, model, guarded transitions, membership checks | ~180 |
| M2: event types | R7 | `AuthUserEvent` — verified: `navigator_auth/events/types.py:24`. Does NOT Exist `ImpersonationStarted` (query: `grep -rn "class Impersonation" navigator_auth`) | G6 | 3 dataclasses | ~30 |
| M3: bus forwarding | R2 | `AuthEvents.subscribe` — verified: `navigator_auth/events/dispatcher.py:34`. Use the same listener path as M8 and `EventBus.emit` | G7 | scoped listener | ~25 |
| M4: issue and end endpoints | R7 | `IdentityProvider.create_token` — verified: `navigator_auth/backends/idp/__init__.py:477`. Does NOT Exist `DELETE /api/v2/user/gen_token` (query: `rg 'add_delete.*gen_token' navigator_auth/handlers`) | G1, G2, G3, G5 | extend parser, actor check, handler and route | ~110 |
| M5: ticket redemption | R2 | `TrocToken._impersonate` — verified: `navigator_auth/backends/troc.py:290` | G2, G3, G5 | bind start, cap and recheck | ~40 |
| M6: requests and logout | R7 | `decode_token(issuer=)` — verified: `navigator_auth/backends/idp/__init__.py:536`. Does NOT Exist an in-memory impersonation path (query: `rg -F 'SessionData(' navigator_auth/auth.py`) | G4, G5 | shared validation, isolated session and logout | ~160 |
| M7: revocation | R2 | `SessionRevoker.revoke_impersonations` — verified: `navigator_auth/handlers/recovery/revoke.py:153` | G5 | transactional ends and targeted cleanup | ~80 |
| M8: audit listener | R2 | `AuditLog.log` — verified: `navigator_auth/abac/audit.py:626` | G6 | one private listener | ~25 |

Totals: 8 modules — reuse 4 · stdlib/platform 0 · dependency 0 · single change 0 · new 4 · deferred 6 · est. new LOC 650

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | no | | authorization and concurrent transitions |
| M2 | yes | fields in §2 | |
| M3 | yes | prefix, serializer and channels fixed below | |
| M4 | no | | privileged credential boundary |
| M5 | no | | the order against a concurrent ending needs review |
| M6 | no | | security-critical middleware |
| M7 | no | | transaction and retry semantics |
| M8 | yes | message, rule and status fixed below | |

### Module 1: Impersonation record
- **Path**: `navigator_auth/security_state/impersonation.py`, `navigator_auth/security_state/sql/003_impersonations.sql`, `navigator_auth/security_state/migrations.py`, `navigator_auth/security_state/active.py`, `navigator_auth/handlers/guards.py`, `navigator_auth/conf.py`, `tests/test_impersonation_tokens.py`
- **Responsibility**: store and validate records, enforce eligibility and publish committed changes. Register the SQL in `_MIGRATION_FILES` and the relation in `SECURITY_STATE_TABLES`. Reuse `render_sql` and the startup readiness probe. Missing tables fail closed even though startup continues.
- **Depends on**: Module 2 (publishes `ImpersonationStarted` and `ImpersonationEnded`)

Parse the setting like `AUTH_PROTECTED_GROUPS`. Trim, remove blanks and deduplicate exact names. Only an
absent setting selects defaults. An empty set grants nobody. Union the issuer groups into `protected_groups()`
so existing membership and rename guards apply. Never grant issuance through the reverse inclusion.

Use one parameterized query for the actor and target membership decision. Generalize the existing flag and
active-group SQL in `active.py`, binding the group list as a text array. Require active stored user rows and
active groups. A missing user denies access. A missing query result where a boolean is required, or a store
failure, is an error even for a target check. Reuse the actor predicate alone for POST and DELETE.

Reuse `IdentityProvider.user_from_id` and `user_is_active` for the fresh records, checking the returned ids.
Pass the target projection to the common rule for the additional `_check_superuser` veto. Reuse the loaded
records for request data. Keep active-state enforcement independent of optional fields in custom mappings.

- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/conf.py:449
  AUTH_IMPERSONATION_GROUPS: frozenset[str]   # config, default "superuser,security_admin"
  IMPERSONATION_ISSUER = "urn:Navigator:impersonation"   # constant, not a setting

  # modifies navigator_auth/security_state/active.py:30
  async def is_stored_member(app: Any, user_id: int, groups: Collection[str]) -> bool:
      """Tell whether the stored user belongs to one of the active groups.

      Require an existing active user. Count the stored flag only for the superuser group.
      Keep is_stored_superuser delegating to this predicate until M5 removes its last caller.

      Raises:
          IdentityStoreUnavailable: The store could not be read (fail closed).
      """

  # new navigator_auth/security_state/impersonation.py
  JWT_DEFAULT_DURATION, JWT_MIN_DURATION, JWT_MAX_DURATION = 900, 60, 3600

  class Impersonation(BaseModel):
      """One row of the impersonations table. ``live`` is computed by the database clock."""
      id: UUID
      kind: Literal["troctoken", "jwt"]
      actor_user_id: int
      target_user_id: int
      expires_at: datetime
      started_at: datetime | None
      ended_at: datetime | None
      ended_by: int | None
      end_reason: str | None
      live: bool

  async def impersonation_allowed(
      app: Any, actor_id: int, target_id: int, target_info: Mapping[str, Any]
  ) -> bool:
      """Apply the stored rule and mapped target veto. Raise IdentityStoreUnavailable on error."""

  async def open_impersonation(
      app: Any, *, kind: str, actor_id: int, target_id: int, ttl: int
  ) -> Impersonation:
      """Commit an unstarted row with a finite initial deadline before minting.

      Raise SecurityStateError on failure, an absent row or an unconfirmed commit.
      """

  async def start_impersonation(
      app: Any, record: Impersonation, *, deadline: datetime, user: Mapping[str, Any]
  ) -> Impersonation | None:
      """Start once with an absolute expiry. Return the changed row or None on refusal.

      Match id, kind, actor and target to the verified inputs in one conditional UPDATE.
      Require an unstarted, unended, unexpired row and a future deadline. For JWT use the
      earlier of the existing deadline and signed exp. For tickets replace the redemption
      deadline with the capped session deadline. Never reset the clock on a retry.
      Raise SecurityStateError on storage failure. Publish Started after commit using
      user_fields of the target and the actual returned expiry.
      """

  async def get_impersonation(app: Any, impersonation_id: str) -> Optional[Impersonation]:
      """Return None only for a noncanonical UUID or confirmed absence. Raise SecurityStateError on failure."""

  async def end_impersonations(
      conn: Any, *, reason: str, ended_by: int | None, impersonation_id: str | None = None,
      user_id: int | None = None,
  ) -> list[Impersonation]:
      """Update only unended, unexpired rows on the caller's connection.

      Select by id or by either user's id. Return only changed rows with original start
      and final attribution, including cancelled open tickets. An empty list is success.
      The transaction owner dispatches Ended for started rows after commit through one
      shared publisher in this module. Never publish or commit inside this helper.

      Raises:
          SecurityStateError: The database failed.
          ValueError: None or both selectors were given.
      """
  ```

Store UUIDs as UUIDs and serialize them as canonical lowercase strings at protocol boundaries. Validate the
signed ids and kind against the selected row **before** start. Use `UPDATE … WHERE … RETURNING` for both
transitions. A losing start cannot close a winner. Set `ended_by` from the authenticated administrator on
DELETE or administrative revocation, the actor on impersonation logout, and the verified account on self-service
recovery. Use null for system cleanup without an initiating user. Never attribute logout to the impersonated target.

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

  @dataclass(frozen=True, kw_only=True)
  class ImpersonationStarted(ImpersonationEvent):
      """An impersonation became usable. There is no event when it expires: use ``expires_at``."""
      expires_at: datetime

  @dataclass(frozen=True, kw_only=True)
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

      Subscribe once to ImpersonationEvent through AuthEvents.subscribe. The listener awaits
      the current bus.emit inside the existing background dispatch. Reattachment replaces the
      destination. Support attachment before or after startup. Catch failures by type only.
      Never attach this bus to the shared registry. Its forwarding is per subscription and
      could enable other configured events or duplicate the same notification.
      """
  ```

Construct the payload from an explicit allowlist of `impersonation_id`, `kind`, `actor_user_id`, `user_id`
and either UTC `expires_at` (ISO 8601) or `end_reason` and `ended_by`. Skip unknown subclasses. Never forward
`to_dict()`, user snapshots, trace metadata or arbitrary subscriber fields. The app owns bus lifecycle and
cross-process transport. The existing `AuthEvents.drain` bounds shutdown.

### Module 4: Issue and end endpoints
- **Path**: `navigator_auth/handlers/users/session.py`, `navigator_auth/handlers/__init__.py`, `navigator_auth/libs/troctoken.py`
- **Responsibility**: negotiate the kind, issue, and end by id; the ticket carries the record id.
- **Depends on**: Module 1 (record functions), Module 6 (shared mapper and logout), Module 7 (`revoke_impersonations` by id)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/handlers/users/session.py:137
  @first_party_only()
  async def gen_token(self, request: web.Request):
      """Issue an impersonation token of the requested kind.

      Require the active issuer before reading input. Parse the body, validate target and rule,
      then commit open_impersonation. Mint a ticket or sign and start a JWT. Return a JWT only
      after a successful start. On failure withhold the result and attempt issue_failed only
      for this operation's row. Never overwrite another ending. Report outages as 503.
      Log only ids, kind and duration, never the credential or decoded claims.
      """

  @staticmethod
  async def _impersonation_request(request: web.Request) -> tuple[str, int]:   # replaces _impersonation_duration, line 179
      """Read cached request bytes. Empty or whitespace means the defaults.

      Use _strict_json on nonempty input. Accept only kind and duration. Require an exact
      kind string and an integer in its bounds, excluding bool. Only omitted fields default.
      Reject malformed, duplicate, non-object, unknown or null inputs with 400.
      """

  @first_party_only()
  async def end_token(self, request: web.Request):
      """Check the same issuer gate before UUID parsing or lookup. Any eligible issuer may end.

      Call M7 with just the id and the actual caller as ended_by. Map unknown ids to 404,
      incomplete cleanup to 503 and completed or already terminal rows to 200.
      """

  async def logout(self, request: web.Request):
      """Route impersonations through M6 before ordinary invalidation or redirect."""

  # modifies navigator_auth/libs/troctoken.py:67
  def issue_impersonation(self, user_id: int, actor_id: int, duration: int, impersonation_id: str) -> tuple[str, int]:
      """As today, plus the record id in the ``imp`` claim. ``_impersonation_claims`` requires a canonical UUID there."""
  ```
  Reuse `_ticket_subject` with the codec's `_SUBJECT` and `_MAX_USER_ID` bounds before integer conversion.
  Use `_DEFAULT_DURATION`, `_MIN_DURATION` and `_MAX_DURATION` for tickets. Validate `imp` on seal and open
  with `str(UUID(value)) == value` on strings only. Keep it exclusive to the local impersonation login type.
  Reserve `impersonation_id` and `impersonated_by` in `_RESERVED_SESSION_KEYS`.

  **Issuer gate.** Keep `@first_party_only()` and existing CSRF checks. The decorator alone admits API
  keys. Share one check between POST and DELETE. Reuse `APIKeyAuth._explicit_key` for mixed transports and
  the session proof checks in `AuthHandler.api_create_token` without renewal. Require an authenticated cookie
  or ordinary first-party bearer. Reject synthesized sessions, duplicate authorization headers, API keys,
  partner, delegated and impersonated identities. Bind the actor to the session user and `request.user`, and
  require any bearer id, sid and login generation to agree with the session. Ignore stale session roles.
  Never accept actor input. Use the configured user mapper from M6 for the target veto before minting.

  **Minting.** Only the ticket branch calls `get_token_backend()` and requires its codec. Open with
  `TROCTOKEN_MAX_AGE` for tickets and the validated duration for JWTs. Keep the codec's issuance budget.
  For JWT use `auth._idp.create_token(data=…, issuer=IMPERSONATION_ISSUER, expiration=duration)`. Discard
  the unused refresh value, create no binding or JTI index, and pass the signed absolute `exp` as an aware
  UTC datetime to start. Never pass zero as a lifetime because the IdP would substitute its session timeout.
  If cleanup fails, log the record id and exception type. An unstarted row cannot authenticate.

### Module 5: Ticket redemption
- **Path**: `navigator_auth/backends/troc.py`, `navigator_auth/backends/abstract.py` (one comment), `navigator_auth/auth.py` (ticket finalization), `navigator_auth/events/types.py`, `navigator_auth/security_state/active.py`
- **Responsibility**: start the record when the ticket opens its session; remove `UserImpersonated` and `is_stored_superuser`, which have no callers left.
- **Depends on**: Module 4 (`imp` claim, last other caller of `is_stored_superuser`)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/backends/troc.py:290
  async def _impersonate(self, request: web.Request, claims: dict, userid: int):
      """Open the capped session of an actor who may impersonate the target.

      Reuse _authorized_user for each principal. Check the common rule, then match the open
      ticket row by imp, kind, act and sub. Reuse _consume_token for single-use enforcement.
      Start conditionally at a fixed deadline bounded by dur and storage.max_age. A mismatch,
      replay or lost start is InvalidAuth. An outage is 503. Never end the winning request's row.

      Preserve FEAT-146's random sid, remember, _cap_session, both owner indexes and both
      index_token calls. Put impersonation_id in the session and ordinary-issuer JWT.
      Limit both to the returned deadline, including time spent opening the session.
      Re-read and verify the live row after indexing, before returning a cookie or token.
      On failure after winning start, invalidate and drop the session, prune both indexes
      and attempt login_failed independently. Preserve prior endings and propagate cancellation.
      No refresh binding, ordinary login event or login callback.
      """
  ```
  Add `imp` to `_EXPECTED_CLAIMS`. Preserve the login-only, local-issuer and existing redirect checks.
  Reject the impersonation type if `imp` is missing, without downgrading to an ordinary login.
  For JSON logins `AuthHandler.finalize_login` loads the session after the backend returns. Require a
  matching loaded session there as on the redirect path. Apply the same cleanup if finalization fails.
  Preserve the existing vault exclusion. Never return a cookie or bearer on a failed finalization.

### Module 6: Request validation and logout
- **Path**: `navigator_auth/auth.py`, `navigator_auth/backends/api.py`, `navigator_auth/backends/idp/__init__.py`, `navigator_auth/backends/oauth2/backend.py`, `navigator_auth/middlewares/strategies.py`
- **Responsibility**: validate both kinds on every use, build only the dedicated JWT session in memory and route both logout handlers through the same ending logic.
- **Depends on**: Module 1 (`get_impersonation`, `impersonation_allowed`, `IMPERSONATION_ISSUER`), Module 7
- **Interface Skeleton**:
  ```python
  # AuthHandler._auth_middleware, both decode sites
  async def _impersonated_request(self, request: web.Request, token: str) -> None:
      """Handle only the ordinary decoder's InvalidIssuer case.

      Verify with decode_token(code=token, issuer=IMPERSONATION_ISSUER) and require the
      complete dedicated profile. Reject other issuers, never fall back to cookie auth.
      Validate the live row and fresh users before installing a request-local identity.
      Raise 401 on denial, 503 on an unavailable store.
      """

  async def api_logout(self, request: web.Request) -> web.Response:
      """Handle a verified impersonation before ordinary JTI, refresh or cookie cleanup.

      End only its record through M7 and remove only its ticket session if present.
      Failure to confirm the end or cleanup is 503. Preserve unrelated sessions even
      with end_session=true, on a repeated logout and on a failed bearer validation.
      """
  ```

  **Selection and refusal.** In `APIKeyAuth.check_credentials` catch `InvalidIssuer` before the general
  `AuthException`. Verify the dedicated issuer with the same IdP and decline that bearer without establishing
  identity. Keep `get_token_info` strict for login and preserve all other errors. Only the main auth middleware
  accepts the dedicated issuer. Use the existing signature, algorithm and key selection. Never route by
  unverified claims. Remove decoded payload logging in `IdentityProvider.decode_token` for both profiles.
  In `user_from_id` log only the numeric id and exception type on validation and storage errors.

  Preserve `RESOURCE_AUTH_DONE`, resource credential selection, `_resource_token_allowed`, `enforce_baseline`,
  the bearer challenge and API-key precedence. Run the downstream handler once. Preserve 401 codes for
  signature, expiry and unknown issuer. Use `401 session_ended` for invalid bindings or lost eligibility and
  `503` for unavailable state. Use `_require_session_store` when a missing ticket session could mask a Redis
  outage. For an excluded route, keep optional authentication only when a refusal leaves
  no identity, cached session or cookie fallback. Otherwise fail closed. Never swallow storage errors for an
  impersonation or an error while ending one. Logout has its own selection below.

  **Common validation.** Use one private check for a live matching record, actor and target, active users and
  §2 eligibility. For a ticket bearer require `act.sub`, `impersonation_id`, target, sid and session key to match
  the original stored ticket session. A cookie must identify that session through its own stored markers.
  Reject incomplete or inconsistent markers on either side, including a cached unrelated session. Check the
  decoded session user too. Never rebuild a missing impersonation session, repair it from claims or allow an
  ordinary bearer to inherit it. Apply these checks before publishing any authenticated identity on protected,
  excluded and resource paths. Retain existing ticket JTI checks. Standalone `JWTStrategy` and OAuth2 fallback
  authentication, userinfo and introspection must refuse marked Navigator impersonation credentials (inactive
  for introspection). They cannot establish a live session from a signature alone.

  **Ephemeral projection.** Share the mapper selection with M4. Use a local backend's `get_userdata` and `create_user` as in
  `TrocToken._impersonate`. Prefer the configured `BasicAuth` as at `auth.py:954`, or the configured TrocToken
  backend for mapping only. Fail with 503 before issuing or accepting a JWT if no compatible mapper exists.
  Load by numeric id via `auth._idp.user_from_id`, set `usr.id`, username and authentication state.
  Build `SessionData(data=…, new=False)` and encode the trusted user with `session.encode(usr)` for
  `get_session_user`. Never call `save_encoded_data`, `open_session`, `remember`, `new_session` or a login
  callback. Install both session request keys, replace `SESSION_KEY`, clear any prior request `SESSION_ID`,
  and set `request.user`, `userdata`, `authenticated`, the bearer mechanism and `bearer_context_from_claims`.
  Keep the internal transient id out of claims, cookies, responses and logs. In `finally` clear the transient
  session's dirty flag and detach it before outer session middleware can persist changes, including redirects,
  exceptions and cancellation. Never mutate or save an adjacent cookie session.

  **Logout.** Handle `GET/POST /api/v1/logout` (excluded) and `GET/DELETE /api/v2/user/logout` before their
  ordinary paths. Select a presented bearer first. For cookie-only ticket logout load with `ignore_cookie=False`.
  Verify signed bindings or the stored ticket session against the row before ending by id. Do not require a
  still-privileged actor to surrender a valid credential. An already terminal row can only trigger idempotent
  cleanup. A malformed header or invalid or expired bearer must never cause cookie logout. On the excluded
  v1 route preserve the generic 202 for invalid credentials as a no-op, without forgetting the cookie.
  This changes the fallback in `test_logout_cookie_only_forgets_session`. Keep true cookie-only logout and
  valid ordinary tokens unchanged. An unavailable store is never an invalid credential. On dedicated JWT logout bypass
  `_drop_refresh_bindings`, `_expire_caller_cookie`, `_end_token_session` and `forgot`. For a ticket expire only a
  matching cookie. Return the route's normal success response for a verified impersonation only after M7 succeeds.

  **Amendment (2027-01-01, owner decision).** `GET/DELETE /api/v2/user/logout` stays a protected route: the auth
  middleware's impersonation check runs first and is not relaxed. v2 logout therefore ends a live, still allowed
  impersonation, and answers 401 for a credential the middleware refuses (ended or expired record, lost eligibility).
  Repeating a logout, cleanup retries and surrender by a no longer privileged actor go through v1 logout or DELETE.
  The two paragraphs above about privilege and terminal rows apply to v1 logout only for such credentials.

### Module 7: Revocation
- **Path**: `navigator_auth/handlers/recovery/revoke.py`, `navigator_auth/handlers/users/session.py` (password reset), `navigator_auth/handlers/recovery/handler.py`, `navigator_auth/invitations/handler.py`
- **Responsibility**: reuse the existing revoker for user-wide revocation and targeted cleanup. Keep existing positional user calls and deletion counts.
- **Depends on**: Module 1 (`end_impersonations`)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/handlers/recovery/revoke.py:153
  async def revoke_impersonations(
      self, request, user_id: int | None = None, failures: list[str] | None = None, *,
      impersonation_id: str | None = None, reason: str = "revoked", ended_by: int | None = None,
      conn: Any = None, pending_ends: list[Impersonation] | None = None,
  ) -> int:
      """Require exactly one selector. Reject invalid arguments before any write.

      End matching rows before Redis cleanup. A borrowed connection requires pending_ends.
      Never silently skip a missing authdb in an application. Report database failures as
      impersonation_records and Redis failures as session_delete. Continue independent
      user-wide revocations. Never widen an id selection on lookup or decode failure.

      Returns:
          The number of sessions deleted, as today.
      """
  ```

  - Resolve an id with `get_impersonation` even on retries. The DELETE handler returns 404 for unknown ids
    before invoking the revoker. A zero deletion count cannot distinguish unknown from terminal. DELETE and
    logout supply a failure list and check it, independent of the count. A JWT or unstarted ticket needs no
    Redis session cleanup. Never call `revoke_user` to end just one record.
  - For a started ticket use the row's owner ids and the existing `_IMPERSONATION_PREFIX` sets on `_pool_for`.
    Read candidate sessions in bounded batches using raw replies (`NEVER_DECODE`) and `_decode_row` with the
    storage decoder. Match the audit id and isolated session identity before `_delete_session_row`. Remove only
    successfully cleaned sids from both sets with `SREM`. Preserve unrelated and concurrently added members.
    Retry failed cleanup even when the UPDATE returns no rows. An undecodable candidate is never proof of
    a match. Report incomplete cleanup and retain retry information. If a session was already deleted,
    remove its isolated `user:impersonation:{sid}` index only if it still points to that sid before pruning.
  - Keep `revoke_user` and `purge_user_sessions` covering both actor and target, including open tickets.
    Duplicate attempts must neither emit twice nor count database updates as deleted sessions. Keep strict
    `RevocationError` and `sessions/revoke` partial-failure behavior. A failed database step cannot return
    success even if Redis is empty. Preserve the legacy Redis-only behavior of standalone calls without a request.
  - For password reset, recovery completion and invitation completion, thread the yielded `security_transition`
    connection, verified `ended_by` and a caller-owned list through `revoke_user` and `_revoke_session` as optional
    keyword arguments. For administrative requests resolve the acting user from the authenticated request,
    never the revocation target argument. Do not acquire another
    connection. Collect changed rows and publish only after successful context exit, discarding them on
    rollback. Redis deletions cannot be rolled back. Otherwise the revoker owns its short database transaction
    and publishes after commit, independently of Redis success. Never start a background task holding a connection.

### Module 8: Audit listener
- **Path**: `navigator_auth/auth.py`
- **Responsibility**: record both events in AuditLog when `ENABLE_AUDIT_LOG` is on.
- **Depends on**: Module 2 (`ImpersonationEvent`)
- **Interface Skeleton**:
  ```python
  # subscribed in setup() after navigator_auth/auth.py:1735; auth_startup (line 284) also resolves the AuditLog when auditing is on
  async def _audit_impersonation(self, event: ImpersonationEvent) -> None:
      """Use PolicyResponse with ALLOW and rule auth.impersonation.started or auth.impersonation.ended.

      Pass SimpleNamespace(id=event.actor_user_id, username=str(event.actor_user_id)) so
      AuditLog persists the actor id without a real username. Include record id, kind,
      actor, target and applicable end reason and ended_by. Never include user snapshots.
      Share the existing AuditLog lookup, ownership and shutdown logic, even when login
      auditing is disabled. Catch and log failures by type without affecting the request.
      """
  ```

---

## 4. Test Specification

### Unit Tests
| Test | Module | Description |
|---|---|---|
| `test_open_fails_closed` | M1 | missing table, missing result, DB error or uncertain commit prevents minting |
| `test_record_states` | M1 | mutually exclusive states, exact deadline, conflicting start bindings, no second start or end |
| `test_end_requires_one_selector` | M1, M7 | absent or conflicting selectors raise before DB or Redis changes |
| `test_rule_matrix` | M1 | missing, inactive, self, flag vs mapped veto, inactive group, stored-only privilege, custom and empty lists, failed lookup |
| `test_events_follow_the_record` | M1 | one attempt per committed transition, none on rollback, expiry or open cancellation |
| `test_event_fields` | M2 | construct, serialize and dispatch both frozen subclasses to base listeners without secrets |
| `test_gen_token_kinds` | M4 | defaults, bounds, duplicate keys, unknown fields, invalid UTF-8, nulls, booleans, large ids, no-store |
| `test_no_record_no_token` | M4 | no signing before commit, failed mint or activation returns no token, cleanup failure is safe |
| `test_end_token_status_codes` | M4 | 200, repeated 200, 401, 403, 404, 503 and no existence disclosure before authorization |
| `test_ticket_requires_imp` | M4, M5 | canonical UUID required only for impersonation, local login type and purpose enforced |
| `test_impersonated_request_refusals` | M6 | wrong kind, actor, target, act.sub, alias, sid, disabled account, expired row, store outage |
| `test_jwt_profile` | M6 | issuer collision, wrong issuer or signature, missing, extra or ill-typed claims, nonfinite times, TTL limit, exact expiry inside leeway |

### Integration Tests
| Test | Description |
|---|---|
| `test_jwt_sees_what_the_user_sees` | verify mapped target identity and permissions with BasicAuth alone and with APIKeyAuth and TrocToken. Verify session.decode("user") and actor markers |
| `test_administrative_credentials` | both verbs reject missing session, API key with cookie, partner, OAuth, impersonation, conflicting actor and missing CSRF when enabled |
| `test_custom_issuer_groups` | custom groups retain group change, rename and self-add guards. Missing or stale mapped grants cannot authorize |
| `test_record_migration` | apply twice under a nondefault schema, probe readiness, enforce row checks and validate both user indexes |
| `test_jwt_stores_nothing` | no session, index or cookie appears, also when a handler writes to the session; the live rows of actor and target keep their bytes |
| `test_jwt_beside_admin_cookie` | the request is the target's, and the administrator's session is unchanged |
| `test_jwt_is_refused_where_ticket_sessions_are` | `first_party_only`, `gen_token` and OAuth2 consent answer 403; the target's vault is not available |
| `test_jwt_on_excluded_route` | valid target or no identity on refusal, no cookie fallback, store failure yields 503 |
| `test_every_ending_works_for_both_kinds` | both logout routes, DELETE, and sessions/revoke by actor or target. Verify ticket cookies and both bearer types, immutable attribution and one Ended |
| `test_logout_keeps_the_users_session` | valid, expired, invalid and repeated bearer logout with end_session=true cannot touch unrelated cookies, sessions or refresh bindings |
| `test_end_during_redemption` | race two redemptions and an end before start or after start but before indexing. No lost revocation, duplicate event or losing cleanup of a winner |
| `test_failed_ticket_finalization` | fail the last session load for JSON and redirect logins. No credential escapes, the record ends and cleanup runs |
| `test_partial_end_retry` | fail Redis after commit. Stale cookie and bearer cannot authorize. Retry cleans only that record, sibling impersonations survive |
| `test_transition_revocation` | real revoker with single_connection_authdb, strict reset, recovery and invitation success or rollback. Observe Ended only after commit |
| `test_request_revalidation` | both kinds deny after actor demotion or target promotion, missing user, missing marker, wrong cached session or unavailable state |
| `test_unknown_issuer_is_still_401` | with and without APIKeyAuth, including resource routes. Assert challenge, scope and credential precedence |
| `test_alternate_consumers` | unvalidated impersonation cannot authenticate through JWTStrategy, OAuth2 fallback, userinfo or introspection even with stale Redis |
| `test_attach_bus_ids_only` | dispatch through a configured registry, replace the bus and assert exact keys, channels and delivery counts. Simulate bus failure and unrelated forwarding flags |
| `test_audit_listener` | dispatch both events with login auditing off. Assert the primary record's actor id and redacted subject, disabled and failing audit behavior, and no secrets or decoded payloads in logs |

### Validation Contract

tests:
- tests/test_impersonation_tokens.py
- tests/test_troctoken_impersonation.py
- tests/test_troctoken_jti.py
- tests/test_troctoken_claims.py
- tests/test_session_invalidation.py
- tests/test_jwt_issuer.py
- tests/test_jti_revocation_failures.py
- tests/test_csrf_middleware.py
- tests/test_oauth2_userinfo_logout.py
- tests/unit/test_first_party_only.py
- tests/unit/events/test_dispatcher.py
- tests/unit/events/test_event_types.py
- tests/unit/handlers/test_protected_groups.py
- tests/unit/handlers/test_group_handlers_access.py
- tests/test_apikey_authenticate_bearer.py
- tests/test_resource_route_oauth_token.py
- tests/test_oauth2_access_gate.py
- tests/test_mfa_review_fixes_revocation.py
- tests/test_mfa_review_fixes_transitions.py
- tests/test_password_recovery.py
- tests/test_invitations.py
- tests/test_disabled_user.py
markers: none

### Test Data / Fixtures

Extend the `live` fixture in `tests/test_troctoken_impersonation.py:318` for APIKeyAuth and a third user
in `security_admin` only. Reuse its login, redemption and Redis helpers for the integration cases in that
file. Keep isolated state and profile tests in `tests/test_impersonation_tokens.py`. Use the existing MFA
single-connection fixture for transaction tests. Use barriers for races and check committed state on a fresh
read. Clean up only fixture-owned rows and keys. Report unavailable live services as skipped coverage.

---

## 5. Acceptance Criteria

- [ ] AC1. Without `kind`, `gen_token` issues a ticket with a 3600 s session; `jwt` defaults to 900 s and refuses more than 3600 s (G1)
- [ ] AC2. A `security_admin` can issue both kinds and redeem a ticket; changing `AUTH_IMPERSONATION_GROUPS` changes who can (G2)
- [ ] AC3. Both kinds deny self, inactive or missing users, stale grants and elevated targets at issuance, redemption where applicable and every request. Custom issuer groups receive protected-group safeguards (G2)
- [ ] AC4. The row exists before the token; when it cannot be written the answer is 503 and no token was created (G3)
- [ ] AC5. The JWT has the claims of §2, no session id and no refresh token (G4)
- [ ] AC6. Even on a dirty session, redirect or exception, JWT requests persist no session, index, refresh binding or cookie and leave adjacent sessions intact (G4)
- [ ] AC7. Only the intended middleware accepts the dedicated profile, including with APIKeyAuth installed. Unknown issuers remain 401 on protected routes. Standalone validators reject impersonation (G4)
- [ ] AC8. Any committed end denies the next protected request of either kind, even with stale Redis. Retrying cleanup preserves attribution, siblings and unrelated credentials (G5)
- [ ] AC9. Neither logout path signals success on incomplete revocation or acts on a different cookie after bearer failure (G5)
- [ ] AC10. Each committed start and explicit end of a started row schedules one secret-free event. AuditLog records the actor when enabled and healthy. Failed delivery leaves the row authoritative (G6)
- [ ] AC11. Bus forwarding sends only the §3 allowlist, once per delivered event under healthy conditions, with no side effects on unrelated subscriptions (G7)
- [ ] AC12. Only eligible first-party actors can POST or DELETE. Both verbs enforce credential binding, configured CSRF and no-store. Invalid inputs cannot create a row (G1, G2)
- [ ] AC13. Concurrent redemption and ending, database failure, and strict credential transitions satisfy the retry and transaction tests without a nested pool acquisition or rollback notification (G3, G5)
- [ ] The tests of the Validation Contract pass
- [ ] The pages of §10 exist and describe both kinds
- [ ] No public symbol, file or dependency beyond §3, §6 and §7

---

## 6. Codebase Contract

Verified against `dev` at `1b87e17`. Paths below refer to the pre-implementation checkout.

### Verified Imports
```python
from navigator_session import SESSION_ID, SESSION_KEY, SESSION_OBJECT, SessionData, get_session   # navigator_session/__init__.py
from navigator_session.conf import SESSION_REQUEST_KEY   # navigator_session/__init__.py imports it from .conf
from navigator_auth.events.dispatcher import AuthEvents, new_trace, publish   # navigator_auth/events/dispatcher.py
from navigator_auth.events.types import AuthUserEvent, EVENT_TYPES, user_fields   # navigator_auth/events/types.py
from navigator_auth.security_state.store import SecurityStateError   # navigator_auth/security_state/invalidation.py:6
from navigator_auth.exceptions import IdentityStoreUnavailable, InvalidAuth, InvalidIssuer, UserNotFound   # navigator_auth/exceptions.py
from navigator_auth.handlers.recovery.revoke import SessionRevoker   # tests/test_troctoken_impersonation.py:33
from navigator_auth.libs.expiry import expiry_fields
from navigator_auth.libs.troc_keys import _strict_json
from navigator_auth.libs.troctoken import _DEFAULT_DURATION, _MIN_DURATION, _MAX_DURATION, _MAX_USER_ID, _SUBJECT
from navigator_auth.backends.abstract import user_is_active
from navigator_auth.decorators import _check_superuser, first_party_only
from navigator_eventbus.evb import EventBus  # type annotation only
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

# navigator_eventbus/evb.py (0.4.1)
async def emit(self, event_type: str, payload: dict, **kwargs) -> int:   # line 457

# navigator_auth/abac/audit.py
async def log(self, answer: Any, status: str, user: Any, *, tenant=None, context=None) -> None:   # line 626

# navigator_auth/handlers/recovery/handler.py
PasswordRecoveryHandler.session_revoker()   # SessionRevoker, as used in navigator_auth/handlers/session_invalidation.py
```

### Integration Points
| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| `open_impersonation` | `authdb` | `fetchval … RETURNING` as in `record_invalidation` | `navigator_auth/security_state/invalidation.py:51` |
| `impersonation_allowed` | stored users and groups | generalize `is_stored_superuser`, retain `_check_superuser` veto | `navigator_auth/security_state/active.py:30`, `navigator_auth/backends/troc.py:310` |
| `gen_token` | existing strict parser and expiry conversion | `_strict_json` and `expiry_fields` | `navigator_auth/libs/troc_keys.py:55`, `navigator_auth/libs/troctoken.py:110`, `navigator_auth/libs/expiry.py:16`, `navigator_auth/backends/troc.py:218` |
| `_impersonated_request` | `BaseAuthBackend` | reuse user construction from `TrocToken._impersonate` | `navigator_auth/backends/abstract.py:182`, `navigator_auth/backends/troc.py:290` |
| `_impersonated_request` | `impersonator_of` | `request["userdata"]["act"]` | `navigator_auth/decorators.py:484` |
| `_audit_impersonation` | `AuditLog.log` | same lookup as `_audit_entra_resource` | `navigator_auth/auth.py:2400` |
| `_audit_impersonation` | `AuthEvents.subscribe` | as `UserCreated` in `setup()` | `navigator_auth/auth.py:1761` |
| `attach_bus` | `AuthEvents.subscribe` | single app-local listener on the base type | `navigator_auth/events/dispatcher.py:34`, `navigator_auth/auth.py:1761` |
| `revoke_impersonations` | session invalidation and password reset | already called via `revoke_user` and `purge_user_sessions` | `navigator_auth/handlers/recovery/revoke.py:153`, `navigator_auth/handlers/recovery/revoke.py:183`, `navigator_auth/handlers/recovery/revoke.py:306` |
| `end_impersonations` | `security_transition` | reuse transaction and dispatch on successful exit | `navigator_auth/mfa/events.py:36`, `navigator_auth/handlers/users/session.py:354` |

### Does NOT Exist (Anti-Hallucination)
- ~~`auth.impersonations`~~ and ~~`navigator_auth.security_state.impersonation`~~ — nothing records impersonations today
- ~~`ImpersonationStarted`~~, ~~`ImpersonationEnded`~~, ~~`ImpersonationEvent`~~ — only `UserImpersonated` exists (`events/types.py:75`)
- ~~`AuthEvents.attach_bus`~~ — only the registry has it; no bus is attached anywhere in this package
- ~~`DELETE /api/v2/user/gen_token`~~ — only `POST` is routed (`handlers/__init__.py:101`)
- ~~a middleware path without a stored session~~ — `auth.py` never builds a `SessionData` itself
- ~~`AuditLog.log_impersonation`~~ — use `AuditLog.log`
- ~~`AUTH_IMPERSONATION_GROUPS`~~ — separate issuer allowlist. Extend the existing `protected_groups()` edit guard to cover it.
- ~~a session id in `ImpersonationEvent`~~ — must not be added: the `impersonation_id` is not the session id of a ticket session

### Edit Sites (Blueprint Anchors)

Verified against: `1b87e17`

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/conf.py` | MODIFY | `AUTH_SESSION_REVOKE_MAX_USERS = config.getint("AUTH_SESSION_REVOKE_MAX_USERS", fallback=100)` | `conf.py:449` | 1 |
| `navigator_auth/security_state/active.py` | MODIFY | `async def is_stored_superuser(app: Any, user_id: int) -> bool:` | `active.py:30` | 1 |
| `navigator_auth/security_state/migrations.py` | MODIFY | `_MIGRATION_FILES = ("001_security_state.sql", "002_session_invalidation_audit.sql")` | `migrations.py:14` | 1 |
| `navigator_auth/security_state/migrations.py` | MODIFY | `SECURITY_STATE_TABLES = ("recovery_confirm_consumptions", "oauth_user_generation")` | `migrations.py:15` | 1 |
| `navigator_auth/handlers/guards.py` | MODIFY | `def protected_groups() -> frozenset[str]:` | `guards.py:35` | 1 |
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
| `navigator_auth/backends/troc.py` | MODIFY | `_EXPECTED_CLAIMS: frozenset = frozenset({"iss", "aud", "purpose", "sub", "iat", "exp", "jti", "act", "dur"})` | `troc.py:43` | 1 |
| `navigator_auth/backends/troc.py` | MODIFY | `from ..events.types import UserImpersonated` | `troc.py:24` | 1 |
| `navigator_auth/backends/abstract.py` | MODIFY | `                    # An impersonation is not a login of that user; it publishes UserImpersonated.` | `abstract.py:361` | 1 |
| `navigator_auth/backends/api.py` | MODIFY | `            await self.get_token_info(request, mech, token)` | `api.py:392` | 1 |
| `navigator_auth/backends/idp/__init__.py` | MODIFY | `    async def user_from_id(self, uid: int, *, conn: Any = None) -> Identity:` | `__init__.py:139` | 1 |
| `navigator_auth/backends/idp/__init__.py` | MODIFY | `            self.logger.debug(f"Decoded Token: {payload!s}")` | `__init__.py:602` | 1 |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `            _, payload = self._idp.decode_token(token)` | `backend.py:3570` | 1 |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `            _, token_payload = self._idp.decode_token(token)` | `backend.py:3895` | 1 |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `        _, payload = self._idp.decode_token(code=token)` | `backend.py:4612` | 1 |
| `navigator_auth/middlewares/strategies.py` | MODIFY | `            payload = jwt.decode(` | `strategies.py:236` | 1 |
| `navigator_auth/auth.py` | MODIFY | `            _, payload = self._idp.decode_token(code=token)` followed by `        except Forbidden as err:` | `auth.py:2501` | 1 with context |
| `navigator_auth/auth.py` | MODIFY | `                    _, payload = self._idp.decode_token(code=token)` followed by `                    if (` | `auth.py:2478` | 1 with context |
| `navigator_auth/auth.py` | MODIFY | `                _, claims = self._idp.decode_token(code=token)` | `auth.py:452` | 1 |
| `navigator_auth/auth.py` | MODIFY | `            await self._session.storage.load_session(request, userdata, response=response)` | `auth.py:1483` | 1 |
| `navigator_auth/auth.py` | MODIFY | `                    if payload.get("act"):` | `auth.py:2543` | 1 |
| `navigator_auth/auth.py` | MODIFY | `                session = await get_session(request, None, new=False, ignore_cookie=False)` followed by `                if not session:` | `auth.py:2629` | 1 with context |
| `navigator_auth/auth.py` | MODIFY | `        self.events.configure(AUTH_EVENT_SUBSCRIBERS)` | `auth.py:1735` | 1 |
| `navigator_auth/auth.py` | MODIFY | `        if login_failures or login_successes:` | `auth.py:284` | 1 |
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | `    async def revoke_impersonations(self, request, user_id: int, failures: Optional[list[str]] = None) -> int:` | `revoke.py:153` | 1 |
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | `    async def revoke_user(self, request, user, *, strict: bool = False) -> int:` | `revoke.py:77` | 1 |
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | `    async def _revoke_session(self, user, failures: Optional[list[str]] = None, request=None) -> int:` | `revoke.py:179` | 1 |
| `navigator_auth/handlers/users/session.py` | MODIFY | `                await revoker.revoke_user(request, user, strict=True)` | `session.py:354` | 1 |
| `navigator_auth/handlers/recovery/handler.py` | MODIFY | `                revoked = await revoker.revoke_user(self.request, user, strict=True)` | `handler.py:358` | 1 |
| `navigator_auth/invitations/handler.py` | MODIFY | `                await revoker.revoke_user(self.request, user, strict=True)` | `handler.py:153` | 1 |
| `tests/test_impersonation_tokens.py` | CREATE (M1) | — | — | — |

Update `tests/test_troctoken_impersonation.py` and `tests/test_troctoken_jti.py` for the rule, ticket
signature, event replacement and audit state. Adapt `tests/test_session_invalidation.py` and revoker doubles
in `tests/test_mfa_review_fixes_transitions.py` and `tests/test_invitations.py` to the transaction contract.
Update `tests/unit/handlers/test_protected_groups.py` for the effective union and split invalid-header cases
from cookie-only logout in `tests/test_jti_revocation_failures.py`. Keep the existing ordinary
login, issuer, group grant and revocation assertions.

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- Bind all values as parameters. Use only trusted configured table names and the existing migration schema renderer.
- Use `fetchval` with `RETURNING` or an aggregate over a data-modifying CTE. For bulk ends return an explicit empty array on zero changes. Treat a missing expected result as an error. Use the migration runner's checked `execute` only for DDL.
- Compare row deadlines in SQL. Check signed deadlines independently. Never extend either lifetime by rounding, decoder grace, retry or a session write.
- Reject malformed or missing records before installing any identity. Distinguish denial from unavailability. Preserve cancellation and attempt independent cleanup after partial failures.
- Log identifiers, reason codes and exception types only. Exclude tokens, session ids, payloads, names and e-mail even at debug level. See [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude).

### Known Risks / Gotchas
- **Cached sessions.** `navigator_session.get_session` returns a cached session before reading the payload. Bind ticket credentials to the stored identity. Install the JWT projection before downstream callers and detach it on exit. A failed storage write is not a persistence control.
- **Two clocks.** Keep application and PostgreSQL clocks synchronized. The row can expire before the signed credential. Neither check substitutes for the other.
- **Cost.** Only marked requests add a record read and fresh eligibility checks. Avoid repeated user reads within one check, unbounded Redis scans for single-record cleanup and per-row group queries.
- **Delivery.** Listener failure or shutdown can lose events. Reconcile by audit id against the table. An attached bus must never enable other subscribers' `forward_to_bus` flags.
- **Rollout.** Prior FEAT-146 consumers ignore the new `imp` claim and do not consult the row. Pause issuance, drain old consumers, apply and verify the migration, and expire or invalidate untracked tickets **and sessions** before resuming issuance on upgraded replicas. The old tickets live at most 300 s, their sessions up to 8 h. Do not roll back to unaware validators with live credentials.
- **Compatibility.** Replace the unreleased `UserImpersonated` subscription with `ImpersonationStarted`. External signature-only validators must refuse impersonation, including ticket-derived JWTs, because they cannot observe endings.

### External Dependencies
| Package | Version | Reason |
|---|---|---|
| `navigator-eventbus` | `>=0.4.1` | already declared; `attach_bus` and per-subscription serializer |
| `navigator-session` | `>=1.2.0` | already declared; `SessionData` |
| `pydantic` | `>=2.12.5` | already declared; record model |

---

## Worktree Strategy

- **Isolation**: one feature worktree for FEAT-149; each task gets its own sub-worktree inside it.
- **Module dependency graph**: M1 → M2 (events), M3 → M2 (base listener), M7 → M1 (end rows), M6 → M1 and M7 (validation and logout), M4 → M1, M6 and M7 (issue, mapper, logout and end), M5 → M4 (ticket claim), M8 → M2 (audit listener).
- **Parallel work**: M1, M3 and M8 may follow M2 independently. Coordinate edits to shared tests and run live database fixtures in isolation.
- **Shared files**: `navigator_auth/auth.py` (M5, M6, M8), `navigator_auth/handlers/users/session.py` (M4, M7), `navigator_auth/events/types.py` (M2, M5), `navigator_auth/security_state/active.py` (M1, M5), `tests/test_troctoken_impersonation.py` and `tests/test_impersonation_tokens.py`.
- **Exclusive resources**: serialize tests sharing the PostgreSQL schema or Redis fixture keys. Startup uses `setup_security_state_tables`.
- **Cross-feature dependencies**: FEAT-146 is merged (`6b5b3e7`). Coordinate edits to `wiki/users/session-invalidation.md` with FEAT-148.

---

## 8. Open Questions

- [x] **Q1. Can a `security_admin` impersonate another member of the issuer groups?** — *Resolved by Jesus Lara, 2026-12-29*: a) no. Superusers and every member of an issuer group are protected targets, at every check
- [x] Should FEAT-149 build on PR #736 after it merges? — *Resolved in proposal*: merged
- [x] Who may issue, besides superusers? — *Resolved in proposal*: exactly, a configurable group list with superuser + security_admin by default
- [x] How long does the JWT live? — *Resolved in proposal*: a) 15 minutes by default (option a also sets the 1 hour maximum)
- [x] How is an impersonation ended, and does natural expiry need an event? — *Resolved in proposal*: a) logout, session revocation, or `DELETE` by `impersonation_id`; no event on natural expiry
- [x] Must other processes receive the events now? — *Resolved in proposal*: b) my idea is a follow up for using events inside of navigator-auth (read as: forward these events now; wider use is a follow-up)

---

## 9. Design Research Cross-Check

> Original design research was skipped (`reviewer` is `none` in `sdd/config.json`, and the proposal status is `discussion`).

### Independent review of draft 0.1

| Finding | Disposition | Correction |
|---|---|---|
| Stale Redis sessions, cached identities and alternate bearer consumers can outlive an ending | CONFIRM | M5–M7 bind both credential types to live rows and reject unchecked fallbacks |
| Issuer credentials, custom group grants and mapped target privileges need independent checks | CONFIRM | M1 and M4 enforce the stored rule, effective target veto and protected grants |
| Implicit JWT defaults and session persistence can violate the dedicated profile | CONFIRM | §2 and M6 constrain deadlines, issuer, claims and session writes |
| Strict revocation can acquire twice or notify before rollback | CONFIRM | M7 borrows the transition connection and delays publication |
| Shared bus forwarding, event construction and audit subject shape can expose or lose data | CONFIRM | M2, M3 and M8 use frozen events, a scoped listener and a redacted actor object |
| Older consumers ignore the audit id | CONFIRM | §7 requires coordinated rollout and retirement of untracked sessions |

---

## 10. Documentation

- **Policy**: `required`
- **Pages**:
  - `wiki/users/impersonation.md` — both profiles, credential and group requirements, response and error examples, supported validators, rollout and rollback
  - `wiki/users/troctoken-v2.md` — ticket expiry versus session deadline, issuer groups, mandatory record and event migration
  - `wiki/users/session-invalidation.md` — both selectors, logout scope, partial failure, retry and record-based denial
  - `wiki/events/auth-events.md` — event replacement, timing, delivery limits, `attach_bus`, payload allowlist and app-owned transport
- **API modules**:
  - `navigator_auth.security_state.impersonation`
  - `navigator_auth.events`

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-29 | Jesus Lara | Initial draft from the FEAT-149 proposal |
| 0.2 | 2026-12-29 | Codex | Reviewed reuse, credential binding, revocation, transactional events, privacy and validation coverage |
| 0.3 | 2026-12-29 | Jesus Lara | Approved. Q1 resolved: issuer group members are protected targets |
