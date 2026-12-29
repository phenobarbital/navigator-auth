---
id: FEAT-149
title: Audited, short-lived user impersonation tokens issued by gen_token
slug: short-lived-tokens
type: feature
mode: enrichment
status: discussion
source:
  kind: inline
  jira_key: null
  jira_url: null
  fetched_at: 2026-12-28
  summary_oneline: Audited, short-lived JWT impersonation issued through gen_token with kind negotiation
overall_confidence: medium
base_branch: dev
projects: [auth-backends, handlers, migrations, events]
tags: [impersonation, jwt, troctoken, audit, eventbus, security]
research_state: sdd/state/FEAT-149/
created: 2026-12-28
updated: 2026-12-28
---

# FEAT-149 — Audited, short-lived user impersonation tokens issued by gen_token

> **Mode**: enrichment
> **Confidence**: medium
> **Source**: `inline`
> **Audit**: [`sdd/state/FEAT-149/`](../state/FEAT-149/)

---

## 0. Origin

> short-lived-tokens -- For "Audited, short-lived user impersonation"
>
> Summary: Support staff need to see what a user sees. Today the only way is the gen_token login ticket. The ticket is safe to carry since v2, but it opens an ordinary full-length session that does not say who is really acting. This proposal adds an impersonation token: a short JWT for the target user, with its own issuer, that names the administrator, depends on a server record that can be ended at any time, and is written to an audit table before it exists. The session is built in memory on each request and never stored, so it cannot outlive the record or lose the marker (reproduced, F007). Reusing BasicAuth.open_session is not possible: it overwrites the live session of the administrator or of the user (reproduced, F002).
>
> Idea is re-using gen_token but with a selection between current TrocToken (with reduced duration to 1 hour by default) and short-lived jwt tokens used only for administrative purposes (Superuser or admin groups) returning things like impersonation_id, token, token_type, expires_at, actor, subject. Instead of a new endpoint, re-use the existing "gen_token()" with a new parameter for kind negotiation, used to generate a JWT token.
>
> Token: a JWT with issuer urn:Navigator:impersonation, impersonated_by (the actor's user id) and impersonation_id, and no session id.
>
> An event (tracked by AuditLog): ImpersonationStarted and ImpersonationEnded, without the token or the session id. If not built: applications must poll the table to notify or alert.
>
> A potential audit table for recording the impersonation sessions for audit purposes.

The source cites F002 and F007 of an earlier investigation that is not in this repository. Both claims were checked again here: they are **F005** and **F006** of this run.

**Initial signals**:
- Verbs: adds, re-use, tracked
- Named entities: `gen_token`, TrocToken, `BasicAuth.open_session`, AuditLog
- Acceptance criteria provided: no

---

## 1. Synthesis Summary

`gen_token` gains a `kind` field. `troctoken` (default) keeps the FEAT-146 ticket; `jwt` returns a short-lived impersonation JWT with its own issuer. Every impersonation, of either kind, first writes a row in a new table that is both the audit entry and the live record; without the row there is no token. For the JWT, the auth middleware checks that record on every request and builds the session in memory, so nothing is stored that could outlive the record. After the row is written, a typed event is published. AuditLog and applications react as listeners, and the application can forward the events to its EventBus. The work builds on FEAT-146, merged as 6b5b3e7.

---

## 2. Codebase Findings

### 2.1 Localization

Line numbers are from `dev` at 3275c64. All paths are under `navigator_auth/`.

| # | Path | Symbol | Line | Role | Evidence |
|---|------|--------|------|------|----------|
| 1 | `navigator_auth/handlers/users/session.py` | `UserSession.gen_token` | 137 | issuer: kind, actor check, record, response | F001, F003 |
| 2 | `navigator_auth/backends/idp/__init__.py` | `IdentityProvider.create_token` | 477 | mints the JWT with its own issuer | F007 |
| 3 | `navigator_auth/backends/idp/__init__.py` | `IdentityProvider.index_token` | 377 | indexes the jti; must accept the issuer | F007, F016 |
| 4 | `navigator_auth/auth.py` | `AuthHandler._auth_middleware` | 2455 | new branch: record check and in-memory session | F001, F008 |
| 5 | `navigator_auth/auth.py` | `AuthHandler.api_logout` | 429 | must end the impersonation | F010 |
| 6 | `navigator_auth/backends/troc.py` | `TrocToken._impersonate` | 290 | TrocToken kind writes the same record and events | F004 |
| 7 | `navigator_auth/events/types.py` | `EVENT_TYPES` | 82 | registers the impersonation events | F011 |
| 8 | `navigator_auth/events/dispatcher.py` | `AuthEvents.subscribe` | 34 | gains bus forwarding | F017 |
| 9 | `navigator_auth/abac/audit.py` | `AuditLog.log_login_success` | 875 | model for the audit listener | F012 |
| 10 | `navigator_auth/security_state/migrations.py` | `_MIGRATION_FILES` | 14 | registers the new table | F013 |
| 11 | `navigator_auth/handlers/recovery/revoke.py` | `SessionRevoker.revoke_impersonations` | 153 | also ends open records | F016 |
| 12 | `navigator_auth/decorators.py` | `impersonator_of` | 484 | reads the act claim; no change | F014 |

### 2.2 Constraints Discovered

- **FEAT-146 merged into dev as 6b5b3e7 (PR #736).** *Implication*: Build on its restrictions, isolation and revocation. *Evidence*: F002, F003
- **open_session reuses and overwrites a live session row.** *Implication*: The JWT kind must not call it. *Evidence*: F005
- **A token without session id reaches the live session of the user through the identity index.** *Implication*: The new branch must run before every get_session call that takes the payload. *Evidence*: F006, F008
- **decode_token always verifies the default issuer.** *Implication*: Unaware code and old replicas refuse the token, but index_token and logout must be taught the issuer. *Evidence*: F007, F009, F010
- **The restrictions read the act claim.** *Implication*: The JWT carries act as well as impersonated_by. *Evidence*: F014
- **Event delivery is at most once.** *Implication*: The row is written first and in the request; the event is published after it and every reaction, AuditLog included, is a listener. *Evidence*: F011, F012, F017
- **Audit inserts use RETURNING and fail closed.** *Implication*: No row id means no token (503). *Evidence*: F013

### 2.3 Recent History (Relevant)

| Commit | When | Message |
|--------|------|---------|
| `6b5b3e7` | 2026-12-28 | Merge pull request #736 (FEAT-146, troctoken-impersonation) |
| `f4d6bad` | 2026-12-29 | sdd: close tasks for FEAT-146 — troctoken-impersonation |

FEAT-146 decided "no audit table and no migration". This proposal reverses that decision at the user's request.

---

## 3. Probable Scope

### Request and response

```
POST /api/v2/user/gen_token/{userid}
  {"kind": "jwt", "duration": 900}

  200 {"impersonation_id", "token", "token_type", "expires_at", "actor", "subject"}
```

| | `troctoken` (default) | `jwt` |
|---|---|---|
| Result | single-use login ticket | bearer token, usable at once |
| Duration | 1 h by default, 8 h maximum (FEAT-146) | 15 min by default, 1 h maximum |
| Session | stored, isolated, capped | in memory, per request |
| Started when | the ticket is redeemed | the token is issued |

JWT claims: `iss = urn:Navigator:impersonation`, the target's user id, `impersonated_by`, `impersonation_id`, `act`, `jti` and `exp`. No session id and no refresh token.

### What's New

- **Table `auth.impersonations`** — id, kind, actor, target, created, expires, ended, ended by, end reason. *If not built*: nothing durable says who acted as whom, and a JWT cannot be ended early. *Evidence*: F013
- **`kind` in the `gen_token` body** — `troctoken` or `jwt`. *If not built*: the JWT needs a new endpoint, which the request rules out. *Evidence*: F003
- **Impersonation JWT** — as above. *If not built*: support staff only have the ticket, which opens a stored session. *Evidence*: F007, F014
- **Middleware branch** — verifies the issuer, reads the record, checks target and actor, builds the session. *If not built*: the token would attach to the user's live session and lose the marker. *Evidence*: F006, F008
- **`AUTH_IMPERSONATION_GROUPS`** — who may issue; default `superuser,security_admin`. The name is a proposal. *If not built*: only the superuser flag works. *Evidence*: F003, F015
- **`DELETE` on the `gen_token` path by `impersonation_id`** — ends one impersonation. *If not built*: another administrator can only revoke every credential of the user or the actor. *Evidence*: F016
- **`ImpersonationEvent`, `ImpersonationStarted`, `ImpersonationEnded`** — see below. *If not built*: applications must poll the table to notify or alert. *Evidence*: F011, F012, F017
- **EventBus attachment on `AuthEvents`** — the application attaches its bus and the events are forwarded as `auth.ImpersonationStarted` and `auth.ImpersonationEnded`. *If not built*: other processes cannot listen. *Evidence*: F017

### Events

| Event | Published | Own fields |
|---|---|---|
| `ImpersonationEvent` (base) | never directly; listen to it to get both | `impersonation_id`, `kind`, `actor_user_id` |
| `ImpersonationStarted` | after the row is active | `expires_at` |
| `ImpersonationEnded` | after an explicit ending | `end_reason`, `ended_by` |

- No event carries the token or the session id.
- Listeners: AuditLog (built in, when auditing is enabled), code through `AuthEvents.subscribe`, and `AUTH_EVENT_SUBSCRIBERS`.
- Delivery is at most once. The row is the guarantee; the event is the notification.
- The bus payload is reduced to identifiers. By default it would include the target's email and names.

### What Changes

- **`navigator_auth/handlers/users/session.py`::UserSession.gen_token** — kind, record before token, response with impersonation_id, token, token_type, expires_at, actor, subject; the JWT kind works without a TrocToken key ring  *Evidence*: F003
- **`navigator_auth/backends/troc.py`::TrocToken._impersonate** — uses the record; publishes ImpersonationStarted instead of UserImpersonated, which is not released yet; both kinds write the table and publish the events  *Evidence*: F004
- **`navigator_auth/backends/idp/__init__.py`::IdentityProvider.index_token** — accepts the issuer  *Evidence*: F007
- **`navigator_auth/auth.py`::AuthHandler.api_logout** — ends the record and never the session of the user  *Evidence*: F010
- **`navigator_auth/handlers/recovery/revoke.py`::SessionRevoker.revoke_impersonations** — ends open records of the target or actor  *Evidence*: F016
- **`navigator_auth/events/types.py`::EVENT_TYPES** — `UserImpersonated` is replaced by `ImpersonationStarted`. It is on `dev`; confirm before removal that no release carries it.  *Evidence*: F004, F011

### What's Untouched (Non-Goals)

- Ordinary logins, refresh tokens and OAuth2 tokens
- navigator-session
- Access-purpose TrocTokens and external issuers
- The set of endpoints FEAT-146 refuses while impersonating
- Deferred: moving other `navigator-auth` reactions to events — the user's follow-up idea; this feature sets the pattern
- Deferred: Separate audit table next to the live record — a retention or access rule that the single row cannot meet
- Deferred: Cache of the record lookup — measured load from impersonated requests
- Deferred: Endpoint or screen that lists impersonations — a consumer that cannot query the table
- Deferred: Audit row for each impersonated request — a compliance rule that needs actions, not sessions
- Deferred: a job that publishes `ImpersonationEnded` on natural expiry — a listener that cannot use `expires_at`

### Patterns to Follow

- Fail-closed insert, as in `record_invalidation`: no row id, no token (503).  *Evidence*: F013
- Isolated identity `impersonation:{id}`, never the username.  *Evidence*: F004
- Internal subscription at startup, as done for `UserCreated`.  *Evidence*: F011

### Integration Risks

- Group membership may be missing from the session: check the actor's groups in the database, as `is_stored_superuser` does, at issue and at redemption.  *Evidence*: F015
- FEAT-146 rechecks that the actor is a superuser at redemption; without the same group list, a ticket issued by `security_admin` would be refused.  *Evidence*: F004
- Logout answers 202 without ending a token it does not recognise, and `end_session` could delete the user's own session.  *Evidence*: F010
- Applications that validate Navigator JWTs themselves refuse the new issuer: document it; refusal is the safe default.  *Evidence*: F009
- FEAT-146 refuses every first_party_only endpoint, so support staff do not see those screens: inherited limit; relax per endpoint later if needed.  *Evidence*: F014
- Each impersonated request reads the database: low volume; the check fails closed.  *Evidence*: F008
- Natural expiry publishes no event; listeners use `expires_at` from `ImpersonationStarted`.  *Evidence*: F011

---

## 4. Confidence Map

| ID | Claim | Evidence | Confidence | Reasoning |
|----|-------|----------|------------|-----------|
| C1 | gen_token can negotiate the kind in its JSON body | F003 | high | body parsing exists on PR #736 |
| C2 | PR #736 already delivers the 1 hour default and the actor marker for the TrocToken kind | F003, F004 | high | read on the branch |
| C3 | open_session overwrites the live session of the user or the administrator | F005 | high | code read and storage-level probe |
| C4 | A token without session id can bind the live session and lose the marker | F006 | high | code read and storage-level probe |
| C5 | An in-memory session is served by get_session and never stored | F006 | medium | probed at storage level, not through the full application |
| C6 | The new issuer is refused everywhere until explicitly accepted | F007, F009 | high | every decoder found verifies the default issuer |
| C7 | Logout would answer 202 and leave the token alive | F010 | medium | read from the code, not executed |
| C8 | Impersonation events can be listened to with the existing AuthEvents, with AuditLog as one listener | F011, F012, F017 | high | probed with the real dispatcher |
| C9 | Adding act makes the FEAT-146 restrictions apply unchanged | F014 | medium | follows from impersonator_of; needs request userdata set by the new branch |
| C10 | No admin group exists in the code | F015 | high | search of group constants and settings |

Distribution: **7** high, **3** medium, **0** low.

---

## 5. Open Questions

### Resolved (during proposal phase)

- [x] **Should FEAT-149 build on PR #736 after it merges?** — *Resolved*: merged
  *Resolves claims*: C2, C9
- [x] **Who may issue, besides superusers?** — *Resolved*: exactly, a configurable group list with superuser + security_admin by default
  *Resolves claims*: C10
- [x] **How long does the JWT live?** — *Resolved*: a) 15 minutes by default
  *Resolves claims*: C1
- [x] **How is an impersonation ended, and does natural expiry need an event?** — *Resolved*: a)
  *Resolves claims*: C7
- [x] **Must other processes receive the events now?** — *Resolved*: b) my idea is a follow up for using events inside of navigator-auth
  *Resolves claims*: C8

How the answers were read: U3 a) includes the 1 hour maximum. U4 a) means logout, session revocation and `DELETE` by `impersonation_id`, with no event on expiry. U5 b) puts bus forwarding of these events in scope and leaves wider use of events inside `navigator-auth` as a follow-up.

### Unresolved (defer to spec / implementation)

- [ ] **Can a `security_admin` impersonate another member of the issuer groups?** — *Owner*: Jesus Lara
  *Context*: superuser targets are already refused. With the wider list, one administrator could act as another.
  *Plausible answers*: a) refuse every target in the issuer groups (recommended) · b) refuse superusers only

---

## 6. Recommended Next Step

**`/sdd-spec FEAT-149`** — *Rationale*: Localization is verified and the five open points are user decisions, not architectural research.

### Alternatives

- **`/sdd-brainstorm FEAT-149`** — to compare other designs for the live record, such as Redis with a database audit.

---

## 7. Research Audit

| Artifact | Path |
|----------|------|
| State checkpoints | `sdd/state/FEAT-149/state.json` |
| Source (raw) | `sdd/state/FEAT-149/source.md` |
| Research plan | `sdd/state/FEAT-149/research_plan.json` |
| Findings (17 digests) | `sdd/state/FEAT-149/findings/` |
| Synthesis (JSON) | `sdd/state/FEAT-149/synthesis.json` |

**Budget consumed** (approximate counts):
- Files read: 30 / 40
- Grep calls: 20 / 25
- Git calls: 5 / 10
- Truncated: **no**

F005, F006 and F017 rest on small probes with the real session storage and event dispatcher over in-memory stores. No HTTP server, Redis or database was involved.

**Mode determination**: `auto` → `enrichment`.

---

## 8. Provenance

| Field | Value |
|-------|-------|
| Generated by | `/sdd-proposal` |
| Schema versions | state=1.0, synthesis=1.0, research_plan=1.0 |
| Operator | Claude Code, for Jesus Lara |
