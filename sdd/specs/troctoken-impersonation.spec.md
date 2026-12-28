---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [troctoken, impersonation, sessions, audit, security]
docs:
  policy: required
  pages: [wiki/users/troctoken-v2.md]
---

# Feature Specification: TrocToken impersonation

**Feature ID**: FEAT-146
**Date**: 2026-12-28
**Author**: Jesus Lara
**Status**: approved
**Target version**: next minor

---

## 1. Motivation & Business Requirements

### Problem Statement

`POST /api/v2/user/gen_token/{userid}` lets a superuser log in as any active user, but the resulting
session cannot be told apart from the user's own login: no actor is recorded, another superuser can be
the target, the session lives for `SESSION_TIMEOUT` (default 360000 s) and it carries a refresh token.

Reading the code (not reproduced by a test) also shows that `navigator_session` reuses the session id
indexed under `user:{identity}`, so a ticket login currently overwrites the target user's own session row.

### Goals
- G1. `gen_token` accepts a session duration: default 3600 s, maximum 28800 s.
- G2. The ticket carries a signed actor claim; the session, the JWT and the request expose who is impersonating.
- G3. A superuser can never be impersonated.
- G4. Every issuance and redemption is logged, and every redemption publishes an auth event naming actor and target. No new tables.
- G5. The impersonation session ends at its deadline, has no refresh token, and never reads, overwrites or shortens the target's own session.
- G6. An impersonation session cannot create, change or read the target's credentials and secrets.
- G7. Revoking the sessions of either the target or the actor ends the impersonation.

### Non-Goals (explicitly out of scope)
- No audit table and no migration.
- No change to `navigator-session`: the existing `renew_session` deadline covers the need.
- No change to external-issuer login tickets or to access-purpose tokens.
- Deferred: configurable default/maximum duration — build it if a deployment needs other limits.
- Deferred: an "end impersonation" endpoint — `/api/v1/logout` already ends the session.

---

## Governing Decisions

---

## 2. Architectural Design

### Overview

Every ticket issued by `gen_token` becomes an impersonation ticket.

1. **Issue.** The handler resolves the caller's user id, refuses a superuser target (403), validates
   `duration`, and issues a login ticket with header `typ = "troctoken-v2-imp"` and the claims
   `act` (actor user id, decimal string) and `dur` (seconds). The separate `typ` makes a replica that
   does not know impersonation reject the ticket instead of opening a normal, unrestricted session.
2. **Redeem.** `TrocToken.authenticate` accepts `act`/`dur` only from the local issuer, re-checks that
   the actor is still an active superuser and the target still is not, spends the `jti`, and opens a
   session under a new session id and the synthetic identity `impersonation:{sid}`.
3. **Cap.** It saves the session, then calls `storage.renew_session(..., deadline=now + dur)`, which
   sets `renewal_expires_at` and both Redis TTLs. The JWT expires at the same instant. No refresh token,
   no refresh binding, no vault load.
4. **Mark.** Session data carries `impersonator = {"user_id", "username"}`; the JWT carries
   `act = {"sub": "<actor id>"}` (RFC 8693 shape).
5. **Restrict.** `first_party_only` refuses impersonated requests (they are not "the user in person"),
   and so do OAuth2 `authorize`/`consent`.
6. **Revoke.** The sid is recorded in `auth:impersonation:{user_id}` for both target and actor; the
   revoker deletes those sessions. The JWT `jti` is indexed under both ids.

### Component Diagram
```
gen_token ──→ TrocTokenCodec.issue_impersonation ──→ /api/v1/login ──→ TrocToken.authenticate
                                                                         │
                     remember → save_session → renew_session(deadline) ──┤
                     create_token(act, expiration) + index_token x2 ─────┤
                     UserImpersonated event ─────────────────────────────┘
first_party_only / authorize / consent ──→ impersonator_of(request) ──→ 403
SessionRevoker ──→ auth:impersonation:{user_id}
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `UserSession.gen_token` | modifies | duration, superuser block, actor |
| `TrocTokenCodec` | modifies | second header type and two claims |
| `TrocToken.authenticate` | modifies | impersonation branch |
| `AuthHandler.finalize_login` | modifies | skips vault and refresh binding |
| `first_party_only` | modifies | refuses impersonated requests |
| `SessionRevoker` | modifies | deletes impersonation sessions |
| `RedisStorage.renew_session` | uses | session deadline (`navigator-session`) |

### Data Models
```python
session["impersonator"] = {"user_id": 7, "username": "admin@example.com"}
jwt_claims["act"] = {"sub": "7"}
```

### New Public Interfaces
```
POST /api/v2/user/gen_token/{userid}
  body (optional): {"duration": 1800}
  200: {"token": "...", "expires_at": <ticket exp>, "duration": 1800}
  400: duration not an integer in 60..28800
  403: caller not superuser, or target superuser/inactive, or caller impersonating
```

**Behaviour change:** every existing `gen_token` consumer now gets a 1 h default session without refresh
token and without access to first-party-only endpoints.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: ticket and issuer | R7 | `TrocTokenCodec.issue_troc_login` — verified: `navigator_auth/libs/troctoken.py:56`. Nothing carries an actor: Does NOT Exist `issue_impersonation` (query: `grep -rn "impersonat" navigator_auth`) | G1, G2, G3 | 1 codec method, handler validation | ~70 |
| M2: redemption and session | R7 | `SessionRevoker` pool and `renew_session` — verified: `navigator_auth/handlers/recovery/revoke.py:68`. No capped isolated login: Does NOT Exist `impersonator` session key (query: `grep -rn "impersonat" navigator_auth`) | G2, G4, G5 | 1 branch, 1 event class | ~110 |
| M3: restrictions | R7 | `first_party_only` — verified: `navigator_auth/decorators.py:484`. Nothing detects impersonation: Does NOT Exist `impersonator_of` (query: `grep -rn "def impersonator" navigator_auth`) | G6 | 1 helper, 3 call sites | ~30 |
| M4: revocation | R7 | `SessionRevoker._revoke_session` — verified: `navigator_auth/handlers/recovery/revoke.py:150`. No sid set per user: Does NOT Exist `auth:impersonation:` key (query: `grep -rn "auth:impersonation" navigator_auth`) | G7 | 1 method, 2 call sites | ~35 |

Totals: 4 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 0 · new 4 · deferred 2 · est. new LOC 245

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | yes | header type, claim names, status codes above | |
| M2 | no | | ordering of save/renew/cookie needs judgement |
| M3 | yes | signature and 403 below | |
| M4 | yes | key name and signature below | |

### Module 1: Impersonation ticket and issuer
- **Path**: `navigator_auth/libs/troctoken.py`, `navigator_auth/handlers/users/session.py`, `tests/test_troctoken_impersonation.py`
- **Responsibility**: issue and open impersonation tickets; validate duration and target.
- **Depends on**: none
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/libs/troctoken.py:56
  def issue_impersonation(self, user_id: int, actor_id: int, duration: int) -> tuple[str, int]:
      """Issue a login ticket with typ troctoken-v2-imp, act and dur. Same budget and lifetime as a login ticket."""

  # modifies navigator_auth/libs/troctoken.py:83
  def open(self, token: str, *, purpose: str) -> dict:
      """For the imp type require purpose login, local issuer, a canonical act and 60 <= dur <= 28800;
      return them with the safe claims. A normal ticket never yields act or dur."""

  # modifies navigator_auth/handlers/users/session.py:84
  async def gen_token(self, request: web.Request):
      """Superuser only; optional body duration (default 3600); 403 for a superuser target
      (column, session flag or superuser group); log actor, target and duration, never the ticket."""
  ```

### Module 2: Redemption and capped session
- **Path**: `navigator_auth/backends/troc.py`, `navigator_auth/auth.py`, `navigator_auth/events/types.py`
- **Responsibility**: open the marked, isolated, capped session.
- **Depends on**: Module 1 (claims), Module 4 (registration of the sid)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/backends/troc.py:209
  async def _impersonate(self, request: web.Request, claims: dict, userid: int):
      """Called by authenticate when claims carry act.

      401 if the actor is not an active superuser or the target became one. Order: new session id,
      identity impersonation:{sid} (also the JWT session-key claim), remember, storage.save_session,
      storage.renew_session(deadline), register sid, create_token(expiration=remaining) without refresh
      token, index_token for target and actor, publish. Any failure after the jti is spent deletes the
      session and answers 503. The redirect form sets the session cookie with max_age = remaining seconds,
      and the request must not re-save the pre-renewal snapshot.
      """

  # modifies navigator_auth/events/types.py:70
  class UserImpersonated(AuthUserEvent):
      """actor_user_id: int; duration: int. Added to EVENT_TYPES."""

  # modifies navigator_auth/auth.py:1448
  async def finalize_login(self, request: web.Request, userdata: Any) -> web.Response:
      """For an impersonated login: no vault load and no refresh binding."""
  ```

### Module 3: Restrictions
- **Path**: `navigator_auth/decorators.py`, `navigator_auth/backends/oauth2/backend.py`
- **Responsibility**: keep the impersonator away from credentials and secrets.
- **Depends on**: none (contract: the `impersonator` key and the `act` claim)
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/decorators.py:484
  async def impersonator_of(request: web.Request) -> Optional[Any]:
      """Return the actor from the bearer act claim or the session impersonator key, else None.
      A session store failure propagates (fail closed)."""
  # first_party_only, authorize (oauth2/backend.py:1915) and consent (:2148) answer 403 when it is not None.
  ```

### Module 4: Revocation
- **Path**: `navigator_auth/handlers/recovery/revoke.py`
- **Responsibility**: register impersonation sessions and delete them.
- **Depends on**: none
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/handlers/recovery/revoke.py:68
  async def revoke_impersonations(self, request, user_id: int, failures: Optional[list[str]] = None) -> int:
      """For each sid in auth:impersonation:{user_id} delete session:{sid} and user:impersonation:{sid},
      then the set. Called from _revoke_session (:150) and purge_user_sessions (:247)."""
  # The set TTL is 28800 s, refreshed on each registration.
  ```

---

## 4. Test Specification

### Unit Tests
| Test | Module | Description |
|---|---|---|
| `test_ticket_carries_actor_and_duration` | M1 | imp ticket opens with act/dur; a normal ticket has neither |
| `test_imp_ticket_rejected_from_external_issuer` | M1 | 401 |
| `test_gen_token_duration_bounds` | M1 | default 3600; 59, 28801, "1h", true → 400 |
| `test_gen_token_refuses_superuser_target` | M1 | column and group → 403 |
| `test_redeem_rechecks_actor` | M2 | demoted or disabled actor → 401 |
| `test_no_refresh_token_no_vault` | M2 | response, binding and vault |
| `test_first_party_refuses_impersonation` | M3 | bearer and cookie → 403 |
| `test_revocation_kills_impersonation` | M4 | by target and by actor |

### Integration Tests
| Test | Description |
|---|---|
| `test_user_session_untouched` | log in as user, impersonate: the user's SID, data and TTL are unchanged |
| `test_session_expires_at_deadline` | Redis TTL, cookie max-age and JWT exp all ≤ duration, after a session save too |
| `test_redirect_form_keeps_session` | the redirect login keeps session user object and cookie |
| `test_bearer_after_session_delete` | a recreated session never writes user:{target username} |
| `test_no_credential_escalation` | no login, refresh, token-create or check path turns an impersonation bearer into an unmarked credential |

### Validation Contract

tests:
- tests/test_troctoken_impersonation.py
- tests/test_troctoken_jti.py
- tests/test_troctoken_claims.py
- tests/test_session_invalidation.py
- tests/unit/test_first_party_only.py
markers: none

---

## 5. Acceptance Criteria

- [ ] `gen_token` applies 3600 s by default and refuses durations outside 60..28800 (G1)
- [ ] Session data, JWT and request identify the actor (G2)
- [ ] A superuser target is refused at issuance and at redemption (G3)
- [ ] Issuance and redemption are logged and `UserImpersonated` is published; no migration is added (G4)
- [ ] The session ends at its deadline, has no refresh token, and the target's own session is unchanged (G5)
- [ ] Every `first_party_only` endpoint and OAuth2 authorize/consent answer 403 to an impersonated request (G6)
- [ ] Revoking the target's or the actor's sessions ends the impersonation (G7)
- [ ] The tests of the Validation Contract pass
- [ ] `wiki/users/troctoken-v2.md` documents impersonation and the behaviour change

---

## 6. Codebase Contract

### Verified Imports
```python
from navigator_session import AUTH_SESSION_OBJECT   # navigator_auth/backends/troc.py
from navigator_auth.libs.troctoken import TrocTokenCodec   # tests/test_troctoken_claims.py
from navigator_auth.handlers.recovery.revoke import SessionRevoker   # tests/test_troctoken_claims.py
```

### Existing Class Signatures
```python
# navigator_auth/libs/troctoken.py
class TrocTokenCodec:                                    # :46
    def issue_troc_login(self, user_id: int) -> tuple[str, int]    # :56
    def open(self, token: str, *, purpose: str) -> dict           # :83, returns a fixed safe subset
# _HEADER = {"alg": "dir", "enc": "A256GCM", "typ": "troctoken-v2"}   # :22, compared exactly in _split
# navigator_auth/backends/idp/__init__.py
def create_token(self, data=None, issuer=None, expiration=None, audience=None) -> tuple   # :477
async def index_token(self, token: str, user_id: Any, client_id: str = "user") -> None    # :377
# navigator_auth/decorators.py
def _is_superuser(userinfo, user=None) -> bool    # body around :340-360
def first_party_only(scope=None, content_type="application/json")   # :484
# navigator-session: navigator_session/storages/redis.py
async def renew_session(self, session_id, identity, *, deadline, prepare) -> bool   # prepare(pipe, row) returns a callable(pipe)
async def save_session(request, response, session)   # refuses a stale _storage_snapshot
async def new_session(request, data=None, response=None)   # reuses user:{identity} when no session id is given
```

### Integration Points
| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| impersonation login | `renew_session` | deadline | `../navigator-session/navigator_session/storages/redis.py:226` |
| impersonation check | `first_party_only` | 403 | `navigator_auth/decorators.py:484` |
| sid registry | `SessionRevoker` | session pool | `navigator_auth/handlers/recovery/revoke.py:68` |

### Does NOT Exist (Anti-Hallucination)
- ~~`impersonator_of`, `issue_impersonation`, `UserImpersonated`~~ — created by this spec
- ~~any `act` claim in `navigator_auth`~~ — `grep -rnE "[\"']act[\"']" navigator_auth` is empty
- ~~a per-session max_age argument of `new_session`~~ — it always uses the storage max_age

### Edit Sites (Blueprint Anchors)

Verified against: 8dacca8

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/libs/troctoken.py` | MODIFY | `def issue_troc_login(self, user_id: int) -> tuple[str, int]:` | `:56` | 1 |
| `navigator_auth/libs/troctoken.py` | MODIFY | `def open(self, token: str, *, purpose: str) -> dict:` | `:83` | 1 |
| `navigator_auth/handlers/users/session.py` | MODIFY | `async def gen_token(self, request: web.Request):` | `:84` | 1 |
| `navigator_auth/backends/troc.py` | MODIFY | `async def authenticate(self, request):` | `:209` | 1 |
| `navigator_auth/auth.py` | MODIFY | `async def finalize_login(self, request: web.Request, userdata: Any) -> web.Response:` | `:1448` | 1 |
| `navigator_auth/events/types.py` | MODIFY | `class ProfileUpdated(UserUpdated):` | `:70` | 1 |
| `navigator_auth/decorators.py` | MODIFY | `def first_party_only(` | `:484` | 1 |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `async def authorize(self, request: web.Request):` | `:1915` | 1 |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `async def consent(self, request: web.Request):` | `:2148` | 1 |
| `navigator_auth/handlers/recovery/revoke.py` | MODIFY | `async def purge_user_sessions(` | `:247` | 1 |
| `tests/test_troctoken_impersonation.py` | CREATE | — | — | — |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- Fail closed: an unavailable store or identity answers 503, never an unmarked or uncapped session.
- Never log tickets, tokens or session ids.

### Known Risks / Gotchas
- The synthetic identity is stored as the session key (`session["id"]`). Consumers that read it as the
  username would see `impersonation:{sid}`; they should read `username`/`email`. See §8.
- `renew_session` changes the stored row, so the end-of-request save of the earlier snapshot is refused.
  Save first, then renew, and do not leave the session marked as changed.
- The login replaces the superuser's session cookie in that browser; use a private window.
- Applications that consume the session or JWT without `first_party_only` see the target user and must
  check `impersonator` themselves for sensitive actions.
- Rolling upgrade: an old replica rejects the new ticket type (401).

### External Dependencies
| Package | Version | Reason |
|---|---|---|
| `navigator-session` | `>=1.2.0` (already declared) | `renew_session` |

---

## 8. Open Questions

- [x] Duration — *Resolved by the user*: default 1 h, maximum 8 h.
- [x] Superuser targets — *Resolved by the user*: blocked.
- [x] Audit — *Resolved by the user*: log, event and session; no new table.
- [ ] Is it right that every `gen_token` ticket is now an impersonation? Any consumer that uses it as a normal login is affected. — *Owner: Jesus Lara*
- [ ] Refusing all `first_party_only` endpoints also blocks read-only ones (profile, preferences). Is that acceptable for support work? — *Owner: Jesus Lara*
- [ ] Does any consuming application read `session["id"]` as the username? — *Owner: Jesus Lara*
- [ ] Should impersonation also be written to `AuditLog` (`navigator_auth/abac/audit.py`), beyond the log and event? — *Owner: Jesus Lara*

---

## 9. Design Research Cross-Check

> Status: skipped (no accepted exploration document; `reviewer` is `none` in sdd/config.json)

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

---

## 10. Documentation

- **Policy**: required
- **Pages**:
  - `wiki/users/troctoken-v2.md` — update: impersonation, duration, restrictions, behaviour change
- **API modules**:
  - `navigator_auth.libs.troctoken`

---

## Worktree Strategy
- One feature worktree.
- Module graph: M2 → M1 (claims), M2 → M4 (sid registration). M1, M3 and M4 are independent.
- Shared files: none between modules. Exclusive resources: none. Cross-feature dependencies: none.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-28 | Jesus Lara | Initial draft |
