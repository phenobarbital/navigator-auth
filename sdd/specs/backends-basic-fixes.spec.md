---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [basic-auth, mfa, rate-limit, sessions, security, ledger-fix]
docs:
  policy: required
  pages: [wiki/users/login-attack-protection.md, wiki/users/session-invalidation.md]
---

# Feature Specification: BasicAuth fixes — login code limits and ended sessions

**Feature ID**: FEAT-148
**Date**: 2026-12-29
**Author**: Jesus Lara
**Status**: approved
**Target version**: next patch

---

## 1. Motivation & Business Requirements

### Problem Statement

Two open ledger issues in the BasicAuth login path (group `fixgroup:3550f26392b2`):

- `issue:465c9668bf65` (major, vulnerability): `/auth/mfa/verify` and `/auth/mfa/challenge` are rate-limited, but the
  first e-mail code of a login is not. Anyone who knows a password can send the owner an unlimited number of code e-mails.
- `issue:d5b759ac1a69` (minor, vulnerability): `GET /auth/basic/check_credentials` calls `remember()` with the claims of
  the token, so a session that ended is created again for the rest of the token lifetime. On a live session the same
  call rebuilds the stored row, which drops `login_generation` and any `renewal_expires_at` deadline.

Both were reproduced by tests against dev `6b5b3e7`: the check answered `200` after the session was deleted.

### Goals
- G1. An e-mail code sent by a password login is limited per user and per client IP, on `/api/v1/login` and on the OAuth2 login form.
- G2. `check_credentials` answers only for the live session of the token, and never creates or rebuilds one.

### Non-Goals (explicitly out of scope)
- The auth middleware also recreates a missing session from a valid, unrevoked token on every protected route
  (`navigator_auth/auth.py`, "Session Missing or Expired, recreating from Token"). That is documented behaviour with its own consumers; see §8.
- Removing the `check_credentials` route.
- Deferred: separate settings for login-code limits — build them if `AUTH_OTP_RATE_USER` / `AUTH_OTP_RATE_IP` prove wrong for logins.
- Deferred: a `Retry-After` header on `429 rate_limited` — the other MFA endpoints do not send one either.

---

## Governing Decisions

---

## 2. Architectural Design

### Overview

**Login codes.** `SecondFactorGate.decide` is the only place that sends the first code, for both login paths. Just before
`provider.challenge()` it checks the two existing MFA limiters. Over a limit, or when the limiter store fails, it raises
`MFARefused("rate_limited", status=429)`: no e-mail, no challenge, no session. The keys are `login:{user_id}` and
`login:{ip}`, so logins do not spend the budget of `verify` and `challenge`; the management endpoints already use such
prefixes (`mgmt:`, `enroll:`). Logins that send no e-mail (no factor, TOTP, trusted device) are not counted.

**Credential check.** The route loads the session with `get_session(new=False)`, as the middleware does, and compares its
identity and id with the token. No session, or another one: `401`. Session storage not configured: `503`. It no longer
calls `remember()`, so it publishes no `UserLoggedIn` event. The disabled-user check that `remember()` did is kept.

### Component Diagram
```
/api/v1/login ───┐
                 ├──→ SecondFactorGate.decide ──→ user_limiter, ip_limiter ──→ EmailOTPProvider.challenge
/oauth2/login ───┘                                      └──→ MFARefused 429

check_credentials ──→ token checks ──→ _live_session ──→ get_session(new=False) ──→ 200 | 401 | 503
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `SecondFactorGate.decide` | modifies | limiter check before the e-mail |
| `StrictRateLimiter` | uses | fails closed |
| `BasicAuth.check_credentials` | modifies | reads the live session |

### Data Models
None.

### New Public Interfaces
```
POST /api/v1/login                      429 {"error": "rate_limited", "message": "..."}   (new refusal)
GET  /auth/basic/check_credentials      401 when the session has ended                    (was 200)
```

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: login code limits | R2 | `StrictRateLimiter.check` — verified: `navigator_auth/mfa/limiter.py:34` | G1 | call site only | ~5 |
| M2: live session check | R2 | `get_session` — verified: `navigator_auth/auth.py:2537` | G2 | one private helper, replaces the `remember()` tail | ~25 |

Totals: 2 modules — reuse 2 · stdlib/platform 0 · dependency 0 · single change 0 · new 0 · deferred 2 · est. new LOC 30

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | yes | keys, order, error code and status in §2 | |
| M2 | yes | status codes and comparison in §2 | |

### Module 1: Login code limits
- **Path**: `navigator_auth/mfa/login.py`, `tests/test_mfa_review_fixes_gate.py`, `tests/test_mfa_minimum_mode.py`, `tests/test_mfa_basic_auth_hook.py`
- **Responsibility**: limit the e-mail codes a password login sends.
- **Depends on**: none
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/mfa/login.py:100
  async def decide(self, request: web.Request, user: Any, issue: SessionIssuer[T]) -> GateResult[T]:
      """Decide a password login after the caller has completed its password check.

      Raises:
          FailedAuth: If the fresh account is disabled or its password hash changed.
          MFARefused: If no factor is available, a dependency is unavailable, or too many
              e-mail codes were requested (``rate_limited``, 429).
      """
  ```

### Module 2: Live session check
- **Path**: `navigator_auth/backends/basic.py`, `tests/test_basic_auth.py`
- **Responsibility**: answer from the live session of the token.
- **Depends on**: none
- **Interface Skeleton**:
  ```python
  # modifies navigator_auth/backends/basic.py:701
  async def check_credentials(self, request):
      """Report the user and the live session of a bearer token.

      Raises:
          web.HTTPUnauthorized: The token is invalid, revoked or an impersonation, its user is
              unknown or disabled, or its session has ended.
          web.HTTPServiceUnavailable: The session storage is not available.
      """

  async def _live_session(self, request: web.Request, claims: dict) -> Optional[SessionData]:
      """Return the stored session a token names, or None when it ended or is not that token's."""
  ```

---

## 4. Test Specification

### Unit Tests
| Test | Module | Description |
|---|---|---|
| `test_decide_limits_login_codes` | M1 | either limiter refuses: 429, no e-mail, no challenge, no session |
| `test_login_codes_have_their_own_counters` | M1 | keys `login:7` and `login:127.0.0.1` |
| `test_login_without_an_email_code_is_not_limited` | M1 | TOTP login does not touch the limiters |

### Integration Tests
| Test | Description |
|---|---|
| `test_check_credentials_reports_the_live_session` | 200; `created` and `login_generation` unchanged; no login event |
| `test_check_credentials_never_revives_an_ended_session` | 401 and no `session:{sid}` key |
| `test_check_credentials_refuses_the_session_of_another_identity` | 401 |
| `test_check_credentials_refuses_a_disabled_user` | 401 |
| `test_check_credentials_without_session_storage_is_503` | 503 |

### Validation Contract

tests:
- tests/test_mfa_review_fixes_gate.py
- tests/test_mfa_minimum_mode.py
- tests/test_mfa_basic_auth_hook.py
- tests/test_mfa_review_fixes_oauth2.py
- tests/test_basic_auth.py
- tests/test_troctoken_impersonation.py
- tests/test_login_protection_docs.py
markers: none

## 5. Acceptance Criteria

- [ ] Over the user or the IP limit, a password login that owes an e-mail code answers `429 rate_limited` and sends nothing (G1)
- [ ] Login codes do not consume the `verify` / `challenge` budget, and logins without an e-mail are not counted (G1)
- [ ] `check_credentials` answers `401` for an ended session and creates no key (G2)
- [ ] `check_credentials` keeps `created`, `login_generation` and `renewal_expires_at` of a live session and publishes no login event (G2)
- [ ] The tests of the Validation Contract pass
- [ ] Both wiki pages describe the new behaviour

---

## 6. Codebase Contract

### Verified Imports
```python
from navigator_session import AUTH_SESSION_OBJECT, SESSION_ID, SESSION_KEY, SessionData, get_session   # all exported by navigator_session
from navigator_auth.exceptions import MFARefused   # navigator_auth/mfa/login.py:20
```

### Existing Class Signatures
```python
# navigator_auth/mfa/limiter.py
class StrictRateLimiter:                          # :25
    async def check(self, key: str) -> bool       # :34, False over the limit and on a Redis error
# navigator_auth/mfa/services.py
class MfaServices: user_limiter, ip_limiter       # :60, :61, None unless passed
# navigator_auth/mfa/login.py
def _remote(request: web.Request) -> str          # client IP the MFA limiters key on
# navigator_auth/exceptions.py
class MFARefused(MfaSignal): __init__(self, code: str, message: str = None, status: int = 403)   # :222
# navigator_auth/backends/abstract.py
async def _reject_disabled(self, request, userdata: dict, record: object) -> None   # raises FailedAuth(403)
def _set_user_request(self, request, user, mechanism=None)                           # :551
def Unauthorized(self, reason, **kwargs) -> web.HTTPError                            # accepts no `code` argument
# navigator_session
async def get_session(request, userdata=None, new=False, ignore_cookie=True) -> Optional[SessionData]   # RuntimeError without storage
```

### Integration Points
| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| login limit | `StrictRateLimiter.check` | method call | `navigator_auth/mfa/limiter.py:34` |
| `_live_session` | `get_session` | function call | `navigator_auth/auth.py:2537` |

### Does NOT Exist (Anti-Hallucination)
- ~~a limiter call in `SecondFactorGate.decide`~~ — only `verify` has one (`login.py:190`)
- ~~`BasicAuth._live_session`~~ — created by this spec
- ~~a `code` argument of the backends' `Unauthorized`~~ — only `AuthHandler.Unauthorized` has it

### Edit Sites (Blueprint Anchors)

Verified against: 6b5b3e7

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/mfa/login.py` | MODIFY | `issued = await services.providers[PROVIDER_EMAIL].challenge(request, fresh)` | `:139` | 1 |
| `navigator_auth/backends/basic.py` | MODIFY | `async def check_credentials(self, request):` | `:701` | 1 |
| `tests/test_mfa_review_fixes_gate.py` | MODIFY | end of file | — | — |
| `tests/test_mfa_minimum_mode.py` | MODIFY | `providers={"email": SimpleNamespace(challenge=AsyncMock(return_value={"code_hash": "h"}))},` | — | 1 |
| `tests/test_mfa_basic_auth_hook.py` | MODIFY | `security=SimpleNamespace(user_lock=user_lock, commit_before_session=AsyncMock()),` | — | 1 |
| `tests/test_basic_auth.py` | MODIFY | end of file | — | — |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- Fail closed: a limiter store failure refuses the login code.
- Never log tokens, codes or session ids.

### Known Risks / Gotchas
- Someone who knows the password can use up the owner's login codes for the window (10 per hour by default). That replaces
  unlimited e-mail; TOTP, passkey and trusted-device logins are not affected.
- Users behind one address share `AUTH_OTP_RATE_IP` (30 per hour): a large office with e-mail codes may have to raise it.
- The session middleware still refreshes the sliding lifetime of a live session, as on any authenticated request.
- Clients that used `check_credentials` to revive a session now get `401` and must sign in or refresh.
- `tests/test_mfa_review_fixes_transitions.py` (9 tests) and `tests/test_mfa_review_followups.py` (1 test) already fail on dev `6b5b3e7`.

### External Dependencies
| Package | Version | Reason |
|---|---|---|

---

## 8. Open Questions

- [ ] Should the auth middleware also stop recreating an ended session from an unrevoked token? Until it does, the token of an ended session still opens a new one on any protected route. — *Owner: Jesus Lara*

---

## 9. Design Research Cross-Check

> Status: skipped (no accepted exploration document; `reviewer` is `none` in sdd/config.json)

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

---

## 10. Documentation

- **Policy**: required
- **Pages**:
  - `wiki/users/login-attack-protection.md` — update: limit on login codes
  - `wiki/users/session-invalidation.md` — update: `check_credentials` and ended sessions

---

## Worktree Strategy
- One feature worktree.
- Module graph: no edges between M1 and M2. The documentation task depends on both.
- Shared files: none. Exclusive resources: none. Cross-feature dependencies: none (FEAT-146 is merged).

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-29 | Jesus Lara | Initial draft from issue:465c9668bf65 and issue:d5b759ac1a69 |
