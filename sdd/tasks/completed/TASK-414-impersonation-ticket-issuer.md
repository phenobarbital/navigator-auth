# TASK-414: Impersonation ticket and gen_token duration

**Feature**: FEAT-146 — TrocToken impersonation
**Spec**: `sdd/specs/troctoken-impersonation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1 (G1, G2, G3). `gen_token` issues a login ticket that names nobody but the target. This task adds the
ticket type that carries the actor and the session duration, and makes `gen_token` issue it.

---

## Scope

**Ladder**: R7 · reuses `TrocTokenCodec.issue_troc_login` (`navigator_auth/libs/troctoken.py:56`) · est. 70 LOC

- Add `TrocTokenCodec.issue_impersonation` and accept its header type in `open`.
- Make `gen_token` read an optional `duration`, refuse a superuser target, and issue the new ticket.
- Update the issuer tests and create `tests/test_troctoken_impersonation.py`.

**NOT in scope**: redeeming the ticket as an impersonation session (TASK-417); restrictions (TASK-415); wiki (TASK-418).
Until TASK-417 lands, `authenticate` still opens a normal session for the new ticket: expected inside the feature branch.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/libs/troctoken.py` | MODIFY | New ticket type |
| `navigator_auth/handlers/users/session.py` | MODIFY | Duration, target check, actor |
| `tests/test_troctoken_impersonation.py` | CREATE | Codec and issuer tests |
| `tests/test_troctoken_jti.py` | MODIFY | Issuer tests follow the new response |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth.libs.troctoken import TrocTokenCodec          # libs/troctoken.py:46
from navigator_auth.libs.troc_keys import LOGIN, TrocKeyRing      # libs/troctoken.py:16
from ...decorators import allowed_groups, first_party_only        # handlers/users/session.py:8
from navigator_auth.decorators import _check_superuser            # decorators.py:339, used in tests/test_troctoken_claims.py
```

### Existing Signatures to Use
```python
# navigator_auth/libs/troctoken.py
_HEADER = {"alg": "dir", "enc": "A256GCM", "typ": "troctoken-v2"}   # :22
_SUBJECT = re.compile(r"[1-9][0-9]{0,18}", re.ASCII)                # :23
def _split(token: str) -> tuple[bytes, dict, bytes, bytes]: ...     # :28, compares the header exactly
def issue_troc_login(self, user_id: int) -> tuple[str, int]: ...    # :56
def open(self, token: str, *, purpose: str) -> dict: ...            # :83, returns only the claims it lists
self._ring._local_issuer                                            # libs/troc_keys.py:81
# navigator_auth/handlers/users/session.py
def _ticket_subject(value) -> int: ...     # :114, 403 unless a canonical positive decimal string
# navigator_auth/decorators.py
def _check_superuser(userinfo: dict, user: object = None) -> bool: ...   # :339, flag or superuser group
# backend.get_userdata(user) -> {AUTH_SESSION_OBJECT: {...}}, maps is_superuser to "superuser" (conf.py USER_MAPPING)
```

### Does NOT Exist
- ~~`_is_superuser`~~ — the spec names it by mistake; the helper is `_check_superuser`
- ~~`BaseHandler.request`~~ — not an attribute; always pass `request` explicitly
- ~~a claim passing through `open` unlisted~~ — every claim not projected there is dropped

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/libs/troctoken.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/users/session.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_impersonation.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_troctoken_jti.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/libs/troctoken.py#_split",
    "sym:navigator_auth/libs/troctoken.py#TrocTokenCodec.issue_troc_login",
    "sym:navigator_auth/libs/troctoken.py#TrocTokenCodec.open",
    "sym:navigator_auth/handlers/users/session.py#UserSession.gen_token"
  ]
}
```

---

## Implementation Notes

- `issue_troc_login` keeps its signature and its wire format: other tests and the synthetic vector use it.
- `type(x) is not int` rejects booleans; `isinstance(True, int)` would accept them.
- Never log the ticket. Actor, target and duration are logged.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN`. Never change a signature or path fixed here.

### Steps (in order)
1. Edit the codec: add the constants, relax `_split` to the two known types, share the sealing code, project the claims — *why*: the separate `typ` makes a replica without this feature answer 401 instead of opening an unrestricted session.
2. Edit `gen_token` — *why*: the superuser check on the caller must come before the body is read or the target is looked up.
3. Update the issuer tests, then write the new test file.

### `navigator_auth/libs/troctoken.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '_HEADER = {' navigator_auth/libs/troctoken.py)
# AFTER — insert below `_HEADER = {"alg": "dir", "enc": "A256GCM", "typ": "troctoken-v2"}` (:22)
#: Login ticket that opens an impersonation session. A replica that does not know it refuses the ticket.
_IMPERSONATION_TYPE = "troctoken-v2-imp"
_DEFAULT_DURATION, _MIN_DURATION, _MAX_DURATION = 3600, 60, 28800

# occurrences: 1 (verified: grep -c 'if header.keys() != _HEADER.keys()' navigator_auth/libs/troctoken.py)
# REPLACE the condition line at :36
    if header.keys() != _HEADER.keys() | {"kid"} or any(header[k] != _HEADER[k] for k in ("alg", "enc")):
        raise ValueError("header")
    if header["typ"] not in (_HEADER["typ"], _IMPERSONATION_TYPE):
        raise ValueError("header")

# occurrences: 1 (verified: grep -c 'def issue_troc_login' navigator_auth/libs/troctoken.py)
# REPLACE issue_troc_login (:56-81): its body becomes _issue, which takes the header type and the extra claims
    def issue_troc_login(self, user_id: int) -> tuple[str, int]:
        """Issue for one validated local user. Return compact ticket and exp or fail closed."""
        return self._issue(user_id, _HEADER["typ"], {})

    def issue_impersonation(self, user_id: int, actor_id: int, duration: int) -> tuple[str, int]:
        """Issue a login ticket with typ troctoken-v2-imp, act and dur. Same budget and lifetime as a login ticket."""
        if type(actor_id) is not int or not 1 <= actor_id <= _MAX_USER_ID:
            raise InvalidAuth("Invalid actor")
        if type(duration) is not int or not _MIN_DURATION <= duration <= _MAX_DURATION:
            raise InvalidAuth("Invalid duration")
        return self._issue(user_id, _IMPERSONATION_TYPE, {"act": str(actor_id), "dur": duration})

    def _issue(self, user_id: int, typ: str, extra: dict) -> tuple[str, int]:
        """Seal one login ticket of the given header type."""
        # FILL IN: move the current issue_troc_login body here unchanged, with {**_HEADER, "typ": typ, "kid": kid}
        # as header and **extra after the standard claims — bounded by: the existing vector tests stay green

# occurrences: 1 (verified: grep -c 'self._check_claims(claims, issuer, purpose' navigator_auth/libs/troctoken.py)
# AFTER — inside the try of open(), below `self._check_claims(...)` (:90)
            extra = self._impersonation_claims(claims, issuer, purpose) if header["typ"] == _IMPERSONATION_TYPE else {}

# occurrences: 1 (verified: grep -c '        return safe' navigator_auth/libs/troctoken.py)
# REPLACE `        return safe` (:98)
        return {**safe, **extra}

    def _impersonation_claims(self, claims: dict, issuer: str, purpose: str) -> dict:
        """Return act and dur of a local impersonation ticket; ``ValueError`` on anything else."""
        act, dur = claims["act"], claims["dur"]
        if purpose != LOGIN or issuer != self._ring._local_issuer:
            raise ValueError("impersonation context")
        if not isinstance(act, str) or not _SUBJECT.fullmatch(act) or int(act) > _MAX_USER_ID:
            raise ValueError("actor")
        if type(dur) is not int or not _MIN_DURATION <= dur <= _MAX_DURATION:
            raise ValueError("duration")
        return {"act": act, "dur": dur}
```
**Why**: `extra` is computed inside the `try` so every refusal becomes the same `InvalidAuth`. A normal ticket never yields `act` or `dur`, even when an external issuer puts them in the payload.

### `navigator_auth/handlers/users/session.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'from ...decorators import allowed_groups, first_party_only' navigator_auth/handlers/users/session.py)
# REPLACE line :8
from ...decorators import _check_superuser, allowed_groups, first_party_only
# and add beside the other libs imports
from ...libs.troctoken import _DEFAULT_DURATION, _MAX_DURATION, _MIN_DURATION

# occurrences: 1 (verified: grep -c 'async def gen_token(self, request: web.Request):' navigator_auth/handlers/users/session.py)
# In gen_token (:84), after the caller's superuser check:
            actor_id = self._ticket_subject(str(userinfo.get("user_id")))
            duration = await self._impersonation_duration(request)

# In gen_token, inside the existing identity try, after the is_active check:
                if _check_superuser(backend.get_userdata(user)[AUTH_SESSION_OBJECT]):
                    raise web.HTTPForbidden(reason="Access Denied")

# REPLACE the issue call (:103), the log line (:110) and the response (:111)
            token, expires_at = backend.codec.issue_impersonation(userid, actor_id, duration)
        self.logger.info(f"TrocToken impersonation ticket issued: actor={actor_id} target={userid} duration={duration}")
        return self.json_response(
            response={"token": token, "expires_at": expires_at, "duration": duration}, headers=headers
        )

# AFTER gen_token, beside _ticket_subject
    @staticmethod
    async def _impersonation_duration(request: web.Request) -> int:
        """Return the requested session duration in seconds, or refuse with 400."""
        if not request.can_read_body:
            return _DEFAULT_DURATION
        # FILL IN: parse with request.json(); an empty body or a missing "duration" gives the default; invalid
        # JSON, a non-object, or a value that is not an int in _MIN_DURATION.._MAX_DURATION raises
        # web.HTTPBadRequest(reason="Invalid duration") — bounded by AC-2
```
**Why**: the handler's own `except web.HTTPException` already adds `no-store` to these refusals. The target check reads the session data the login would build, so the column and the superuser group both count. Update the docstring of `gen_token` to match.

### `tests/test_troctoken_jti.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'def _issuer_session' tests/test_troctoken_jti.py)
# REPLACE the return of _issuer_session: the issuer now needs its own user id
    return SessionData(data={SESSION_KEY: "issuer-session", AUTH_SESSION_OBJECT: {"superuser": superuser, "user_id": 7}})
# FILL IN: in test_issuer_ticket_logs_in_once_without_leaking expect the keys token, expires_at, duration; in
# test_issuer_rejects_untrusted_subjects wrap issue_impersonation instead of issue_troc_login — bounded by: no other change
```
**Why**: only the assertions about the response shape and the issuing method change.

### `tests/test_troctoken_impersonation.py` (CREATE)
```python
"""TrocToken impersonation (FEAT-146)."""

import pytest

from navigator_auth.exceptions import InvalidAuth

# FILL IN: a key ring fixture with a local login key and an external login key, following _keyring_document in
# tests/test_troctoken_jti.py; use synthetic keys only
# FILL IN: the tests of the Test Specification
```
**Why**: TASK-417 extends this file, so keep the fixtures reusable.

### FILL IN checklist
- [ ] `TrocTokenCodec._issue` — moved body; bounded by the existing vectors
- [ ] `UserSession._impersonation_duration` — parsing; bounded by AC-2
- [ ] issuer tests and the new test file

---

## Acceptance Criteria

- [ ] AC-1: an impersonation ticket opens with `act` and `dur`; a normal ticket never has them; the type is refused for `access` and from an external issuer
- [ ] AC-2: duration defaults to 3600; 59, 28801, "1h", `true` and invalid JSON answer 400
- [ ] AC-3: a superuser target (column or group) answers 403 and spends no budget
- [ ] AC-4: the log names actor, target and duration, never the ticket
- [ ] `ruff check` passes on the changed Python files; no file outside the table is changed

---

## Validation Commands

- `pytest tests/test_troctoken_impersonation.py -q`
- `pytest tests/test_troctoken_jti.py -q`
- `pytest tests/test_troctoken_iat.py -q`

---

## Test Specification

- `test_ticket_carries_actor_and_duration`
- `test_imp_ticket_rejected_from_external_issuer` and for the `access` purpose
- `test_external_act_claim_is_dropped` — normal type with `act` in the payload
- `test_gen_token_duration_bounds`
- `test_gen_token_refuses_superuser_target` — flag and group

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every dependency is `done` in `sdd/tasks/index/troctoken-impersonation.json`.
2. Re-verify the Codebase Contract and re-run every anchor count before editing.
3. Implement from the blueprint and complete every FILL IN marker.
4. Run the Validation Commands, one file at a time and with a shell `timeout` (`pytest-timeout` is not installed).
5. Commit only the files this task lists. Close with `parrot sdd task close TASK-414 troctoken-impersonation verified`.

---

## Completion Note


- Task: TASK-414
- Feature: troctoken-impersonation
- Implementation SHA: a04e8a294a52b4d9618c1a5026aee4d3233949b6
- Closed at (UTC): 2026-12-28T20:43:54+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 2 · Duration: 172s · Tokens: n/a |
