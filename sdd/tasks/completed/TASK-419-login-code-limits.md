# TASK-419: Limit the e-mail codes a password login sends

**Feature**: FEAT-148 — BasicAuth fixes: login code limits and ended sessions
**Spec**: `sdd/specs/backends-basic-fixes.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:465c9668bf65`

---

## Context

Spec §3 Module 1 (G1). `verify` and `/auth/mfa/challenge` check the MFA limiters; the first code of a login does not, so anyone with
a valid password can send the owner unlimited e-mails.

---

## Scope

**Ladder**: R2 · reuses `StrictRateLimiter.check` (`navigator_auth/mfa/limiter.py:34`) · est. 5 LOC

- Check `user_limiter` and `ip_limiter` in `SecondFactorGate.decide` before the e-mail provider is called.
- Add three tests, and give the hand-built `MfaServices` of two test files their limiters.

**NOT in scope**: new settings, a `Retry-After` header, `verify`, `/auth/mfa/challenge`, the OAuth2 page text, documentation (TASK-421).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/mfa/login.py` | MODIFY | Limiter check and docstring |
| `tests/test_mfa_review_fixes_gate.py` | MODIFY | Tests |
| `tests/test_mfa_minimum_mode.py` | MODIFY | Limiters in the `_gate` helper |
| `tests/test_mfa_basic_auth_hook.py` | MODIFY | Limiters in the `_services` helper |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth.exceptions import FailedAuth, InvalidAuth, MFARefused, MfaSignal, UserNotFound   # login.py:20, already there
from types import SimpleNamespace; from unittest.mock import AsyncMock                                # already in the three test files
from navigator_auth.mfa.types import MfaChallenge, MfaMode, MfaState, TenantMfaPolicy                 # already in the gate tests
```

### Existing Signatures to Use
```python
# navigator_auth/mfa/limiter.py:34
async def check(self, key: str) -> bool        # False over the limit and on a Redis error
# navigator_auth/mfa/login.py
def _remote(request: web.Request) -> str       # client IP, honours trusted proxies
uid = int(_field(user, self._uid_attr))        # already computed at the top of decide()
# navigator_auth/exceptions.py:222
class MFARefused(MfaSignal): __init__(self, code: str, message: str = None, status: int = 403)
# tests/test_mfa_review_fixes_gate.py
_services(**over), _evaluation(**over), _request(**over), USER   # USER["user_id"] == 7, request.remote == "127.0.0.1"
```

### Does NOT Exist
- ~~`MFARefused.RATE_LIMITED`~~ — pass the string `"rate_limited"`, as the MFA handlers do
- ~~default limiters in `MfaServices`~~ — they are `None` unless passed

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/mfa/login.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_mfa_review_fixes_gate.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_mfa_minimum_mode.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_mfa_basic_auth_hook.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/mfa/login.py#SecondFactorGate.decide"
  ]
}
```

---

## Implementation Notes

- Raise inside the existing inner `try`: `decide` captures the exception, commits the lock transaction and re-raises it.
- The `login:` prefix keeps logins out of the `verify` / `challenge` budget. Do not drop it.
- `api_login` already turns `MFARefused` into JSON with its status, and audits 429 as `rate_limited`. The OAuth2 form renders the same status. No change is needed there.

---

## Implementation Blueprint

### Steps (in order)
1. Add the check — *why*: `decide` is the only sender of the first code, for `/api/v1/login` and the OAuth2 form.
2. Extend the `Raises` entry of `decide` — *why*: 429 is a new outcome.
3. Update the two helpers and add the tests — *why*: without limiters those helpers now fail with 503.

### `navigator_auth/mfa/login.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'issued = await services.providers\[PROVIDER_EMAIL\].challenge(request, fresh)' navigator_auth/mfa/login.py)
# BEFORE — insert above that line (:139), inside `if evaluation.preferred == PROVIDER_EMAIL:`
                        # Own keys: a login must not spend the budget of verify and challenge.
                        if not await services.user_limiter.check(f"login:{uid}") or not await services.ip_limiter.check(
                            f"login:{_remote(request)}"
                        ):
                            raise MFARefused("rate_limited", "Too many login codes requested", status=429)

# occurrences: 1 — REPLACE the line `MFARefused: If no factor is available or a dependency is unavailable.` in decide's docstring
            MFARefused: If no factor is available, a dependency is unavailable, or too many
                e-mail codes were requested (``rate_limited``, 429).
```
**Why**: only the e-mail branch is limited, so TOTP and trusted-device logins are never counted.

### `tests/test_mfa_minimum_mode.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'challenge=AsyncMock(return_value={"code_hash": "h"})' tests/test_mfa_minimum_mode.py)
# AFTER — insert below that `providers=...` line, inside the MfaServices(...) call of _gate
        user_limiter=SimpleNamespace(check=AsyncMock(return_value=True)),
        ip_limiter=SimpleNamespace(check=AsyncMock(return_value=True)),
```

### `tests/test_mfa_basic_auth_hook.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'security=SimpleNamespace(user_lock=user_lock, commit_before_session=AsyncMock()),' tests/test_mfa_basic_auth_hook.py)
# AFTER — insert below that line, inside the MfaServices(...) call of _services
        user_limiter=SimpleNamespace(check=AsyncMock(return_value=True)),
        ip_limiter=SimpleNamespace(check=AsyncMock(return_value=True)),
```

### `tests/test_mfa_review_fixes_gate.py` (MODIFY)
```python
# APPEND at the end of the file, after two blank lines
@pytest.mark.asyncio
@pytest.mark.parametrize("limiter", ["user_limiter", "ip_limiter"])
async def test_decide_limits_login_codes(limiter):
    """Over either limit, a right password sends no e-mail and opens no challenge."""
    services = _services(**{limiter: SimpleNamespace(check=AsyncMock(return_value=False))})
    services.store.issue = AsyncMock()
    issue = AsyncMock()
    with pytest.raises(MFARefused) as exc:
        await SecondFactorGate(services).decide(_request(), USER, issue)
    assert (exc.value.code, exc.value.status) == ("rate_limited", 429)
    services.providers["email"].challenge.assert_not_awaited()
    services.store.issue.assert_not_awaited()
    issue.assert_not_awaited()


@pytest.mark.asyncio
async def test_login_codes_have_their_own_counters():
    """Logins must not spend the budget of /auth/mfa/verify and /auth/mfa/challenge."""
    services = _services()
    await SecondFactorGate(services).decide(_request(), USER, AsyncMock())
    services.user_limiter.check.assert_awaited_once_with("login:7")
    services.ip_limiter.check.assert_awaited_once_with("login:127.0.0.1")


@pytest.mark.asyncio
async def test_login_without_an_email_code_is_not_limited():
    """A TOTP login sends nothing, so it is neither counted nor refused."""
    denied = SimpleNamespace(check=AsyncMock(return_value=False))
    evaluation = _evaluation(state=MfaState.TOTP, providers=("totp",), preferred="totp", has_strong_factor=True)
    services = _services(user_limiter=denied, ip_limiter=denied, evaluate=AsyncMock(return_value=evaluation))
    result = await SecondFactorGate(services).decide(_request(), USER, AsyncMock())
    assert result.challenge.preferred == "totp"
    denied.check.assert_not_awaited()
```

### FILL IN checklist
- None. The design is complete.

---

## Acceptance Criteria

- [ ] AC-1: over either limit, `decide` raises `MFARefused("rate_limited", status=429)`; no e-mail, challenge or session
- [ ] AC-2: the keys are `login:{user_id}` and `login:{ip}`
- [ ] AC-3: a login without an e-mail code does not touch the limiters
- [ ] `ruff check` and `ruff format --diff` are clean on the changed lines; no file outside the table is changed

---

## Validation Commands

- `pytest tests/test_mfa_review_fixes_gate.py -q`
- `pytest tests/test_mfa_minimum_mode.py -q`
- `pytest tests/test_mfa_basic_auth_hook.py -q`
- `pytest tests/test_mfa_review_fixes_oauth2.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every dependency is `done` in `sdd/tasks/index/backends-basic-fixes.json`.
2. Re-verify the Codebase Contract and re-run every anchor count before editing.
3. Implement from the blueprint. The blocks were run against dev `6b5b3e7` and pass; never change a signature or path fixed here.
4. Run the Validation Commands, one file at a time and with a shell `timeout` (`pytest-timeout` is not installed).
5. Commit only the files this task lists. Close with `parrot sdd task close TASK-419 backends-basic-fixes verified`.

---

## Completion Note


- Task: TASK-419
- Feature: backends-basic-fixes
- Implementation SHA: cf1e0577d091091aded95eb5dc5ebea5c7921e87
- Closed at (UTC): 2026-12-28T23:54:08+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 117s · Tokens: n/a |
