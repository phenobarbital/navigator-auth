# TASK-266: Bind new Basic refresh credentials to a login generation

**Feature**: FEAT-126 - BasicAuth token renewal and sliding sessions
**Spec**: `sdd/specs/refresh-token-session-extension-basicauth.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

Prepare eligible password and completed password/MFA sessions for rotation. Keep the opaque generator, established JWT issuer and the non-Basic contract. Independent login work in BasicAuth.open_session and AuthHandler.finalize_login.

## Scope

**Ladder**: R7 · M2 BasicAuth issuance and renewal · reuses existing login, ephemeral issuer and JTI index (§6) · binding, migration and HTTP integration · goals 1–3 · est. 135 non-test LOC across M2.

Prepare eligible password and completed password/MFA sessions for rotation. Keep the opaque generator, established JWT issuer and the non-Basic contract.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/basic.py` | MODIFY | At open_session, use trusted authentication provenance to initialize a fresh random login generation for eligible Basic logins, including MFA |
| `navigator_auth/auth.py` | MODIFY | At finalize_login persist the digest-indexed versioned binding (user ID, live SID, generation) in the session pool before returning credentials |
| `tests/test_basic_auth.py` | MODIFY | Extend live_app login coverage to inspect the binding, absence of the raw credential in persisted data and independence of a new generation even when SID is reused |

## Codebase Contract

### Verified Imports

- `from navigator_session import SESSION_ID` — navigator_auth/backends/basic.py:11

### Existing Signatures to Use

navigator_auth/backends/basic.py:192 (BasicAuth.open_session)

```python
    async def open_session(
        self,
        request: web.Request,
        user: dict,
        extra: Optional[dict] = None,
        expiration: Optional[int] = None,
    ) -> dict:
```

navigator_auth/auth.py:545 (AuthHandler.finalize_login)

```python
    async def finalize_login(self, request: web.Request, userdata: Any) -> web.Response:
```


### Does NOT Exist

Current login persists only a scalar user ID in application Redis.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/basic.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_basic_auth.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/basic.py#BasicAuth.open_session",
    "sym:navigator_auth/auth.py#AuthHandler.finalize_login"
  ]
}
```

## Implementation Blueprint

### Steps (in order)

1. At open_session, use trusted authentication provenance to initialize a fresh random login generation for eligible Basic logins, including MFA. Keep provider/exchange and passkey flows distinct. Bind generation to authenticated session metadata and carry sufficient verified claims into bearer proof. Preserve callbacks and external expiration caps.
2. At finalize_login persist the digest-indexed versioned binding (user ID, live SID, generation) in the session pool before returning credentials. Ensure raw refresh secrets never enter session storage or logs. Tag newly issued non-Basic records distinctly. Preserve existing MFA device handling, vault loading and login response fields. Support readers-first rollout as required by §2.
3. Extend live_app login coverage to inspect the binding, absence of the raw credential in persisted data and independence of a new generation even when SID is reused. Cover rejected/incomplete MFA and storage failure.

### `navigator_auth/backends/basic.py` (MODIFY)

Verified anchor at navigator_auth/backends/basic.py:192. Occurrences: 1.

```text
async def open_session(
```

At open_session, use trusted authentication provenance to initialize a fresh random login generation for eligible Basic logins, including MFA. Keep provider/exchange and passkey flows distinct. Bind generation to authenticated session metadata and carry sufficient verified claims into bearer proof. Preserve callbacks and external expiration caps.

### `navigator_auth/auth.py` (MODIFY)

Verified anchor at navigator_auth/auth.py:427. Occurrences: 1.

```text
async def api_refresh_token(self, request: web.Request) -> web.Response:
```

At finalize_login persist the digest-indexed versioned binding (user ID, live SID, generation) in the session pool before returning credentials. Ensure raw refresh secrets never enter session storage or logs. Tag newly issued non-Basic records distinctly. Preserve existing MFA device handling, vault loading and login response fields. Support readers-first rollout as required by §2.

### `tests/test_basic_auth.py` (MODIFY)

Verified anchor at tests/test_basic_auth.py:71. Occurrences: 1.

```text
async def live_app():
```

Extend live_app login coverage to inspect the binding, absence of the raw credential in persisted data and independence of a new generation even when SID is reused. Cover rejected/incomplete MFA and storage failure.

### FILL IN checklist

- [ ] Only completed eligible logins receive a usable Basic binding.
- [ ] Store failure yields no successful bound credential. Non-Basic and MFA contracts remain valid.

## Acceptance Criteria

- [ ] Only completed eligible logins receive a usable Basic binding.
- [ ] Store failure yields no successful bound credential. Non-Basic and MFA contracts remain valid.

## Validation Commands

- `pytest tests/test_basic_auth.py`
- `pytest tests/test_basic_open_session.py`

## Test Specification

Only completed eligible logins receive a usable Basic binding. Store failure yields no successful bound credential. Non-Basic and MFA contracts remain valid.

## Agent Instructions

Record the exact command, repository revision and result in completion evidence.

## Completion Note


- Task: TASK-266
- Feature: refresh-token-session-extension-basicauth
- Implementation SHA: bc7a9bf58a101b03c641c119d226ac8b46aca297
- Closed at (UTC): 2026-12-23T18:49:25+00:00
- Fix commits: 4c7d1dff9652a14a230190b1a0d867e90cc2864e, bc7a9bf58a101b03c641c119d226ac8b46aca297

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 2 |
| review_notes | Feedback coder-feedback:689f77d06fbbe5293745fe07: external logins no longer get a Basic generation; 503 on Basic binding failure; 28 tests passed. Open for TASK-267: finalize_login still writes the legacy scalar auth:refresh_token:<raw> for Basic logins too, so the old unbound exchange stays available until TASK-267 replaces it. |
| seat_summary | Seat: kimi-k3 · Backend: nova · Model: us.moonshotai.kimi-k3 · Attempts: 1 · Duration: 166s · Tokens: 2794203 in / 12149 out |
