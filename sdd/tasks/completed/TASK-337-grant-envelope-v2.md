# TASK-337: Grant envelope v2: client references only

**Feature**: FEAT-137 — OAuth2 delegation, credential lifecycle and code reuse
**Spec**: `sdd/specs/oauth2-compliance-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

**Discovered-from**: `issue:8a58ddc0a8b9`

Spec §3 Module 2, Goal 2, AC 3. Codes, refresh tokens and device carriers are stored in Redis with the whole client object, secret included. This task stores only the public client identifier and rejects the old format.

Part of ledger issue be2e72bc3e64, which stays open: its credential half is Module 3, not decomposed yet. This is deliberately not a
"Discovered-from" link, because `/sdd-done` closes the issues linked that way.

---

## Scope

**Ladder**: R7 · est. ~85 LOC

- Add the shared grant envelope and `grant_client_ref` to `models.py`.
- Write and read every grant through one pair of helpers in `code_backend.py`.
- Answer 503 `temporarily_unavailable` when a live grant is malformed or Redis fails; answer `invalid_grant` for an old envelope version.

**NOT in scope**: receipts and `issuance_id` (TASK-338), client credentials or client secret storage (Module 3), a reader for the legacy format, and `RedisClientStorage`.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/models.py` | MODIFY | Envelope base and reference helper |
| `navigator_auth/backends/oauth2/code_backend.py` | MODIFY | Shared serialization |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Retryable storage errors in `token_request` |
| `tests/test_oauth2_grant_serialization.py` | CREATE | Envelope evidence |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `0273267` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers move when an earlier task edits the file: locate every anchor by its text.

### Verified Imports
```python
# models.py: extend the existing typing import with Literal; ConfigDict, Field and field_validator are already used there
from typing import Any, Literal, Optional, Union
# code_backend.py: add Any
from typing import Any, Optional
# backend.py: aioredis is already imported; _error_response is an existing method
# tests
from navigator_auth.backends.oauth2.code_backend import AuthorizationCodeStorage, RefreshTokenStorage
from navigator_auth.backends.oauth2.models import OAuthClient, OauthAuthorizationCode, OauthRefreshToken, grant_client_ref
```

### Existing Signatures to Use
```python
# navigator_auth/backends/oauth2/models.py
class OAuthClient(BaseModel)            # client_id is coerced to str, so an absent id arrives as "None"
class OauthAuthorizationCode(BaseModel) # client: OAuthClient = Field()  -> moves to the base class
class OauthRefreshToken(BaseModel)      # client: OAuthClient = Field()  -> moves to the base class
# navigator_auth/backends/oauth2/code_backend.py
class AuthorizationCodeStorage: prefix, redis; save_code(code), get_code(code), mark_used(code)
class RefreshTokenStorage: prefix, redis; save_token(token), get_token(refresh_token), revoke_token(refresh_token)
# readers in backend.py use only `.client.client_id` and then load the live client: they need no change
```

### Does NOT Exist
- ~~`grant.client.client_secret`, `grant.client.redirect_uris`~~ — after this task the grant holds an identifier; load the live client
- ~~a v1 reader or a migration of stored grants~~ — the cutover drains them (TASK-341 documents it)
- ~~`rotate_client_secret`, `oauth_client_secrets`~~ — M3 is not decomposed yet; do not start it here

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/models.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/code_backend.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_grant_serialization.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/models.py#OAuthClient",
    "sym:navigator_auth/backends/oauth2/models.py#OauthAuthorizationCode",
    "sym:navigator_auth/backends/oauth2/models.py#OauthRefreshToken",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AuthorizationCodeStorage.save_code",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AuthorizationCodeStorage.get_code",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AuthorizationCodeStorage.mark_used",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RefreshTokenStorage.save_token",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RefreshTokenStorage.get_token",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RefreshTokenStorage.revoke_token",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.token_request"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Raise `from None` when parsing fails: a `ValidationError` prints the payload it rejected.
- An old envelope is a definitive refusal; a malformed current one is retryable. Do not merge the two cases.
- Log the exception class name only, never a grant.
- Constructors keep accepting `client=<OAuthClient>`: the validator reduces it.
- This was prototyped on `0273267`: the OAuth, device and MFA test files showed no new failure.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Add the envelope to `models.py` — *why*: a frozen, extra-forbidding client type makes an embedded secret impossible to build.
2. Route all readers and writers through two helpers — *why*: `mark_used` and `revoke_token` also rewrite grants.
3. Wrap the grant dispatch — *why*: a corrupt or unreachable store must not look like an invalid grant.
4. Write the tests — *why*: AC 3 asks for stored-state evidence.

### `navigator_auth/backends/oauth2/models.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/models.py:212)
# ABOVE — insert, then change both grant classes to inherit _GrantEnvelope and delete their `client: OAuthClient = Field()`:
def grant_client_ref(client: OAuthClient) -> str:
    """Return a nonempty public UID only. Raise ValueError before persistence for absent or invalid IDs."""
    uid = getattr(client, "client_id", None)
    # OAuthClient stringifies its identifier, so an absent one arrives as "None".
    if not isinstance(uid, str) or not uid.strip() or uid == "None":
        raise ValueError("The grant client has no public identifier.")
    return uid


class _GrantClient(BaseModel):
    """The only client data a grant may carry: its public identifier."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    client_id: str = Field(min_length=1)


class _GrantEnvelope(BaseModel):
    """Shared base of the stored grants (envelope version 2)."""

    client: _GrantClient = Field()
    envelope_version: Literal[2] = 2

    @field_validator("client", mode="before")
    @classmethod
    def _reference_only(cls, value: Any) -> Any:
        """Reduce a registry client to its public identifier."""
        if isinstance(value, OAuthClient):
            return _GrantClient(client_id=grant_client_ref(value))
        return value


class OauthAuthorizationCode(_GrantEnvelope):
# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/models.py:256)
class OauthRefreshToken(_GrantEnvelope):
```
**Why**: device carriers are `OauthAuthorizationCode` objects, so they get the same envelope. `client: OAuthClient = Field()` occurs three times in the file; change only the two classes named here.

### `navigator_auth/backends/oauth2/code_backend.py` (MODIFY) — helpers
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/code_backend.py:42)
# ABOVE — insert:
def _dump_grant(grant: Any) -> str:
    """Serialize a grant as envelope v2, with the client reduced to client_id."""
    data = grant.model_dump(mode="json")
    data["client_id"] = data.pop("client")["client_id"]
    return json.dumps(data)


def _load_grant(model: Any, raw: str, field: str, expected: str) -> Any:
    """Parse a stored grant.

    Returns:
        The grant, or None for an envelope version this build does not accept.

    Raises:
        RuntimeError: The live record is malformed or does not match its key.
    """
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise RuntimeError("Unreadable grant record")
    if data.get("envelope_version") != 2:
        logger.warning("Rejected a grant record with an unsupported envelope version")
        return None
    if "client" in data:
        raise RuntimeError("Unreadable grant record")
    data["client"] = {"client_id": data.pop("client_id", None)}
    try:
        grant = model(**data)
    except ValueError:
        # from None: a ValidationError prints the payload it rejected.
        raise RuntimeError("Unreadable grant record") from None
    if getattr(grant, field) != expected:
        raise RuntimeError("Inconsistent grant record")
    return grant
```
### `navigator_auth/backends/oauth2/code_backend.py` (MODIFY) — call sites
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/code_backend.py:71)
        data = _dump_grant(code)

# AuthorizationCodeStorage.get_code — replace the body after the local import:
        if ":" in code:
            # Issued codes are URL-safe strings; this would address a claim: or used: marker.
            return None
        data = await self.redis.get(f"{self.prefix}{code}")
        if not data:
            return None
        return _load_grant(OauthAuthorizationCode, data, "code", code)

# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/code_backend.py:118)
        await self.redis.set(key, _dump_grant(obj), ex=5, xx=True)

# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/code_backend.py:182)
            pipe.set(key, _dump_grant(token), ex=ttl)

# RefreshTokenStorage.get_token — replace the body after the local import:
        data = await self.redis.get(f"{self.prefix}{refresh_token}")
        if not data:
            return None
        return _load_grant(OauthRefreshToken, data, "refresh_token", refresh_token)

# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/code_backend.py:225)
        await self.redis.set(key, _dump_grant(obj), ex=300)
```
**Why**: `get_code` used to turn every error into "no such code". It now separates absence from corruption.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/backend.py:2510)
# REPLACE that line with:
        try:
            response = await self._dispatch_grant(payload, request)
        except (RuntimeError, aioredis.RedisError) as err:
            # A malformed live grant or a storage outage is retryable, never an invalid_grant.
            self.logger.error(f"Oauth2: grant storage unavailable: {type(err).__name__}")
            response = self._error_response(
                "temporarily_unavailable", "Token issuance temporarily unavailable.", status=503
            )
```
**Why**: the lines after it add the no-store headers, so the 503 carries them too.

### `tests/test_oauth2_grant_serialization.py` (CREATE)
```python
"""Stored OAuth2 grants reference a client; they never embed one (FEAT-137, AC 3)."""

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from navigator_auth.backends.oauth2.code_backend import AuthorizationCodeStorage, RefreshTokenStorage
from navigator_auth.backends.oauth2.models import (
    OAuthClient,
    OauthAuthorizationCode,
    OauthRefreshToken,
    grant_client_ref,
)

SECRET = "CANARY-SECRET"
CALLBACK = "https://app.example/cb"


def _client(**extra) -> OAuthClient:
    return OAuthClient(client_id="app", client_name="App", client_secret=SECRET, redirect_uris=[CALLBACK], **extra)


@pytest.mark.parametrize("uid", [None, "", "  "])
def test_reference_needs_an_identifier(uid):
    """No grant is written for a client without a public identifier."""
    with pytest.raises(ValueError):
        grant_client_ref(MagicMock(client_id=uid))


def test_grant_drops_the_client_object():
    """Only client_id survives construction."""
    grant = OauthRefreshToken(user_id=7, client=_client(), refresh_token="r", scope="default")
    assert grant.client.model_dump() == {"client_id": "app"}
    assert SECRET not in grant.model_dump_json()


@pytest.mark.asyncio
async def test_all_writers_store_envelope_v2():
    """save_code, mark_used, save_token and revoke_token write the flat client_id and no secret."""
    # FILL IN: fake redis capturing set()/pipeline values — bounded by AC 3; include a device carrier


@pytest.mark.asyncio
@pytest.mark.parametrize("raw", ["not json", "[]"])
async def test_malformed_record_is_retryable(raw):
    """A damaged live record raises RuntimeError without quoting its content."""
    # FILL IN: get_code and get_token; also an embedded "client" and a key mismatch


@pytest.mark.asyncio
async def test_legacy_record_is_refused():
    """A record without envelope_version 2 reads as absent, so the grant is invalid."""
    # FILL IN: both readers; assert SECRET is not logged (caplog)


@pytest.mark.asyncio
async def test_token_endpoint_maps_storage_errors_to_503():
    """RuntimeError and RedisError give temporarily_unavailable with no-store headers."""
    # FILL IN: provider fixture as in tests/test_oauth2_compliance_review.py:44


@pytest.mark.asyncio
async def test_client_policy_is_read_live():
    """Disabling the client or narrowing its scopes after issuance takes effect at exchange and refresh."""
    # FILL IN: bounded by AC 3
```
**Why this shape**: unit tests use a fake Redis; TASK-340 repeats the stored-state check on a real one.

### FILL IN checklist
- [ ] Test bodies — bounded by AC 3
- [ ] Any other caller that builds a grant from something other than an `OAuthClient`: run `wikitoolkit symbols blast OauthRefreshToken`

---

## Acceptance Criteria

- [ ] Stored codes, refresh tokens, device carriers and rotated tokens contain `client_id` and no client object or secret (AC 3).
- [ ] Legacy records give `invalid_grant`; malformed records and Redis errors give 503 (AC 3).
- [ ] Client status, grants and scopes are still read from the live client.
- [ ] No new failure in the Validation Commands compared with `origin/dev`.

---

## Validation Commands

- `pytest tests/test_oauth2_grant_serialization.py -q`
- `pytest tests/test_oauth2_refresh.py -q`
- `pytest tests/test_oauth2_pkce.py -q`
- `pytest tests/test_oauth2_code_redemption.py -q`
- `pytest tests/test_oauth2_compliance_review.py -q`
- `pytest tests/test_oauth2_conformance.py -q`
- `pytest tests/test_oauth2_unknown_resource_owner.py -q`
- `pytest tests/test_device_token_polling.py -q`
- `pytest tests/test_mfa_review_fixes_oauth2_tokens.py -q`

---

## Test Specification

See the CREATE block. Use synthetic canaries only.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec section named in Context.
2. Check that every `Depends-on` task is `"done"` in `sdd/tasks/index/oauth2-compliance-hardening.json`.
3. Verify the Codebase Contract before writing code; if an anchor moved, find it by its text.
4. Implement from the blueprint, complete every `# FILL IN:` marker, run the Validation Commands one file at a time.
5. Commit only the files this task lists, then close it with
   `parrot sdd task close TASK-337 oauth2-compliance-hardening verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-337
- Feature: oauth2-compliance-hardening
- Implementation SHA: 1e9ea2937459bfc0ba2c71d6cd8bff1dd3eb6ae6
- Closed at (UTC): 2026-12-26T16:02:22+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_oauth2_3lo_example.py (6 failed) :: command=pytest tests/test_oauth2_3lo_example.py -q :: prerequisite=Redis localhost:6379 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 389s · Tokens: n/a |
