# TASK-338: Code receipt and issuance index in Redis

**Feature**: FEAT-137 — OAuth2 delegation, credential lifecycle and code reuse
**Spec**: `sdd/specs/oauth2-compliance-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-337
**Assigned-to**: unassigned

---

## Context

**Discovered-from**: `issue:5d772401129d`

Spec §3 Module 4, Goal 4, AC 7 to AC 9. A consumed code is deleted today, so a second exchange cannot be traced to the tokens of the first. This task adds the storage primitives: a receipt, an index of the issued tokens, and a revocation limited to one issuance.

**Discovered-from**: `issue:8bece5210561`

---

## Scope

**Ladder**: R7 · est. ~130 LOC of the module's ~260

- Add `OauthCodeReceipt` and the server-side `issuance_id` lineage field.
- Add `get_receipt` and `consume_with_receipt` to `AuthorizationCodeStorage`.
- Index refresh tokens and jtis by issuance when they are saved.
- Add `revoke_code_family` to `AccessTokenStorage`.

**NOT in scope**: calling any of this from the provider (TASK-339), device codes, and changes to `revoke_grant_tokens` or `revoke_chain`.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/models.py` | MODIFY | Receipt model and lineage fields |
| `navigator_auth/backends/oauth2/code_backend.py` | MODIFY | Storage primitives |
| `tests/test_oauth2_code_reuse.py` | CREATE | Primitive tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `0273267` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers move when an earlier task edits the file: locate every anchor by its text.

### Verified Imports
```python
import hashlib                                                   # code_backend.py, new
# already in code_backend.py: json, redis (redis.asyncio), datetime/timezone, OAUTH_CODE_TTL, OAUTH_ACCESS_TOKEN_TTL
from navigator_auth.backends.oauth2.code_backend import AccessTokenStorage, AuthorizationCodeStorage, RefreshTokenStorage  # tests
```

### Existing Signatures to Use
```python
# created by TASK-337 in navigator_auth/backends/oauth2/code_backend.py
def _dump_grant(grant: Any) -> str
def _load_grant(model: Any, raw: str, field: str, expected: str) -> Any   # None = unsupported version; RuntimeError = damaged
# navigator_auth/backends/oauth2/code_backend.py
class AccessTokenStorage: revoked_prefix; async def save_grant_token(self, record)   # ttl already includes the clock tolerance
def _now() -> datetime
```

### Does NOT Exist
- ~~`redis.WatchError` as a storage failure~~ — it means another exchange won
- ~~a Redis Cluster guarantee~~ — the transactions use several keys and need one node, as the existing pipelines do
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
      "path": "tests/test_oauth2_code_reuse.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/models.py#OauthRefreshToken",
    "sym:navigator_auth/backends/oauth2/models.py#OauthAccessTokenRecord",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AuthorizationCodeStorage.delete_code",
    "sym:navigator_auth/backends/oauth2/code_backend.py#RefreshTokenStorage.save_token",
    "sym:navigator_auth/backends/oauth2/code_backend.py#AccessTokenStorage.save_grant_token"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- `consume_with_receipt` returns `False` only for contention or a code that is no longer the expected one. Redis errors propagate.
- The receipt expires with the code (`px` = remaining life). Never extend it.
- Never store the raw code: the receipt key is its SHA-256 digest.
- `revoke_code_family` must raise unless everything was written; the caller holds the owner lock.
- The binding and indexes live one hour longer than the code so an unfinished cleanup can be repeated.
- This was prototyped on `0273267` and run against Redis 7: of five concurrent consumers exactly one won.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Add the model and the fields — *why*: lineage stays on the server and is never a token claim.
2. Add the key helpers and receipt methods — *why*: deletion of the code and creation of the evidence must be one transaction.
3. Index descendants inside the existing save transactions — *why*: a token must never exist unindexed.
4. Add the scoped revocation, then the tests.

### `navigator_auth/backends/oauth2/models.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/models.py:251)
# ABOVE — insert:
class OauthCodeReceipt(BaseModel):
    """Evidence of a consumed authorization code, kept until the code's own deadline.

    Holds no raw code, verifier, bearer token or secret.
    """

    issuance_id: str = Field(min_length=1)
    client_id: str = Field(min_length=1)
    user_id: int = Field()
    generation: int = Field()
    redirect_uri: str = Field()
    redirect_uri_supplied: bool = Field()
    code_challenge: Optional[str] = Field(default=None)
    code_challenge_method: Optional[str] = Field(default=None)
    expires_at: datetime = Field()

# OauthRefreshToken and OauthAccessTokenRecord — append as the last field of each class:
    # Server-side lineage of the code exchange; never a token claim. None for device grants.
    issuance_id: Optional[str] = Field(default=None)
```
**Why**: an optional field keeps device grants and records written before this task readable.

### `navigator_auth/backends/oauth2/code_backend.py` (MODIFY) — keys
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/code_backend.py:31)
# AFTER — insert:
REFRESH_PREFIX = "oauth2:refresh:"
#: Seconds the issuance indexes outlive the code receipt, for outstanding cleanup.
ISSUANCE_INDEX_GRACE = 3600


def _issuance_keys(issuance_id: str) -> tuple[str, str, str]:
    """Return the binding, refresh-index and jti-index keys of one issuance."""
    base = f"oauth2:issuance:{issuance_id}"
    return base, f"{base}:refresh", f"{base}:jtis"
```
### `navigator_auth/backends/oauth2/code_backend.py` (MODIFY) — receipt
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/code_backend.py:121)
# ABOVE — insert:
    @staticmethod
    def _receipt_key(code: str) -> str:
        """Key a receipt by digest: the raw code is never stored after consumption."""
        return f"oauth2:code-receipt:{hashlib.sha256(code.encode('utf-8')).hexdigest()}"

    async def get_receipt(self, code: str) -> Any:
        """Return the OauthCodeReceipt of a consumed code, or None once it expired."""
        from .models import OauthCodeReceipt  # avoid circular import

        raw = await self.redis.get(self._receipt_key(code))
        if not raw:
            return None
        try:
            receipt = OauthCodeReceipt.model_validate_json(raw)
        except ValueError:
            raise RuntimeError("Unreadable code receipt") from None
        return receipt if receipt.expires_at > _now() else None

    async def consume_with_receipt(self, code: str, expected: Any, issuance_id: str) -> bool:
        """Atomically consume the bound live code and save proof. False means contention, storage errors propagate."""
        from .models import OauthAuthorizationCode, OauthCodeReceipt  # avoid circular import

        key, receipt_key = f"{self.prefix}{code}", self._receipt_key(code)
        async with self.redis.pipeline(transaction=True) as pipe:
            try:
                await pipe.watch(key, receipt_key)
                raw = await pipe.get(key)
                if not raw or await pipe.exists(receipt_key):
                    return False
                current = _load_grant(OauthAuthorizationCode, raw, "code", code)
                if current is None or current.used or current != expected:
                    return False
                remaining = int((current.expires_at - _now()).total_seconds() * 1000)
                if remaining <= 0:
                    return False
                receipt = OauthCodeReceipt(
                    issuance_id=issuance_id,
                    client_id=current.client.client_id,
                    **current.model_dump(
                        include={
                            "user_id",
                            "generation",
                            "redirect_uri",
                            "redirect_uri_supplied",
                            "code_challenge",
                            "code_challenge_method",
                            "expires_at",
                        }
                    ),
                )
                binding = json.dumps({"user_id": receipt.user_id, "client_id": receipt.client_id})
                pipe.multi()
                pipe.set(receipt_key, receipt.model_dump_json(), px=remaining)
                pipe.set(_issuance_keys(issuance_id)[0], binding, ex=remaining // 1000 + ISSUANCE_INDEX_GRACE)
                pipe.delete(key)
                await pipe.execute()
                return True
            except redis.WatchError:
                return False
```
**Why**: `WATCH` covers the code and the receipt, so two consumers cannot both commit. A changed code (`current != expected`) counts as contention.

### `navigator_auth/backends/oauth2/code_backend.py` (MODIFY) — indexes
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/code_backend.py:184)
# RefreshTokenStorage.save_token — AFTER, inside the same pipeline:
            if token.issuance_id:
                family = _issuance_keys(token.issuance_id)[1]
                pipe.sadd(family, token.refresh_token)
                pipe.expire(family, OAUTH_CODE_TTL + ISSUANCE_INDEX_GRACE)

# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/code_backend.py:380)
# AccessTokenStorage.save_grant_token — AFTER, inside the same pipeline:
            if record.issuance_id:
                family = _issuance_keys(record.issuance_id)[2]
                pipe.zadd(family, {str(record.jti): now.timestamp() + ttl})
                pipe.expire(family, OAUTH_CODE_TTL + ISSUANCE_INDEX_GRACE)
```
### `navigator_auth/backends/oauth2/code_backend.py` (MODIFY) — revocation
```python
# class AccessTokenStorage — insert after revoke_grant_tokens, before `async def get(self, jti: str)`:
    async def revoke_code_family(self, user_id: int, client_id: str, issuance_id: str) -> None:
        """Under the owner lock verify all bindings, revoke only indexed descendants and raise on incomplete writes."""
        from .models import OauthRefreshToken  # avoid circular import

        base, refresh_index, jti_index = _issuance_keys(issuance_id)
        async with self.redis.pipeline(transaction=True) as pipe:
            for _ in range(3):
                try:
                    await pipe.watch(base, refresh_index, jti_index)
                    raw = await pipe.get(base)
                    if not raw or json.loads(raw) != {"user_id": user_id, "client_id": client_id}:
                        raise RuntimeError("Issuance binding unavailable")
                    now = _now()
                    live = []
                    for value in await pipe.smembers(refresh_index):
                        key = f"{REFRESH_PREFIX}{value}"
                        await pipe.watch(key)
                        stored = await pipe.get(key)
                        if not stored:
                            continue
                        grant = _load_grant(OauthRefreshToken, stored, "refresh_token", value)
                        if grant is None or (grant.user_id, grant.client.client_id, grant.issuance_id) != (
                            user_id,
                            client_id,
                            issuance_id,
                        ):
                            raise RuntimeError("Inconsistent issuance index")
                        if not grant.revoked:
                            live.append((key, grant))
                    jtis = await pipe.zrangebyscore(jti_index, now.timestamp(), "+inf", withscores=True)
                    pipe.multi()
                    for key, grant in live:
                        grant.revoked, grant.revoked_at, grant.revoked_reason = True, now, "reuse_detected"
                        pipe.set(key, _dump_grant(grant), ex=300)
                    for jti, expiry in jtis:
                        pipe.set(f"{self.revoked_prefix}{jti}", "1", ex=int(expiry - now.timestamp()) + 1)
                    await pipe.execute()
                    return
                except redis.WatchError:
                    continue
        raise RuntimeError("Issuance revocation did not commit")
```
**Why**: each refresh token is checked against user, client and issuance before anything is written, so a damaged index cannot revoke another grant.

### `tests/test_oauth2_code_reuse.py` (CREATE)
```python
"""Authorization code reuse: receipt, issuance index and scoped revocation (FEAT-137, AC 7-9)."""

import asyncio
import os
import secrets
from datetime import datetime, timedelta

import pytest
import pytest_asyncio

from navigator_auth.backends.oauth2.code_backend import AccessTokenStorage, AuthorizationCodeStorage, RefreshTokenStorage
from navigator_auth.backends.oauth2.models import (
    OAuthClient,
    OauthAccessTokenRecord,
    OauthAuthorizationCode,
    OauthRefreshToken,
)

CALLBACK = "https://app.example/cb"


@pytest_asyncio.fixture
async def stores():
    """Real storages on an isolated Redis (same variable as test_oauth2_compliance_review.py)."""
    url = os.environ.get("OAUTH_TEST_REDIS_URL")
    if not url:
        pytest.skip("Set OAUTH_TEST_REDIS_URL to an isolated test Redis")
    items = AuthorizationCodeStorage(url), RefreshTokenStorage(url), AccessTokenStorage(url)
    yield items
    for item in items:
        await item.redis.aclose()


@pytest.mark.asyncio
async def test_one_consumer_wins(stores):
    """Of several concurrent consumers one gets True; the receipt holds no raw code."""
    # FILL IN: asyncio.gather over consume_with_receipt; receipt pttl <= remaining code life (AC 7, AC 8)


@pytest.mark.asyncio
async def test_family_revocation_is_scoped(stores):
    """Refresh tokens and jtis of one issuance are revoked; a second issuance of the same user and client is not."""
    # FILL IN: bounded by AC 8; a second call must succeed (retry safe)


@pytest.mark.asyncio
async def test_inconsistent_binding_revokes_nothing(stores):
    """A wrong user, client or indexed grant raises RuntimeError before any write."""
    # FILL IN: bounded by AC 8


@pytest.mark.asyncio
async def test_redis_failure_propagates():
    """A connection error is not reported as contention."""
    # FILL IN: fake redis whose pipeline raises ConnectionError; no real Redis needed (AC 9)
```
**Why this shape**: the atomicity is Redis behaviour, so a fake would prove nothing. Without the variable these tests skip, and a skip is not evidence (spec §4).

### FILL IN checklist
- [ ] Four test bodies — bounded by AC 7, AC 8 and AC 9

---

## Acceptance Criteria

- [ ] Exactly one concurrent consumer succeeds; code deletion, receipt and binding commit together (AC 7).
- [ ] The receipt expires at the original code deadline and stores no raw code, verifier or token (AC 8).
- [ ] Revocation touches only the bound issuance, can be repeated, and raises if it did not commit (AC 8, AC 9).
- [ ] The tests were run with `OAUTH_TEST_REDIS_URL` set, or the Completion Note says they were skipped.

---

## Validation Commands

- `pytest tests/test_oauth2_code_reuse.py -q`
- `pytest tests/test_oauth2_refresh.py -q`
- `pytest tests/test_oauth2_grants_revoke.py -q`

---

## Test Specification

See the CREATE block. Use a disposable Redis (for example a local `redis:7-alpine` container), never a shared one.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec section named in Context.
2. Check that every `Depends-on` task is `"done"` in `sdd/tasks/index/oauth2-compliance-hardening.json`.
3. Verify the Codebase Contract before writing code; if an anchor moved, find it by its text.
4. Implement from the blueprint, complete every `# FILL IN:` marker, run the Validation Commands one file at a time.
5. Commit only the files this task lists, then close it with
   `parrot sdd task close TASK-338 oauth2-compliance-hardening verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-338
- Feature: oauth2-compliance-hardening
- Implementation SHA: 15c300e4cbb700e74eb990c0d302dc09919fd90a
- Closed at (UTC): 2026-12-26T16:10:09+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_oauth2_code_reuse.py (3 skipped) :: command=OAUTH_TEST_REDIS_URL=<isolated redis> pytest tests/test_oauth2_code_reuse.py -q :: prerequisite=isolated Redis via OAUTH_TEST_REDIS_URL |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 389s · Tokens: n/a |
