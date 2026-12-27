# TASK-339: Refuse a reused code and revoke only its issuance

**Feature**: FEAT-137 — OAuth2 delegation, credential lifecycle and code reuse
**Spec**: `sdd/specs/oauth2-compliance-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-338
**Assigned-to**: unassigned

---

## Context

**Discovered-from**: `issue:47c7b212169e`

Spec §3 Module 4, Goal 4, AC 7 to AC 9 and RFC 6749 §4.1.2. This task connects the storage primitives to the token endpoint: consumption leaves a receipt, a proven second exchange revokes the tokens of the first, and an unproven one revokes nothing.

**Discovered-from**: `issue:8bece5210561`

---

## Scope

**Ladder**: R7 · est. ~130 LOC of the module's ~260, plus moved code

- Consume the code with a receipt inside the existing owner lock and claim.
- On a second exchange, authenticate the client and check the original proof before revoking the bound issuance.
- Return tokens only after they are indexed; after a failure past consumption, revoke what was written and return 503.
- Carry `issuance_id` through refresh rotation.
- Refuse to start with stores that lack the operations.

**NOT in scope**: device code exchange (keeps `mark_used`), client secrets, `revoke_chain`, the global refresh reuse policy, and the live evidence (TASK-340).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Exchange, replay and readiness |
| `tests/test_oauth2_code_reuse.py` | MODIFY | Handler cases |
| `tests/test_oauth2_conformance.py` | MODIFY | Source check follows the moved code |
| `tests/test_oauth2_unknown_resource_owner.py` | MODIFY | Fake token gains the new field |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `0273267` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers move when an earlier task edits the file: locate every anchor by its text.

### Verified Imports
```python
from .models import OauthCodeReceipt                # created by TASK-338; add to the existing import list in backend.py
from ...exceptions import ConfigError                 # verified: navigator_auth/exceptions.py:45; add to the existing list
# already in backend.py: secrets, Mapping, pkce_verify, validate_resource_uri, SecurityStateError, MfaStorageError
```

### Existing Signatures to Use
```python
# created by TASK-338
AuthorizationCodeStorage.get_receipt(code) -> OauthCodeReceipt | None
AuthorizationCodeStorage.consume_with_receipt(code, expected, issuance_id) -> bool
AccessTokenStorage.revoke_code_family(user_id, client_id, issuance_id) -> None    # raises if incomplete
# navigator_auth/backends/oauth2/backend.py
@asynccontextmanager
async def _user_generation(self, request, user_id)     # yields (conn, generation); holds the per-user advisory lock
# claim_code / release_code are optional storage methods, looked up with getattr in _handle_authorization_code
```

### Does NOT Exist
- ~~a nested owner lock~~ — `_refuse_reused_code` runs with the lock already held; taking it twice would deadlock
- ~~lineage on device grants~~ — `issuance_id` stays `None` there
- ~~`rotate_client_secret`, `oauth_client_secrets`~~ — M3 is not decomposed yet; do not start it here

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_code_reuse.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_conformance.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_unknown_resource_owner.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.on_startup",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._handle_authorization_code",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._handle_refresh_token",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._user_generation",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._authenticate_client",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._public_client_refused",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._client_allows_grant",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._signed_jti"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Lock order is owner lock, claim, Redis transaction. Never take the lock after the claim.
- Every refusal of a reused code is the same `invalid_grant`; do not tell the caller whether tokens were revoked.
- A public client has no secret, so only an S256 verifier may trigger a revocation.
- Validate `resource` before consuming the code: a bad parameter must not burn it.
- The code stays consumed after a failed issuance. The client must authorize again.
- This was prototyped on `0273267` against Redis 7 with a stubbed owner lock: three concurrent exchanges gave 200, 400, 400 and the winner's tokens were revoked. The OAuth test files showed no new failure with the two test edits below.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Move the resource check and extract `_issue_code_tokens` — *why*: issuance needs one failure boundary.
2. Replace the consumption step — *why*: the receipt must exist before any token does.
3. Add the replay methods and call them where the code is missing or lost — *why*: both paths are reuse.
4. Copy `issuance_id` in the refresh handler — *why*: revocation must reach rotated tokens (AC 7).
5. Add the readiness check, then adapt and add tests.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY) — before consumption
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/backend.py:2555)
# In _handle_authorization_code, right after `auth_code = await self.code_storage.get_code(code)`, REPLACE with:
            return await self._handle_missing_code(code, payload, request)

# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/backend.py:2622)
# ABOVE — move the resource block here from inside the lock, unchanged except for its indentation:
        # FEAT-095 TASK-044 (RFC 8707): a `resource` on the token request must
        # match the one the code was issued for; otherwise fall back to the
        # code's own value.  Downgrading silently would let a client swap the
        # audience after consent.
        requested_resource = payload.get("resource")
        if requested_resource:
            if not validate_resource_uri(requested_resource):
                return self._error_response(
                    "invalid_target",
                    "The 'resource' parameter must be an absolute URI " "without a fragment.",
                )
            code_resource = getattr(auth_code, "resource", None)
            if code_resource and requested_resource != code_resource:
                return self._error_response(
                    "invalid_target",
                    "The 'resource' does not match the authorization request.",
                )
            resource = requested_resource
        else:
            resource = getattr(auth_code, "resource", None)
```
**Why**: after consumption a bad `resource` would cost the client its code.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY) — consumption
```python
# In the claim-lost branch: `if current is None or current.used:` now returns
                        return await self._refuse_reused_code(code, client, payload, generation)

# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/backend.py:2666)
# REPLACE from that line through `await self.code_storage.delete_code(code)` with:
                # Device carriers keep their private path and have no lineage.
                consume = None if device_origin else getattr(self.code_storage, "consume_with_receipt", None)
                issuance_id = secrets.token_urlsafe(24) if consume is not None else None
                try:
                    if consume is not None:
                        consumed = await consume(code, auth_code, issuance_id)
                    else:
                        consumed = await self.code_storage.mark_used(code)
                except BaseException:
                    if release is not None:
                        await release(code)
                    raise
                if not consumed:
                    # A concurrent exchange already consumed this code (RFC 6749 §4.1.2: single use).
                    return await self._refuse_reused_code(code, client, payload, generation)
                if consume is None:
                    await self.code_storage.delete_code(code)
```
**Why**: a storage error releases the claim, so the client can retry the code that is still live.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY) — issuance
```python
# After session_claims is resolved, REPLACE everything up to `except (SecurityStateError, MfaStorageError)` with:
                try:
                    response = await self._issue_code_tokens(
                        client, auth_code, session_claims, resource, device_origin=device_origin, issuance_id=issuance_id
                    )
                except Exception as err:  # pylint: disable=W0703
                    # The code is consumed: release no token, keep the receipt, drop partial descendants.
                    self.logger.error(f"Oauth2: token issuance failed after consumption: {type(err).__name__}")
                    if issuance_id:
                        await self.access_token_storage.revoke_code_family(user_id, client.client_id, issuance_id)
                    return self._error_response(
                        "temporarily_unavailable", "Token issuance temporarily unavailable.", status=503
                    )

# After that except clause:
        return JSONResponse(response, status=200)

    async def _issue_code_tokens(
        self, client, auth_code, session_claims: dict, resource: Optional[str], *, device_origin: bool, issuance_id
    ) -> dict:
        """Mint and index the tokens of one consumed code. Nothing is returned before it is indexed."""
        user_id = auth_code.user_id
        # MOVE here, dedented by 8 spaces and otherwise unchanged: the block from `scope = auth_code.scope`
        # to the end of the `OauthAccessTokenRecord` save, without the resource check moved above.
        # ADD `issuance_id=issuance_id,` to both OauthRefreshToken(...) and OauthAccessTokenRecord(...).
        # MOVE after it the `response = {...}` block, and end with:
        return response
```
**Why**: this is a move. Do not rewrite TTL, MFA, audience or device rules on the way.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY) — replay
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/backend.py:2806)
# ABOVE its @staticmethod line — insert:
    @staticmethod
    def _replay_is_proven(receipt: OauthCodeReceipt, client, payload: Mapping) -> bool:
        """Whether a second exchange proves the same possession as the first (RFC 6749 §4.1.2)."""
        if receipt.client_id != client.client_id:
            return False
        redirect_uri = payload.get("redirect_uri")
        if (redirect_uri or receipt.redirect_uri_supplied) and redirect_uri != receipt.redirect_uri:
            return False
        verifier = payload.get("code_verifier") or ""
        method = receipt.code_challenge_method or "S256"
        if receipt.code_challenge:
            if not verifier or not pkce_verify(verifier, receipt.code_challenge, method):
                return False
        elif verifier:
            return False
        # A public client has no other proof, so only S256 may trigger a revocation.
        return not Oauth2Provider._is_public_client(client) or bool(receipt.code_challenge and method == "S256")

    async def _refuse_reused_code(self, code: str, client, payload: Mapping, generation: int) -> web.Response:
        """Refuse a consumed code; with proof, revoke its issuance. The caller holds the owner lock."""
        get_receipt = getattr(self.code_storage, "get_receipt", None)
        receipt = await get_receipt(code) if get_receipt is not None else None
        if receipt is not None and receipt.generation == generation and self._replay_is_proven(receipt, client, payload):
            await self.access_token_storage.revoke_code_family(receipt.user_id, receipt.client_id, receipt.issuance_id)
            self.logger.warning(f"OAuth2: authorization code reuse, issuance {receipt.issuance_id} revoked")
        return self._error_response("invalid_grant", "Authorization code already used.")

    async def _handle_missing_code(self, code: str, payload: Mapping, request) -> web.Response:
        """Answer an exchange whose code is gone: unknown, expired or already consumed."""
        invalid = self._error_response("invalid_grant", "Invalid or expired authorization code.")
        get_receipt = getattr(self.code_storage, "get_receipt", None)
        receipt = await get_receipt(code) if get_receipt is not None else None
        if receipt is None:
            return invalid
        client_id = payload.get("client_id")
        if receipt.client_id != client_id:
            return self._invalid_client(request, "client_id mismatch.")
        client = await self.client_storage.get_client(client_id, request=request)
        if not client:
            return self._invalid_client(request, "Unknown client.")
        rejected = self._public_client_refused(client) or self._authenticate_client(client, payload, request)
        if rejected is not None:
            return rejected
        if not self._client_allows_grant(client, "authorization_code"):
            return self._unauthorized_client("authorization_code")
        if not self._replay_is_proven(receipt, client, payload):
            return invalid
        try:
            async with self._user_generation(request, receipt.user_id) as (_conn, generation):
                return await self._refuse_reused_code(code, client, payload, generation)
        except (SecurityStateError, MfaStorageError) as err:
            self.logger.error(f"Oauth2: code reuse handling unavailable: {type(err).__name__}")
            return self._error_response(
                "temporarily_unavailable", "Token issuance temporarily unavailable.", status=503
            )
```
**Why**: `_handle_missing_code` authenticates the client exactly as the first exchange does, so a guessed code revokes nothing.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY) — rotation and readiness
```python
# _handle_refresh_token — add to both OauthAccessTokenRecord(...) and `new_rt = OauthRefreshToken(...)`:
                        issuance_id=rt.issuance_id,

# occurrences: 1 (verified: grep -cF, navigator_auth/backends/oauth2/backend.py:483)
# AFTER — end of on_startup:
        self._require_code_reuse_support()

    def _require_code_reuse_support(self) -> None:
        """Refuse to start with stores that cannot attribute and revoke a reused code.

        A subclass that replaces a store after ``super().on_startup()`` must call this again.

        Raises:
            ConfigError: A configured store lacks a required operation.
        """
        required = (
            (self.code_storage, ("get_receipt", "consume_with_receipt")),
            (self.access_token_storage, ("save_grant_token", "revoke_code_family")),
        )
        for storage, names in required:
            missing = [name for name in names if not callable(getattr(storage, name, None))]
            if missing:
                raise ConfigError(f"{type(storage).__name__} lacks {', '.join(missing)} (code reuse, RFC 6749 4.1.2)")
```
**Why**: a store without these methods would silently lose reuse detection. The `mark_used` fallback only serves device carriers and test doubles.

### Tests (MODIFY)
```python
# tests/test_oauth2_conformance.py — test_token_exchange_validates_and_reflects, after `source = inspect.getsource(...)`:
        source += inspect.getsource(Oauth2Provider._issue_code_tokens)

# tests/test_oauth2_unknown_resource_owner.py — _refresh_token, after `rt.public_device = False`:
    rt.issuance_id = None

# tests/test_oauth2_code_reuse.py — append. Provider doubles: tests/test_oauth2_unknown_resource_owner.py:_grant_provider
@pytest.mark.asyncio
async def test_unproven_replay_revokes_nothing():
    """Wrong client, secret, redirect URI, verifier, generation, or a non-S256 public proof: refused, no revocation."""
    # FILL IN: parametrize the cases — bounded by AC 8; assert revoke_code_family is not awaited


@pytest.mark.asyncio
async def test_proven_replay_revokes_the_issuance():
    """The same proof revokes the bound issuance once and answers invalid_grant."""
    # FILL IN: code missing at first read, and code lost after a failed claim — bounded by AC 7


@pytest.mark.asyncio
@pytest.mark.parametrize("step", ["consume", "mint", "save_token", "save_grant_token", "revoke_code_family"])
async def test_failure_at_each_step(step):
    """No token leaves; before consumption the claim is released, after it the partial issuance is revoked."""
    # FILL IN: bounded by AC 9; expect 503 at every step


def test_startup_refuses_incomplete_stores():
    """_require_code_reuse_support raises ConfigError naming the missing method."""
    # FILL IN: one case per store
```
**Why**: these cases need no Redis, so they run everywhere.

### FILL IN checklist
- [ ] The moved body of `_issue_code_tokens`
- [ ] Four tests — bounded by AC 7, AC 8 and AC 9
- [ ] If `revoke_code_family` itself fails after a failed issuance, the answer must still be 503 and the receipt must remain

---

## Acceptance Criteria

- [ ] Two concurrent exchanges give at most one token response, and a proven replay revokes its refresh and access tokens, also after rotation (AC 7).
- [ ] Device codes, other issuances and unproven, stale or expired retries are unaffected (AC 8).
- [ ] No token is returned before it is indexed; failures before consumption can be retried (AC 9).
- [ ] Startup fails with `ConfigError` for a store without the contract.
- [ ] No new failure in the Validation Commands compared with `origin/dev`.

---

## Validation Commands

- `pytest tests/test_oauth2_code_reuse.py -q`
- `pytest tests/test_oauth2_code_redemption.py -q`
- `pytest tests/test_oauth2_compliance_review.py -q`
- `pytest tests/test_oauth2_conformance.py -q`
- `pytest tests/test_oauth2_unknown_resource_owner.py -q`
- `pytest tests/test_oauth2_owner_recheck.py -q`
- `pytest tests/test_oauth2_pkce.py -q`
- `pytest tests/test_oauth2_refresh.py -q`
- `pytest tests/test_device_token_polling.py -q`
- `pytest tests/test_oauth2_provider_cleanup.py -q`

---

## Test Specification

See the Tests block. The live race is in TASK-340.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec section named in Context.
2. Check that every `Depends-on` task is `"done"` in `sdd/tasks/index/oauth2-compliance-hardening.json`.
3. Verify the Codebase Contract before writing code; if an anchor moved, find it by its text.
4. Implement from the blueprint, complete every `# FILL IN:` marker, run the Validation Commands one file at a time.
5. Commit only the files this task lists, then close it with
   `parrot sdd task close TASK-339 oauth2-compliance-hardening verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-339
- Feature: oauth2-compliance-hardening
- Implementation SHA: 071fefc7c13e254672eb8417b11925597fbc03ea
- Closed at (UTC): 2026-12-26T16:21:23+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_oauth2_code_reuse.py (3 skipped) :: command=OAUTH_TEST_REDIS_URL=<isolated redis> pytest tests/test_oauth2_code_reuse.py -q :: prerequisite=isolated Redis via OAUTH_TEST_REDIS_URL; tests/test_oauth2_3lo_example.py (6 failed) :: command=pytest tests/test_oauth2_3lo_example.py -q :: prerequisite=Redis localhost:6379 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 274s · Tokens: 130166 total |
