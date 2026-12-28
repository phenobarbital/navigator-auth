# TASK-388: StandardOAuth2Manager device authorization with single-step polling

**Feature**: FEAT-142 — Shared outbound OAuth2 manager, identity grants and resource server introspection
**Spec**: `sdd/specs/oauth2-outbound-identity.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-387
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1, device paragraph. A messaging channel cannot prove a browser binding, so it links through RFC 8628. This task adds the two device methods to the manager: start returns an opaque handle and the user-facing values, complete polls the provider at most once per due interval and persists a successful grant exactly once.

---

## Scope

**Ladder**: R7 · reuses IdentityFlowStore.getdel (`navigator_auth/identity/flow_store.py:33`) · est. 430 LOC

- Add `StandardOAuth2Manager.start_device_authorization` and `complete_device_authorization`.
- Append `test_outbound_device_poll` to `tests/test_outbound_oauth2.py`.

**NOT in scope**: a blocking poll loop or CLI prompts (stay in AI-Parrot); authorization-server discovery (`.well-known`); the authorization-code flow (TASK-387); refresh, read and revoke (TASK-389); Navigator's own inbound device endpoint (`navigator_auth/backends/oauth2/devicecode.py`, untouched).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/oauth2.py` | MODIFY | Two device methods on the manager |
| `tests/test_outbound_oauth2.py` | MODIFY | Device polling tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0a9c802`. Manager internals come from TASK-387; re-verify them before editing.

### Verified Imports

```python
import secrets, time  # stdlib (already imported by TASK-387)
from .backends.oauth2.pkce import generate_challenge  # verified: navigator_auth/backends/oauth2/pkce.py:50
```

### Existing Signatures to Use

```python
# navigator_auth/identity/flow_store.py:18
class IdentityFlowStore:
    async def set(self, key: str, payload: dict, ttl: int) -> None:   # line 24
    async def get(self, key: str) -> Optional[dict]:                  # line 28
    async def getdel(self, key: str) -> Optional[dict]:               # line 33
    async def delete(self, key: str) -> None:                         # line 39
    # there is NO ttl() reader and NO compare-and-set

# TASK-387 — navigator_auth/oauth2.py, class StandardOAuth2Manager
    self.descriptor, self.provider_id, self.logger, self._client_id, self._client_secret,
    self._session, self._flows, self._store
    async def _verified_account(self, token: TokenResponse) -> dict
    def _public(self, identity: Any, metadata: Mapping[str, Any]) -> dict
# TASK-383 — module helpers
    _token_form(...), _normalize_token(...), async _post_form(session, url, data) -> tuple[int, dict],
    OAuth2ClientError(code, message="", *, retryable=False)
# TASK-385
    IdentityStore.save_delegated_grant(user_id, provider, token, *, metadata) -> UserIdentity
```

### Does NOT Exist

- ~~`IdentityFlowStore.ttl`~~ — the donor reads the Redis TTL to restore a pending record; that call does not exist here. Store the absolute `expires_at` epoch in the record and compute the remaining TTL from it.
- ~~`request_device_authorization`, `request_device_token`, `poll_device_token`, `DeviceAuthorization`, `DeviceCodeError`~~ — donor module functions; port their behavior inline, do not import or recreate them as public names.
- ~~`navigator_auth.backends.oauth2.devicecode.poll_decision` for this~~ — that is the inbound server's decision helper for Navigator-issued device codes.
- ~~returning `device_code` to the caller~~ — forbidden; the caller only ever sees the handle.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/oauth2.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_outbound_oauth2.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore.set",
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore.getdel",
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore.get",
    "sym:navigator_auth/backends/oauth2/pkce.py#generate_challenge"
  ]
}
```

---

## Implementation Notes

AI-Parrot donor snapshot `388a90444e06265fafad4daa1ddf79db15d6e535` (read-only; resolve with the `git -C "$donor" show "$revision:<path>"` recipe in spec §6). Never import from Parrot.

| Donor source | Disposition |
|---|---|
| `packages/ai-parrot/src/parrot/auth/oauth2/descriptor.py:333-410` (`_device_key`, `start_device_authorization`, `complete_device_authorization`) | Ported. Changed: owner and binding are explicit arguments instead of a `Principal`; persistence goes through `save_delegated_grant`; no event is published; the record is claimed atomically; device PKCE is opt-in (`descriptor.device_pkce`) instead of following `pkce`. |
| `packages/ai-parrot/src/parrot/auth/oauth2/device_code.py:85-152` (`request_device_authorization`, `request_device_token`) | Ported inline: form fields, `authorization_pending` / `slow_down` handling, terminal errors. |
| `device_code.py:154-186` (`poll_device_token` loop) | Retained downstream: Navigator polls one step per call. |
| Tests `tests/auth/test_device_code_engine.py:27-117`, `tests/unit/auth/test_oauth2_descriptor_device.py:63-156` | Adapt the virtual clock, slow_down, expiry and terminal-error cases. |

Constants: grant type `urn:ietf:params:oauth:grant-type:device_code`; default interval 5 s; `slow_down` adds 5 s (RFC 8628 §3.5). Inject the clock (a module-level `_now = time.time` the tests monkeypatch) so tests never sleep.

---

## Implementation Blueprint

### Steps (in order)

1. Add the constants and `start_device_authorization` — *why*: it defines the stored record.
2. Add `complete_device_authorization` with the claim marker — *why*: two simultaneous polls must produce one provider call and one saved grant.
3. Append the tests with a controlled clock — *why*: AC 3.

### `navigator_auth/oauth2.py` (MODIFY)

```python
# occurrences: created by TASK-387 — re-verify: grep -c '_CODE_PREFIX = "oauth2out:code:"' navigator_auth/oauth2.py → 1
# AFTER — insert below `_STATE_TTL = 600` (the line after _CODE_PREFIX)
_DEVICE_PREFIX = "oauth2out:device:"
_DEVICE_CLAIM_PREFIX = "oauth2out:device-claim:"
_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
_DEVICE_INTERVAL = 5       # seconds, RFC 8628 §3.2 default
_SLOW_DOWN_STEP = 5        # seconds, RFC 8628 §3.5
_now = time.time           # tests replace this with a controlled clock

# occurrences: created by TASK-387 — re-verify: grep -c '    async def _exchange_code(self, code: str, record: Mapping\[str, Any\]) -> TokenResponse:' navigator_auth/oauth2.py → 1
# BEFORE — insert above `    async def _exchange_code(` inside class StandardOAuth2Manager (public methods stay together)
    async def start_device_authorization(self, *, user_id: int, binding: str,
                                         scopes: Sequence[str] | None = None) -> dict:
        """Return handle, verification URI, user code, expiry and interval without device credentials."""
        url = self.descriptor.device_authorization_url
        if not url:
            raise OAuth2ClientError("configuration", "provider has no device authorization endpoint")
        # FILL IN: scope subset rule as in create_authorization_url; verifier/challenge only when
        # descriptor.device_pkce; POST client_id, scope (+ client_secret for a confidential client,
        # + code_challenge/method) with _post_form; a response lacking device_code, user_code or
        # verification_uri is "invalid_response"; handle = secrets.token_urlsafe(32); expires_at =
        # _now() + min(int(expires_in), provider value); store under _DEVICE_PREFIX + handle with
        # ttl=remaining: {"user_id", "binding": _digest(binding), "provider", "device_code",
        # "verifier", "scopes", "interval", "expires_at", "next_poll_at": _now() + interval};
        # return {"handle", "verification_uri", "verification_uri_complete" (if any), "user_code",
        # "expires_in", "interval"} — bounded by RFC 8628 §3.1-3.2, AC 3
        raise NotImplementedError

    async def complete_device_authorization(self, handle: str, *, user_id: int, binding: str) -> dict:
        """Poll at most once per due interval and persist a successful grant exactly once."""
        key = f"{_DEVICE_PREFIX}{handle}"
        claim = f"{_DEVICE_CLAIM_PREFIX}{handle}"
        # FILL IN (in this order):
        # 1. write the claim marker (short ttl, about interval + request timeout) THEN getdel(key).
        #    No record + a live claim marker -> {"status": "pending", "interval": ...} (another poller
        #    holds it); no record + no marker -> {"status": "expired"}.
        # 2. owner / provider / binding-digest mismatch -> restore the record with its remaining TTL and
        #    raise OAuth2ClientError("invalid_state").
        # 3. _now() >= expires_at -> {"status": "expired"} (do not restore).
        # 4. _now() < next_poll_at -> restore, return pending WITHOUT provider I/O.
        # 5. POST _token_form(_DEVICE_GRANT, device_code=..., code_verifier=...) with _post_form:
        #    authorization_pending -> restore with next_poll_at = _now() + interval;
        #    slow_down -> interval += _SLOW_DOWN_STEP, restore;
        #    OAuth2ClientError("temporary") -> restore with a backed-off next_poll_at, return pending;
        #    access_denied -> {"status": "denied"}; expired_token -> {"status": "expired"};
        #    any other error -> raise OAuth2ClientError("invalid_response") (terminal, not restored).
        # 6. success: _normalize_token, _verified_account, save_delegated_grant (failure ->
        #    OAuth2ClientError("persistence")), delete the claim marker, return
        #    {"status": "completed", **self._public(identity, metadata)}.
        # "restore" = self._flows.set(key, record, ttl=max(1, int(expires_at - _now()))) — the provider
        # expiry is fixed and never extended. A completed grant is never restored, so it cannot replay.
        # — bounded by spec §3 M1 device paragraph, RFC 8628 §3.4-3.5, AC 3
        raise NotImplementedError
```

**Why this shape**: both signatures are fixed by the spec §3 M1 Interface Skeleton. `IdentityFlowStore` has no compare-and-set, so the atomic claim is `getdel`; the claim marker written before it lets a second poller tell "claimed by a concurrent poll" from "expired". The record carries the absolute expiry because the store cannot read a TTL back.

### `tests/test_outbound_oauth2.py` (MODIFY)

```python
# occurrences: created by TASK-387 — re-verify: grep -c 'async def test_outbound_code_binding' tests/test_outbound_oauth2.py → 1
# AFTER — append at the end of the file
import navigator_auth.oauth2 as outbound  # merge into the import block


@pytest.mark.asyncio
async def test_outbound_device_poll(monkeypatch):
    """Virtual clock, pending, slow down, timeout, denial, expiry and simultaneous polls."""
    clock = {"now": 1_000.0}
    monkeypatch.setattr(outbound, "_now", lambda: clock["now"])
    # FILL IN: scripted provider replies through the session double from test_outbound_code_binding;
    # advance clock["now"] instead of sleeping; assert the cases under Test Specification
    # — bounded by AC 3
    raise NotImplementedError
```

**Why**: the test name is fixed by spec §4; the clock is injected so no test sleeps.

### FILL IN checklist

- [ ] `oauth2.py::start_device_authorization` — request, record, returned keys; bounded by RFC 8628 §3.1-3.2, AC 3.
- [ ] `oauth2.py::complete_device_authorization` — claim, validation, interval gate, provider outcomes, single persistence; bounded by AC 3.
- [ ] `tests/test_outbound_oauth2.py::test_outbound_device_poll` — all listed cases; bounded by AC 3.

---

## Acceptance Criteria

- [ ] AC 3 — polling honors the interval and `slow_down`, never returns or logs `device_code` or the verifier, and a grant completes at most once.
- [ ] Two simultaneous `complete_device_authorization` calls for one handle make one provider request; the other returns `pending`.
- [ ] A handle polled with another `user_id` or `binding` raises `invalid_state` and stays usable by its owner.
- [ ] `device_pkce=False` sends no `code_challenge` / `code_verifier`; `True` sends S256 at start and the saved verifier at polling.
- [ ] `pytest tests/test_outbound_oauth2.py -q` passes, including the TASK-383 and TASK-387 tests.

---

## Validation Commands

- `pytest tests/test_outbound_oauth2.py -q`

---

## Test Specification

Cases: provider without device endpoint raises `configuration`; start returns exactly the public keys; poll before `next_poll_at` makes no request; `authorization_pending` keeps the interval; `slow_down` raises it by 5 s each time; transport failure returns `pending` and backs off; `access_denied` returns `denied` and later polls return `expired`; clock past `expires_at` returns `expired`; success returns `completed` with masked metadata and a second poll returns `expired` without a second save; simultaneous polls (`asyncio.gather`) yield one provider call; cancellation of an in-flight poll does not lose a pending record permanently beyond its claim-marker TTL (document the observed behavior).

---

## Agent Instructions

1. Work in the FEAT-142 feature worktree (`parrot sdd worktree ensure --slug oauth2-outbound-identity --feature-id FEAT-142`), never on `dev`. Read the spec and confirm every Depends-on task is `"done"` in `sdd/tasks/index/oauth2-outbound-identity.json`.
2. Verify the Codebase Contract before writing code: re-run the `grep -c` of every anchor and re-read every cited signature. Line numbers shift once dependencies land; refresh them in this file first. Never use an import, attribute or method that is not listed without verifying it exists.
3. Mark TASK-388 `"in-progress"` in the index (set `started_at`) and commit only that index file.
4. Start from the Implementation Blueprint, complete every `# FILL IN:` marker and never change a signature, class name or path the blueprint fixes. Add no public symbol, file or dependency beyond this task's table.
5. Run the Validation Commands and check each acceptance criterion. Save the output under `artifacts/logs/`. Stage only the files this task lists (never `git add .` / `-A`) and commit.
6. Close with `parrot sdd task close TASK-388 oauth2-outbound-identity verified`, fill in the Completion Note and commit the SDD state.

---

## Completion Note


- Task: TASK-388
- Feature: oauth2-outbound-identity
- Implementation SHA: 8f1be1df262e8497c9f1cc88eb7e6cca551b9dbe
- Closed at (UTC): 2026-12-27T10:43:31+00:00
- Fix commits: a792d03a472396814782c2e3ec468066330cac93

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 675s · Tokens: n/a · Feedback: coder-feedback:278a812ce9cdab2c8b19cad3 (claim leak and retryable flag after a spent code; fixed in a792d03, regression test passes) |
