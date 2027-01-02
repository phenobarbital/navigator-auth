# TASK-471: API-key JWT refused in ?apikey=, device JWT regression tests

**Feature**: FEAT-157 — Auth and API-key fixes from the ledger, second group
**Spec**: `sdd/specs/navigator-auth-auth-tech-debt-2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:446158e704f1`
**Discovered-from**: `issue:1beea80eb42d`

---

## Context

Spec §3 Module 1, Goals 1 and 2.

`issue:446158e704f1` reported a device JWT accepted on Basic-key resource routes. It is an artefact of the test
fixture: `Store.fetchval` always returns None, so `AuthHandler._device_token_revoked` believes `auth.api_keys`
does not exist and skips its check. With a store that reports the table, every route answers 401. This task adds the
missing proof and changes no production code for it.

`issue:1beea80eb42d`: the owner decided to refuse the API-key JWT only in `?apikey=`.

---

## Scope

**Ladder**: R6 · reuses `is_apikey_jwt` (`navigator_auth/backends/api.py:21`) and `_explicit_key` (`:153`) · est. 4 LOC

- In `APIKeyAuth.authorize`, refuse a typed JWT selected from the query.
- Test every transport of the JWT, and the device JWT on every `/res/*` route.

**NOT in scope**: the wiki and `CHANGELOG.md` (TASK-474); the code `token_revoked` of a device JWT on a resource
route; `_device_token_revoked`; `tests/test_apikey_basic_transport.py` (its `Store` is patched from the new test).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/api.py` | MODIFY | Refuse the JWT taken from the query |
| `tests/test_apikey_bearer_jwt.py` | MODIFY | Transport and device JWT tests |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from ..libs.apikey_jwt import decode_apikey_jwt, is_apikey_jwt  # already in navigator_auth/backends/api.py:21
# already in tests/test_apikey_bearer_jwt.py:
import jwt
from navigator_auth import conf
from tests.test_apikey_basic_transport import KEY, _row, env, resource_app  # extend with _basic
```

### Existing Signatures to Use
```python
# navigator_auth/backends/api.py
def _coded(err: AuthException, code: str) -> AuthException: ...                       # L97
class APIKeyAuth(BaseAuthBackend):
    @staticmethod
    def _explicit_key(request) -> tuple[str | None, str | None]: ...                   # L153, transport first
    async def authorize(self, request, *, token: Optional[str] = None) -> Optional[dict]: ...  # L310
# tests/test_apikey_basic_transport.py
def _basic(password: str, username: str = "") -> dict: ...                             # L54
class Store: async def fetchval(self, sql, *args) -> None: ...                         # L91, always None
# tests/test_apikey_bearer_jwt.py
def make_jwt(*, user_id=7, device_id=DEVICE, jti=JTI, expires_in=...) -> str: ...      # L47
def bearer(token: str) -> dict: ...                                                    # L57
```
`env` serves `/res/basic` (Basic only), `/res/both`, `/res/header` (explicit keys), `/res/plain` (no marker) and
`/res/view` (both). `env.app["calls"]` lists the served paths except `/res/view`; `env.audit.records` the usage records.

### Does NOT Exist
- ~~`authorize(transport=...)`~~ — no such parameter; do not add one.
- ~~`pytest --timeout`~~ — the plugin is not installed.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/api.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_apikey_bearer_jwt.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/api.py#APIKeyAuth.authorize",
    "sym:navigator_auth/backends/api.py#APIKeyAuth._explicit_key"
  ]
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Write the device JWT test and run it on unchanged code: it must pass. — *why*: it proves the report was an
   artefact; if it fails, stop and report, because the vulnerability is then real.
2. Write the transport test and see the query case fail, then add the check.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'request[_APIKEY_ROW] = {**payload, "name": None}' navigator_auth/backends/api.py)
# AFTER — insert below `request[_APIKEY_ROW] = {**payload, "name": None}` (verified: navigator_auth/backends/api.py:335)
        if is_apikey_jwt(token) and self._explicit_key(request)[0] == "query":
            # A URL ends up in access logs: the query takes opaque keys only.
            raise _coded(InvalidAuth("API Key: Invalid Token", status=401), "apikey_invalid")
```
Also extend the `InvalidAuth` line of the `Raises:` docstring: an API-key JWT in `?apikey=`.

**Why**: `authorize` serves both `_apikey_request` and `@apikey_required`. The check is after `_APIKEY_ROW` is set so
that the usage record names the key, and before the row is read.

### `tests/test_apikey_bearer_jwt.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^async def test_created_jwt_authorizes_and_dies_with_the_key' tests/test_apikey_bearer_jwt.py)
# BEFORE — insert above the decorator of `test_created_jwt_authorizes_and_dies_with_the_key` (L283)
async def test_apikey_jwt_transports(env):
    """The JWT is accepted as header, Basic password and bearer, and refused in the URL."""
    env.store.row = _row(jti=JTI)
    token = make_jwt()
    for path, headers in (
        ("/res/both", {"X-API-KEY": token}),
        ("/res/both", _basic(token)),
        ("/res/both", bearer(token)),
    ):
        response = await env.client.get(path, headers=headers)
        assert response.status == 200, headers
    assert (await env.client.get("/res/both", params={"apikey": KEY})).status == 200

    for path in ("/res/both", "/res/header"):
        env.app["calls"].clear()
        env.audit.records.clear()
        response = await env.client.get(path, params={"apikey": token})
        assert (response.status, (await response.json())["code"]) == (401, "apikey_invalid")
        assert env.app["calls"] == []
        (record,) = env.audit.records
        assert "transport=query" in record and "outcome=invalid" in record and "user_id=7" in record
        assert token not in record


@pytest.mark.parametrize("revoked", [False, True])
async def test_device_jwt_refused_on_resource_routes(env, monkeypatch, revoked):
    """The device JWT of an API-key row is refused on every route, whatever the state of the row."""
    env.store.row = _row(revoked=revoked, expired=revoked)

    async def fetchval(sql: str, *args: object):
        """Report ``auth.api_keys`` and its row, as the database does; the fixture hides the table."""
        if "to_regclass" in sql:
            return args[0] if args[0] == "auth.api_keys" else None
        return 1 if "auth.api_keys" in sql else None

    monkeypatch.setattr(env.store, "fetchval", fetchval)
    # FILL IN: sign the device JWT exactly as `test_other_bearers_unchanged` does (L269-276).
    # FILL IN: for each of /res/basic, /res/both, /res/view expect (401, "token_revoked"); for /res/header and
    #          /res/plain expect (401, "device_token_disabled"); then env.app["calls"] == [] — bounded by AC1.
```
**Why**: the codes were observed on `ae0d4cfa` with this `fetchval`. `/res/view` is not in `calls`, so its status is
its proof.

### FILL IN checklist
- [ ] `test_device_jwt_refused_on_resource_routes` — token and expectations; bounded by AC1

---

## Acceptance Criteria

- [ ] AC1, AC2 and AC3 of the spec.
- [ ] The device JWT test passes without a production change (say so in the Completion Note).
- [ ] No new parameter, symbol or file.

---

## Validation Commands

- `pytest tests/test_apikey_bearer_jwt.py -q`
- `pytest tests/test_apikey_basic_transport.py -q`
- `pytest tests/test_apikey_authorization.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every `Depends-on` task is done.
2. Verify the Codebase Contract before writing code; line numbers move, the anchors do not.
3. Implement from the blueprint, complete every `FILL IN`, and change no signature or path it fixes.
4. Run the Validation Commands, commit only the files listed above, and close the task with
   `parrot sdd task close TASK-471 navigator-auth-auth-tech-debt-2 verified`.

---

## Completion Note


- Task: TASK-471
- Feature: navigator-auth-auth-tech-debt-2
- Implementation SHA: 4177fc4ccbcf2e3423d1ed0d59ec129fe2243c05
- Closed at (UTC): 2027-01-02T11:32:09+00:00
- Fix commits: 4177fc4ccbcf2e3423d1ed0d59ec129fe2243c05

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| device_jwt_test | Passes without a production change |
| reuse | R6, one edit in APIKeyAuth.authorize reusing is_apikey_jwt and _explicit_key |
| review_fix | Delivery lacked the ?apikey= refusal and test_apikey_jwt_transports; added by the reviewer in 4177fc4c (feedback coder-feedback:ca149f719d6521d59b8b9537) |
| seat_summary | Seat: gpt-6.1-terra · Backend: codex · Model: gpt-6.1-terra · Attempts: 1 · Duration: 81.7s · Tokens: n/a |
