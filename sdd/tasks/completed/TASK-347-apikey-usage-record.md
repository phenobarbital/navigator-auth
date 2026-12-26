# TASK-347: Audit record for every API-key request

**Feature**: FEAT-138 — Disallow authentication using API keys
**Spec**: `sdd/specs/disallow-auth-using-apikeys.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-346
**Assigned-to**: unassigned

---

## Context

Implements spec §3 Module 4. Every request that presents an API key leaves exactly one record, allowed or refused, through the existing `AuditLog`.

---

## Scope

**Ladder**: R7 · reuses `AuditLog.log` (`navigator_auth/abac/audit.py:277`) and `get_client_ip` (`navigator_auth/authorizations/_client_ip.py:80`) · est. 65 LOC

- Add `_record_usage` and `_remote_host`.
- Call `_record_usage` once per request around `_apikey_request`.
- Add the tests to `tests/test_apikey_authorization.py`.

**NOT in scope**: any change to `AuditLog` (FEAT-139 modifies it; call `log` with three positional arguments only), a new table, a DNS cache.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/api.py` | MODIFY | usage record |
| `tests/test_apikey_authorization.py` | MODIFY | record tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against efdf383. Re-check an anchor with `grep -c` before using it.

### Verified Imports
```python
import asyncio
import re
from types import SimpleNamespace
from ..conf import ALLOWED_IP_TRUSTED_PROXIES  # verified: navigator_auth/conf.py:225
from ..authorizations._client_ip import get_client_ip, parse_proxies  # verified: _client_ip.py:80, :42
from ..libs.sanitize import header_safe  # verified: navigator_auth/libs/sanitize.py
# inside _record_usage only:
from ..abac.audit import AuditLog  # verified: navigator_auth/handlers/guards.py:20
from ..abac.policies import PolicyEffect  # verified: navigator_auth/handlers/guards.py:21
from ..abac.policies.abstract import PolicyResponse  # verified: navigator_auth/handlers/guards.py:22
```

### Existing Signatures to Use
```python
# navigator_auth/abac/audit.py
class AuditLog:  # line 189 — __init__ resolves the host name (blocking): build it once
    async def log(self, answer, status, user, *, tenant: str = None):  # line 277; reads answer.response, answer.rule, user.username, user.id
# navigator_auth/abac/policies/abstract.py:19
class PolicyResponse(ClassDict):  # effect, response, rule, actions
# navigator_auth/handlers/guards.py:462-465 — how the PDP's AuditLog is found
# navigator_auth/backends/api.py, created by TASK-346
APIKEY_ROW: str
async def _apikey_request(self, request, handler, token) -> web.StreamResponse:
```

### Does NOT Exist
- ~~`apikey_usage` table or setting~~ — it is only the `rule` of the record
- ~~`AuditContext`~~ — belongs to FEAT-139, not merged
- ~~`socket.gethostbyaddr` here~~ — it blocks the event loop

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
      "path": "tests/test_apikey_authorization.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/api.py#APIKeyAuth.auth_middleware"
  ]
}
```

---

## Implementation Notes

- Async only; `self.logger`; Google-style docstrings; type hints.
- Run each test file on its own with a timeout: the suite hangs in one process. `--timeout` is not available (no pytest-timeout).
- Tests that mint JWTs patch `idp.SECRET_KEY`: the local `env/.env` has a 6-byte secret.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths are fixed.

### Steps (in order)
1. Add the two methods and the class attributes.
2. Wrap the body of `_apikey_request` — *why*: one `finally` gives exactly one record on every path.
3. Write the tests.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'BACKEND_QUERY_PARAMS: frozenset = frozenset({"apikey"})' navigator_auth/backends/api.py)
# AFTER — insert below that line (api.py:45)
    #: Built on first use when no PDP provides one.
    _auditlog: Any = None
    _proxies: Optional[set] = None

# AFTER _apikey_request — new methods
    async def _remote_host(self, client_ip: Optional[str]) -> str:
        """Reverse-DNS name of ``client_ip``, or "" on any failure, after at most 0.5 s."""
        # shortcut: one lookup per request, no cache; add a TTL cache when it shows in latency.
        if not client_ip:
            return ""
        try:
            loop = asyncio.get_running_loop()
            name, _ = await asyncio.wait_for(loop.getnameinfo((client_ip, 0), 0), timeout=0.5)
        except Exception:  # pylint: disable=W0703  # best effort
            return ""
        # The PTR record belongs to whoever owns the address: keep host name characters only.
        name = re.sub(r"[^A-Za-z0-9.-]", "", name)[:255]
        return "" if name == client_ip else name

    async def _record_usage(self, request: web.Request, outcome: str, userdata: Optional[dict], status: int) -> None:
        """Write one ``apikey_usage`` audit record. Never raises.

        ``user_id`` and ``device_id`` of a refused request are the ones the key claims.
        Never records the key, the query string or any token.
        """
        # shortcut: details live in the message text, not in columns; move to a table when usage must be
        # filtered by key or address in SQL.
        try:
            # Local import: abac imports the handlers' stack, which imports the backends.
            from ..abac.audit import AuditLog
            from ..abac.policies import PolicyEffect
            from ..abac.policies.abstract import PolicyResponse

            row = request.get(APIKEY_ROW) or {}
            if self._proxies is None:
                self._proxies = parse_proxies(ALLOWED_IP_TRUSTED_PROXIES)
            client_ip = get_client_ip(request, self._proxies)
            fields = {
                "outcome": outcome, "status": status, "user_id": row.get("user_id"),
                "device_id": row.get("device_id"), "key_name": row.get("name"), "method": request.method,
                "path": request.path, "host": request.host, "client_ip": client_ip,
                "remote_host": await self._remote_host(client_ip), "peer": request.remote,
                "forwarded_for": request.headers.get("X-Forwarded-For"),
                "user_agent": request.headers.get("User-Agent"),
            }
            # FILL IN: message = "apikey_usage " + "key=value" pairs in this order; every value through
            # header_safe(value, 512), inner spaces replaced by "_" — bounded by "one line, no injected
            # fields" and the field list of spec §3 M4
            allowed = outcome == "allowed"
            answer = PolicyResponse(
                effect=PolicyEffect.ALLOW if allowed else PolicyEffect.DENY,
                response=message, rule="apikey_usage", actions=["apikey:use"],
            )
            # FILL IN: auditlog = the PDP's _auditlog as guards.py:463-464 finds it, else self._auditlog
            # (created once with AuditLog()) — bounded by spec §2 "Usage log"
            session = (userdata or {}).get(AUTH_SESSION_OBJECT) or {}
            user = SimpleNamespace(username=session.get("username") or row.get("user_id"), id=row.get("user_id"))
            await auditlog.log(answer, "ALLOW" if allowed else "DENY", user)
        except Exception as err:  # pylint: disable=W0703  # audit must never break a request
            self.logger.warning(f"API Key Auth: usage record failed: {type(err).__name__}")
```
**Why**: `request.path` never contains the query string, so `?apikey=` cannot leak. The warning names only the exception type, because a driver message may quote the record.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# REPLACE the body of _apikey_request below its first line (request[APIKEY_ROW] = ...)
        outcome, status, userdata = "invalid", 500, None
        try:
            if not getattr(request.match_info.handler, "__allow_apikeys__", False):
                outcome = "not_allowed"
                raise self._refusal(403, "apikey_not_allowed", "API Key: not allowed on this resource")
            try:
                userdata = await self.authorize(request)
                user = await self.create_user(dict(userdata[AUTH_SESSION_OBJECT]))
            except AuthException as err:
                outcome = {"apikey_expired": "expired", "user_disabled": "user_disabled"}.get(err.code, "invalid")
                raise self._refusal(err.status, err.code or "apikey_invalid", err.message) from err
            outcome = "allowed"
            self._set_user_request(request, user, AUTH_MECHANISM_APIKEY)
            request["userdata"] = userdata
            request[self.session_key_property] = userdata[self.session_key_property]
            response = await handler(self.sanitize(request))
            status = response.status
            return response
        except web.HTTPException as exc:
            status = exc.status
            raise
        finally:
            await self._record_usage(request, outcome, userdata, status)
```
**Why**: `outcome` describes the key decision and `status` the final answer, so a handler that answers 404 is recorded as `allowed` with 404. A store outage is recorded as `invalid` with 503.

### `tests/test_apikey_authorization.py` (MODIFY)
```python
# APPEND at the end of the file (created by TASK-346)
@pytest.mark.asyncio
async def test_usage_record_fields(api_key_row, expired_api_key_row):
    """One record per request, for every outcome, with every field and without the key or the query."""
    # FILL IN: stub app["abac"] with _auditlog.log = AsyncMock(); send the key as ?apikey= — bounded by AC 8, AC 9


@pytest.mark.asyncio
async def test_usage_record_never_raises(api_key_row):
    """A failing AuditLog.log leaves the response unchanged."""
    # FILL IN — bounded by AC 9


@pytest.mark.asyncio
async def test_remote_host_lookup():
    """Resolved, timed out, failing and unsafe names."""
    # FILL IN: patch the running loop's getnameinfo — bounded by spec §3 M4 _remote_host
```
**Why**: TASK-346 tests must stub `_record_usage` or an audit log; adjust `make_backend` once here.

### FILL IN checklist
- [ ] `api.py` — message = "apikey_usage " + "key=value" pairs in this order; every value through
- [ ] `api.py` — auditlog = the PDP's _auditlog as guards.py:463-464 finds it, else self._auditlog
- [ ] `test_apikey_authorization.py` — stub app["abac"] with _auditlog.log = AsyncMock(); send the key as ?apikey= — bounded by AC 8, AC 9
- [ ] `test_apikey_authorization.py` — — bounded by AC 9
- [ ] `test_apikey_authorization.py` — patch the running loop's getnameinfo — bounded by spec §3 M4 _remote_host

---

## Acceptance Criteria

- [ ] Exactly one record per API-key request with all the fields of AC 8.
- [ ] No record or log line contains the key, a token or the query string (AC 9).
- [ ] A failing audit backend or resolver does not change the response (AC 9).
- [ ] The Validation Commands pass; `ruff check` reports nothing new on the changed Python files.
- [ ] No public symbol, file or dependency beyond the spec's Interface Skeletons and Edit Sites.

---

## Validation Commands

- `pytest tests/test_apikey_authorization.py -q`

---

## Test Specification

The scaffolds for `tests/test_apikey_authorization.py` are in the blueprint above; test names come from spec §4.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug disallow-auth-using-apikeys --feature-id FEAT-138`).
2. Read the spec; check that every `Depends-on` task is `"done"` in `sdd/tasks/index/disallow-auth-using-apikeys.json`.
3. Verify the Codebase Contract before writing code; correct it first if an anchor moved.
4. Set the task `"in-progress"` in the index and commit only that file.
5. Implement from the blueprint, run the Validation Commands, commit only the files listed above.
6. Close with `parrot sdd task close TASK-347 disallow-auth-using-apikeys verified`, fill in the Completion Note, commit the SDD state.

---

## Completion Note


- Task: TASK-347
- Feature: disallow-auth-using-apikeys
- Implementation SHA: b3799a2c28485abaf54aced5dcf758acbd62345e
- Closed at (UTC): 2026-12-26T18:33:48+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 323s · Tokens: n/a |
