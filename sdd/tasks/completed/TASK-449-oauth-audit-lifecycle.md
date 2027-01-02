# TASK-449: Wire audit configuration, gate events and shutdown

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-444, TASK-446
**Assigned-to**: unassigned

## Context

Login auditing can be disabled independently. Give OAuth events a bounded owner and report gate outcomes even when successful issuance is disabled.

M3 · Redacted OAuth audit. Spec §§2–4 and AC5, AC8 govern this slice.

## Scope

**Ladder**: R7 · reuses `AuditLog` — verified: `navigator_auth/abac/audit.py:470`. Does NOT Exist `log_oauth` (query: `rg 'log_oauth' navigator_auth tests`) · est. ~245 LOC

The estimate covers the entire module. This task covers the following portion.

- Configure safe projection and opt-in success.
- Own the OAuth writer through shutdown.
- Publish gate changes after persistence.
- Capture every transport and loss path.

**NOT in scope** — Token, CLI and registration producers.

**Scheduling** — Use fake sinks, driver errors and isolated app instances. Uses OAuthAuditEvent, publish and AuditLog.log_oauth from TASK-444. Follows the resource settings edit in conf.py by TASK-446.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/conf.py` | MODIFY | Configure safe projection and opt-in success |
| `navigator_auth/auth.py` | MODIFY | Own the OAuth writer through shutdown |
| `navigator_auth/handlers/client_access.py` | MODIFY | Publish gate changes after persistence |
| `tests/test_oauth2_resource_audit.py` | CREATE | Capture every transport and loss path |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Withdrawal cascade only: signal failed steps without logging exception text (owner-approved 2027-01-02) |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from .abac.audit import AuditLog, login_outcomes  # verified: navigator_auth/auth.py:141
from aiohttp import web  # verified: navigator_auth/backends/oauth2/backend.py:42
import pytest  # verified: tests/test_oauth2_grant_serialization.py:7
```

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/handlers/client_access.py:142` | `ClientAccessHandler.post` | `async def post(self):` |
| `navigator_auth/handlers/client_access.py:199` | `ClientAccessHandler.delete` | `async def delete(self):` |
| `navigator_auth/auth.py:247` | `AuthHandler.auth_startup` | `async def auth_startup(self, app):` |
| `navigator_auth/auth.py:319` | `AuthHandler.on_cleanup` | `async def on_cleanup(self, app):` |
| `navigator_auth/abac/audit.py:984` | `AuditLog.aclose` | `async def aclose(self) -> None:` |
| `navigator_auth/events/dispatcher.py:120` | `publish` | `def publish(app: Any, event: AuthUserEvent) -> None:` |
| `navigator_auth/conf.py:1160` | `OAUTH_DCR_ALLOWED_SCOPES` | `OAUTH_DCR_ALLOWED_SCOPES: list[str] = [s.strip() for s in _oauth_dcr_allowed_raw.split(",") if s.strip()]` |
| `navigator_auth/auth.py:315` | `AuthHandler.drain_events` | `async def drain_events(self, app):` |

### Does NOT Exist

- M3 — OAuth event producers. TASK-444 delivered `AuditLog.log_oauth`, `OAuthAuditEvent`,
  `project_oauth_event` (`navigator_auth/events/types.py`) and `publish` accepting `OAuthAuditEvent`
  (`navigator_auth/events/dispatcher.py`). Use them; do not recreate them.
- Login outcome flags do not provide an independent OAuth sink owner.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/client_access.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_resource_audit.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/client_access.py#ClientAccessHandler.post",
    "sym:navigator_auth/handlers/client_access.py#ClientAccessHandler.delete",
    "sym:navigator_auth/auth.py#AuthHandler.auth_startup",
    "sym:navigator_auth/auth.py#AuthHandler.on_cleanup",
    "sym:navigator_auth/abac/audit.py#AuditLog.aclose",
    "sym:navigator_auth/events/dispatcher.py#publish",
    "sym:navigator_auth/conf.py#OAUTH_DCR_ALLOWED_SCOPES",
    "sym:navigator_auth/auth.py#AuthHandler.drain_events"
  ]
}
```

## Implementation Notes

Follow auth_startup and on_cleanup ownership. Preserve login-only behavior. Emit events only after outcomes are known and release all locks before awaiting a sink. A delivery failure must never reverse a mutation.

## Implementation Blueprint

### Steps (in order)

1. Configure safe projection and opt-in success. Disabling success events must preserve lifecycle, gate and refusal records.
2. Own the OAuth writer through shutdown. Login outcome flags currently control creation of the application writer.
3. Publish gate changes after persistence. Attempted grants and failed cascades must remain distinguishable.
4. Capture every transport and loss path. Sensitive input can escape before reaching a primary sink.

### `navigator_auth/conf.py` (MODIFY)

```python
# MODIFY at `OAUTH_DCR_ALLOWED_SCOPES: list[str] = [s.strip() for s in _oauth_dcr_allowed_raw.split(",") if s.strip()]` (verified: navigator_auth/conf.py:1160)
# occurrences: 1 (verified: grep -Fc -- 'OAUTH_DCR_ALLOWED_SCOPES: list[str] = [s.strip() for s in _oauth_dcr_allowed_raw.split(",") if s.strip()]' navigator_auth/conf.py)
OAUTH_AUDIT_FINGERPRINT_KEY = config.get("OAUTH_AUDIT_FINGERPRINT_KEY", fallback="")
OAUTH_AUDIT_ISSUANCE = config.getboolean("OAUTH_AUDIT_ISSUANCE", fallback=False)
# FILL IN: Pass the dedicated deployment key only to projection. Omit fingerprints if absent. Never
#   substitute a signing secret or log key material. (AC5, AC8)
```

**Why** — Disabling success events must preserve lifecycle, gate and refusal records.

### `navigator_auth/auth.py` (MODIFY)

```python
# MODIFY at `async def auth_startup(self, app):` (verified: navigator_auth/auth.py:247)
# occurrences: 1 (verified: grep -Fc -- 'async def auth_startup(self, app):' navigator_auth/auth.py)
# auth_startup, alongside the login_outcomes branch
auditlog = getattr(app.get("abac"), "_auditlog", None)
if auditlog is None:
    auditlog = AuditLog()
    self._owns_auditlog = True
self._auditlog = auditlog
# FILL IN: Acquire once when global audit is enabled even if both login switches are off. Connect only typed
#   safe events. Drain events before closing an owned sink exactly once. Preserve borrowed owners. (AC5, AC8)
```

**Why** — Login outcome flags currently control creation of the application writer.

### `navigator_auth/handlers/client_access.py` (MODIFY)

```python
# MODIFY at `class ClientAccessHandler(web.View, CorsViewMixin):` (verified: navigator_auth/handlers/client_access.py:53)
# occurrences: 1 (verified: grep -Fc -- 'class ClientAccessHandler(web.View, CorsViewMixin):' navigator_auth/handlers/client_access.py)
# ClientAccessHandler
async def post(self):
    """Publish a safe grant or rejection after the store confirms it."""

async def delete(self):
    """Record the confirmed withdrawal and its cascade outcome."""
# FILL IN: Use authenticated superuser, resolved tenant, local subject and UID. Cover approval, rejection,
#   withdrawal and partial cascade. Preserve authorization and response codes if audit fails. (AC5, AC8)
```

**Why** — Attempted grants and failed cascades must remain distinguishable.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY, owner-approved)

Touch only `Oauth2Provider.cascade_access_revocation` and `_revoke_client_jtis`.

- When a step fails (grant, refresh or jti), the returned dict carries `failed`, a list of the failed
  step names. Omit the key when nothing failed, so successful results are unchanged.
- The three failure warnings log the exception type name only, never its text.
- `ClientAccessHandler` removes `failed` before building its response, so the API response stays as it
  is, and records the withdrawal with outcome `partial`. Its own cascade error log also drops the
  exception text. A cascade that did not run or raised is not `success`.

### `tests/test_oauth2_resource_audit.py` (CREATE)

```python
"""FEAT-152 audit regressions."""
import pytest

@pytest.mark.asyncio
async def test_allowlist_across_sinks() -> None:
    """Verify allowlist across sinks."""
    # FILL IN: Arrange isolated audit inputs and assert allowlist across sinks under AC5, AC8.

@pytest.mark.asyncio
async def test_gate_and_success_switches() -> None:
    """Verify gate and success switches."""
    # FILL IN: Arrange isolated audit inputs and assert gate and success switches under AC5, AC8.

@pytest.mark.asyncio
async def test_overflow_and_drain() -> None:
    """Verify overflow and drain."""
    # FILL IN: Arrange isolated audit inputs and assert overflow and drain under AC5, AC8.
# FILL IN: Parameterize every §2 event family. Capture dispatch, logger, SQL, document, Influx and OTLP.
#   Inject forbidden nested keys, raw redirect, credentials, query, userinfo, malformed identifiers
#   and exceptions. Assert bounded writes, no secrets, key degradation, opt-in issuance, overflow
#   counters and shutdown drain. (AC5, AC8)
```

**Why** — Sensitive input can escape before reaching a primary sink.

### FILL IN checklist

- [ ] `navigator_auth/conf.py` — Configure safe projection and opt-in success. Check AC5, AC8.
- [ ] `navigator_auth/auth.py` — Own the OAuth writer through shutdown. Check AC5, AC8.
- [ ] `navigator_auth/handlers/client_access.py` — Publish gate changes after persistence. Check AC5, AC8.
- [ ] `tests/test_oauth2_resource_audit.py` — Capture every transport and loss path. Check AC5, AC8.

## Acceptance Criteria

- [ ] Gate and refusal events survive disabled success logging. Only opt-in successful issuance is recorded. No canary leaks via payloads, errors, traces or labels.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_oauth2_resource_audit.py -q`
- `pytest tests/test_login_failure_audit.py -q`
- `pytest tests/test_audit_backends.py -q`
- `pytest tests/test_audit_otel.py -q`

## Test Specification

Capture each event class and every sink with login flags off. Exercise actor attribution, missing key, blocked sink and shutdown.

Capture all sink families and dispatched events, nested disallowed fields, redaction canaries, operator attribution, disabled login audit, opt-in issuance, overflow, transport failure and drain.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-449
- Feature: oauth2-client-resource-authorization
- Implementation SHA: d8bc8e54ac7372e31d0f9a156cbdf23b4e0a9dbb
- Closed at (UTC): 2027-01-01T23:50:39+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/unit/test_first_party_only.py :: command=pytest tests/unit/test_first_party_only.py -q :: prerequisite=hostname resolution for the test database and Redis |
| seat_summary | Seat: gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol (sonnet wrote the adopted attempt 2) · Attempts: 3 · Duration: 1114s · Tokens: sonnet 178885, codex n/a |
