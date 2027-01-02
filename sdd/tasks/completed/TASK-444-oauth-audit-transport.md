# TASK-444: Project typed OAuth events into bounded audit sinks

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

OAuth events can occur without a user. Filter data before dispatch and revalidate it at sink entry so listeners and transport failures cannot expose secrets.

M3 · Redacted OAuth audit. Spec §§2–4 and AC5, AC8 govern this slice.

## Scope

**Ladder**: R7 · reuses `AuditLog` — verified: `navigator_auth/abac/audit.py:470`. Does NOT Exist `log_oauth` (query: `rg 'log_oauth' navigator_auth tests`) · est. ~245 LOC

The estimate covers the entire module. This task covers the following portion.

- Register a separate frozen event family.
- Route the typed event through both publish methods.
- Add a bounded OAuth writer.

**NOT in scope** — Startup ownership, gate call sites and registration changes.

**Scheduling** — The event family and sink adapters use in-memory captures independent of provider startup.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/events/types.py` | MODIFY | Register a separate frozen event family |
| `navigator_auth/events/dispatcher.py` | MODIFY | Route the typed event through both publish methods |
| `navigator_auth/abac/audit.py` | MODIFY | Add a bounded OAuth writer |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from dataclasses import dataclass  # verified: navigator_auth/events/types.py:4
from navigator_eventbus.lifecycle import LifecycleEvent  # verified: navigator_auth/events/types.py:8
from .types import EVENT_TYPES, AuthUserEvent  # verified: navigator_auth/events/dispatcher.py:15
from typing import Any  # verified: navigator_auth/migrations/cli.py:11
import json  # verified: navigator_auth/backends/oauth2/code_backend.py:18
import hashlib  # stdlib, allowed by spec §2
import hmac  # stdlib, allowed by spec §2
from datetime import datetime  # verified: navigator_auth/events/types.py:5
from urllib.parse import urlsplit, urlunsplit  # stdlib, allowed by spec §2
```

`from navigator_auth.events.types import OAuthAuditEvent` becomes available once the event in this task exists. Extend the dispatcher’s existing relative import to `from .types import EVENT_TYPES, AuthUserEvent, OAuthAuditEvent` at the same time.

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/abac/audit.py:470` | `AuditLog` | `class AuditLog:` |
| `navigator_auth/abac/audit.py:984` | `AuditLog.aclose` | `async def aclose(self) -> None:` |
| `navigator_auth/events/types.py:23` | `AuthUserEvent` | `class AuthUserEvent(LifecycleEvent):` |
| `navigator_auth/events/dispatcher.py:57` | `AuthEvents.publish` | `def publish(self, event: AuthUserEvent) -> None:` |
| `navigator_auth/events/dispatcher.py:120` | `publish` | `def publish(app: Any, event: AuthUserEvent) -> None:` |
| `navigator_auth/events/types.py:82` | `EVENT_TYPES` | `EVENT_TYPES: dict[str, type[AuthUserEvent]] = {` |
| `navigator_auth/events/dispatcher.py:34` | `AuthEvents.subscribe` | `def subscribe( self, event_type: type[AuthUserEvent], callback: Callable[[Any], Awaitable[None]], *, where: Optional[Callable[[Any], bool]] = None, ) -> str:` |
| `navigator_auth/events/dispatcher.py:92` | `AuthEvents.drain` | `async def drain(self, timeout: float = 5.0) -> None:` |
| `navigator_auth/abac/audit.py:197` | `_build_record` | `def _build_record(answer, status, user, host: str, *, tenant: str = None) -> dict:` |
| `navigator_auth/abac/audit.py:662` | `AuditLog._log_primary` | `async def _log_primary(self, answer, status, user, *, tenant: str = None) -> None:` |

### Does NOT Exist

- M3 — `log_oauth` (event, projection and producers). Query `rg 'log_oauth' navigator_auth tests`.
- AuthUserEvent requires a user and cannot represent a machine refusal.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/events/types.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/events/dispatcher.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/audit.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/audit.py#AuditLog",
    "sym:navigator_auth/abac/audit.py#AuditLog.aclose",
    "sym:navigator_auth/events/types.py#AuthUserEvent",
    "sym:navigator_auth/events/dispatcher.py#AuthEvents.publish",
    "sym:navigator_auth/events/dispatcher.py#publish",
    "sym:navigator_auth/events/types.py#EVENT_TYPES",
    "sym:navigator_auth/events/dispatcher.py#AuthEvents.subscribe",
    "sym:navigator_auth/events/dispatcher.py#AuthEvents.drain",
    "sym:navigator_auth/abac/audit.py#_build_record",
    "sym:navigator_auth/abac/audit.py#AuditLog._log_primary"
  ]
}
```

## Implementation Notes

Use the §2 audit event table as a closed field list. Strip userinfo, query and fragment before keyed fingerprinting. Use resource IDs for known targets. Never use raw requests, credentials, exception strings or unknown client identifiers as safe values. Reuse inherited trace_context. Use UTC timestamps and a controlled outcome. Represent unknown clients without copying raw user input.

## Canonical Audit Names (owner-approved 2027-01-01)

These are the closed set. Every event also carries `outcome`, one of `success`, `refused`,
`failed`, `partial`. `reason` is a short lowercase code of at most 64 characters. The spec's
"revocation outcome" and "result" are both expressed as `outcome`.

| `event` | Field keys besides `outcome` |
|---|---|
| `oauth.client.registered` | `client_uid`, `source`, `client_type`, `grant_types`, `scopes`, `redirect_fingerprints`, `actor`, `source_ip` |
| `oauth.client.changed`, `oauth.client.deactivated` | `client_uid`, `changed_fields`, `actor` |
| `oauth.client.reaped` | `client_uid`, `age_seconds` |
| `oauth.resource.created`, `oauth.resource.changed`, `oauth.resource.deactivated` | `resource_id`, `actor` |
| `oauth.binding.granted`, `oauth.binding.removed` | `client_uid`, `resource_id`, `actor`, `jti_count`, `refresh_count` |
| `oauth.access.granted`, `oauth.access.revoked` | `user_id`, `client_uid`, `actor` |
| `oauth.consent.granted`, `oauth.consent.revoked` | `user_id`, `client_uid`, `scopes`, `resource_id` or `resource_fingerprint` |
| `oauth.token.issued` | `grant_type`, `client_uid`, `user_id`, `scopes`, `resource_id` or `resource_fingerprint`, `jti`, `mode` |
| `oauth.token.refused` | `grant_type`, `client_uid`, `resource_id` or `resource_fingerprint`, `reason` |
| `oauth.policy.would_refuse`, `oauth.policy.lookup_unavailable` | `client_uid`, `resource_id` or `resource_fingerprint`, `grant_type`, `reason` |
| `oauth.introspection.foreign` | `caller_uid`, `token_client_uid`, `resource_id` or `resource_fingerprint` |

Projection interface, in `navigator_auth/events/types.py`:
`project_oauth_event(event, tenant_id, fields, *, fingerprint_key) -> OAuthAuditEvent`.
Fingerprints are HMAC-SHA256. The caller passes the key (TASK-449 supplies
`OAUTH_AUDIT_FINGERPRINT_KEY`); without a key, omit fingerprints and signal degraded projection.

## Implementation Blueprint

### Steps (in order)

1. Register a separate frozen event family. User-required events exclude unauthenticated refusals and machine credentials.
2. Route the typed event through both publish methods. A user subscriber must never receive a machine event.
3. Add a bounded OAuth writer. The same redacted record must reach every destination, including fallback logging.

### `navigator_auth/events/types.py` (MODIFY)

```python
# MODIFY at `class AuthUserEvent(LifecycleEvent):` (verified: navigator_auth/events/types.py:23)
# occurrences: 1 (verified: grep -Fc -- 'class AuthUserEvent(LifecycleEvent):' navigator_auth/events/types.py)
@dataclass(frozen=True, kw_only=True)
class OAuthAuditEvent(LifecycleEvent):
    """Frozen keyword-only event. Only validated, bounded fields from the event table may leave projection."""
    event: str
    tenant_id: int | None
    fields: tuple[tuple[str, str | int | bool], ...]

# Extend EVENT_TYPES and its type union with OAuthAuditEvent.
# Include OAuthAuditEvent in the class tuple keyed by cls.__name__.
# Keep AuthUserEvent subscribers specific to their existing classes.
# FILL IN: Enforce the §2 per-event allowlist, UTC and inherited trace. Bound JSON lists and reject duplicate
#   keys, raw URIs, uncontrolled outcomes and nested objects. Fingerprint sanitized redirects and
#   unknown targets with the dedicated key or omit and count degradation. (AC5, AC8)
```

**Why** — User-required events exclude unauthenticated refusals and machine credentials.

### `navigator_auth/events/dispatcher.py` (MODIFY)

```python
# MODIFY at `class AuthEvents:` (verified: navigator_auth/events/dispatcher.py:21)
# occurrences: 1 (verified: grep -Fc -- 'class AuthEvents:' navigator_auth/events/dispatcher.py)
from .types import EVENT_TYPES, AuthUserEvent, OAuthAuditEvent
def publish(app: Any, event: AuthUserEvent | OAuthAuditEvent) -> None:
    """Publish only the safe typed event to matching listeners without altering the request outcome."""

# Update this method inside the existing class.
class AuthEvents:
    """Non-blocking app-local dispatch."""
    def publish(self, event: AuthUserEvent | OAuthAuditEvent) -> None:
        """Schedule an already projected lifecycle event."""
# FILL IN: Widen subscribe typing and retain registry type selection, nonblocking spawn, bounded drain and
#   safe failure accounting. (AC5, AC8)
```

**Why** — A user subscriber must never receive a machine event.

### `navigator_auth/abac/audit.py` (MODIFY)

```python
# MODIFY at `class AuditLog:` (verified: navigator_auth/abac/audit.py:470)
# occurrences: 1 (verified: grep -Fc -- 'class AuditLog:' navigator_auth/abac/audit.py)
from navigator_auth.events.types import OAuthAuditEvent

async def log_oauth(self, event: OAuthAuditEvent) -> None:
    """AuditLog. Revalidate safe fields, bound writes and count failures without logging driver text."""
# FILL IN: Revalidate at entry. Map safe JSON into the existing SQL/document shape, bound Influx fields,
#   filter OTLP attributes and keep target and JTI out of metric labels. Count overflow, timeout and
#   transport errors. Drain pending writes in aclose without logging driver text. (AC5, AC8)
```

**Why** — The same redacted record must reach every destination, including fallback logging.

### FILL IN checklist

- [ ] `navigator_auth/events/types.py` — Register a separate frozen event family. Check AC5, AC8.
- [ ] `navigator_auth/events/dispatcher.py` — Route the typed event through both publish methods. Check AC5, AC8.
- [ ] `navigator_auth/abac/audit.py` — Add a bounded OAuth writer. Check AC5, AC8.

## Acceptance Criteria

- [ ] User-only listeners stay isolated. Untrusted identifiers, raw target or redirect components and driver details never reach any sink, even on failure.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_audit_backends.py -q`
- `pytest tests/test_audit_otel.py -q`

## Test Specification

Project a refusal with no user and a machine event through sink spies. Replay a user event to its current subscribers.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-444
- Feature: oauth2-client-resource-authorization
- Implementation SHA: b77cd46f41aff028573c9bfbaf0e0ee1abc4b7b9
- Closed at (UTC): 2027-01-01T22:35:25+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_troctoken_impersonation.py (24 errors) :: command=pytest tests/test_troctoken_impersonation.py -q :: prerequisite=reachable Postgres |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 218s · Tokens: 139513 |
