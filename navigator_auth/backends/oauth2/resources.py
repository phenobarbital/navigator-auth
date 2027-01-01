"""Exact tenant-scoped OAuth resource decisions.

Reads only: every statement here is a SELECT, an advisory lock or a savepoint.
"""

import hashlib
import logging
from typing import Any

import orjson
from pydantic import BaseModel, ConfigDict

from navigator_auth.conf import (
    AUTH_DB_SCHEMA,
    OAUTH_ACCESS_GATE_ENABLED,
    OAUTH_DCR_ALLOWED_RESOURCES,
    OAUTH_RESOURCE_ENFORCEMENT,
    is_canonical_resource_uri,
)
from navigator_auth.migrations.checks import qualified

from .models import OAuthClient

logger = logging.getLogger("navigator.oauth2.resources")

#: Internal stages. A stage is chosen by server code, never from a request parameter.
STAGES: frozenset = frozenset(
    {"authorize", "consent", "device_request", "approval", "exchange", "refresh", "machine", "live"}
)
#: Final issuance: the decision holds shared locks until the caller's transaction ends.
_ISSUANCE_STAGES = frozenset({"exchange", "refresh", "machine"})
#: Stages that may run before the owner is identified.
_DEFERRABLE_STAGES = frozenset({"authorize", "device_request"})
#: Stages where a missing owner means an ownerless (machine) token.
_OWNERLESS_STAGES = frozenset({"machine", "live"})
_DEVICE_STAGES = frozenset({"device_request", "approval"})

#: ``reason`` of a lookup that could not complete. In enforce mode answer ``temporarily_unavailable``.
REASON_UNAVAILABLE = "registry_unavailable"
_ALLOWED = "allowed"
_OWNER_PENDING = "owner_pending"

_SAVEPOINT = "oauth_resource_policy"


class ResourceDecision(BaseModel):
    """Frozen server decision. Only checked, allowed, targeted decisions can produce proof.

    ``allowed`` is the effective result: refuse the request when it is false. ``reason``
    is the policy outcome, which in audit mode may name a denial or an outage even
    though ``allowed`` stays true. ``resource`` is ``None`` for a malformed target.
    """

    model_config = ConfigDict(frozen=True, strict=True)
    tenant_id: int | None
    client_uid: str
    resource: str | None
    resource_id: int | None
    name: str | None
    allowed: bool
    checked: bool
    reason: str


def _lock_key(domain: str, *parts: Any) -> int:
    """Return a stable signed 64-bit advisory-lock key for a domain-separated tuple."""
    payload = orjson.dumps([f"navigator-auth/oauth-resource/v1/{domain}", *parts])
    return int.from_bytes(hashlib.sha256(payload).digest()[:8], "big", signed=True)


def resource_lock_key(tenant_id: int, resource: str) -> int:
    """Lock key of a tenant target. Issuers share it; admin mutations take it exclusively first."""
    return _lock_key("target", tenant_id, resource)


def binding_lock_key(tenant_id: int, client_uid: str, resource: str) -> int:
    """Lock key of a registration/target pair, valid even when no binding row exists."""
    return _lock_key("pair", tenant_id, client_uid, resource)


def _in_transaction(conn: Any) -> bool:
    """Whether ``conn`` (raw asyncpg or the asyncdb wrapper) is inside a transaction."""
    # The wrapper's own ``is_in_transaction`` is a coroutine (always truthy): ask its raw connection.
    engine = getattr(conn, "engine", None)
    raw = conn if engine is None else engine()
    return bool(raw.is_in_transaction())


async def _row(conn: Any, sql: str, *args: Any) -> dict | None:
    """Fetch one JSON-encoded row. ``fetchval`` is the call both connection types share."""
    raw = await conn.fetchval(sql, *args)
    return None if raw is None else orjson.loads(raw)


async def _evaluate(
    conn: Any,
    client: OAuthClient,
    resource: str,
    user_id: int | None,
    device: bool,
    stage: str,
    found: dict,
) -> str:
    """Return the policy outcome code, filling ``found`` with the resource identity."""
    tenant_id = client.tenant_id
    if stage in _ISSUANCE_STAGES:
        for key in (resource_lock_key(tenant_id, resource), binding_lock_key(tenant_id, client.client_id, resource)):
            await conn.fetchval("SELECT pg_advisory_xact_lock_shared($1::bigint)", key)

    # Authoritative state is read only after the locks are held.
    registration = await _row(
        conn,
        "SELECT json_build_object('pk', oauth_client_id, 'source', registration_source, "
        f"'gate', enforce_access_gate)::text FROM {qualified(AUTH_DB_SCHEMA, 'oauth_clients')} "
        "WHERE client_uid = $1 AND client_id = $2 AND is_active IS TRUE",
        client.client_id,
        tenant_id,
    )
    if registration is None:
        return "no_registration"

    target = await _row(
        conn,
        "SELECT json_build_object('resource_id', resource_id, 'name', name, 'is_active', is_active, "
        "'allow_device', allow_device, 'cleanup_pending', cleanup_pending)::text "
        f"FROM {qualified(AUTH_DB_SCHEMA, 'oauth_resources')} WHERE tenant_id = $1 AND uri = $2",
        tenant_id,
        resource,
    )
    if target is None:
        return "unknown_resource"
    found.update(resource_id=target["resource_id"], name=target["name"])
    if not target["is_active"] or target["cleanup_pending"]:
        return "resource_inactive"
    if device and not target["allow_device"]:
        return "device_not_allowed"

    status = await conn.fetchval(
        f"SELECT status FROM {qualified(AUTH_DB_SCHEMA, 'oauth_client_resources')} "
        "WHERE tenant_id = $1 AND oauth_client_id = $2 AND resource_id = $3",
        tenant_id,
        registration["pk"],
        target["resource_id"],
    )
    # An explicit denial wins over the ceiling, the gate and any other state.
    if status in ("denied", "revoking"):
        return "explicit_denial"
    source = registration["source"]
    if source == "static":
        if status != "granted":
            return "not_granted"
    elif source == "dcr":
        # A granted row never widens the ceiling.
        if (tenant_id, resource) not in OAUTH_DCR_ALLOWED_RESOURCES:
            return "outside_ceiling"
    else:
        return "unknown_registration_source"

    if user_id is None and stage in _OWNERLESS_STAGES:
        return _ALLOWED
    if not (OAUTH_ACCESS_GATE_ENABLED or registration["gate"] or client.enforce_access_gate):
        return "gate_disabled" if source == "dcr" else _ALLOWED
    if user_id is None:
        return _OWNER_PENDING if stage in _DEFERRABLE_STAGES else "owner_required"
    # Same predicate as PostgresClientAccessStorage.check, on the held connection.
    active = await conn.fetchval(
        f"SELECT EXISTS (SELECT 1 FROM {qualified(AUTH_DB_SCHEMA, 'client_access')} "
        "WHERE user_id = $1 AND client_uid = $2 AND status = 'active')",
        user_id,
        client.client_id,
    )
    return _ALLOWED if active is True else "gate_denied"


async def _guarded_evaluate(
    conn: Any,
    client: OAuthClient,
    resource: str,
    user_id: int | None,
    device: bool,
    stage: str,
    found: dict,
) -> str:
    """Evaluate inside a savepoint so a failed lookup never aborts the caller's transaction."""
    try:
        savepoint = _in_transaction(conn)
        if not savepoint and stage in _ISSUANCE_STAGES:
            logger.warning("OAuth resource lookup unavailable: issuance stage outside a transaction")
            return REASON_UNAVAILABLE
        if savepoint:
            await conn.fetchval(f"SAVEPOINT {_SAVEPOINT}")
        try:
            outcome = await _evaluate(conn, client, resource, user_id, device, stage, found)
        except Exception:
            if savepoint:
                await conn.fetchval(f"ROLLBACK TO SAVEPOINT {_SAVEPOINT}")
            raise
        if savepoint:
            # Releasing keeps the transaction-scoped locks taken inside the savepoint.
            await conn.fetchval(f"RELEASE SAVEPOINT {_SAVEPOINT}")
        return outcome
    except Exception as err:  # pylint: disable=W0703
        # Class name only: driver messages can echo the parameters.
        logger.warning("OAuth resource lookup unavailable: %s", type(err).__name__)
        return REASON_UNAVAILABLE


async def authorize_resource(
    conn: Any,
    client: OAuthClient,
    *,
    resource: str | None,
    user_id: int | None,
    device: bool,
    stage: str,
) -> ResourceDecision:
    """Check trusted UID, tenant, origin, ceiling and gate. Distinguish outage from denial.

    Args:
        conn: The caller's auth-database connection. No other one is checked out. At the
            issuance stages (exchange, refresh, machine) it must be in a transaction, which
            the caller holds until the credentials are published.
        client: The current registration resolved by the server.
        resource: The single requested target, ``None`` only when it was omitted.
        user_id: The token owner. ``None`` defers the user gate at authorize and
            device_request (``checked`` stays false), and means an ownerless token at
            machine and live, so delegated tokens must pass their owner there.
        device: Whether the grant originates from the device flow.
        stage: One of ``STAGES``, chosen by server code.

    Returns:
        The decision. At ``live``, a denial or outage refuses in audit mode too.

    Raises:
        ValueError: ``stage`` is not an internal stage.
    """
    if stage not in STAGES:
        raise ValueError("unknown resource policy stage")
    canonical = resource if is_canonical_resource_uri(resource) else None
    found: dict = {"resource_id": None, "name": None}

    def decision(reason: str, *, allowed: bool, checked: bool = False) -> ResourceDecision:
        return ResourceDecision(
            tenant_id=client.tenant_id,
            client_uid=client.client_id,
            resource=canonical,
            allowed=allowed,
            checked=checked,
            reason=reason,
            **found,
        )

    mode = OAUTH_RESOURCE_ENFORCEMENT
    if mode == "off":
        return decision("enforcement_off", allowed=True)
    if resource is None:
        return decision("no_target", allowed=True)

    if canonical is None:
        outcome = "invalid_target"
    elif client.tenant_id is None:
        # Memory and Redis registrations carry no tenant, and it is never inferred.
        outcome = "no_registration"
    else:
        device = device or stage in _DEVICE_STAGES
        outcome = await _guarded_evaluate(conn, client, canonical, user_id, device, stage, found)

    passed = outcome in (_ALLOWED, _OWNER_PENDING)
    if mode != "enforce":
        # Audit preserves otherwise valid issuance and never produces proof.
        return decision(outcome, allowed=passed or stage != "live")
    return decision(outcome, allowed=passed, checked=outcome == _ALLOWED)
