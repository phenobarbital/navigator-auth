"""Tenant-scoped OAuth administration on the existing admin connection.

A withdrawal commits its durable denial first and only then drains Redis. Redis cannot
roll back a PostgreSQL mutation, so a failed drain leaves the denial pending and the
operator repeats the same command.
"""

import argparse
import json
import logging
import sys
from typing import Any

import asyncpg

from navigator_auth import conf
from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.events.types import project_oauth_event
from navigator_auth.migrations.checks import qualified

from .code_backend import AccessTokenStorage
from .provisioning import ClientProvisioningError, insert_client_bindings, insert_oauth_client
from .resources import binding_lock_key, resource_lock_key

logger = logging.getLogger("navigator.oauth2.admin")

_OK, _FAILED, _CONFIG = 0, 2, 3
_SINGLE_TARGET = frozenset(
    {("resource", "create"), ("resource", "deactivate"), ("client", "bind-resource"), ("client", "unbind-resource")}
)
_SELECTS_CLIENT = frozenset({"show", "deactivate", "bind-resource", "unbind-resource"})
_CLIENT_COLUMNS = (
    "client_uid, client_name, client_type, registration_source, is_active, enforce_access_gate"
)
_CLIENT_DETAIL = (
    "redirect_uris::text AS redirect_uris, default_scopes::text AS default_scopes, "
    "allowed_grant_types::text AS allowed_grant_types, token_endpoint_auth_method"
)

#: Audit records collected by a command, emitted after its transactions ended.
_Audit = list[tuple[str, dict[str, Any]]]


class _Refused(Exception):
    """An operator request that cannot be applied. The message is safe to print."""


def _table(name: str) -> str:
    return qualified(AUTH_DB_SCHEMA, name)


def _say_error(message: str) -> None:
    print(f"navauth: {message}", file=sys.stderr)


def _print_record(record: dict[str, Any]) -> None:
    """Print one JSON line: registered names are untrusted and must stay escaped."""
    print(json.dumps(record, sort_keys=True))


def validate_resource_command(args: argparse.Namespace) -> None:
    """Check the selectors of an OAuth admin command before any connection is used.

    Raises:
        ValueError: A selector is missing or invalid. The message holds no secret.
    """
    tenant = args.tenant
    if isinstance(tenant, bool) or not isinstance(tenant, int) or tenant <= 0:
        raise ValueError("tenant must be a positive integer")
    operation = (args.command, args.action)
    if args.command == "client" and args.action in _SELECTS_CLIENT and not args.client_uid.strip():
        raise ValueError("client-uid must not be empty")
    if operation == ("resource", "create") and not args.name.strip():
        raise ValueError("name must not be empty")
    targets = getattr(args, "resource", None) or []
    if operation in _SINGLE_TARGET and len(targets) != 1:
        raise ValueError("exactly one --resource is required")
    for target in targets:
        if not conf.is_canonical_resource_uri(target):
            expected = target.rstrip("/")
            if conf.is_canonical_resource_uri(expected):
                raise ValueError(f"resource must not end with a slash; expected {expected}")
            raise ValueError("resource must be a canonical https URI")


async def _actor(conn: Any) -> str:
    """Return the authenticated database principal of the admin connection."""
    return str(await conn.fetchval("SELECT session_user") or "system")


async def _lock(conn: Any, tenant_id: int, resource: str, client_uid: str | None = None) -> None:
    """Take the exclusive transaction locks that issuers share: target first, then pair."""
    keys = [resource_lock_key(tenant_id, resource)]
    if client_uid is not None:
        keys.append(binding_lock_key(tenant_id, client_uid, resource))
    for key in keys:
        await conn.fetchval("SELECT pg_advisory_xact_lock($1::bigint)", key)


async def _registration(conn: Any, tenant_id: int, client_uid: str) -> Any:
    row = await conn.fetchrow(
        f"SELECT oauth_client_id, registration_source, is_active FROM {_table('oauth_clients')} "
        "WHERE client_uid = $1 AND client_id = $2",
        client_uid,
        tenant_id,
    )
    if row is None:
        raise _Refused("client not found in this tenant")
    return row


async def _resource(conn: Any, tenant_id: int, uri: str) -> Any:
    row = await conn.fetchrow(
        f"SELECT resource_id, is_active, cleanup_pending FROM {_table('oauth_resources')} "
        "WHERE tenant_id = $1 AND uri = $2",
        tenant_id,
        uri,
    )
    if row is None:
        raise _Refused("resource not found in this tenant")
    return row


async def _bindable_resource(conn: Any, tenant_id: int, uri: str) -> int:
    row = await _resource(conn, tenant_id, uri)
    if not row["is_active"] or row["cleanup_pending"]:
        raise _Refused("resource is inactive or has pending cleanup")
    return row["resource_id"]


async def _drain(tenant_id: int, resource: str, client_uid: str | None) -> tuple[int, int]:
    """Revoke the indexed credentials of a target and return the confirmed counts."""
    storage = AccessTokenStorage()
    try:
        return await storage.revoke_resource_tokens(tenant_id, resource, client_uid=client_uid)
    finally:
        await storage.redis.aclose()


def _report_pending(error: Exception) -> None:
    _say_error(
        f"cleanup pending ({type(error).__name__}); the denial stays in force, repeat the command to retry"
    )


# ---------------------------------------------------------------------------
# resource commands
# ---------------------------------------------------------------------------


async def _resource_create(conn: Any, args: argparse.Namespace, audit: _Audit) -> int:
    uri = args.resource[0]
    try:
        async with conn.transaction():
            actor = await _actor(conn)
            await _lock(conn, args.tenant, uri)
            resource_id = await conn.fetchval(
                f"INSERT INTO {_table('oauth_resources')} (tenant_id, uri, name, allow_device) "
                "VALUES ($1, $2, $3, $4) RETURNING resource_id",
                args.tenant,
                uri,
                args.name,
                args.allow_device,
            )
    except asyncpg.UniqueViolationError:
        raise _Refused("resource already exists in this tenant") from None
    except asyncpg.ForeignKeyViolationError:
        raise _Refused(f"tenant {args.tenant} does not exist") from None
    audit.append(("oauth.resource.created", {"outcome": "success", "resource_id": resource_id, "actor": actor}))
    print(f"resource created: {uri}")
    return _OK


async def _resource_list(conn: Any, args: argparse.Namespace, audit: _Audit) -> int:
    rows = await conn.fetch(
        f"SELECT uri, name, is_active, allow_device, cleanup_pending FROM {_table('oauth_resources')} "
        "WHERE tenant_id = $1 ORDER BY uri",
        args.tenant,
    )
    for row in rows:
        _print_record(
            {key: row[key] for key in ("uri", "name", "is_active", "allow_device", "cleanup_pending")}
        )
    return _OK


async def _resource_deactivate(conn: Any, args: argparse.Namespace, audit: _Audit) -> int:
    uri = args.resource[0]
    table = _table("oauth_resources")
    async with conn.transaction():
        actor = await _actor(conn)
        await _lock(conn, args.tenant, uri)
        row = await _resource(conn, args.tenant, uri)
        resource_id = row["resource_id"]
        done = not row["is_active"] and not row["cleanup_pending"]
        if not done:
            await conn.execute(
                f"UPDATE {table} SET is_active = false, cleanup_pending = true "
                "WHERE tenant_id = $1 AND resource_id = $2",
                args.tenant,
                resource_id,
            )
    if done:
        print(f"resource already inactive: {uri}")
        return _OK

    print(f"resource deactivated, cleanup started: {uri}")
    event = {"resource_id": resource_id, "actor": actor}
    try:
        jtis, refreshes = await _drain(args.tenant, uri, None)
        async with conn.transaction():
            await _lock(conn, args.tenant, uri)
            await conn.execute(
                f"UPDATE {table} SET cleanup_pending = false "
                "WHERE tenant_id = $1 AND resource_id = $2 AND is_active IS FALSE AND cleanup_pending",
                args.tenant,
                resource_id,
            )
            # Every pair of the target drained, so its pending unbinds are complete too.
            await conn.execute(
                f"UPDATE {_table('oauth_client_resources')} SET status = 'denied', changed_at = CURRENT_TIMESTAMP "
                "WHERE tenant_id = $1 AND resource_id = $2 AND status = 'revoking'",
                args.tenant,
                resource_id,
            )
    except Exception as error:  # pylint: disable=W0718
        audit.append(("oauth.resource.deactivated", {"outcome": "partial", **event}))
        _report_pending(error)
        return _FAILED
    audit.append(("oauth.resource.deactivated", {"outcome": "success", **event}))
    print(f"cleanup complete: access_tokens={jtis} refresh_tokens={refreshes}")
    return _OK


# ---------------------------------------------------------------------------
# client commands
# ---------------------------------------------------------------------------


async def _client_create(conn: Any, args: argparse.Namespace, audit: _Audit) -> int:
    client = args.oauth_client
    uris = sorted(set(args.resource))
    resource_ids: list[int] = []
    try:
        async with conn.transaction():
            # Read before the insert: nothing may follow it except the bindings.
            actor = await _actor(conn)
            for uri in uris:
                await _lock(conn, client.tenant_id, uri, client.client_id)
                resource_ids.append(await _bindable_resource(conn, client.tenant_id, uri))
            client_pk = await insert_oauth_client(conn, client)
            await insert_client_bindings(conn, client.tenant_id, client_pk, resource_ids, actor)
    except (ClientProvisioningError, _Refused):
        raise
    except Exception as error:  # pylint: disable=W0718
        # Only the class name: the database detail can echo the row, secret included.
        _say_error(f"oauth client insertion failed ({type(error).__name__})")
        return _FAILED

    # The registration is committed: only now may the credential be shown.
    print(f"client_id: {client.client_id}")
    if client.client_secret is not None:
        print(f"client_secret: {client.client_secret}")
    print(f"tenant: {client.tenant_id}")
    print(f"scopes: {', '.join(client.default_scopes)}")
    print(f"grant_types: {', '.join(client.allowed_grant_types)}")
    if uris:
        print(f"resources: {', '.join(uris)}")

    audit.append(
        (
            "oauth.client.registered",
            {
                "outcome": "success",
                "client_uid": client.client_id,
                "source": "static",
                "client_type": client.client_type,
                "grant_types": client.allowed_grant_types,
                "scopes": client.default_scopes,
                "redirect_uris": client.redirect_uris,
                "actor": actor,
            },
        )
    )
    for resource_id in resource_ids:
        audit.append(
            (
                "oauth.binding.granted",
                {"outcome": "success", "client_uid": client.client_id, "resource_id": resource_id, "actor": actor},
            )
        )
    return _OK


async def _client_list(conn: Any, args: argparse.Namespace, audit: _Audit) -> int:
    rows = await conn.fetch(
        f"SELECT {_CLIENT_COLUMNS} FROM {_table('oauth_clients')} WHERE client_id = $1 ORDER BY client_uid",
        args.tenant,
    )
    for row in rows:
        _print_record({key: row[key] for key in _CLIENT_COLUMNS.split(", ")})
    return _OK


async def _client_show(conn: Any, args: argparse.Namespace, audit: _Audit) -> int:
    # An explicit column list: the secret and its hash are never selected.
    row = await conn.fetchrow(
        f"SELECT oauth_client_id, {_CLIENT_COLUMNS}, {_CLIENT_DETAIL} FROM {_table('oauth_clients')} "
        "WHERE client_uid = $1 AND client_id = $2",
        args.client_uid,
        args.tenant,
    )
    if row is None:
        raise _Refused("client not found in this tenant")
    record = {key: row[key] for key in _CLIENT_COLUMNS.split(", ")}
    record["token_endpoint_auth_method"] = row["token_endpoint_auth_method"]
    for key in ("redirect_uris", "default_scopes", "allowed_grant_types"):
        record[key] = json.loads(row[key]) if row[key] else []
    bindings = await conn.fetch(
        f"SELECT r.uri, b.status FROM {_table('oauth_client_resources')} b "
        f"JOIN {_table('oauth_resources')} r ON r.tenant_id = b.tenant_id AND r.resource_id = b.resource_id "
        "WHERE b.tenant_id = $1 AND b.oauth_client_id = $2 ORDER BY r.uri",
        args.tenant,
        row["oauth_client_id"],
    )
    record["bindings"] = [{"resource": item["uri"], "status": item["status"]} for item in bindings]
    _print_record(record)
    return _OK


async def _client_deactivate(conn: Any, args: argparse.Namespace, audit: _Audit) -> int:
    async with conn.transaction():
        actor = await _actor(conn)
        targets = await conn.fetch(
            f"SELECT uri FROM {_table('oauth_resources')} WHERE tenant_id = $1 ORDER BY uri",
            args.tenant,
        )
        # Wait for in-flight issuance of this client on every target of the tenant.
        for target in targets:
            await _lock(conn, args.tenant, target["uri"], args.client_uid)
        row = await _registration(conn, args.tenant, args.client_uid)
        if row["is_active"]:
            await conn.execute(
                f"UPDATE {_table('oauth_clients')} SET is_active = false, updated_at = NOW() "
                "WHERE client_uid = $1 AND client_id = $2",
                args.client_uid,
                args.tenant,
            )
    if not row["is_active"]:
        print(f"client already inactive: {args.client_uid}")
        return _OK
    audit.append(
        (
            "oauth.client.deactivated",
            {"outcome": "success", "client_uid": args.client_uid, "changed_fields": ["is_active"], "actor": actor},
        )
    )
    print(f"client deactivated: {args.client_uid}")
    return _OK


async def _client_bind(conn: Any, args: argparse.Namespace, audit: _Audit) -> int:
    uri = args.resource[0]
    table = _table("oauth_client_resources")
    async with conn.transaction():
        actor = await _actor(conn)
        await _lock(conn, args.tenant, uri, args.client_uid)
        client = await _registration(conn, args.tenant, args.client_uid)
        if not client["is_active"]:
            raise _Refused("client is inactive")
        resource_id = await _bindable_resource(conn, args.tenant, uri)
        if client["registration_source"] == "dcr" and (args.tenant, uri) not in conf.OAUTH_DCR_ALLOWED_RESOURCES:
            raise _Refused("resource is outside the dynamic registration ceiling")
        status = await conn.fetchval(
            f"SELECT status FROM {table} WHERE tenant_id = $1 AND oauth_client_id = $2 AND resource_id = $3",
            args.tenant,
            client["oauth_client_id"],
            resource_id,
        )
        if status == "revoking":
            raise _Refused("cleanup is pending for this binding; repeat unbind-resource first")
        if status != "granted":
            await conn.execute(
                f"INSERT INTO {table} (tenant_id, oauth_client_id, resource_id, status, actor) "
                "VALUES ($1, $2, $3, 'granted', $4) ON CONFLICT (oauth_client_id, resource_id) "
                "DO UPDATE SET status = 'granted', actor = EXCLUDED.actor, changed_at = CURRENT_TIMESTAMP",
                args.tenant,
                client["oauth_client_id"],
                resource_id,
                actor,
            )
    if status == "granted":
        print(f"already bound: {args.client_uid} {uri}")
        return _OK
    audit.append(
        (
            "oauth.binding.granted",
            {"outcome": "success", "client_uid": args.client_uid, "resource_id": resource_id, "actor": actor},
        )
    )
    print(f"bound: {args.client_uid} {uri}")
    return _OK


async def _client_unbind(conn: Any, args: argparse.Namespace, audit: _Audit) -> int:
    uri = args.resource[0]
    table = _table("oauth_client_resources")
    async with conn.transaction():
        actor = await _actor(conn)
        await _lock(conn, args.tenant, uri, args.client_uid)
        client = await _registration(conn, args.tenant, args.client_uid)
        resource_id = (await _resource(conn, args.tenant, uri))["resource_id"]
        pair = (args.tenant, client["oauth_client_id"], resource_id)
        # changed_at identifies the pending withdrawal, so a retry keeps it.
        pending_since = await conn.fetchval(
            f"INSERT INTO {table} AS b (tenant_id, oauth_client_id, resource_id, status, actor) "
            "VALUES ($1, $2, $3, 'revoking', $4) ON CONFLICT (oauth_client_id, resource_id) "
            "DO UPDATE SET status = 'revoking', actor = EXCLUDED.actor, changed_at = CASE "
            "WHEN b.status = 'revoking' THEN b.changed_at ELSE CURRENT_TIMESTAMP END "
            "RETURNING changed_at",
            *pair,
            actor,
        )

    print(f"denial recorded, cleanup started: {args.client_uid} {uri}")
    event = {"client_uid": args.client_uid, "resource_id": resource_id, "actor": actor}
    try:
        jtis, refreshes = await _drain(args.tenant, uri, args.client_uid)
        async with conn.transaction():
            await _lock(conn, args.tenant, uri, args.client_uid)
            status = await conn.fetchval(
                f"UPDATE {table} SET status = 'denied', changed_at = CURRENT_TIMESTAMP "
                "WHERE tenant_id = $1 AND oauth_client_id = $2 AND resource_id = $3 "
                "AND status = 'revoking' AND changed_at = $4 RETURNING status",
                *pair,
                pending_since,
            )
            if status is None:
                # A concurrent retry of the same withdrawal may have finished it.
                status = await conn.fetchval(
                    f"SELECT status FROM {table} "
                    "WHERE tenant_id = $1 AND oauth_client_id = $2 AND resource_id = $3",
                    *pair,
                )
        if status != "denied":
            raise _Refused("the pending withdrawal changed")
    except Exception as error:  # pylint: disable=W0718
        audit.append(("oauth.binding.removed", {"outcome": "partial", **event}))
        _report_pending(error)
        return _FAILED
    audit.append(
        ("oauth.binding.removed", {"outcome": "success", **event, "jti_count": jtis, "refresh_count": refreshes})
    )
    print(f"cleanup complete: access_tokens={jtis} refresh_tokens={refreshes}")
    return _OK


_COMMANDS = {
    ("resource", "create"): _resource_create,
    ("resource", "list"): _resource_list,
    ("resource", "deactivate"): _resource_deactivate,
    ("client", "create"): _client_create,
    ("client", "list"): _client_list,
    ("client", "show"): _client_show,
    ("client", "deactivate"): _client_deactivate,
    ("client", "bind-resource"): _client_bind,
    ("client", "unbind-resource"): _client_unbind,
}


async def _emit_audit(tenant_id: int, audit: _Audit) -> None:
    """Write committed outcomes to the audit sinks and drain them before the process exits."""
    if not audit:
        return
    if not conf.ENABLE_AUDIT_LOG:
        _say_error("audit is disabled; this change has no audit record")
        return
    from navigator_auth.abac.audit import AuditLog  # pylint: disable=C0415

    try:
        sink = AuditLog()
        try:
            for name, fields in audit:
                await sink.log_oauth(
                    project_oauth_event(name, tenant_id, fields, fingerprint_key=conf.OAUTH_AUDIT_FINGERPRINT_KEY)
                )
        finally:
            await sink.aclose()
        lost = any(sink.oauth_stats().values())
    except Exception as error:  # pylint: disable=W0718
        logger.warning("OAuth admin audit failed: %s", type(error).__name__)
        lost = True
    if lost:
        # The committed change is kept.
        _say_error("audit delivery incomplete")


async def run_resource_command(conn: Any, args: argparse.Namespace) -> int:
    """Use admin transactions. Return 0 on success, 2 on failure or pending cleanup, 3 for configuration.

    Redact errors and never expose stored secrets. Retry pending work without undoing a denial.

    Args:
        conn: The raw asyncpg admin connection.
        args: Parsed ``navauth oauth2`` arguments. ``client create`` also needs the
            validated registration in ``args.oauth_client``.
    """
    try:
        validate_resource_command(args)
    except ValueError as error:
        _say_error(f"configuration error: {error}")
        return _CONFIG

    audit: _Audit = []
    try:
        code = await _COMMANDS[(args.command, args.action)](conn, args, audit)
    except (_Refused, ClientProvisioningError) as error:
        _say_error(str(error))
        code = _FAILED
    except Exception as error:  # pylint: disable=W0718
        # Only the class name: a database error detail can echo the row.
        _say_error(f"oauth2 {args.command} {args.action} failed ({type(error).__name__})")
        code = _FAILED
    await _emit_audit(args.tenant, audit)
    return code
