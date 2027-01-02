"""Build and persist an operator-provisioned OAuth2 registration."""

import json
from collections.abc import Sequence
from typing import Any, Optional
from urllib.parse import urlparse

import asyncpg

from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.migrations.checks import qualified

from .dcr import DCRError, generate_client_secret, generate_client_uid, validate_redirect_uri
from .metadata import DEFAULT_GRANT_TYPES_SUPPORTED
from .models import OAuthClient, OauthUser


class ClientProvisioningError(ValueError):
    """The requested client definition is invalid, or its tenant does not exist."""


def _check_redirect_uri(uri: str) -> None:
    """Apply the registration rules, also admitting native-app schemes (RFC 8252 §7.1).

    Raises:
        ClientProvisioningError: the URI is not acceptable.
    """
    parsed = urlparse(uri)
    # A private-use scheme is a reverse domain name, so it contains a dot.
    if "." in parsed.scheme and not parsed.fragment and "*" not in uri:
        return
    try:
        validate_redirect_uri(uri)
    except DCRError as error:
        raise ClientProvisioningError(error.description) from error


def build_static_client(
    *,
    tenant_id: int,
    client_name: str,
    scopes: Sequence[str],
    redirect_uris: Sequence[str] = (),
    grant_types: Sequence[str] = ("authorization_code", "refresh_token"),
    public: bool = False,
    user_id: Optional[int] = None,
    enforce_access_gate: bool = False,
) -> OAuthClient:
    """Validate the definition and return an unsaved static client.

    Raises:
        ClientProvisioningError: a validation rule of this module fails.
    """
    if isinstance(tenant_id, bool) or not isinstance(tenant_id, int) or tenant_id <= 0:
        raise ClientProvisioningError("tenant must be a positive integer")
    if not isinstance(client_name, str) or not client_name.strip():
        raise ClientProvisioningError("name must not be empty")
    if (
        isinstance(scopes, str)
        or not scopes
        or any(not isinstance(scope, str) or not scope.strip() for scope in scopes)
    ):
        raise ClientProvisioningError("at least one non-empty scope is required")
    if any(any(char.isspace() for char in scope) for scope in scopes):
        raise ClientProvisioningError("a scope must not contain whitespace; repeat --scope for each one")
    if isinstance(redirect_uris, str):
        raise ClientProvisioningError("redirect-uri must be repeated for each URI")
    if isinstance(grant_types, str) or not grant_types:
        raise ClientProvisioningError("at least one grant type is required")

    scope_values = list(scopes)
    redirect_values = list(redirect_uris)
    grant_values = list(grant_types)
    unsupported = [grant for grant in grant_values if grant not in DEFAULT_GRANT_TYPES_SUPPORTED]
    if unsupported:
        raise ClientProvisioningError(f"unsupported grant type: {unsupported[0]}")
    for uri in redirect_values:
        _check_redirect_uri(uri)
    if "authorization_code" in grant_values and not redirect_values:
        raise ClientProvisioningError("authorization_code requires at least one redirect URI")
    if public and "client_credentials" in grant_values:
        raise ClientProvisioningError("public clients cannot use client_credentials")

    client_uid = generate_client_uid()
    client_secret = None if public else generate_client_secret()
    user = None
    if user_id is not None:
        user = OauthUser(
            user_id=user_id,
            username=f"user_{user_id}",
            given_name="Unknown",
            family_name="Unknown",
        )

    return OAuthClient(
        client_id=client_uid,
        tenant_id=tenant_id,
        client_name=client_name,
        client_secret=client_secret,
        client_type="public" if public else "confidential",
        redirect_uris=redirect_values,
        default_scopes=scope_values,
        allowed_grant_types=grant_values,
        token_endpoint_auth_method="none" if public else "client_secret_post",
        registration_source="static",
        user=user,
        enforce_access_gate=enforce_access_gate,
    )


async def insert_oauth_client(conn: Any, client: OAuthClient) -> int:
    """Insert ``client`` into oauth_clients on a raw asyncpg connection.

    Nothing is committed here: the caller's transaction also holds the bindings.

    Returns:
        The registration primary key, ``oauth_client_id``.

    Raises:
        ClientProvisioningError: the tenant or the user does not exist.
    """
    table = qualified(AUTH_DB_SCHEMA, "oauth_clients")
    sql = f"""
        INSERT INTO {table} (
            client_uid, client_id, client_name, client_secret, client_type,
            redirect_uris, default_scopes, allowed_grant_types,
            token_endpoint_auth_method, registration_source, user_id,
            enforce_access_gate
        ) VALUES (
            $1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8::jsonb,
            $9, $10, $11, $12
        )
        RETURNING oauth_client_id
    """
    try:
        result = await conn.fetchval(
            sql,
            client.client_id,
            client.tenant_id,
            client.client_name,
            client.client_secret,
            client.client_type,
            json.dumps(client.redirect_uris),
            json.dumps(client.default_scopes),
            json.dumps(client.allowed_grant_types),
            client.token_endpoint_auth_method,
            client.registration_source,
            client.user.user_id if client.user else None,
            client.enforce_access_gate,
        )
    except asyncpg.ForeignKeyViolationError as error:
        constraint_name = getattr(error, "constraint_name", None)
        if constraint_name == "oauth_clients_client_id_fkey" or 'constraint "oauth_clients_client_id_fkey"' in str(
            error
        ):
            raise ClientProvisioningError(f"tenant {client.tenant_id} does not exist") from error
        if constraint_name == "oauth_clients_user_id_fkey" or 'constraint "oauth_clients_user_id_fkey"' in str(error):
            raise ClientProvisioningError(f"user {client.user.user_id} does not exist") from error
        raise

    if result is None:
        raise ClientProvisioningError("client insertion did not return an id")
    return int(result)


async def insert_client_bindings(
    conn: Any, tenant_id: int, oauth_client_id: int, resource_ids: Sequence[int], actor: str
) -> None:
    """Grant validated resources to a new registration inside the caller's transaction.

    Args:
        conn: The connection that inserted the registration.
        tenant_id: Tenant that owns the registration and every resource.
        oauth_client_id: Key returned by :func:`insert_oauth_client`.
        resource_ids: Resources already checked and locked by the caller.
        actor: Authenticated database principal.
    """
    table = qualified(AUTH_DB_SCHEMA, "oauth_client_resources")
    for resource_id in resource_ids:
        await conn.execute(
            f"INSERT INTO {table} (tenant_id, oauth_client_id, resource_id, status, actor) "
            "VALUES ($1, $2, $3, 'granted', $4)",
            tenant_id,
            oauth_client_id,
            resource_id,
            actor,
        )
