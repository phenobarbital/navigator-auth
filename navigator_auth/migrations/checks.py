"""Prerequisite and completion checks for migration files (FEAT-110, spec M2 completion contract).

Read-only: every function here runs catalog queries only. ``runner.upgrade()`` calls
``check_prerequisites`` before a file's SQL and ``check_postconditions`` after it, inside
the file's transaction, so an unmet condition rolls the file back and leaves it pending.
"""

from __future__ import annotations

import logging
from typing import Any

from ..conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from ..mfa.migrations import MFA_TABLES
from .catalog import MigrationFile
from .runner import MigrationError, ledger_name, quote_ident

logger = logging.getLogger("navigator.migrations")

RELEASED_SCHEMA = "auth"

OAUTH2_FILE = ("oauth2", "001_oauth2_schema.sql")
OAUTH_CLIENTS_FILE = ("oauth2", "002_oauth_clients.sql")
OAUTH_RESOURCES_FILE = ("oauth2", "003_oauth_resources.sql")
OAUTH_CLIENTS_DROPPED_COLUMNS: tuple[str, ...] = (
    "client_secret",
    "client_type",
    "redirect_uris",
    "default_scopes",
    "allowed_grant_types",
    "token_endpoint_auth_method",
    "registration_source",
    "enforce_access_gate",
    "user_id",
    "expiration_date",
    "policy_uri",
    "client_logo_uri",
)
OAUTH_CLIENTS_FOREIGN_KEYS: tuple[tuple[str, str, str], ...] = (
    ("oauth_clients", "client_id", "clients"),
    ("oauth_clients", "user_id", AUTH_USERS_TABLE),
    ("oauth_refresh_tokens", "client_id", "oauth_clients"),
    ("oauth_access_tokens", "client_id", "oauth_clients"),
    ("oauth_device_codes", "client_id", "oauth_clients"),
    ("client_access", "client_id", "oauth_clients"),
)
OAUTH_CLIENTS_INDEXES: tuple[str, ...] = (
    "idx_oauth_clients_client",
    "idx_oauth_clients_registration_source",
)
OAUTH2_TABLES: tuple[str, ...] = (
    "oauth_refresh_tokens",
    "oauth_grants",
    "oauth_access_tokens",
    "oauth_device_codes",
    "client_access",
)
OAUTH2_CLIENT_COLUMNS: tuple[str, ...] = (
    "client",
    "client_name",
    "client_type",
    "client_secret",
    "redirect_uris",
    "policy_uri",
    "client_logo_uri",
    "user_id",
    "default_scopes",
    "allowed_grant_types",
    "is_active",
    "expiration_date",
    "created_at",
    "updated_at",
    "client_uid",
    "token_endpoint_auth_method",
    "registration_source",
    "enforce_access_gate",
)
OAUTH2_NOT_NULL: tuple[tuple[str, str], ...] = (("clients", "client_name"), ("clients", "client_uid"))
OAUTH2_NULLABLE: tuple[tuple[str, str], ...] = (("clients", "client_secret"), ("clients", "user_id"))
OAUTH2_UNIQUE: tuple[tuple[str, str], ...] = (("clients", "client_uid"),)
OAUTH2_FOREIGN_KEYS: tuple[tuple[str, str, str], ...] = (
    ("clients", "user_id", AUTH_USERS_TABLE),
    ("oauth_refresh_tokens", "client_id", "clients"),
    ("oauth_refresh_tokens", "user_id", AUTH_USERS_TABLE),
    ("oauth_grants", "user_id", AUTH_USERS_TABLE),
    ("oauth_access_tokens", "user_id", AUTH_USERS_TABLE),
    ("oauth_access_tokens", "client_id", "clients"),
    ("oauth_device_codes", "client_id", "clients"),
    ("oauth_device_codes", "user_id", AUTH_USERS_TABLE),
    ("client_access", "user_id", AUTH_USERS_TABLE),
    ("client_access", "client_id", "clients"),
    ("client_access", "granted_by", AUTH_USERS_TABLE),
)
OAUTH2_INDEXES: tuple[str, ...] = (
    "idx_oauth_refresh_tokens_user",
    "idx_oauth_refresh_tokens_client",
    "idx_oauth_refresh_tokens_parent",
    "idx_oauth_grants_user",
    "idx_oauth_access_tokens_jti",
    "idx_oauth_access_tokens_user",
    "idx_oauth_device_codes_device_code",
    "idx_oauth_device_codes_user_code",
    "idx_oauth_device_codes_client",
    "idx_oauth_device_codes_status_expires",
    "idx_clients_registration_source",
    "uq_client_access_user_client",
    "uq_client_access_user_client_uid",
    "idx_client_access_client_uid",
    "idx_client_access_client_status",
)

#: Platform tables read by ``auth.vw_users``; identity 008 is a no-op unless all exist.
VW_USERS_BASE_TABLES: tuple[str, ...] = (
    "users",
    "groups",
    "user_groups",
    "programs",
    "program_groups",
    "organizations",
    "organization_users",
)

_COLUMN_SQL = (
    "SELECT a.attnotnull FROM pg_attribute a "
    "WHERE a.attrelid = to_regclass($1) AND a.attname = $2 AND a.attnum > 0 AND NOT a.attisdropped"
)
_UNIQUE_SQL = (
    "SELECT EXISTS (SELECT 1 FROM pg_index i "
    "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0] "
    "WHERE i.indrelid = to_regclass($1) AND i.indisunique AND i.indnkeyatts = 1 "
    "AND i.indpred IS NULL AND a.attname = $2)"
)
_PARTIAL_INDEX_SQL = (
    "SELECT i.indisunique, i.indisvalid, i.indnatts, a.attname, pg_get_expr(i.indpred, i.indrelid) AS predicate "
    "FROM pg_index i LEFT JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0] "
    "WHERE i.indexrelid = to_regclass($1) AND i.indrelid = to_regclass($2)"
)
_ORDERED_INDEX_SQL = (
    "SELECT i.indisunique, i.indisvalid, i.indpred IS NULL AS unfiltered, i.indnkeyatts, i.indnatts, "
    "ARRAY(SELECT a.attname FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) "
    "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum "
    "WHERE k.ord <= i.indnkeyatts ORDER BY k.ord) AS columns "
    "FROM pg_index i "
    "WHERE i.indexrelid = to_regclass($1) AND i.indrelid = to_regclass($2)"
)
_FK_SQL = (
    "SELECT EXISTS (SELECT 1 FROM pg_constraint c "
    "JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey) "
    "WHERE c.contype = 'f' AND c.conrelid = to_regclass($1) AND c.confrelid = to_regclass($2) "
    "AND a.attname = $3)"
)
_TABLE_SQL = "SELECT EXISTS (SELECT 1 FROM pg_class WHERE oid = to_regclass($1) AND relkind = 'r')"
_RESOURCE_COLUMNS_SQL = """
    SELECT a.attname, format_type(a.atttypid, a.atttypmod) AS data_type,
           a.attnotnull, a.attcollation = 'pg_catalog."C"'::regcollation AS byte_collation,
           pg_get_expr(d.adbin, d.adrelid) AS default_sql
    FROM pg_attribute a
    LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
    WHERE a.attrelid = to_regclass($1) AND a.attnum > 0 AND NOT a.attisdropped
"""
_RESOURCE_CONSTRAINTS_SQL = """
    SELECT c.contype::text AS kind, c.confdeltype::text AS on_delete,
           c.confupdtype::text AS on_update,
           pg_get_expr(c.conbin, c.conrelid) AS check_sql,
           CASE WHEN n.nspname = $2 THEN ref.relname END AS reference_table,
           ARRAY(SELECT a.attname FROM unnest(c.conkey) WITH ORDINALITY AS k(num, ord)
                 JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.num
                 ORDER BY k.ord) AS columns,
           ARRAY(SELECT a.attname FROM unnest(c.confkey) WITH ORDINALITY AS k(num, ord)
                 JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.num
                 ORDER BY k.ord) AS reference_columns
    FROM pg_constraint c
    LEFT JOIN pg_class ref ON ref.oid = c.confrelid
    LEFT JOIN pg_namespace n ON n.oid = ref.relnamespace
    LEFT JOIN pg_index i ON i.indexrelid = c.conindid
    WHERE c.conrelid = to_regclass($1) AND c.convalidated AND NOT c.condeferrable
      AND (c.contype NOT IN ('p', 'u') OR i.indisvalid)
"""
_RESOURCE_URI_CHECK = (
    "(uri ~ '^https://[^/[:space:][:cntrl:]@*?#]+(/[^[:space:][:cntrl:]@*?#]*" "[^/[:space:][:cntrl:]@*?#])?$'::text)"
)


def qualified(schema: str, name: str) -> str:
    """Return ``\"schema\".\"name\"`` with both parts quoted."""
    return f"{quote_ident(schema)}.{quote_ident(name)}"


async def relation_exists(conn: Any, schema: str, name: str) -> bool:
    """Return whether ``schema.name`` resolves with ``to_regclass``."""
    return bool(await conn.fetchval("SELECT to_regclass($1) IS NOT NULL", qualified(schema, name)))


async def column_not_null(conn: Any, schema: str, table: str, column: str) -> bool | None:
    """Return a column's ``attnotnull``, or ``None`` when it is absent."""
    row = await conn.fetchrow(_COLUMN_SQL, qualified(schema, table), column)
    return None if row is None else bool(row["attnotnull"])


async def has_unique_on(conn: Any, schema: str, table: str, column: str) -> bool:
    """Return whether a non-partial, single-column unique index exists."""
    return bool(await conn.fetchval(_UNIQUE_SQL, qualified(schema, table), column))


async def has_foreign_key(conn: Any, schema: str, table: str, column: str, ref_table: str) -> bool:
    """Return whether a foreign key references ``schema.ref_table``."""
    return bool(await conn.fetchval(_FK_SQL, qualified(schema, table), qualified(schema, ref_table), column))


def prerequisite_tables(migration_set: str) -> tuple[tuple[str, str], ...]:
    """Return ``(schema, table)`` base tables needed by a migration set."""
    if migration_set == "vault":
        return ((RELEASED_SCHEMA, "users"),)
    if migration_set == "identity":
        return ((RELEASED_SCHEMA, "user_identities"),)
    if migration_set == "passkey":
        return ((AUTH_DB_SCHEMA, AUTH_USERS_TABLE),)
    if migration_set == "oauth2":
        return ((AUTH_DB_SCHEMA, AUTH_USERS_TABLE), (AUTH_DB_SCHEMA, "clients"), (AUTH_DB_SCHEMA, "policies"))
    if migration_set == "mfa":
        return ((AUTH_DB_SCHEMA, AUTH_USERS_TABLE),)
    return ()


async def check_prerequisites(conn: Any, file: MigrationFile) -> None:
    """Raise ``MigrationError`` naming every absent base table for ``file``."""
    missing = [
        f"{schema}.{table}"
        for schema, table in prerequisite_tables(file.migration_set)
        if not await relation_exists(conn, schema, table)
    ]
    if missing:
        raise MigrationError(
            f"{file.migration_set}/{file.filename}: missing base table(s) {', '.join(missing)}; "
            "base tables are provisioned by the Navigator platform"
        )
    # 002 drops what 001 verifies, and 003 adds tenant keys to the resulting registrations.
    key = (file.migration_set, file.filename)
    previous = {OAUTH_CLIENTS_FILE: OAUTH2_FILE, OAUTH_RESOURCES_FILE: OAUTH_CLIENTS_FILE}.get(key)
    if previous and not await conn.fetchval(
        f"SELECT EXISTS (SELECT 1 FROM {ledger_name()} WHERE migration_set = $1 AND filename = $2)",
        *previous,
    ):
        raise MigrationError(f"{'/'.join(key)}: {'/'.join(previous)} has not been applied")
    if key == OAUTH_RESOURCES_FILE and not await conn.fetchval(_TABLE_SQL, qualified(AUTH_DB_SCHEMA, "oauth_clients")):
        raise MigrationError(f"{'/'.join(key)}: {AUTH_DB_SCHEMA}.oauth_clients is missing or is not a table")


async def _oauth2_unmet(conn: Any) -> list[str]:
    """Return every unmet OAuth2 schema-completion condition."""
    unmet = await _tables_unmet(conn, AUTH_DB_SCHEMA, OAUTH2_TABLES)
    columns: dict[tuple[str, str], bool | None] = {}

    for column in OAUTH2_CLIENT_COLUMNS:
        state = await column_not_null(conn, AUTH_DB_SCHEMA, "clients", column)
        columns[("clients", column)] = state
        if state is None:
            unmet.append(f"clients.{column} is missing")

    scopes_state = await column_not_null(conn, AUTH_DB_SCHEMA, "policies", "scopes")
    columns[("policies", "scopes")] = scopes_state
    if scopes_state is None:
        unmet.append("policies.scopes is missing")

    for table, column in OAUTH2_NOT_NULL:
        state = columns[(table, column)]
        if state is False:
            unmet.append(f"{table}.{column} is nullable (backfill {column}, then re-run)")

    for table, column in OAUTH2_NULLABLE:
        state = columns[(table, column)]
        if state is True:
            unmet.append(f"{table}.{column} is not nullable")

    for table, column in OAUTH2_UNIQUE:
        if not await has_unique_on(conn, AUTH_DB_SCHEMA, table, column):
            unmet.append(f"{table}.{column} is not uniquely constrained")

    for table, column, ref_table in OAUTH2_FOREIGN_KEYS:
        if not await has_foreign_key(conn, AUTH_DB_SCHEMA, table, column, ref_table):
            unmet.append(f"{table}.{column} is missing foreign key to {ref_table}")

    for index in OAUTH2_INDEXES:
        if not await relation_exists(conn, AUTH_DB_SCHEMA, index):
            unmet.append(f"index {index} is missing")
    return unmet


async def _oauth_clients_unmet(conn: Any) -> list[str]:
    """Return every unmet condition of oauth2/002.

    Unmet when: oauth_clients is missing; oauth_clients.client_uid has no
    single-column unique index; oauth_clients.client_id or .client_uid is
    nullable; a column of OAUTH_CLIENTS_DROPPED_COLUMNS still exists on clients;
    a foreign key of OAUTH_CLIENTS_FOREIGN_KEYS is missing; one of the four token
    tables still has a foreign key from client_id to clients; an index of
    OAUTH_CLIENTS_INDEXES is missing. Read-only: catalog queries through
    column_not_null / has_unique_on / has_foreign_key / relation_exists.
    """
    unmet: list[str] = []

    if not await relation_exists(conn, AUTH_DB_SCHEMA, "oauth_clients"):
        unmet.append("oauth_clients is missing")

    if not await has_unique_on(conn, AUTH_DB_SCHEMA, "oauth_clients", "client_uid"):
        unmet.append("oauth_clients.client_uid is not uniquely constrained")

    for column in ("client_id", "client_uid"):
        state = await column_not_null(conn, AUTH_DB_SCHEMA, "oauth_clients", column)
        if state is not True:
            unmet.append(f"oauth_clients.{column} is missing or nullable")

    for column in OAUTH_CLIENTS_DROPPED_COLUMNS:
        if await column_not_null(conn, AUTH_DB_SCHEMA, "clients", column) is not None:
            unmet.append(f"clients.{column} remains")

    for table, column, ref_table in OAUTH_CLIENTS_FOREIGN_KEYS:
        if not await has_foreign_key(conn, AUTH_DB_SCHEMA, table, column, ref_table):
            unmet.append(f"{table}.{column} is missing foreign key to {ref_table}")

    for table, column, _ in OAUTH_CLIENTS_FOREIGN_KEYS[-4:]:
        if await has_foreign_key(conn, AUTH_DB_SCHEMA, table, column, "clients"):
            unmet.append(f"{table}.{column} still has foreign key to clients")

    for index in OAUTH_CLIENTS_INDEXES:
        if not await relation_exists(conn, AUTH_DB_SCHEMA, index):
            unmet.append(f"index {index} is missing")
    return unmet


async def _oauth_resource_columns_unmet(
    conn: Any,
    table: str,
    expected: dict[str, tuple[str, str | None]],
) -> list[str]:
    """Verify the resource registry's required column definitions."""
    rows = await conn.fetch(_RESOURCE_COLUMNS_SQL, table)
    columns = {row["attname"]: row for row in rows}
    unmet = []
    for column, (data_type, default) in expected.items():
        row = columns.get(column)
        if row is None or not (
            row["data_type"] == data_type
            and row["attnotnull"]
            and row["default_sql"] == default
            and (column != "uri" or row["byte_collation"])
        ):
            unmet.append(f"{table}.{column} is missing or has the wrong definition")
    return unmet


async def _oauth_resources_unmet(conn: Any) -> list[str]:
    """Verify the tenant registry and binding keys before 003 is recorded."""
    resources = qualified(AUTH_DB_SCHEMA, "oauth_resources")
    bindings = qualified(AUTH_DB_SCHEMA, "oauth_client_resources")
    tables = (resources, bindings)
    unmet = [f"{table} is missing or is not a table" for table in tables if not await conn.fetchval(_TABLE_SQL, table)]
    if unmet:
        return unmet

    serial_default = await conn.fetchval(
        "SELECT format('nextval(%L::regclass)', " "to_regclass(pg_get_serial_sequence($1, 'resource_id'))::text)",
        resources,
    )
    unmet.extend(
        await _oauth_resource_columns_unmet(
            conn,
            resources,
            {
                "resource_id": ("bigint", serial_default),
                "tenant_id": ("integer", None),
                "uri": ("text", None),
                "name": ("text", None),
                "is_active": ("boolean", "true"),
                "allow_device": ("boolean", "false"),
                "cleanup_pending": ("boolean", "false"),
            },
        )
    )
    unmet.extend(
        await _oauth_resource_columns_unmet(
            conn,
            bindings,
            {
                "tenant_id": ("integer", None),
                "oauth_client_id": ("bigint", None),
                "resource_id": ("bigint", None),
                "status": ("text", None),
                "actor": ("text", None),
                "changed_at": ("timestamp with time zone", "CURRENT_TIMESTAMP"),
            },
        )
    )

    for table, keys, foreign_keys, checks in (
        (
            resources,
            {("p", ("resource_id",)), ("u", ("tenant_id", "resource_id")), ("u", ("tenant_id", "uri"))},
            {(("tenant_id",), "clients", ("client_id",), "a", "a")},
            {"(btrim(name) <> ''::text)", _RESOURCE_URI_CHECK},
        ),
        (
            bindings,
            {("p", ("oauth_client_id", "resource_id"))},
            {
                (("tenant_id", "resource_id"), "oauth_resources", ("tenant_id", "resource_id"), "a", "a"),
                (("tenant_id", "oauth_client_id"), "oauth_clients", ("client_id", "oauth_client_id"), "c", "a"),
            },
            {"(status = ANY (ARRAY['granted'::text, 'denied'::text, 'revoking'::text]))"},
        ),
    ):
        constraints = await conn.fetch(_RESOURCE_CONSTRAINTS_SQL, table, AUTH_DB_SCHEMA)
        if keys - {(row["kind"], tuple(row["columns"])) for row in constraints}:
            unmet.append(f"{table} is missing a primary or unique key")
        actual_foreign_keys = {
            (
                tuple(row["columns"]),
                row["reference_table"],
                tuple(row["reference_columns"]),
                row["on_delete"],
                row["on_update"],
            )
            for row in constraints
            if row["kind"] == "f"
        }
        if foreign_keys - actual_foreign_keys:
            unmet.append(f"{table} is missing an ordered tenant foreign key")
        if checks - {row["check_sql"] for row in constraints if row["kind"] == "c"}:
            unmet.append(f"{table} is missing a required check constraint")

    for index_name, table, columns, unique in (
        (
            "oauth_clients_tenant_registration",
            qualified(AUTH_DB_SCHEMA, "oauth_clients"),
            ("client_id", "oauth_client_id"),
            True,
        ),
        ("oauth_bindings_by_target", bindings, ("tenant_id", "resource_id"), False),
    ):
        index = await conn.fetchrow(_ORDERED_INDEX_SQL, qualified(AUTH_DB_SCHEMA, index_name), table)
        if index is None or not (
            index["indisvalid"]
            and index["unfiltered"]
            and index["indisunique"] == unique
            and index["indnkeyatts"] == index["indnatts"] == len(columns)
            and tuple(index["columns"]) == columns
        ):
            unmet.append(f"index {index_name} is missing or has the wrong definition")

    # tgtype 17 is AFTER UPDATE FOR EACH ROW.
    if not await conn.fetchval(
        "SELECT EXISTS (SELECT 1 FROM pg_trigger "
        "WHERE tgrelid = to_regclass($1) AND tgfoid = to_regprocedure($2) "
        "AND tgname = 'oauth_resource_keep_identity' AND tgtype = 17 "
        "AND tgenabled IN ('O', 'A') AND tgattr = ''::int2vector AND tgqual IS NULL)",
        resources,
        f"{qualified(AUTH_DB_SCHEMA, 'oauth_resource_keep_identity')}()",
    ):
        unmet.append(f"{resources} lacks the tenant and URI immutability trigger")
    return unmet


async def _identity_006_unmet(conn: Any) -> list[str]:
    """Return an error when ``auth.user_identities.uid`` remains."""
    uid_state = await column_not_null(conn, RELEASED_SCHEMA, "user_identities", "uid")
    if uid_state is None:
        return []
    return [
        "auth.user_identities.uid remains; repair missing identity_id, dependent objects, or duplicate identifiers and re-run"
    ]


async def _identity_008_unmet(conn: Any) -> list[str]:
    """Return an error when ``auth.vw_users`` lacks what the login reads.

    Absent platform tables are fine: that database does not use the view.
    """
    if await _tables_unmet(conn, RELEASED_SCHEMA, VW_USERS_BASE_TABLES):
        return []
    unmet = await _tables_unmet(conn, RELEASED_SCHEMA, ("user_attributes", "vw_users"))
    if not unmet and await column_not_null(conn, RELEASED_SCHEMA, "vw_users", "organizations") is None:
        unmet.append(
            "auth.vw_users exists without an organizations column; it is customised by this deployment and is "
            "never replaced: append the column to its own definition and re-run"
        )
    return unmet


async def _identity_010_unmet(conn: Any) -> list[str]:
    """Return what migration 010 left undone on an existing ``auth.api_keys``."""
    unmet: list[str] = []
    if await column_not_null(conn, "auth", "api_keys", "rotated_from") is None:
        unmet.append("auth.api_keys.rotated_from is missing")
    index = await conn.fetchrow(
        _PARTIAL_INDEX_SQL, qualified("auth", "uq_api_keys_rotated_from"), qualified("auth", "api_keys")
    )
    if index is None or not (
        index["indisunique"]
        and index["indisvalid"]
        and index["indnatts"] == 1
        and index["attname"] == "rotated_from"
        and index["predicate"] == "(rotated_from IS NOT NULL)"
    ):
        unmet.append("index uq_api_keys_rotated_from is missing or has the wrong definition")
    return unmet


async def _identity_012_unmet(conn: Any) -> list[str]:
    """Return what migration 012 left undone on an existing ``auth.api_keys``."""
    if await column_not_null(conn, "auth", "api_keys", "jti") is None:
        return ["auth.api_keys.jti is missing"]
    return []


async def _identity_011_unmet(conn: Any) -> list[str]:
    """Return what migration 011 left undone on ``auth.user_identities``."""
    unmet: list[str] = []
    if await column_not_null(conn, "auth", "user_identities", "azure_tenant_id") is None:
        unmet.append("auth.user_identities.azure_tenant_id is missing")
    index = await conn.fetchrow(
        _ORDERED_INDEX_SQL,
        qualified("auth", "idx_user_identities_azure_resource"),
        qualified("auth", "user_identities"),
    )
    expected_columns = ("auth_provider", "azure_tenant_id", "provider_user_id")
    if index is None or not (
        index["indisvalid"]
        and index["unfiltered"]
        and index["indnkeyatts"] == 3
        and index["indnatts"] == 3
        and tuple(index["columns"]) == expected_columns
    ):
        unmet.append("index idx_user_identities_azure_resource is missing or has the wrong definition")
    return unmet


async def _tables_unmet(conn: Any, schema: str, tables: tuple[str, ...]) -> list[str]:
    """Return names of tables absent from ``schema``."""
    return [f"{schema}.{table} is missing" for table in tables if not await relation_exists(conn, schema, table)]


async def check_postconditions(conn: Any, file: MigrationFile) -> None:
    """Raise ``MigrationError`` naming every unmet completion condition of ``file``."""
    key = (file.migration_set, file.filename)
    unmet: list[str] = []
    if key == ("vault", "001_create_vault_tables.sql"):
        unmet = await _tables_unmet(
            conn,
            RELEASED_SCHEMA,
            ("user_vault_secrets", "user_vault_audit", "vault_key_registry"),
        )
    elif key == ("passkey", "001_passkey_credentials.sql"):
        unmet = await _tables_unmet(conn, AUTH_DB_SCHEMA, ("user_passkey_handles", "user_credentials"))
    elif key == ("identity", "006_identity_drop_legacy_uid.sql"):
        unmet = await _identity_006_unmet(conn)
    elif key == ("identity", "007_public_api_keys_expiration.sql"):
        # An absent table is fine: it belongs to the platform and is optional.
        if (
            await relation_exists(conn, "public", "api_keys")
            and await column_not_null(conn, "public", "api_keys", "expiration") is None
        ):
            unmet = ["public.api_keys.expiration is missing"]
    elif key == ("identity", "009_api_keys_expiration.sql"):
        # An absent table is fine: it belongs to the platform and is optional.
        if (
            await relation_exists(conn, "auth", "api_keys")
            and await column_not_null(conn, "auth", "api_keys", "expires_at") is None
        ):
            unmet = ["auth.api_keys.expires_at is missing"]
    elif key == ("identity", "012_api_keys_jti.sql"):
        # An absent table is fine: it belongs to the platform and is optional.
        if await relation_exists(conn, "auth", "api_keys"):
            unmet = await _identity_012_unmet(conn)
    elif key == ("identity", "011_azure_identity_tenant.sql"):
        unmet = await _identity_011_unmet(conn)
    elif key == ("identity", "010_api_keys_rotation.sql"):
        # An absent table is fine: it belongs to the platform and is optional.
        if await relation_exists(conn, "auth", "api_keys"):
            unmet = await _identity_010_unmet(conn)
    elif key == ("identity", "008_vw_users.sql"):
        unmet = await _identity_008_unmet(conn)
    elif key == OAUTH2_FILE:
        unmet = await _oauth2_unmet(conn)
    elif key == OAUTH_CLIENTS_FILE:
        unmet = await _oauth_clients_unmet(conn)
    elif key == OAUTH_RESOURCES_FILE:
        unmet = await _oauth_resources_unmet(conn)
    elif key == ("mfa", "001_mfa_tables.sql"):
        unmet = await _tables_unmet(conn, AUTH_DB_SCHEMA, MFA_TABLES[:-1])
    elif key == ("mfa", "002_mfa_secrets.sql"):
        unmet = await _tables_unmet(conn, AUTH_DB_SCHEMA, MFA_TABLES[-1:])

    if unmet:
        raise MigrationError(f"{file.migration_set}/{file.filename} incomplete: {'; '.join(unmet)}")
