"""Tests for migration prerequisites and completion checks."""

from pathlib import Path

import pytest

from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from navigator_auth.mfa.migrations import MFA_TABLES
from navigator_auth.migrations.catalog import MigrationFile, set_dir
from navigator_auth.migrations.checks import (
    OAUTH2_INDEXES,
    OAUTH2_TABLES,
    check_postconditions,
    check_prerequisites,
    prerequisite_tables,
)
from navigator_auth.migrations.runner import MigrationError


def _file(migration_set: str, filename: str) -> MigrationFile:
    """Create a migration file model that need not exist on disk."""
    return MigrationFile(migration_set=migration_set, filename=filename, path=Path(filename), checksum="a" * 64)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("migration_set", "filename", "missing"),
    [
        ("vault", "001_create_vault_tables.sql", "auth.users"),
        ("identity", "006_identity_drop_legacy_uid.sql", "auth.user_identities"),
        ("passkey", "001_passkey_credentials.sql", f"{AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE}"),
        ("oauth2", "001_oauth2_schema.sql", f"{AUTH_DB_SCHEMA}.clients"),
        ("mfa", "001_mfa_tables.sql", f"{AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE}"),
    ],
)
async def test_missing_prerequisite_fails_each_set(fake_conn, migration_set, filename, missing):
    """Every set reports its absent prerequisite table."""
    with pytest.raises(MigrationError, match=missing):
        await check_prerequisites(fake_conn, _file(migration_set, filename))


@pytest.mark.asyncio
async def test_identity_006_incomplete_while_uid_exists(fake_conn):
    """Identity 006 remains pending until its legacy uid column is absent."""
    file = _file("identity", "006_identity_drop_legacy_uid.sql")
    fake_conn.respond("pg_attribute", {"attnotnull": False})

    with pytest.raises(MigrationError, match="uid"):
        await check_postconditions(fake_conn, file)

    fake_conn = type(fake_conn)()
    await check_postconditions(fake_conn, file)


@pytest.mark.asyncio
async def test_oauth_clients_requires_001_in_the_ledger(fake_conn: object) -> None:
    """002 is refused until 001 is recorded as applied."""
    fake_conn.relations.update(f"{schema}.{table}" for schema, table in prerequisite_tables("oauth2"))
    file = _file("oauth2", "002_oauth_clients.sql")

    fake_conn.respond("migration_set = $1", lambda _sql, _args: False)
    with pytest.raises(MigrationError, match="001_oauth2_schema.sql has not been applied"):
        await check_prerequisites(fake_conn, file)

    applied = type(fake_conn)()
    applied.relations = fake_conn.relations
    applied.respond("migration_set = $1", True)
    await check_prerequisites(applied, file)


def _configure_complete_oauth_clients(fake_conn, broken: str | set[str] | None = None) -> None:
    """Configure catalog responses for a complete OAuth2 client migration."""
    broken_conditions = {broken} if isinstance(broken, str) else broken or set()
    indexes = {
        "idx_oauth_clients_client",
        "idx_oauth_clients_registration_source",
    }
    fake_conn.relations = {
        f"{AUTH_DB_SCHEMA}.oauth_clients",
        *(f"{AUTH_DB_SCHEMA}.{index}" for index in indexes),
    }
    if "missing_table" in broken_conditions:
        fake_conn.relations.remove(f"{AUTH_DB_SCHEMA}.oauth_clients")
    for index in indexes:
        if f"missing_index:{index}" in broken_conditions:
            fake_conn.relations.remove(f"{AUTH_DB_SCHEMA}.{index}")

    required_foreign_keys = {
        ("oauth_clients", "client_id", "clients"),
        ("oauth_clients", "user_id", AUTH_USERS_TABLE),
        ("oauth_refresh_tokens", "client_id", "oauth_clients"),
        ("oauth_access_tokens", "client_id", "oauth_clients"),
        ("oauth_device_codes", "client_id", "oauth_clients"),
        ("client_access", "client_id", "oauth_clients"),
    }
    obsolete_foreign_keys = {
        ("oauth_refresh_tokens", "client_id", "clients"),
        ("oauth_access_tokens", "client_id", "clients"),
        ("oauth_device_codes", "client_id", "clients"),
        ("client_access", "client_id", "clients"),
    }

    def catalog_response(sql, args):
        if "pg_index" in sql:
            return "client_uid_not_unique" not in broken_conditions
        if "pg_constraint" in sql:
            table = str(args[0]).replace('"', "").split(".")[-1]
            ref_table = str(args[1]).replace('"', "").split(".")[-1]
            key = (table, args[2], ref_table)
            if key in obsolete_foreign_keys:
                return f"obsolete_fk:{table}" in broken_conditions
            return key in required_foreign_keys and f"missing_fk:{table}:{ref_table}" not in broken_conditions
        if "pg_attribute" in sql:
            table = str(args[0]).replace('"', "").split(".")[-1]
            column = args[1]
            if table == "oauth_clients":
                return {"attnotnull": f"nullable:{column}" not in broken_conditions}
            if table == "clients" and f"leftover:{column}" in broken_conditions:
                return {"attnotnull": False}
            return None
        if "to_regclass" in sql:
            return str(args[0]).replace('"', "") in fake_conn.relations
        return None

    fake_conn.respond("SELECT", catalog_response)


@pytest.mark.asyncio
async def test_oauth_clients_complete_passes(fake_conn: object) -> None:
    """Accept all conditions using catalog reads only."""
    _configure_complete_oauth_clients(fake_conn)

    await check_postconditions(fake_conn, _file("oauth2", "002_oauth_clients.sql"))

    assert not fake_conn.writes()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("broken", "expected"),
    [
        ("missing_table", "oauth_clients is missing"),
        ("client_uid_not_unique", "oauth_clients.client_uid is not uniquely constrained"),
        ("nullable:client_id", "oauth_clients.client_id is missing or nullable"),
        ("nullable:client_uid", "oauth_clients.client_uid is missing or nullable"),
        *(
            (f"leftover:{column}", f"clients.{column} remains")
            for column in (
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
        ),
        ("missing_fk:oauth_clients:clients", "oauth_clients.client_id is missing foreign key to clients"),
        ("missing_fk:oauth_clients:users", "oauth_clients.user_id is missing foreign key to users"),
        (
            "missing_fk:oauth_refresh_tokens:oauth_clients",
            "oauth_refresh_tokens.client_id is missing foreign key to oauth_clients",
        ),
        (
            "missing_fk:oauth_access_tokens:oauth_clients",
            "oauth_access_tokens.client_id is missing foreign key to oauth_clients",
        ),
        (
            "missing_fk:oauth_device_codes:oauth_clients",
            "oauth_device_codes.client_id is missing foreign key to oauth_clients",
        ),
        (
            "missing_fk:client_access:oauth_clients",
            "client_access.client_id is missing foreign key to oauth_clients",
        ),
        (
            "obsolete_fk:oauth_refresh_tokens",
            "oauth_refresh_tokens.client_id still has foreign key to clients",
        ),
        (
            "obsolete_fk:oauth_access_tokens",
            "oauth_access_tokens.client_id still has foreign key to clients",
        ),
        (
            "obsolete_fk:oauth_device_codes",
            "oauth_device_codes.client_id still has foreign key to clients",
        ),
        ("obsolete_fk:client_access", "client_access.client_id still has foreign key to clients"),
        ("missing_index:idx_oauth_clients_client", "index idx_oauth_clients_client is missing"),
        (
            "missing_index:idx_oauth_clients_registration_source",
            "index idx_oauth_clients_registration_source is missing",
        ),
    ],
)
async def test_oauth_clients_each_unmet_condition_fails(fake_conn: object, broken: str, expected: str) -> None:
    """Identify the missing object without mutating the catalog."""
    _configure_complete_oauth_clients(fake_conn, broken)

    with pytest.raises(MigrationError, match=expected):
        await check_postconditions(fake_conn, _file("oauth2", "002_oauth_clients.sql"))

    assert not fake_conn.writes()


@pytest.mark.asyncio
async def test_oauth_clients_mixed_violations_report_all(fake_conn: object) -> None:
    """Report independent missing, nullable, obsolete, and index conditions together."""
    _configure_complete_oauth_clients(
        fake_conn,
        {
            "missing_table",
            "nullable:client_uid",
            "obsolete_fk:oauth_access_tokens",
            "missing_index:idx_oauth_clients_registration_source",
        },
    )

    with pytest.raises(MigrationError) as error:
        await check_postconditions(fake_conn, _file("oauth2", "002_oauth_clients.sql"))

    message = str(error.value)
    assert "oauth_clients is missing" in message
    assert "oauth_clients.client_uid is missing or nullable" in message
    assert "oauth_access_tokens.client_id still has foreign key to clients" in message
    assert "index idx_oauth_clients_registration_source is missing" in message
    assert not fake_conn.writes()


def _configure_complete_oauth2(fake_conn, broken: str | None = None) -> None:
    """Configure the fake catalog responses for a complete OAuth2 migration."""
    tables = {f"{AUTH_DB_SCHEMA}.{table}" for table in OAUTH2_TABLES}
    tables.update(f"{AUTH_DB_SCHEMA}.{index}" for index in OAUTH2_INDEXES)
    if broken == "missing_table":
        tables.remove(f"{AUTH_DB_SCHEMA}.oauth_grants")
    if broken != "missing_index":
        fake_conn.relations = tables
    else:
        fake_conn.relations = tables.difference({f"{AUTH_DB_SCHEMA}.{OAUTH2_INDEXES[0]}"})

    def catalog_response(sql, args):
        if "pg_index" in sql:
            return broken != "client_uid_not_unique"
        if "pg_constraint" in sql:
            return broken != "missing_fk"
        if "pg_attribute" in sql:
            column = args[1]
            if broken == "nullable_client_name" and column == "client_name":
                return {"attnotnull": False}
            return {"attnotnull": column in {"client_name", "client_uid"}}
        if "to_regclass" in sql:
            return str(args[0]).replace('"', "") in fake_conn.relations
        return None

    fake_conn.respond("SELECT", catalog_response)


@pytest.mark.asyncio
async def test_oauth2_complete_passes(fake_conn):
    """All required OAuth2 catalog objects satisfy the completion rule."""
    _configure_complete_oauth2(fake_conn)
    await check_postconditions(fake_conn, _file("oauth2", "001_oauth2_schema.sql"))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("broken", "expected"),
    [
        ("missing_table", "oauth_grants"),
        ("nullable_client_name", "client_name"),
        ("client_uid_not_unique", "client_uid"),
        ("missing_fk", "foreign key"),
        ("missing_index", OAUTH2_INDEXES[0]),
    ],
)
async def test_oauth2_each_unmet_condition_fails(fake_conn, broken, expected):
    """Each independently broken OAuth2 condition is reported."""
    _configure_complete_oauth2(fake_conn, broken)

    with pytest.raises(MigrationError, match=expected):
        await check_postconditions(fake_conn, _file("oauth2", "001_oauth2_schema.sql"))


@pytest.mark.asyncio
async def test_mfa_prerequisite_and_postconditions(fake_conn):
    """MFA needs users and records each file only after its tables exist."""
    first = _file("mfa", "001_mfa_tables.sql")
    second = _file("mfa", "002_mfa_secrets.sql")

    with pytest.raises(MigrationError, match=AUTH_USERS_TABLE):
        await check_prerequisites(fake_conn, first)

    fake_conn.relations = {f"{AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE}"}
    with pytest.raises(MigrationError, match=MFA_TABLES[0]):
        await check_postconditions(fake_conn, first)
    with pytest.raises(MigrationError, match=MFA_TABLES[-1]):
        await check_postconditions(fake_conn, second)

    fake_conn.relations.update(f"{AUTH_DB_SCHEMA}.{table}" for table in MFA_TABLES)
    await check_prerequisites(fake_conn, first)
    await check_postconditions(fake_conn, first)
    await check_postconditions(fake_conn, second)


@pytest.mark.asyncio
async def test_identity_007_postcondition(fake_conn):
    """Identity 007 fails only when the table exists without the expiration column."""
    file = _file("identity", "007_public_api_keys_expiration.sql")

    # Table present, column absent: the file stays pending with a clear error.
    fake_conn.relations = {"public.api_keys"}
    with pytest.raises(MigrationError, match="public.api_keys.expiration is missing"):
        await check_postconditions(fake_conn, file)

    # Table absent: a completed no-op, the table belongs to the platform.
    fake_conn = type(fake_conn)()
    await check_postconditions(fake_conn, file)

    # Table present with the column: passes.
    fake_conn = type(fake_conn)()
    fake_conn.relations = {"public.api_keys"}
    fake_conn.respond("pg_attribute", {"attnotnull": True})
    await check_postconditions(fake_conn, file)


@pytest.mark.asyncio
async def test_api_keys_expiration_postcondition(fake_conn):
    """Identity 009 fails only when the table exists without expires_at."""
    file = _file("identity", "009_api_keys_expiration.sql")

    # Table present, column absent: the file stays pending with a clear error.
    fake_conn.relations = {"auth.api_keys"}
    with pytest.raises(MigrationError, match="auth.api_keys.expires_at is missing"):
        await check_postconditions(fake_conn, file)

    # Table absent: a completed no-op, the table belongs to the platform.
    fake_conn = type(fake_conn)()
    await check_postconditions(fake_conn, file)

    # Table present with the column: passes.
    fake_conn = type(fake_conn)()
    fake_conn.relations = {"auth.api_keys"}
    fake_conn.respond("pg_attribute", {"attnotnull": True})
    await check_postconditions(fake_conn, file)


@pytest.mark.asyncio
async def test_api_keys_rotation_postcondition(fake_conn):
    """Identity 010 fails only when the table exists without the column or the unique partial index."""
    file = _file("identity", "010_api_keys_rotation.sql")
    good_index = {
        "indisunique": True,
        "indisvalid": True,
        "indnatts": 1,
        "attname": "rotated_from",
        "predicate": "(rotated_from IS NOT NULL)",
    }

    def configured(column, index):
        conn = type(fake_conn)()
        conn.relations = {"auth.api_keys"}
        # The index query joins pg_attribute too, so its marker is registered first.
        conn.respond("pg_index", index)
        conn.respond("pg_attribute", column)
        return conn

    # Table absent: a completed no-op, the table belongs to the platform.
    await check_postconditions(type(fake_conn)(), file)

    with pytest.raises(MigrationError, match="auth.api_keys.rotated_from is missing"):
        await check_postconditions(configured(None, good_index), file)

    wrong = [
        None,
        {**good_index, "indisunique": False},
        {**good_index, "indisvalid": False},
        {**good_index, "indnatts": 2},
        {**good_index, "attname": "device_id"},
        {**good_index, "predicate": None},
    ]
    for index in wrong:
        with pytest.raises(MigrationError, match="uq_api_keys_rotated_from is missing or has the wrong definition"):
            await check_postconditions(configured({"attnotnull": False}, index), file)

    await check_postconditions(configured({"attnotnull": False}, good_index), file)


def test_api_keys_jti_migration_sql():
    """Identity 012 guards the absent table, then the column."""
    text = (set_dir("identity") / "012_api_keys_jti.sql").read_text()
    assert "to_regclass('auth.api_keys') IS NULL" in text
    assert "attname = 'jti'" in text
    assert "ADD COLUMN jti text" in text


@pytest.mark.asyncio
async def test_api_keys_jti_postcondition(fake_conn):
    """Identity 012 fails only when the table exists without jti."""
    file = _file("identity", "012_api_keys_jti.sql")

    # Table present, column absent: the file stays pending with a clear error.
    fake_conn.relations = {"auth.api_keys"}
    with pytest.raises(MigrationError, match="auth.api_keys.jti is missing"):
        await check_postconditions(fake_conn, file)

    # Table absent: a completed no-op, the table belongs to the platform.
    fake_conn = type(fake_conn)()
    await check_postconditions(fake_conn, file)

    # Table present with the column: passes.
    fake_conn = type(fake_conn)()
    fake_conn.relations = {"auth.api_keys"}
    fake_conn.respond("pg_attribute", {"attnotnull": False})
    await check_postconditions(fake_conn, file)


@pytest.mark.asyncio
async def test_azure_identity_tenant_postcondition(fake_conn):
    """Identity 011 fails when the column or the lookup index is missing."""
    file = _file("identity", "011_azure_identity_tenant.sql")
    good_index = {
        "indisvalid": True,
        "unfiltered": True,
        "indnkeyatts": 3,
        "indnatts": 3,
        "columns": ["auth_provider", "azure_tenant_id", "provider_user_id"],
    }

    def configured(column, index):
        conn = type(fake_conn)()
        conn.respond("FROM pg_index", index)
        conn.respond("pg_attribute", column)
        return conn

    with pytest.raises(MigrationError, match="auth.user_identities.azure_tenant_id is missing"):
        await check_postconditions(configured(None, good_index), file)

    with pytest.raises(MigrationError, match="idx_user_identities_azure_resource"):
        await check_postconditions(configured({"attnotnull": False}, None), file)

    wrong_order = {**good_index, "columns": ["azure_tenant_id", "auth_provider", "provider_user_id"]}
    with pytest.raises(MigrationError, match="wrong definition"):
        await check_postconditions(configured({"attnotnull": False}, wrong_order), file)

    await check_postconditions(configured({"attnotnull": False}, good_index), file)


def test_api_keys_expiration_migration_sql():
    """The file guards the absent table and the second run, and adds both columns."""
    sql = (set_dir("identity") / "009_api_keys_expiration.sql").read_text()
    code = "\n".join(ln for ln in sql.splitlines() if not ln.lstrip().startswith("--"))

    assert "to_regclass('auth.api_keys') IS NULL" in code
    assert "attname = 'expires_at'" in code
    assert "ADD COLUMN duration_days integer NOT NULL DEFAULT 180" in code
    assert "BETWEEN 90 AND 730" in code
    assert "ADD COLUMN expires_at timestamptz NOT NULL" in code
    assert "interval '180 days'" in code


@pytest.mark.asyncio
async def test_file_without_rule_passes_and_checks_never_execute(fake_conn):
    """Files with no completion rule issue no writes and pass."""
    await check_postconditions(fake_conn, _file("identity", "001_identity_credentials.sql"))
    assert not fake_conn.writes()
