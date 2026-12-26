"""Verify ``navauth oauth2 client create`` with an injected connection."""

import sys
from unittest.mock import AsyncMock

import asyncpg
import pytest

from navigator_auth.migrations import cli


@pytest.mark.parametrize(
    "kwargs",
    [
        {"tenant_id": 0},
        {"scopes": []},
        {"scopes": [""]},
        {"scopes": ["read write"]},
        {"redirect_uris": [""]},
        {"redirect_uris": ["/relative"]},
        {"redirect_uris": ["javascript:alert(1)"]},
        {"redirect_uris": ["http://example.test/callback"]},
        {"redirect_uris": ["https://example.test/callback#fragment"]},
        {"redirect_uris": ["https://*.example.test/callback"]},
        {"redirect_uris": ["com.example.app:/callback#fragment"]},
        {"grant_types": ["not-supported"]},
        {"grant_types": []},
        {"grant_types": ["authorization_code"], "redirect_uris": []},
        {"public": True, "grant_types": ["client_credentials"]},
    ],
)
def test_build_static_client_validation(kwargs: dict[str, object]) -> None:
    """Reject each invalid definition before any database operation."""
    from navigator_auth.backends.oauth2.provisioning import build_static_client

    values: dict[str, object] = {
        "tenant_id": 1,
        "client_name": "Example",
        "scopes": ["read"],
    }
    values.update(kwargs)
    with pytest.raises(ValueError):
        build_static_client(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "uri", ["https://example.test/callback", "http://localhost:5000/cb", "com.example.app:/callback"]
)
def test_build_static_client_accepts_web_loopback_and_native_uris(uri: str) -> None:
    """Keep the redirect URIs that real clients register."""
    from navigator_auth.backends.oauth2.provisioning import build_static_client

    client = build_static_client(tenant_id=1, client_name="App", scopes=["read"], redirect_uris=[uri])
    assert client.redirect_uris == [uri]


@pytest.mark.asyncio
async def test_insert_names_the_unknown_user() -> None:
    """A user foreign-key violation says which user is missing."""
    from navigator_auth.backends.oauth2.provisioning import (
        ClientProvisioningError,
        build_static_client,
        insert_oauth_client,
    )

    client = build_static_client(
        tenant_id=1, client_name="App", scopes=["read"], grant_types=["client_credentials"], user_id=99
    )
    error = asyncpg.ForeignKeyViolationError('violates foreign key constraint "oauth_clients_user_id_fkey"')
    conn = AsyncMock()
    conn.fetchval.side_effect = error
    with pytest.raises(ClientProvisioningError, match="user 99 does not exist"):
        await insert_oauth_client(conn, client)


def test_build_static_client_public_has_no_secret() -> None:
    """Public clients use none and carry no secret."""
    from navigator_auth.backends.oauth2.provisioning import build_static_client

    client = build_static_client(
        tenant_id=1,
        client_name="Public client",
        scopes=["read"],
        grant_types=["client_credentials"],
        public=False,
    )
    assert client.client_id
    assert client.client_secret
    assert client.token_endpoint_auth_method == "client_secret_post"

    public_client = build_static_client(
        tenant_id=1,
        client_name="Public client",
        scopes=["read"],
        grant_types=["authorization_code"],
        redirect_uris=["https://example.test/callback"],
        public=True,
    )
    assert public_client.client_id
    assert public_client.client_secret is None
    assert public_client.token_endpoint_auth_method == "none"


def test_cli_create_prints_secret_once_and_never_logs_it(
    fake_conn: object, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    """Observe the bound parameters and both output streams at -v."""

    async def connect(_: str) -> object:
        return fake_conn

    fake_conn.respond("RETURNING oauth_client_id", lambda _sql, _args: 41)  # type: ignore[attr-defined]
    code = cli.main(
        [
            "oauth2",
            "client",
            "create",
            "--tenant",
            "7",
            "--name",
            "Admin tool",
            "--scope",
            "read",
            "--scope",
            "write",
            "--redirect-uri",
            "https://example.test/callback",
            "--grant-type",
            "authorization_code",
            "--grant-type",
            "refresh_token",
            "--user-id",
            "23",
            "--gate",
            "--dsn",
            "postgres://admin:password@db/navigator",
            "-v",
        ],
        connect=connect,
    )
    assert code == cli.EXIT_OK
    output = capsys.readouterr()
    statement = [item for item in fake_conn.statements if item[0] == "fetchval"][-1]  # type: ignore[attr-defined]
    args = statement[2]
    secret = args[3]
    assert args[1:5] == (7, "Admin tool", secret, "confidential")
    assert args[5:9] == (
        '["https://example.test/callback"]',
        '["read", "write"]',
        '["authorization_code", "refresh_token"]',
        "client_secret_post",
    )
    assert args[9:] == ("static", 23, True)
    assert output.out.count(f"client_secret: {secret}") == 1
    assert secret not in output.err
    assert secret not in caplog.text

    fake_conn.respond("RETURNING oauth_client_id", lambda _sql, _args: 42)  # type: ignore[attr-defined]
    public_code = cli.main(
        [
            "oauth2",
            "client",
            "create",
            "--tenant",
            "7",
            "--name",
            "Public tool",
            "--scope",
            "read",
            "--redirect-uri",
            "https://example.test/callback",
            "--public",
            "--dsn",
            "postgres://admin:password@db/navigator",
        ],
        connect=connect,
    )
    assert public_code == cli.EXIT_OK
    public_output = capsys.readouterr()
    assert "client_secret:" not in public_output.out


def test_cli_create_unknown_tenant_exits_failed(fake_conn: object, capsys: pytest.CaptureFixture[str]) -> None:
    """Translate a tenant FK failure without exposing database details."""

    def missing_tenant(_sql: str, _args: tuple[object, ...]) -> object:
        error = asyncpg.ForeignKeyViolationError("insert failed")
        error.constraint_name = "oauth_clients_client_id_fkey"
        raise error

    async def connect(_: str) -> object:
        return fake_conn

    fake_conn.respond("RETURNING oauth_client_id", missing_tenant)  # type: ignore[attr-defined]
    code = cli.main(
        [
            "oauth2",
            "client",
            "create",
            "--tenant",
            "9",
            "--name",
            "Example",
            "--scope",
            "read",
            "--redirect-uri",
            "https://example.test/callback",
            "--dsn",
            "postgres://admin:password@db/navigator",
        ],
        connect=connect,
    )
    assert code == cli.EXIT_FAILED
    output = capsys.readouterr()
    assert "tenant 9 does not exist" in output.err
    assert "insert failed" not in output.err


def test_cli_create_invalid_definition_exits_config() -> None:
    """Invalid options must not open a connection."""
    connector = AsyncMock()
    code = cli.main(
        [
            "oauth2",
            "client",
            "create",
            "--tenant",
            "0",
            "--name",
            "Example",
            "--scope",
            "read",
            "--dsn",
            "postgres://admin:password@db/navigator",
        ],
        connect=connector,
    )
    assert code == cli.EXIT_CONFIG
    assert connector.await_count == 0


def test_self_upgrade_does_not_import_provisioning(monkeypatch: pytest.MonkeyPatch, fake_conn: object) -> None:
    """The self-upgrade path remains independent from the create handler."""
    sys.modules.pop("navigator_auth.backends.oauth2.provisioning", None)
    monkeypatch.setattr(cli, "validate_runtime_role", AsyncMock(return_value="runtime"))
    monkeypatch.setattr(cli, "get_status", AsyncMock(return_value=[]))
    monkeypatch.setattr(cli, "missing_runtime_access", AsyncMock(return_value=[]))

    async def connect(_: str) -> object:
        return fake_conn

    code = cli.main(
        ["self", "upgrade", "--check", "--dsn", "postgres://admin:password@db/navigator"],
        connect=connect,
    )
    assert code == cli.EXIT_OK
    assert "navigator_auth.backends.oauth2.provisioning" not in sys.modules
