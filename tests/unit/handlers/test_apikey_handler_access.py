"""APIKeyHandler: owners manage their keys, superusers any key (FEAT-138)."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from datamodel.parsers.json import JSONContent

from navigator_auth.abac.policies import Policy, PolicyEffect
from navigator_auth.handlers import apikeys
from navigator_auth.handlers.apikeys import APIKeyHandler

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")

POLICY = "api_keys_admin_access"
DEVICE_ID = apikeys.UUID("11111111-1111-4111-8111-111111111111")
OTHER_DEVICE_ID = apikeys.UUID("22222222-2222-4222-8222-222222222222")
SECRET = "0123456789abcdef0123456789abcdef"


class FakeSession(dict):
    """Minimal navigator-session object used by the guard."""

    def decode(self, key):
        return self.get(key)


def _session(user_id=7, groups=("users",)):
    return FakeSession({"session": {"user_id": user_id, "username": "u", "groups": list(groups)}})


class _Patches:
    def __init__(self, session):
        self.ps = [
            patch("navigator_auth.decorators.get_session", new=AsyncMock(return_value=session)),
            patch("navigator_auth.handlers.guards.get_session", new=AsyncMock(return_value=session)),
            patch("navigator_auth.handlers.model.get_session", new=AsyncMock(return_value=session)),
            patch("navigator_auth.conf.AUTH_DEVICE_API_KEY", SECRET),
        ]

    def __enter__(self):
        for item in self.ps:
            item.start()
        return self

    def __exit__(self, *args):
        for item in self.ps:
            item.stop()


def _patch_sessions(session):
    return _Patches(session)


class FakePDP:
    """Small PDP surface consumed by ``policy_allows`` and guard auditing."""

    def __init__(self, policies, auditlog=None):
        self._evaluator = None
        self._policies = policies
        self._auditlog = auditlog

    @property
    def policies(self):
        return self._policies


def _permissive_pdp():
    audit = MagicMock()
    audit.log = AsyncMock()
    policy = Policy(
        POLICY,
        description="API key administration",
        effect=PolicyEffect.ALLOW,
        actions=["apikey:read", "apikey:create", "apikey:revoke", "apikey:rotate"],
        groups=["superuser"],
        priority=1,
    )
    return FakePDP([policy], audit), audit


def _row(device_id=DEVICE_ID, user_id=7, revoked=False):
    return {
        "device_id": device_id,
        "user_id": user_id,
        "name": "test key",
        "issuer": "navigator",
        "token": "disabled:stored-token",
        "api_key": "stored-api-key",
        "created_at": None,
        "updated_at": None,
        "created_by": str(user_id),
        "revoked": revoked,
        "duration_days": 180,
        "expires_at": None,
        "rotated_from": None,
    }


class FakeConnection:
    """In-memory ``auth.api_keys`` connection recording every I/O call."""

    def __init__(self, rows=(), failure_method=None, failure_sql_prefix=None, insert_returns_row=True):
        self.rows = {row["device_id"]: dict(row) for row in rows}
        self.calls = []
        self.failure_method = failure_method
        self.failure_sql_prefix = failure_sql_prefix
        self.insert_returns_row = insert_returns_row

    def _record(self, method, sql, args):
        self.calls.append((method, sql, args))
        if self.failure_method == method or (self.failure_sql_prefix and sql.startswith(self.failure_sql_prefix)):
            raise RuntimeError("private database detail")

    async def fetch_one(self, sql, *args):
        self._record("fetch_one", sql, args)
        if sql.startswith("INSERT INTO"):
            columns = (
                "device_id",
                "user_id",
                "name",
                "issuer",
                "token",
                "api_key",
                "created_at",
                "updated_at",
                "created_by",
                "revoked",
                "duration_days",
                "expires_at",
                "jti",
            )
            row = dict(zip(columns, args))
            self.rows[row["device_id"]] = row
            if not self.insert_returns_row:
                return None
            return {name: row.get(name) for name in APIKeyHandler.public_columns}
        if sql.startswith("SELECT"):
            return self.rows.get(args[0])
        if sql.startswith("UPDATE"):
            device_id, user_id = args
            row = self.rows.get(device_id)
            if row is None or row["user_id"] != user_id:
                return None
            row["revoked"] = True
            return {name: row[name] for name in APIKeyHandler.public_columns}
        raise AssertionError(f"Unexpected SQL: {sql}")

    async def fetch_all(self, sql, *args):
        self._record("fetch_all", sql, args)
        user_id = args[0]
        return [row for row in self.rows.values() if row["user_id"] == user_id]


class _ConnectionContext:
    def __init__(self, connection):
        self.connection = connection

    async def __aenter__(self):
        return self.connection

    async def __aexit__(self, *args):
        return False


class FakeAuthDB:
    def __init__(self, connection):
        self.connection = connection

    async def acquire(self):
        return _ConnectionContext(self.connection)


def _handler(connection, method="GET", body=None, device_id=None, meta=None, pdp=None, query=""):
    app = {"authdb": FakeAuthDB(connection)}
    if pdp is not None:
        app["abac"] = pdp
    path = f"/api/v1/api_keys{query}"
    request = make_mocked_request(method, path, app=app)
    request["authenticated"] = True
    if device_id is not None:
        request.match_info.update({"id": str(device_id)})
    if meta is not None:
        request.match_info.update({"meta": meta})
    handler = APIKeyHandler.__new__(APIKeyHandler)
    handler._request = request
    handler._json = JSONContent()
    handler.logger = MagicMock()
    handler.json_data = AsyncMock(return_value=body)
    return handler


def _payload(response):
    return JSONContent().loads(response.text)


def _superuser():
    return _session(groups=("superuser",))


@pytest.mark.asyncio
async def test_create_key_for_self():
    connection = FakeConnection()
    handler = _handler(connection, method="PUT", body={"name": "  personal  "})
    with _patch_sessions(_session()):
        response = await handler.put()

    payload = _payload(response)
    stored = next(iter(connection.rows.values()))
    assert response.status == 201
    assert payload["api_key"] == stored["api_key"]
    assert payload["name"] == "personal"
    assert "token" not in payload
    assert stored["expires_at"] - stored["created_at"] == apikeys.timedelta(days=180)
    assert connection.calls[0][0] == "fetch_one"
    assert "INSERT INTO auth.api_keys" in connection.calls[0][1]


@pytest.mark.asyncio
async def test_create_key_for_other_user_denied():
    connection = FakeConnection()
    pdp, _ = _permissive_pdp()
    handler = _handler(connection, method="PUT", body={"name": "foreign", "user_id": 8}, pdp=pdp)
    with _patch_sessions(_session()), pytest.raises(web.HTTPForbidden):
        await handler.put()
    assert connection.calls == []


@pytest.mark.asyncio
async def test_superuser_creates_key_for_other_user():
    connection = FakeConnection()
    pdp, audit = _permissive_pdp()
    handler = _handler(connection, method="PUT", body={"name": "foreign", "user_id": 8}, pdp=pdp)
    with _patch_sessions(_superuser()):
        response = await handler.put()
    assert response.status == 201
    assert next(iter(connection.rows.values()))["user_id"] == 8
    audit.log.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("days", "accepted"),
    [(89, False), (731, False), (0, False), (-1, False), ("180", False), (True, False), (90, True), (730, True)],
)
async def test_duration_out_of_range_rejected(days, accepted):
    connection = FakeConnection()
    handler = _handler(connection, method="PUT", body={"name": "duration", "duration_days": days})
    with _patch_sessions(_session()):
        if accepted:
            response = await handler.put()
            assert response.status == 201
            assert next(iter(connection.rows.values()))["duration_days"] == days
        else:
            with pytest.raises(web.HTTPBadRequest):
                await handler.put()
            assert connection.calls == []


@pytest.mark.asyncio
async def test_created_key_has_no_jwt():
    connection = FakeConnection()
    handler = _handler(connection, method="PUT", body={"name": "no jwt"})
    with _patch_sessions(_session()):
        await handler.put()
    token = next(iter(connection.rows.values()))["token"]
    assert token.startswith("disabled:")
    assert token.count(".") != 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        {"name": "key", "unexpected": "value"},
        [],
        "not an object",
        None,
    ],
)
async def test_unknown_body_key_rejected(body):
    connection = FakeConnection()
    handler = _handler(connection, method="PUT", body=body)
    with _patch_sessions(_session()), pytest.raises(web.HTTPBadRequest):
        await handler.put()
    assert connection.calls == []


@pytest.mark.asyncio
async def test_read_never_returns_credentials():
    row = _row()
    connection = FakeConnection([row])
    with _patch_sessions(_session()):
        listed = await _handler(connection).get()
        single = await _handler(connection, device_id=DEVICE_ID).get()
        meta = await _handler(connection, meta=":meta").get()
        headed = await _handler(connection, method="HEAD").head()

    for response in (listed, single):
        assert "api_key" not in response.text
        assert "token" not in response.text
        assert row["api_key"] not in response.text
        assert row["token"] not in response.text
    assert "api_key" not in _payload(meta)["properties"]
    assert "token" not in _payload(meta)["properties"]
    assert "api_key" not in headed.headers["X-Columns"]
    assert "token" not in headed.headers["X-Columns"]
    assert "name" in headed.headers["X-Columns"]


@pytest.mark.asyncio
async def test_revoke_own_and_foreign_key():
    own_connection = FakeConnection([_row()])
    with _patch_sessions(_session()):
        own = await _handler(own_connection, method="DELETE", device_id=DEVICE_ID).delete()
    assert own.status == 200
    assert _payload(own)["revoked"] is True
    assert len(own_connection.rows) == 1
    assert all(not sql.lstrip().startswith("DELETE") for _, sql, _ in own_connection.calls)

    foreign_connection = FakeConnection([_row(user_id=8)])
    pdp, _ = _permissive_pdp()
    with _patch_sessions(_session()), pytest.raises(web.HTTPNotFound):
        await _handler(foreign_connection, method="DELETE", device_id=DEVICE_ID, pdp=pdp).delete()
    assert not any(sql.startswith("UPDATE") for _, sql, _ in foreign_connection.calls)

    superuser_connection = FakeConnection([_row(device_id=OTHER_DEVICE_ID, user_id=8)])
    pdp, audit = _permissive_pdp()
    with _patch_sessions(_superuser()):
        admin = await _handler(
            superuser_connection,
            method="DELETE",
            device_id=OTHER_DEVICE_ID,
            pdp=pdp,
        ).delete()
    assert admin.status == 200
    assert superuser_connection.rows[OTHER_DEVICE_ID]["revoked"] is True
    assert len(superuser_connection.rows) == 1
    audit.log.assert_awaited_once()


@pytest.mark.asyncio
async def test_patch_not_allowed():
    with pytest.raises(web.HTTPMethodNotAllowed) as error:
        await _handler(FakeConnection(), method="PATCH", device_id=DEVICE_ID).patch()
    assert error.value.status == 405


def test_handler_is_closed_to_api_keys():
    assert getattr(APIKeyHandler, "__allow_apikeys__", False) is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("operation", "failure_sql_prefix"),
    [
        ("create", "INSERT"),
        ("list", "SELECT"),
        ("single", "SELECT"),
        ("revoke_lookup", "SELECT"),
        ("revoke_update", "UPDATE"),
    ],
)
async def test_database_error_is_sanitized_503(operation, failure_sql_prefix):
    method = "fetch_all" if operation == "list" else "fetch_one"
    connection = FakeConnection([_row()], failure_sql_prefix=failure_sql_prefix)
    if operation == "create":
        handler = _handler(connection, method="PUT", body={"name": "failing"})
        invoke = handler.put
    elif operation == "list":
        handler = _handler(connection)
        invoke = handler.get
    elif operation == "single":
        handler = _handler(connection, device_id=DEVICE_ID)
        invoke = handler.get
    else:
        handler = _handler(connection, method="DELETE", device_id=DEVICE_ID)
        invoke = handler.delete

    with _patch_sessions(_session()), pytest.raises(web.HTTPServiceUnavailable) as error:
        await invoke()
    assert error.value.reason == "API key store unavailable"
    assert "private database detail" not in error.value.reason
    diagnostic = handler.logger.error.call_args.args[0]
    assert "type=RuntimeError" in diagnostic
    assert f"operation={method}" in diagnostic
    assert "code=unknown" in diagnostic
    assert "subject_id=" in diagnostic


@pytest.mark.asyncio
async def test_insert_without_returned_row_is_503():
    connection = FakeConnection(insert_returns_row=False)
    handler = _handler(connection, method="PUT", body={"name": "missing return"})
    with _patch_sessions(_session()), pytest.raises(web.HTTPServiceUnavailable):
        await handler.put()


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["put", "post"])
async def test_create_on_one_key_not_allowed(method):
    """PUT and POST on an existing key's URL create nothing."""
    connection = FakeConnection()
    handler = _handler(connection, method=method.upper(), device_id=DEVICE_ID)
    with _patch_sessions(_session()), pytest.raises(web.HTTPMethodNotAllowed) as error:
        await getattr(handler, method)()
    assert error.value.status == 405


@pytest.mark.asyncio
@pytest.mark.parametrize("user_id", ["2147483648", "9" * 5000, 2147483648, -1])
async def test_user_id_outside_integer_column_rejected(user_id):
    """A user_id the column cannot hold answers 400 and reaches no query."""
    connection = FakeConnection()
    pdp, _ = _permissive_pdp()
    handler = _handler(connection, method="PUT", body={"name": "k", "user_id": user_id}, pdp=pdp)
    with _patch_sessions(_superuser()), pytest.raises(web.HTTPBadRequest):
        await handler.put()
    assert connection.calls == []


@pytest.mark.asyncio
async def test_largest_user_id_accepted():
    """The largest INTEGER value is still a valid user_id."""
    connection = FakeConnection()
    pdp, _ = _permissive_pdp()
    handler = _handler(connection, method="PUT", body={"name": "k", "user_id": "2147483647"}, pdp=pdp)
    with _patch_sessions(_superuser()):
        assert (await handler.put()).status == 201
