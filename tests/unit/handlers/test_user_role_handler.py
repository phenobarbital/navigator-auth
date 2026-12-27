"""Focused contract tests for the privileged user-role handler."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.handlers.users.role import UserRoleHandler
from navigator_auth.handlers.users import role as role_module
from navigator_auth.events import UserUpdated

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")


def _handler(payload):
    request = make_mocked_request("POST", "/api/v1/users/2/role", app={})
    request["authenticated"] = True
    handler = UserRoleHandler.__new__(UserRoleHandler)
    handler._request = request
    handler.json_data = AsyncMock(return_value=payload)
    handler.error = MagicMock(side_effect=lambda **kwargs: (_ for _ in ()).throw(web.HTTPBadRequest()))
    return handler


@pytest.mark.asyncio
async def test_role_payload_rejects_unknown_keys():
    with pytest.raises(web.HTTPBadRequest):
        await _handler({"email": "x"})._role_payload()


@pytest.mark.asyncio
async def test_role_payload_accepts_strict_boolean():
    assert await _handler({"is_staff": True})._role_payload() == {"is_staff": True}


def test_role_handler_configuration():
    assert UserRoleHandler.model.__name__ == "User"
    assert UserRoleHandler.superuser_actions == frozenset()


class _Conn:
    def __init__(self, rows):
        self.rows = rows
        self.calls = []

    async def fetch_one(self, sql, *args):
        self.calls.append((sql, args))
        return self.rows.get(args[0])


@pytest.mark.asyncio
async def test_missing_actor_row_is_refused_not_500():
    """issue:952f6c12269b — an absent actor row is an audited 403, never AttributeError."""
    handler = _handler({"is_staff": True})
    handler.audit_decision = AsyncMock()
    handler._refuse = MagicMock(side_effect=web.HTTPForbidden())
    conn = _Conn({3: {"user_id": 3, "is_staff": False, "is_superuser": False, "user_role": 0}})
    with pytest.raises(web.HTTPForbidden):
        await handler._change_roles(conn, "SELECT", '"s"."t"', {"is_staff": True}, 1, False, 3)
    assert not [sql for sql, _ in conn.calls if sql.startswith("UPDATE")]
    handler.audit_decision.assert_awaited()


@pytest.mark.asyncio
async def test_rows_are_locked_in_id_order():
    handler = _handler({"is_staff": True})
    handler.audit_decision = AsyncMock()
    handler._refuse = MagicMock(side_effect=web.HTTPForbidden())
    conn = _Conn({})
    with pytest.raises(web.HTTPException):
        await handler._change_roles(conn, "SELECT", '"s"."t"', {"is_staff": True}, 9, True, 2)
    assert [args[0] for _, args in conn.calls] == [2, 9]


class _Transaction:
    """Minimal role-change transaction context."""

    def __init__(self):
        self.transaction = AsyncMock()
        self.commit = AsyncMock()
        self.rollback = AsyncMock()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


@pytest.mark.asyncio
async def test_committed_role_change_publishes_user_updated():
    """A committed role change publishes its payload columns."""
    handler = _handler({"is_staff": True, "user_role": 10})
    handler.acting_user = AsyncMock(return_value=(1, True))
    handler._require_grant_action = AsyncMock()
    handler.match_parameters = MagicMock(return_value={"id": "2"})
    handler._change_roles = AsyncMock(
        return_value=({"is_staff": True, "user_role": 10}, {"user_id": 2, "is_staff": True, "user_role": 10})
    )
    handler.audit_decision = AsyncMock()
    response = object()
    handler.json_response = MagicMock(return_value=response)
    conn = _Transaction()
    db = MagicMock()
    db.acquire = AsyncMock(return_value=conn)
    handler.request.app["authdb"] = db
    emitted = []

    with patch.object(role_module, "publish", side_effect=lambda app, event: emitted.append(event)):
        assert await handler.post() is response

    conn.commit.assert_awaited_once()
    assert len(emitted) == 1
    assert isinstance(emitted[0], UserUpdated)
    assert emitted[0].user_id == 2
    assert emitted[0].actor_user_id == 1
    assert emitted[0].changed_fields == ("is_staff", "user_role")


@pytest.mark.asyncio
async def test_refused_role_change_publishes_nothing():
    """A refused role change publishes no lifecycle event."""
    handler = _handler({"is_staff": True})
    handler.acting_user = AsyncMock(return_value=(1, True))
    handler._require_grant_action = AsyncMock(side_effect=web.HTTPForbidden())

    with patch.object(role_module, "publish") as publish, pytest.raises(web.HTTPForbidden):
        await handler.post()

    publish.assert_not_called()
