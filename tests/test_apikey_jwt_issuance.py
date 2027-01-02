"""FEAT-153 — a key is issued with a jti on its row and a JWT returned once."""

from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import jwt
import pytest

from navigator_auth.handlers.apikeys import APIKey, APIKeyHandler
from navigator_auth.libs.apikey_jwt import decode_apikey_jwt
from tests.test_apikey_rotation import OLD_ID, RotationStore, _key, _rotate
from tests.unit.handlers.test_apikey_handler_access import FakeConnection, _handler, _patch_sessions, _payload, _session


def test_new_key_has_jti_and_jwt():
    expires_at = datetime.now(timezone.utc) + timedelta(days=90)
    key = APIKey(device_id=uuid4(), user_id=7, name="k", expires_at=expires_at)
    claims = decode_apikey_jwt(key.jwt())
    assert key.jti and claims == {"user_id": 7, "device_id": str(key.device_id), "jti": key.jti, "expired": False}
    assert key.token.startswith("disabled:")
    assert jwt.decode(key.jwt(), options={"verify_signature": False})["exp"] == int(expires_at.timestamp())


def test_jti_is_a_credential_column():
    assert "jti" in APIKeyHandler.credential_columns
    assert "jti" not in APIKeyHandler.public_columns


@pytest.mark.asyncio
async def test_create_returns_jwt_once():
    connection = FakeConnection()
    with _patch_sessions(_session()):
        created = _payload(await _handler(connection, method="PUT", body={"name": "bearer"}).put())
        stored = next(iter(connection.rows.values()))
        device_id = stored["device_id"]
        listed = await _handler(connection).get()
        single = await _handler(connection, device_id=device_id).get()
        meta = await _handler(connection, meta=":meta").get()
        headed = await _handler(connection, method="HEAD").head()
        # Decoded under the same patch: it also sets the secret the key was signed with.
        claims = decode_apikey_jwt(created["jwt"])

    assert claims["jti"] == stored["jti"]
    assert claims["device_id"] == str(device_id)
    assert stored["token"].startswith("disabled:")
    assert "jti" not in created
    for response in (listed, single):
        assert "jwt" not in response.text
        assert "jti" not in response.text
        assert stored["jti"] not in response.text
        assert created["jwt"] not in response.text
    for name in ("jwt", "jti"):
        assert name not in _payload(meta)["properties"]
        assert name not in headed.headers["X-Columns"]


@pytest.mark.asyncio
async def test_rotate_returns_new_jwt():
    store = RotationStore(_key(jti="old-jti"))
    response = await _rotate(store)
    payload = _payload(response)
    successor = store.rows[UUID(payload["device_id"])]

    # ``_patch_sessions`` also sets the secret the handler signed with.
    with _patch_sessions(_session()):
        claims = decode_apikey_jwt(payload["jwt"])
    assert claims["device_id"] == str(successor["device_id"])
    assert claims["jti"] == successor["jti"]
    assert successor["jti"] != "old-jti"
    assert store.rows[OLD_ID]["jti"] == "old-jti"
    assert "jti" not in payload
