"""TrocToken age limit: the ``iat`` claim and ``TROCTOKEN_MAX_AGE``."""
import json
import time

import pytest

from navigator_auth import conf
from navigator_auth.backends.troc import TrocToken
from navigator_auth.exceptions import AuthExpired, InvalidAuth
from navigator_auth.libs.cipher import Cipher
from navigator_auth.libs.token_age import check_issued_at

DAY = 86400
NOW = 1_800_000_000.0
KEY = "partner-key-for-troctoken-tests-0123456789"


class TestCheckIssuedAt:
    def test_fresh_token_passes(self):
        assert check_issued_at({"iat": NOW - 10}, 30 * DAY, now=NOW) == NOW - 10

    def test_exactly_max_age_passes(self):
        assert check_issued_at({"iat": NOW - 30 * DAY}, 30 * DAY, now=NOW)

    def test_older_than_max_age_expired(self):
        with pytest.raises(AuthExpired):
            check_issued_at({"iat": NOW - 30 * DAY - 1}, 30 * DAY, now=NOW)

    def test_missing_iat_expired(self):
        with pytest.raises(AuthExpired):
            check_issued_at({"email": "a@b.c"}, 30 * DAY, now=NOW)

    def test_null_iat_expired(self):
        with pytest.raises(AuthExpired):
            check_issued_at({"iat": None}, 30 * DAY, now=NOW)

    def test_numeric_string_accepted(self):
        assert check_issued_at({"iat": str(int(NOW))}, 30 * DAY, now=NOW) == NOW

    @pytest.mark.parametrize("bad", [True, "yesterday", "nan", "inf", [1], {"a": 1}])
    def test_malformed_iat_invalid(self, bad):
        with pytest.raises(InvalidAuth):
            check_issued_at({"iat": bad}, 30 * DAY, now=NOW)

    def test_future_within_leeway_passes(self):
        assert check_issued_at({"iat": NOW + 30}, 30 * DAY, now=NOW)

    def test_future_beyond_leeway_invalid(self):
        with pytest.raises(InvalidAuth):
            check_issued_at({"iat": NOW + 600}, 30 * DAY, now=NOW)

    def test_milliseconds_rejected_as_future(self):
        with pytest.raises(InvalidAuth):
            check_issued_at({"iat": NOW * 1000}, 30 * DAY, now=NOW)

    @pytest.mark.parametrize("payload", ["text", 5, None, ["iat"]])
    def test_non_object_payload_invalid(self, payload):
        with pytest.raises(InvalidAuth):
            check_issued_at(payload, 30 * DAY, now=NOW)


def test_default_max_age_is_30_days():
    assert conf.TROCTOKEN_MAX_AGE == 30 * DAY


@pytest.fixture
def backend():
    """A TrocToken backend with a real RNC cipher and no application."""
    obj = TrocToken.__new__(TrocToken)
    obj.username_attribute = "email"
    obj.cypher = Cipher(KEY, type="RNC")
    return obj


def _mint(backend, **claims) -> str:
    return backend.cypher.encode(json.dumps(claims))


class TestBackendGetToken:
    @pytest.mark.asyncio
    async def test_fresh_token_accepted(self, backend):
        token = _mint(backend, email="user@example.com", iat=int(time.time()))
        data, username = await backend.get_token(token)
        assert username == "user@example.com"
        assert "iat" in data

    @pytest.mark.asyncio
    async def test_token_without_iat_expired(self, backend):
        token = _mint(backend, email="user@example.com")
        with pytest.raises(AuthExpired):
            await backend.get_token(token)

    @pytest.mark.asyncio
    async def test_old_token_expired(self, backend):
        token = _mint(backend, email="user@example.com", iat=int(time.time()) - 31 * DAY)
        with pytest.raises(AuthExpired):
            await backend.get_token(token)

    @pytest.mark.asyncio
    async def test_max_age_is_configurable(self, backend, monkeypatch):
        monkeypatch.setattr("navigator_auth.backends.troc.TROCTOKEN_MAX_AGE", 60)
        token = _mint(backend, email="user@example.com", iat=int(time.time()) - 120)
        with pytest.raises(AuthExpired):
            await backend.get_token(token)

    @pytest.mark.asyncio
    async def test_future_iat_invalid(self, backend):
        token = _mint(backend, email="user@example.com", iat=int(time.time()) + 3600)
        with pytest.raises(InvalidAuth):
            await backend.get_token(token)

    @pytest.mark.asyncio
    async def test_garbage_token_invalid(self, backend):
        with pytest.raises(InvalidAuth):
            await backend.get_token("deadbeef")
