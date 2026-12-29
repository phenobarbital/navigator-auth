"""Exercise device protection through the BasicAuth HTTP surface."""

import asyncio
from unittest.mock import AsyncMock

import pytest
import redis.asyncio as aioredis
from aiohttp import web

from navigator_auth import conf as auth_conf
from navigator_auth.backends.basic import BasicAuth
from navigator_auth.exceptions import FailedAuth, MFARequired, TooManyAttempts, UserNotFound
from navigator_auth.libs.login_device import (
    DEVICE_COOKIE,
    LOGIN_DEVICE_KEY,
    encode_device_cookie,
)
from navigator_auth.libs.login_attempts import KEY_PREFIX, LoginAttemptGuard, _digest
from tests.test_basic_auth import SECURE_USERNAME, _envelope, secure_app
from tests.test_login_attempts import _guard, _login, login_app, pool, user
from tests.test_login_pow import solve

pytestmark = pytest.mark.asyncio

BASIC = {"X-Auth-Method": "BasicAuth"}
LOGIN = "/api/v1/login"


def _device_guard(pool, monkeypatch, *, max_attempts=10, challenge_attempts=5) -> LoginAttemptGuard:
    """Return a low-cost device guard using the test's Redis pool."""
    monkeypatch.setattr(auth_conf, "AUTH_LOGIN_POW_BITS", 3)
    return _guard(
        pool,
        device_mode=True,
        max_attempts=max_attempts,
        challenge_attempts=challenge_attempts,
    )


def _marker_result(username: str) -> dict:
    """Return the prepared session result used by handler-level tests."""
    return {"token": "test-token", "user_id": 1, LOGIN_DEVICE_KEY: username}


async def _post(client, password="bad", *, proof=None, unlock_code=None, headers=BASIC, cookies=None):
    """Submit one JSON login with optional proof fields."""
    payload = {"username": client.username, "password": password}
    if proof is not None:
        payload["pow"] = proof
    if unlock_code is not None:
        payload["unlock_code"] = unlock_code
    return await client.post(LOGIN, json=payload, headers=headers or {}, cookies=cookies)


async def _challenge(client, *, password="bad", headers=BASIC):
    """Request and return one challenge response and its JSON body."""
    response = await _post(client, password, headers=headers)
    assert response.status == 401, await response.text()
    body = await response.json()
    assert body == {
        "status": 401,
        "code": "challenge_required",
        "challenge": body["challenge"],
        "algorithm": "SHA-256",
        "bits": body["bits"],
        "expires_in": 120,
    }
    assert response.headers["X-AUTH-CODE"] == "challenge_required"
    assert response.headers["Cache-Control"] == "no-store"
    return response, body


async def test_login_proof_reads_json_and_form(monkeypatch) -> None:
    """Read proof strings from JSON/form POST only and bound malformed values."""
    backend = object.__new__(BasicAuth)

    request = AsyncMock(spec=web.Request)
    request.method = "POST"
    request.content_type = "application/json"
    request.json = AsyncMock(return_value={"pow": "json-work", "unlock_code": "json-code"})
    proof = await backend._login_proof(request)
    assert proof.pow == "json-work" and proof.unlock_code == "json-code"

    request.content_type = "application/x-www-form-urlencoded"
    request.post = AsyncMock(return_value={"pow": "form-work", "unlock_code": "form-code"})
    proof = await backend._login_proof(request)
    assert proof.pow == "form-work" and proof.unlock_code == "form-code"

    request.method = "GET"
    assert await backend._login_proof(request) == type(proof)()
    request.method = "POST"
    request.content_type = "application/json"
    for data in (
        [],
        {"pow": 1, "unlock_code": object()},
        {"pow": "x" * 257, "unlock_code": "y" * 257},
    ):
        request.json = AsyncMock(return_value=data)
        assert await backend._login_proof(request) == type(proof)()


async def test_api_login_challenge_flow(login_app, pool, monkeypatch) -> None:
    """Answer the challenge once, audit it, then set the completed-login cookie."""
    backend = login_app.handler.backends["BasicAuth"]
    backend._login_guard = _device_guard(pool, monkeypatch)
    backend.open_session.return_value = _marker_result(login_app.username)

    for _ in range(5):
        assert (await _login(login_app)).status == 403

    audit = AsyncMock()
    login_app.handler._auditlog = audit
    response, challenge = await _challenge(login_app)
    audit.log_login_failure.assert_awaited_once()
    assert audit.log_login_failure.await_args.kwargs["kind"] == "rejected"
    assert audit.log_login_failure.await_args.kwargs["status_code"] == 401
    assert DEVICE_COOKIE not in response.cookies

    response = await _post(login_app, "good", proof=solve(challenge))
    assert response.status == 200, await response.text()
    assert DEVICE_COOKIE in response.cookies
    body = await response.json()
    assert LOGIN_DEVICE_KEY not in body
    persisted = login_app.handler._session.storage.load_session.await_args.args[1]
    assert LOGIN_DEVICE_KEY not in persisted


async def test_api_login_lock_and_unlock_flow(login_app, pool, monkeypatch) -> None:
    """Keep blind lock responses equal, send one code, and redeem it for a cookie."""
    backend = login_app.handler.backends["BasicAuth"]
    guard = _device_guard(pool, monkeypatch)
    backend._login_guard = guard
    backend.open_session.return_value = _marker_result(login_app.username)
    backend._idp.user_search.user["email"] = "login-device@example.com"
    send_unlock = AsyncMock()
    monkeypatch.setattr("navigator_auth.invitations.mail.send_login_unlock", send_unlock)

    for _ in range(5):
        assert (await _login(login_app)).status == 403
    for _ in range(5):
        _, challenge = await _challenge(login_app)
        assert (await _post(login_app, proof=solve(challenge))).status == 403

    _, wrong_challenge = await _challenge(login_app)
    wrong = await _post(login_app, proof=solve(wrong_challenge))
    assert wrong.status == 429
    wrong_body = await wrong.json()
    assert wrong_body["unlock"] == "email"
    assert wrong.headers["Retry-After"] == str(wrong_body["retry_after"])
    send_unlock.assert_not_awaited()

    _, right_challenge = await _challenge(login_app, password="good")
    right = await _post(login_app, "good", proof=solve(right_challenge))
    assert right.status == 429
    assert await right.json() == wrong_body
    await asyncio.gather(*guard._unlock_tasks)
    send_unlock.assert_awaited_once()
    unlock_code = send_unlock.await_args.args[1]

    response = await _post(login_app, "good", unlock_code=unlock_code)
    assert response.status == 200, await response.text()
    assert DEVICE_COOKIE in response.cookies


async def test_api_login_owner_device_unaffected(login_app, pool, monkeypatch) -> None:
    """A user's valid cookie bypasses that user's untrusted-client lock."""
    backend = login_app.handler.backends["BasicAuth"]
    guard = _device_guard(pool, monkeypatch)
    backend._login_guard = guard
    backend.open_session.return_value = _marker_result(login_app.username)
    lock_key = f"{KEY_PREFIX}lock:user:{_digest(login_app.username)}"
    async with aioredis.Redis(connection_pool=pool) as redis:
        await redis.set(lock_key, "1", ex=60)
    try:
        cookie = encode_device_cookie(login_app.username)
        response = await _post(
            login_app,
            "good",
            cookies={DEVICE_COOKIE: cookie},
        )
        assert response.status == 200, await response.text()
        assert DEVICE_COOKIE in response.cookies
    finally:
        async with aioredis.Redis(connection_pool=pool) as redis:
            await redis.delete(lock_key)


async def test_api_login_cookie_after_mfa_only(login_app, pool, monkeypatch) -> None:
    """An owed factor carries no cookie; its completed session result does."""
    backend = login_app.handler.backends["BasicAuth"]
    backend._login_guard = _device_guard(pool, monkeypatch)
    monkeypatch.setattr(auth_conf, "AUTH_BASIC_2FA_ENABLED", True)
    completed = _marker_result(login_app.username)
    backend.open_session.return_value = completed
    backend._second_factor = AsyncMock(
        side_effect=MFARequired(
            challenge="mfa-challenge",
            providers=["email"],
            preferred="email",
            expires_in=300,
        )
    )

    challenge = await _post(login_app, "good")
    assert challenge.status == 401
    assert DEVICE_COOKIE not in challenge.cookies
    backend.open_session.assert_not_awaited()

    backend._second_factor = AsyncMock(return_value=dict(completed))
    response = await _post(login_app, "good")
    assert response.status == 200, await response.text()
    assert DEVICE_COOKIE in response.cookies
    assert LOGIN_DEVICE_KEY not in await response.json()


async def test_api_login_flag_off_no_cookie_no_challenge(login_app) -> None:
    """Legacy settings neither set the login-device cookie nor challenge."""
    backend = login_app.handler.backends["BasicAuth"]
    assert backend._login_guard.device_mode is False
    backend._login_guard.max_attempts = 10
    for _ in range(2):
        response = await _login(login_app)
        assert response.status == 403
        assert (await response.json()).get("code") != "challenge_required"
    response = await _login(login_app, password="good")
    assert response.status == 200
    assert DEVICE_COOKIE not in response.cookies


@pytest.mark.asyncio(loop_scope="module")
async def test_api_login_challenge_with_encrypted_credentials(secure_app, monkeypatch) -> None:
    """Honor proof beside a fresh encrypted credentials envelope."""
    backend = secure_app.backend
    monkeypatch.setattr(auth_conf, "AUTH_LOGIN_POW_BITS", 3)
    backend._login_guard._device_mode = True
    backend._login_guard.max_attempts = 10
    backend._login_guard.challenge_attempts = 1
    _, user_key, _, _ = backend._login_guard._keys(AsyncMock(remote="127.0.0.1", headers={}), SECURE_USERNAME)
    lock_key = user_key.replace("fail:user:", "lock:user:")
    async with aioredis.Redis(connection_pool=backend._login_guard._pool) as redis:
        await redis.delete(user_key, lock_key)
    try:
        response = await secure_app.post(
            LOGIN,
            json={"credentials": await _envelope(secure_app, password="WrongPassword!")},
            headers=BASIC,
        )
        assert response.status == 403, await response.text()

        response = await secure_app.post(
            LOGIN,
            json={"credentials": await _envelope(secure_app)},
            headers=BASIC,
        )
        assert response.status == 401, await response.text()
        challenge = await response.json()

        response = await secure_app.post(
            LOGIN,
            json={
                "credentials": await _envelope(secure_app),
                "pow": solve(challenge),
            },
            headers=BASIC,
        )
        assert response.status == 200, await response.text()
        assert DEVICE_COOKIE in response.cookies
        assert LOGIN_DEVICE_KEY not in await response.json()
    finally:
        async with aioredis.Redis(connection_pool=backend._login_guard._pool) as redis:
            await redis.delete(user_key, lock_key)


async def test_challenge_not_swallowed_by_backend_loop(login_app, pool, monkeypatch) -> None:
    """A challenge is terminal before fallback can mint a session."""
    backend = login_app.handler.backends["BasicAuth"]
    backend._login_guard = _device_guard(pool, monkeypatch)
    fallback = AsyncMock()
    fallback.authenticate = AsyncMock(return_value={"token": "wrong-backend"})
    login_app.handler.backends["Fallback"] = fallback

    for _ in range(5):
        assert (await _login(login_app, headers=None)).status == 403
    response, _ = await _challenge(login_app, headers=None)
    assert response.status == 401
    fallback.authenticate.assert_not_awaited()


@pytest.mark.parametrize("error", [FailedAuth("bad"), UserNotFound("missing")])
async def test_device_failure_receives_classification_and_unknown_flag(error) -> None:
    """Pass the admission through every password-failure mapping."""
    backend = object.__new__(BasicAuth)
    backend.get_payload = AsyncMock(return_value=("alice", "wrong"))
    backend.validate_user = AsyncMock(side_effect=error)
    guard = AsyncMock(spec=LoginAttemptGuard)
    guard.device_mode = True
    admission = await LoginAttemptGuard(max_attempts=0).admit(AsyncMock(), "alice")
    guard.admit.return_value = admission
    backend._login_guard = guard

    with pytest.raises(FailedAuth, match="Invalid Credentials"):
        await backend.authenticate(AsyncMock())
    guard.failure.assert_awaited_once()
    failure_args = guard.failure.await_args.args
    assert failure_args[1:] == ("alice", admission)
    assert guard.failure.await_args.kwargs == {
        "unknown_user": isinstance(error, UserNotFound),
    }


async def test_device_success_maps_blind_lock_to_same_status() -> None:
    """Let a device-mode success raise the guard's terminal lock result."""
    backend = object.__new__(BasicAuth)
    user_record = {"username": "alice", "password": "unused", "is_active": True}
    backend.get_payload = AsyncMock(return_value=("alice", "right"))
    backend.validate_user = AsyncMock(return_value=user_record)
    guard = AsyncMock(spec=LoginAttemptGuard)
    guard.device_mode = True
    guard.success.side_effect = TooManyAttempts(retry_after=30, unlock="email")
    backend._login_guard = guard

    with pytest.raises(TooManyAttempts):
        await backend.authenticate(AsyncMock())
    guard.success.assert_awaited_once()
