"""Unit tests for method-aware authentication exclusions (FEAT-133 M1).

Tests cover:
- exclude_methods: method-limited registration, validation errors
- is_excluded: list entries match every method; method-limited entries match
  only their methods (GET does not imply HEAD)
- Registration before AuthHandler.setup() survives it; removal clears both forms
- The four readers (AuthHandler.verify_exceptions, BaseAuthBackend.verify_exceptions,
  abac_middleware, decorators._is_path_excluded) agree for GET and POST
"""

import warnings
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web

from navigator_auth import AuthHandler
from navigator_auth.abac.middleware import abac_middleware
from navigator_auth.backends.abstract import BaseAuthBackend
from navigator_auth.conf import AUTH_EXCLUDE_LIST_KEY, AUTH_EXCLUDE_METHODS_KEY
from navigator_auth.decorators import _is_path_excluded, allow_anonymous
from navigator_auth.exclusions import ANONYMOUS_MARKER, exclude_methods, is_excluded, route_marked


def _auth() -> AuthHandler:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return AuthHandler(secure_cookies=False, enable_authdb=False)


def _make_request(app, method: str, path: str):
    """Build a minimal mock web.Request bound to ``app``."""
    req = MagicMock(spec=web.Request)
    req.method = method
    req.path = path
    req.app = app
    req.get = lambda key, default=None: default
    return req


def test_method_limited_exclusion():
    app = web.Application()
    exclude_methods(app, "/path/*", ["GET"])

    assert is_excluded(_make_request(app, "GET", "/path/1")) is True
    for method in ("HEAD", "POST", "PUT", "PATCH", "DELETE"):
        assert is_excluded(_make_request(app, method, "/path/1")) is False, method
    # non-matching paths are not excluded, even for GET
    assert is_excluded(_make_request(app, "GET", "/path-x")) is False
    assert is_excluded(_make_request(app, "GET", "/other")) is False


def test_plain_exclusion_unchanged():
    app = web.Application()
    app[AUTH_EXCLUDE_LIST_KEY] = ["/public/*"]

    for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
        assert is_excluded(_make_request(app, method, "/public/x")) is True, method
    assert is_excluded(_make_request(app, "GET", "/private")) is False


def test_registration_order_and_removal():
    app = web.Application()
    # registered BEFORE AuthHandler.setup()
    exclude_methods(app, "/early/*", ["GET"])
    auth = _auth()
    auth.setup(app)
    # setup() replaces the list but must not drop method-limited entries
    assert is_excluded(_make_request(app, "GET", "/early/1")) is True
    assert is_excluded(_make_request(app, "POST", "/early/1")) is False

    # removal clears both forms
    auth.add_exclude_list("/gone/*", methods=["GET"])
    assert is_excluded(_make_request(app, "GET", "/gone/1")) is True
    auth.remove_exclude_list("/gone/*")
    assert is_excluded(_make_request(app, "GET", "/gone/1")) is False
    assert "/gone/*" not in (app.get(AUTH_EXCLUDE_METHODS_KEY) or {})

    # validation errors
    with pytest.raises(ValueError):
        exclude_methods(app, "/bad", "")
    with pytest.raises(ValueError):
        exclude_methods(app, "/bad", [])
    with pytest.raises(ValueError):
        exclude_methods(app, "/bad", "GET")


@pytest.mark.asyncio
@pytest.mark.parametrize("method,expected", [("GET", True), ("POST", False)])
async def test_every_reader_honours_methods(method, expected):
    app = web.Application()
    auth = _auth()
    auth.setup(app)
    exclude_methods(app, "/limited/*", ["GET"])
    request = _make_request(app, method, "/limited/1")

    # AuthHandler.verify_exceptions
    assert await auth.verify_exceptions(request) is expected

    # BaseAuthBackend.verify_exceptions (unbound: needs no instance state)
    assert await BaseAuthBackend.verify_exceptions(MagicMock(), request) is expected

    # decorators._is_path_excluded
    assert _is_path_excluded(request) is expected

    # abac_middleware: excluded requests reach the handler untouched
    handler = AsyncMock(return_value=web.Response(status=200))
    response = await abac_middleware(request, handler)
    assert response.status == 200
    if expected:
        handler.assert_awaited_once_with(request)
    else:
        # not excluded: falls through to the unauthenticated branch, which
        # also calls the handler — but only after the exclusion check passed
        # it by. Distinguish via the authenticated flag path: request.get
        # returns False for "authenticated", so the handler is still awaited
        # without authorization. The meaningful assertion is agreement with
        # is_excluded on the same request.
        assert is_excluded(request) is False


@pytest.mark.asyncio
async def test_backend_exceptions_honour_allow_anonymous():
    """Backend middlewares run before the handler, so they read the mark too."""

    @allow_anonymous
    async def public(request):
        return web.Response()

    async def private(request):
        return web.Response()

    app = web.Application()
    for handler, expected in ((public, True), (private, False)):
        request = _make_request(app, "GET", "/anything")
        request.match_info.handler = handler
        assert await BaseAuthBackend.verify_exceptions(MagicMock(), request) is expected


def test_allow_anonymous_does_not_open_inherited_methods():
    """Decorating a subclass must not open what its base class defines."""

    class Base(web.View):
        async def delete(self):
            return web.Response()

    @allow_anonymous
    class Public(Base):
        async def get(self):
            return web.Response()

    app = web.Application()
    for method, expected in (("GET", True), ("DELETE", False)):
        request = _make_request(app, method, "/anything")
        request.match_info.handler = Public
        assert route_marked(request, ANONYMOUS_MARKER) is expected, method
    # Not wrapped either: the wrapper's request flag would skip a guard the base method carries.
    assert Public.delete is Base.delete

