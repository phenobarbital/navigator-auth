from functools import wraps
import inspect
from typing import Any, Optional, TypeVar, Union
from collections.abc import Callable, Awaitable, Mapping
from aiohttp import web, hdrs
from aiohttp.abc import AbstractView
from navigator_session import SESSION_STORAGE, get_session
from navconfig.logging import logger
from .exceptions import AuthException, MfaSignal
from .conf import AUTH_SESSION_OBJECT, AUTH_MECHANISM_APIKEY, AUTH_MECHANISM_KEY
from .exclusions import ANONYMOUS_MARKER, is_excluded
from .backends.noauth import AnonymousUser
from .vault.integration import _attach_vault_to_request


def _is_path_excluded(request: web.Request) -> bool:
    """Return True if the request path is in the per-app auth exclude list.

    Uses the same fnmatch semantics as AuthHandler.verify_exceptions so that
    glob patterns (e.g. ``/api/v1/forms/*/render/*``) match correctly.

    Args:
        request: The incoming HTTP request.

    Returns:
        True if the path matches any pattern in ``app[AUTH_EXCLUDE_LIST_KEY]``
        or a method-limited entry for the request's method, False otherwise
        (including when the key is not present).
    """
    return is_excluded(request)


F = TypeVar("F", bound=Callable[..., Any])


async def _identity_or_session(request: web.Request, **session_kwargs: Any) -> Any:
    """Call ``identity_or_session`` (imported late: the backends import this module)."""
    from .backends.api import identity_or_session

    return await identity_or_session(request, reader=get_session, **session_kwargs)


def _is_resource_identity(request: web.Request) -> bool:
    """Tell whether a resource credential authenticated the request (late import, as above)."""
    from .backends.api import resource_identity

    return resource_identity(request) is not None


async def _policy_session(request: web.Request) -> Any:
    """Return what authorization decorators read: the session, or the verified resource identity."""
    return await _identity_or_session(request)


def get_auth(app) -> Awaitable:
    try:
        return app["auth"]
    except KeyError as ex:
        raise web.HTTPBadRequest(
            reason="Authentication Backend is not enabled.",
            headers={
                hdrs.CONTENT_TYPE: "application/json",
                hdrs.CONNECTION: "keep-alive",
            },
        ) from ex


def _apply_decorator(handler, func_wrapper, method_wrapper):
    """
    Apply the wrapper either to a function-based handler or to each method
    of a class-based view.
    """
    if not inspect.isclass(handler):
        return func_wrapper(handler)
    if inspect.isclass(handler):
        # For class-based views, wrap each HTTP method.
        for method_name in hdrs.METH_ALL:
            method = getattr(handler, method_name.lower(), None)
            if method is not None and callable(method):
                setattr(handler, method_name.lower(), method_wrapper(method))
        return handler


def allow_anonymous(handler: F = None) -> F:
    """
    Marks a handler or view as allowing anonymous access, bypassing authentication.
    The wrapper is marked so the authentication middlewares, which run before the
    handler, let the request through without credentials. It also flags the request
    with ``allow_anonymous``, which ``@is_authenticated()`` honours when stacked
    below this decorator. ABAC rules still apply to a request that does authenticate.

    On a class-based view only the HTTP methods the class itself defines are opened:
    inherited methods and a subclass's overrides are not. A guard stacked above this
    decorator still runs, but ``requires_scopes`` lets a request without a token pass
    unless it has ``first_party=False``.

    Usable both bare and called, as the sibling decorators in this module are
    factories and the parenthesised form is an easy mistake to make::

        @allow_anonymous
        async def public(request): ...

        @allow_anonymous()
        async def also_public(request): ...

    Args:
        handler: The handler function or class-based view to decorate. When
            omitted (``@allow_anonymous()``) the decorator itself is returned.

    Returns:
        Callable: The decorated handler that allows anonymous access, or the
        decorator when used as a factory.
    """

    def _func_wrapper(handler):
        @wraps(handler)
        async def _wrap(*args, **kwargs) -> web.StreamResponse:
            request = args[0] if isinstance(args[0], web.Request) else args[-1]
            if request is not None:
                setattr(request, "allow_anonymous", True)
            return await handler(*args, **kwargs)

        return _wrap

    def _method_wrapper(method):
        @wraps(method)
        async def wrapped_method(self, *args, **kwargs):
            request = self.request
            if request is not None:
                setattr(request, "allow_anonymous", True)
            return await method(self, *args, **kwargs)

        return wrapped_method

    def _decorate(handler: F) -> F:
        # Read before wrapping: wrapping writes inherited methods onto the class too.
        own = set(vars(handler)) if inspect.isclass(handler) else set()
        wrapped = _apply_decorator(handler, _func_wrapper, _method_wrapper)
        if not inspect.isclass(handler):
            setattr(wrapped, ANONYMOUS_MARKER, True)
            return wrapped
        # Only methods the class defines are opened: an inherited one keeps its base class's protection.
        for name in own & {method.lower() for method in hdrs.METH_ALL}:
            setattr(getattr(wrapped, name), ANONYMOUS_MARKER, True)
        return wrapped

    # bare usage (@allow_anonymous) decorates now; factory usage
    # (@allow_anonymous()) gets the decorator back to apply itself.
    return _decorate if handler is None else _decorate(handler)


def user_session() -> Callable[[F], F]:
    """Decorator for attaching a User from session to the request and view instance."""

    def _func_wrapper(handler):
        @wraps(handler)
        async def _wrap(*args, **kwargs) -> web.StreamResponse:
            request = args[0] if isinstance(args[0], web.Request) else args[-1]
            # avoid check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await handler(*args, **kwargs)
            session = await _identity_or_session(request, new=False)
            try:
                user = session.decode("user")
            except (AttributeError, TypeError, RuntimeError):
                user = None
            if not user and request.get("user"):
                user = request.get("user")
            # Use middleware-attached user if available.
            if not user and hasattr(request, "user") and request.user is not None:
                user = request.user
            request["session"] = session
            # A resource credential has no session, so no vault is opened for it.
            if not _is_resource_identity(request):
                _attach_vault_to_request(request, session)
            # Attach session and user to the request, as _method_wrapper does;
            # a middleware-attached user must never be replaced with None.
            request.session = session
            if user is not None:
                request.user = user
            if args[0] is not request and hasattr(args[0], "session"):
                args[0].session = session
                args[0].user = user
            return await handler(*args, session=session, user=user, **kwargs)

        return _wrap

    def _method_wrapper(method):
        @wraps(method)
        async def wrapped_method(self, *args, **kwargs):
            request = self.request
            # avoid check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await method(self, *args, **kwargs)
            session = await _identity_or_session(request, new=False)
            try:
                user = session.decode("user")
            except (AttributeError, TypeError, RuntimeError):
                user = None
            # Use middleware-attached user if available.
            if not user and hasattr(request, "user") and request.user is not None:
                user = request.user
            # Attach session and user to both the view and request.
            self.session = session
            self.user = user
            request.session = session
            request.user = user
            # A resource credential has no session, so no vault is opened for it.
            if not _is_resource_identity(request):
                _attach_vault_to_request(request, session)
            return await method(self, *args, **kwargs)

        return wrapped_method

    return lambda handler: _apply_decorator(handler, _func_wrapper, _method_wrapper)


def _is_restored_guest(request: web.Request) -> bool:
    """Return whether the request carries a rehydrated NoAuth guest identity.

    NoAuth stores the concrete ``AnonymousUser`` class in the session and
    jsonpickle restores it, so the class is the trusted signal. The restored
    ``is_authenticated`` flag, Guest group, and display name are not reliable
    guest indicators.
    """
    return isinstance(getattr(request, "user", None), AnonymousUser)


async def _authenticate_with_backends(auth: Any, request: web.Request) -> Optional[Any]:
    """Try each configured backend in order and return authenticated userdata.

    Anonymous backends are skipped before authentication, MFA signals stop the
    loop, expected authentication failures try the next backend, deliberate HTTP
    control flow is re-raised, and unexpected backend failures are logged before
    trying the next backend.
    """
    for name, backend in auth.backends.items():
        if getattr(backend, "_anonymous_auth", False):
            continue
        try:
            result = await backend.authenticate(request)
        except MfaSignal:
            # FEAT-106 R2: a second factor is owed — no other backend may authenticate this request.
            return None
        except AuthException:
            continue
        except web.HTTPException:
            raise
        except Exception:  # pylint: disable=W0703
            logger.exception("is_authenticated: backend %s failed; trying the next one", name)
            continue
        if not result or isinstance(result, web.StreamResponse):
            # A redirect to an external IdP is the start of interactive login, not a credential.
            continue
        return result
    return None


def is_authenticated(content_type: str = "application/json") -> Callable[[F], F]:
    """
    Checks if a user is authenticated before allowing access to the handler.
    This decorator ensures that only authenticated users can access the handler,
    attempting authentication with available backends if necessary.

    Args:
        content_type: The content type to use in HTTP responses
        (default is "application/json").

    Returns:
        Callable: A decorator that wraps the handler to enforce authentication.

    Raises:
        web.HTTPUnauthorized: If the user is not authenticated and authentication fails.
        ValueError: If a web.Request object is not found in the handler arguments.
    """

    def _func_wrapper(handler):
        @wraps(handler)
        async def _wrap(*args, **kwargs) -> web.StreamResponse:
            request = args[-1]
            if request is None or not isinstance(request, web.Request):
                raise ValueError(f"web.Request was not found in arguments. {handler!s}")
            # avoid check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await handler(*args, **kwargs)
            # Short-circuit for explicitly excluded paths (public form URLs etc.)
            if _is_path_excluded(request) or getattr(request, "allow_anonymous", False):
                return await handler(*args, **kwargs)
            if _is_restored_guest(request):
                raise web.HTTPUnauthorized(
                    reason="Access Denied",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )
            if request.get("authenticated", False):
                return await handler(*args, **kwargs)
            else:
                app = request.app
                auth = get_auth(app)
                userdata = await _authenticate_with_backends(auth, request)
                if userdata:
                    return await handler(*args, **kwargs)
                else:
                    raise web.HTTPUnauthorized(
                        reason="Access Denied",
                        headers={
                            hdrs.CONTENT_TYPE: content_type,
                            hdrs.CONNECTION: "keep-alive",
                        },
                    )

        return _wrap

    def _method_wrapper(method):
        @wraps(method)
        async def wrapped_method(self, *args, **kwargs):
            request = self.request
            # avoid check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await method(self, *args, **kwargs)
            # Short-circuit for explicitly excluded paths (public form URLs etc.)
            if _is_path_excluded(request) or getattr(request, "allow_anonymous", False):
                return await method(self, *args, **kwargs)
            if _is_restored_guest(request):
                raise web.HTTPUnauthorized(
                    reason="Access Denied",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )
            if request.get("authenticated", False):
                return await method(self, *args, **kwargs)
            app = request.app
            auth = get_auth(app)
            userdata = await _authenticate_with_backends(auth, request)
            if userdata:
                return await method(self, *args, **kwargs)
            else:
                raise web.HTTPUnauthorized(
                    reason="Access Denied",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )

        return wrapped_method

    return lambda handler: _apply_decorator(handler, _func_wrapper, _method_wrapper)


SUPERUSER_GROUP = "superuser"


def _check_superuser(userinfo: dict, user: object = None) -> bool:
    """Return True if the user has superuser privileges.

    Checks ``userinfo["superuser"]`` first, then falls back to group
    membership (either ``userinfo["groups"]`` or ``user.groups``).
    """
    if userinfo.get("superuser") is True or userinfo.get("is_superuser") is True:
        return True
    groups = userinfo.get("groups")
    # Membership only on a real collection: `in` on a str is SUBSTRING
    # matching, so an unguarded test would grant superuser to any value
    # merely containing the word (e.g. groups="ex_superuser_revoked"),
    # and raise TypeError on groups=None.
    if isinstance(groups, (list, tuple, set, frozenset)):
        if SUPERUSER_GROUP in groups:
            return True
    if user is not None and hasattr(user, "groups"):
        for g in user.groups:
            name = getattr(g, "group", None) or getattr(g, "group_name", None)
            if name == SUPERUSER_GROUP:
                return True
    return False


def is_superuser(content_type: str = "application/json") -> Callable:
    """Restrict the handler to superusers only.

    A user is considered a superuser when ``userinfo["superuser"]`` (or
    ``is_superuser``) is True **or** the user belongs to the ``superuser``
    group.
    """

    def _wrap_function(handler):
        @wraps(handler)
        async def _wrapped(*args, **kwargs) -> web.StreamResponse:
            request = args[-1]
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {handler!s}")
            if request.method == hdrs.METH_OPTIONS:
                return await handler(*args, **kwargs)
            if not request.get("authenticated", False):
                raise web.HTTPUnauthorized(
                    reason="Access Denied",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )
            session = await _policy_session(request)
            userinfo = {}
            user = None
            try:
                userinfo = session[AUTH_SESSION_OBJECT]
            except KeyError:
                pass
            try:
                user = session.decode("user")
            except (AttributeError, TypeError, RuntimeError):
                pass
            if _check_superuser(userinfo, user):
                return await handler(*args, **kwargs)
            raise web.HTTPForbidden(
                reason="Superuser privileges required",
                headers={
                    hdrs.CONTENT_TYPE: content_type,
                    hdrs.CONNECTION: "keep-alive",
                },
            )

        return _wrapped

    def _wrap_method(method):
        @wraps(method)
        async def _wrapped(self, *args, **kwargs) -> web.StreamResponse:
            request = self.request
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {method!s}")
            if request.method == hdrs.METH_OPTIONS:
                return await method(self, *args, **kwargs)
            if not request.get("authenticated", False):
                raise web.HTTPUnauthorized(
                    reason="Access Denied",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )
            session = await _policy_session(request)
            userinfo = {}
            user = None
            try:
                userinfo = session[AUTH_SESSION_OBJECT]
            except KeyError:
                pass
            try:
                user = session.decode("user")
            except (AttributeError, TypeError, RuntimeError):
                pass
            if _check_superuser(userinfo, user):
                return await method(self, *args, **kwargs)
            raise web.HTTPForbidden(
                reason="Superuser privileges required",
                headers={
                    hdrs.CONTENT_TYPE: content_type,
                    hdrs.CONNECTION: "keep-alive",
                },
            )

        return _wrapped

    def _wrapper(handler: F):
        if inspect.isclass(handler) and issubclass(handler, AbstractView):
            for method_name in hdrs.METH_ALL:
                method = getattr(handler, method_name.lower(), None)
                if method is not None and callable(method):
                    setattr(handler, method_name.lower(), _wrap_method(method))
            return handler
        else:
            return _wrap_function(handler)

    return _wrapper


def _check_first_party(request: web.Request, scope: Optional[str], content_type: str) -> None:
    """Raise unless the request comes from the user and not from an OAuth2 client."""
    headers = {hdrs.CONTENT_TYPE: content_type, hdrs.CONNECTION: "keep-alive", hdrs.CACHE_CONTROL: "no-store"}
    if not request.get("authenticated", False):
        raise web.HTTPUnauthorized(reason="Access Denied", headers=headers)
    # published by the auth middleware once the token has been validated
    claims = request.get("userdata")
    if not claims:
        if hdrs.AUTHORIZATION in request.headers and not request.get(AUTH_MECHANISM_KEY):
            raise web.HTTPUnauthorized(reason="The bearer token could not be verified.", headers=headers)
        return  # cookie session or API key: no token claims to check
    # only OAuth2 client tokens carry client_id; login tokens are first-party
    if not claims.get("client_id"):
        return
    if scope:
        granted = claims.get("scope") or ()
        if scope in (granted.split() if isinstance(granted, str) else granted):
            return
        raise web.HTTPForbidden(reason=f"insufficient_scope: {scope} is required.", headers=headers)
    raise web.HTTPForbidden(reason="Not available to OAuth2 clients", headers=headers)


async def impersonator_of(request: web.Request) -> Optional[Any]:
    """Return the actor of an impersonated request, or None.

    Reads the bearer ``act`` claim, else the session of a cookie request. A
    session that cannot be read refuses the request with 503. The storage of
    ``navigator_session`` reports some read errors as "no session"; such a
    request carries no cookie identity either.

    Raises:
        web.HTTPServiceUnavailable: The session could not be read.
    """
    claims = request.get("userdata")
    if isinstance(claims, Mapping) and claims:
        return claims.get("act")
    if request.get(SESSION_STORAGE) is None:
        return None  # no session middleware: there is no cookie session to impersonate with
    try:
        session = await get_session(request, None, new=False, ignore_cookie=False)
    except Exception as err:  # pylint: disable=W0703
        raise web.HTTPServiceUnavailable(reason="Session temporarily unavailable") from err
    if not isinstance(session, Mapping):
        return None
    return session.get("impersonator") or session.get("act")


def first_party_only(scope: Optional[str] = None, content_type: str = "application/json") -> Callable[[F], F]:
    """Restrict the handler to the user in person, refusing OAuth2 clients.

    An access token issued to an OAuth2 client authenticates as the user who
    granted it, so ownership checks alone cannot tell the two apart. This
    decorator refuses those tokens. Login tokens, session cookies and API keys
    are first-party and pass. An impersonated request (see
    :func:`impersonator_of`) is refused too: it is not the user in person.

    It says nothing about *whose* data is served: combine it with
    ``OwnerOrSuperuserGuard`` or an owner-bound query. Works on functions,
    class-based views and single methods of a view::

        @first_party_only()
        class SecretsView(web.View): ...

        class ProfileView(web.View):
            @first_party_only(scope="profile:write")
            async def put(self): ...

    Args:
        scope: When given, an OAuth2 client whose token carries this scope is
            let through; without it every OAuth2 client is refused.
        content_type: Content-Type header for the error responses.

    Returns:
        Callable: The decorator to apply to the handler, method or class.

    Raises:
        web.HTTPUnauthorized: The request is not authenticated, or presents an
            ``Authorization`` header no authentication middleware resolved.
        web.HTTPForbidden: An OAuth2 client's token, without ``scope``, or an
            impersonated request.
        ValueError: No ``web.Request`` was found in the handler arguments.
    """

    def _wrapper(func):
        @wraps(func)
        async def _wrap(*args, **kwargs) -> web.StreamResponse:
            request = _find_request(args, kwargs)
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {func!s}")
            # avoid check on OPTION method:
            if request.method != hdrs.METH_OPTIONS:
                _check_first_party(request, scope, content_type)
                if await impersonator_of(request) is not None:
                    raise web.HTTPForbidden(
                        reason="Not available while impersonating",
                        headers={hdrs.CONTENT_TYPE: content_type, hdrs.CACHE_CONTROL: "no-store"},
                    )
            return await func(*args, **kwargs)

        return _wrap

    return lambda handler: _apply_to_callable(handler, _wrapper)


def allowed_groups(groups: list, content_type: str = "application/json") -> Callable:
    """Restrict the Handler only to certain Groups in User information."""

    def _wrapper(handler: F):
        @wraps(handler)
        async def _wrap(*args, **kwargs) -> web.StreamResponse:
            # Supports class based views see web.View
            if inspect.isclass(handler) and issubclass(handler, AbstractView):
                request = args[0]
            else:
                request = args[-1]
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {handler!s}")
            # avoid check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await handler(*args, **kwargs)
            if request.get("authenticated", False) is False:
                # check credentials:
                raise web.HTTPUnauthorized(
                    reason="Access Denied",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )
            else:
                session = await _policy_session(request)
                member = False
                try:
                    userinfo = session[AUTH_SESSION_OBJECT]
                except KeyError:
                    # `userinfo` must be bound: the check below dereferences it,
                    # and an unbound name here turned a missing session object
                    # into an UnboundLocalError (500) instead of a clean deny.
                    userinfo = {}
                if "groups" in userinfo:
                    member = bool(not set(userinfo["groups"]).isdisjoint(groups))
                else:
                    user = session.decode("user")
                    for group in user.groups:
                        if group.group in groups:
                            member = True
                if member is True:
                    ## Check Groups belong to User
                    return await handler(*args, **kwargs)
                else:
                    raise web.HTTPUnauthorized(
                        reason="Access Denied",
                        headers={
                            hdrs.CONTENT_TYPE: content_type,
                            hdrs.CONNECTION: "keep-alive",
                        },
                    )

        return _wrap

    return _wrapper


def allowed_programs(programs: list, content_type: str = "application/json") -> Callable:
    """Restrict the Handler only to certain Programs in User information."""

    def _wrap_function(handler):
        @wraps(handler)
        async def _wrapped(*args, **kwargs) -> web.StreamResponse:
            # For function-based handlers, assume request is the last argument.
            request = args[-1]
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {handler!s}")
            # avoid check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await handler(*args, **kwargs)
            if not request.get("authenticated", False):
                raise web.HTTPUnauthorized(
                    reason=f"Access Denied to Handler {handler!s}",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )
            session = await _policy_session(request)
            try:
                userinfo = session[AUTH_SESSION_OBJECT]
            except KeyError:
                userinfo = {}
            # Check if any allowed program appears in the userinfo programs
            member = "programs" in userinfo and bool(not set(userinfo["programs"]).isdisjoint(programs))
            if member:
                return await handler(*args, **kwargs)
            else:
                raise web.HTTPUnauthorized(
                    reason="Access Denied",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )

        return _wrapped

    def _wrap_method(method):
        @wraps(method)
        async def _wrapped(self, *args, **kwargs) -> web.StreamResponse:
            request = self.request
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {method!s}")
            # avoid check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await method(self, *args, **kwargs)
            if not request.get("authenticated", False):
                raise web.HTTPUnauthorized(
                    reason=f"Access Denied to Handler {method!s}",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )
            session = await _policy_session(request)
            try:
                userinfo = session[AUTH_SESSION_OBJECT]
            except KeyError:
                userinfo = {}
            member = "programs" in userinfo and bool(not set(userinfo["programs"]).isdisjoint(programs))
            if member:
                return await method(self, *args, **kwargs)
            else:
                raise web.HTTPUnauthorized(
                    reason="Access Denied",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )

        return _wrapped

    def _wrapper(handler: F):
        # If it's a class-based view (a subclass of AbstractView), wrap each HTTP method.
        if inspect.isclass(handler) and issubclass(handler, AbstractView):
            for method_name in hdrs.METH_ALL:
                method = getattr(handler, method_name.lower(), None)
                if method is not None and callable(method):
                    wrapped_method = _wrap_method(method)
                    setattr(handler, method_name.lower(), wrapped_method)
            return handler
        else:
            # Otherwise, assume it's a function-based view.
            return _wrap_function(handler)

    return _wrapper


def allow_apikeys(handler: F = None) -> F:
    """Mark a function handler or a class-based view as reachable with an API key.

    Sets ``__allow_apikeys__ = True`` on the handler and returns the handler itself, without a
    wrapper. Usable bare or called, like :func:`allow_anonymous`. A decorator applied on top of it
    must use ``functools.wraps``; one that drops the attribute leaves the route closed to API keys.

    Args:
        handler: The function or view class. When omitted, the decorator itself is returned.

    Returns:
        The same handler, marked, or the decorator when used as a factory.
    """

    def _mark(target: F) -> F:
        target.__allow_apikeys__ = True
        return target

    return _mark if handler is None else _mark(handler)


class AllowAPIKeysMixin:
    """Class-based views inheriting this accept API keys."""

    __allow_apikeys__: bool = True


def allow_basic_apikeys(handler: F = None) -> F:
    """Mark a handler as reachable with an API key sent as the Basic password.

    Sets ``__allow_basic_apikeys__ = True`` and returns the handler itself, without a wrapper.
    Independent of :func:`allow_apikeys`: a route accepts only the transports it is marked for.

    Args:
        handler: The function or view class. When omitted, the decorator itself is returned.

    Returns:
        The same handler, marked, or the decorator when used as a factory.
    """

    def _mark(target: F) -> F:
        target.__allow_basic_apikeys__ = True
        return target

    return _mark if handler is None else _mark(handler)


def allow_entra_bearer(handler: F = None) -> F:
    """Mark a handler as reachable with an Entra access token for the configured resource.

    Sets ``__allow_entra_bearer__ = True`` and returns the handler itself, without a wrapper.

    Args:
        handler: The function or view class. When omitted, the decorator itself is returned.

    Returns:
        The same handler, marked, or the decorator when used as a factory.
    """

    def _mark(target: F) -> F:
        target.__allow_entra_bearer__ = True
        return target

    return _mark if handler is None else _mark(handler)


class AllowBasicAPIKeysMixin:
    """Class-based views inheriting this accept an API key as the Basic password."""

    __allow_basic_apikeys__: bool = True


class AllowEntraBearerMixin:
    """Class-based views inheriting this accept an Entra resource access token."""

    __allow_entra_bearer__: bool = True


async def _authorize_apikey(request: web.Request, content_type: str) -> None:
    """Require an API key on ``request``; store its userdata when this call authorizes it.

    Raises:
        web.HTTPUnauthorized: No key, or an invalid or expired one.
        web.HTTPForbidden: The key owner is disabled.
        web.HTTPBadRequest: The API key backend is not enabled.
    """
    if request.get(AUTH_MECHANISM_KEY) == AUTH_MECHANISM_APIKEY:
        return
    headers = {hdrs.CONTENT_TYPE: content_type, hdrs.CONNECTION: "keep-alive"}
    backend = get_auth(request.app).backends.get("APIKeyAuth")
    if backend is None:
        raise web.HTTPBadRequest(reason="API Key Backend Auth is not enabled.", headers=headers)
    try:
        userdata = await backend.authorize(request)
    except AuthException as err:
        # Local import: the backends import this module's package.
        from .backends.api import APIKeyAuth

        raise APIKeyAuth._refusal(err.status, err.code, err.message) from err
    if not userdata:
        raise web.HTTPUnauthorized(reason="Unauthorized: Access Denied to this resource.", headers=headers)
    request["userdata"] = userdata


def apikey_required(content_type: str = "application/json") -> Callable:
    """Allow only API Keys on Request. Implies :func:`allow_apikeys`."""

    def _wrap_function(handler):
        @wraps(handler)
        async def _wrapped(*args, **kwargs) -> web.StreamResponse:
            # For function-based views, assume request is the last argument.
            request = args[-1]
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {handler!s}")
            if request.method != hdrs.METH_OPTIONS:
                await _authorize_apikey(request, content_type)
            return await handler(*args, **kwargs)

        return _wrapped

    def _wrap_method(method):
        @wraps(method)
        async def _wrapped(self, *args, **kwargs) -> web.StreamResponse:
            if self.request.method != hdrs.METH_OPTIONS:
                await _authorize_apikey(self.request, content_type)
            return await method(self, *args, **kwargs)

        return _wrapped

    def _wrapper(handler: F):
        # If it's a class-based view, wrap all HTTP methods.
        if inspect.isclass(handler) and issubclass(handler, AbstractView):
            for method_name in hdrs.METH_ALL:
                method = getattr(handler, method_name.lower(), None)
                if method is not None and callable(method):
                    wrapped_method = _wrap_method(method)
                    setattr(handler, method_name.lower(), wrapped_method)
            return allow_apikeys(handler)
        else:
            return allow_apikeys(_wrap_function(handler))

    return _wrapper


def allowed_organizations(org: list, content_type: str = "application/json") -> Callable:
    """Restrict the Handler only to certain organizations in User information."""

    def _wrap_function(handler):
        @wraps(handler)
        async def _wrapped(*args, **kwargs) -> web.StreamResponse:
            # For function-based handlers, assume request is the last argument.
            request = args[-1]
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {handler!s}")
            # avoid check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await handler(*args, **kwargs)
            if not request.get("authenticated", False):
                raise web.HTTPUnauthorized(
                    reason=f"Access Denied to Handler {handler!s}",
                    headers={hdrs.CONTENT_TYPE: content_type, hdrs.CONNECTION: "keep-alive"},
                )
            session = await _policy_session(request)
            member = False
            try:
                user = session.decode("user")
                user.normalize_organizations()
                for o in user.organizations:
                    if o.organization in org:
                        member = True
                        break
            except (AttributeError, TypeError, RuntimeError, ValueError):
                member = False
            if member:
                return await handler(*args, **kwargs)
            else:
                raise web.HTTPUnauthorized(
                    reason="Access Denied",
                    headers={hdrs.CONTENT_TYPE: content_type, hdrs.CONNECTION: "keep-alive"},
                )

        return _wrapped

    def _wrap_method(method):
        @wraps(method)
        async def _wrapped(self, *args, **kwargs) -> web.StreamResponse:
            # For class-based views, use self.request.
            request = self.request
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {method!s}")
            # avoid check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await method(self, *args, **kwargs)
            if not request.get("authenticated", False):
                raise web.HTTPUnauthorized(
                    reason=f"Access Denied to Handler {method!s}",
                    headers={hdrs.CONTENT_TYPE: content_type, hdrs.CONNECTION: "keep-alive"},
                )
            session = await _policy_session(request)
            member = False
            try:
                user = session.decode("user")
                user.normalize_organizations()
                for o in user.organizations:
                    if o.organization in org:
                        member = True
                        break
            except (AttributeError, TypeError, RuntimeError, ValueError):
                member = False
            if member:
                return await method(self, *args, **kwargs)
            else:
                raise web.HTTPUnauthorized(
                    reason="Access Denied",
                    headers={hdrs.CONTENT_TYPE: content_type, hdrs.CONNECTION: "keep-alive"},
                )

        return _wrapped

    def _wrapper(handler: F):
        # If the handler is a class-based view (subclass of AbstractView), wrap each HTTP method.
        if inspect.isclass(handler) and issubclass(handler, AbstractView):
            for method_name in hdrs.METH_ALL:
                method = getattr(handler, method_name.lower(), None)
                if method is not None and callable(method):
                    setattr(handler, method_name.lower(), _wrap_method(method))
            return handler
        else:
            return _wrap_function(handler)

    return _wrapper


def is_restricted(users: list = None, groups: list = None, content_type: str = "application/json") -> Callable:
    """
    Restrict access to specific Users or Groups.
    Logic:
      - If 'users' is provided, current user MUST be in the list.
      - If 'groups' is provided, current user MUST have at least one group in the list.
      - If both are provided, BOTH conditions must be met (Intersection).
    """

    def _wrap_function(handler):
        @wraps(handler)
        async def _wrapped(*args, **kwargs) -> web.StreamResponse:
            # For function-based handlers, assume request is the last argument.
            request = args[-1]
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {handler!s}")
            # check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await handler(*args, **kwargs)
            if not request.get("authenticated", False):
                raise web.HTTPUnauthorized(
                    reason=f"Access Denied to Handler {handler!s}",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )
            # 1. Get Session
            session = await _policy_session(request)
            # 2. Extract User Info
            username = None
            user_groups = set()
            try:
                # Try getting from cached session dict
                userinfo = session[AUTH_SESSION_OBJECT]
                username = userinfo.get("username")
                if "groups" in userinfo:
                    user_groups = set(userinfo["groups"])
            except KeyError:
                # Fallback to decoding the User object
                try:
                    user = session.decode("user")
                    username = getattr(user, "username", None)
                    if hasattr(user, "groups"):
                        for g in user.groups:
                            if hasattr(g, "group"):
                                user_groups.add(g.group)
                            elif hasattr(g, "group_name"):
                                user_groups.add(g.group_name)
                except (AttributeError, TypeError, RuntimeError):
                    pass
            # 3. Check Constraints
            # User Check
            if users is not None:
                if not username or username not in users:
                    raise web.HTTPUnauthorized(
                        reason="Access Denied",
                        headers={
                            hdrs.CONTENT_TYPE: content_type,
                            hdrs.CONNECTION: "keep-alive",
                        },
                    )
            # Group Check
            if groups is not None:
                # user_groups must have intersection with allowed groups
                if user_groups.isdisjoint(groups):
                    raise web.HTTPUnauthorized(
                        reason="Access Denied",
                        headers={
                            hdrs.CONTENT_TYPE: content_type,
                            hdrs.CONNECTION: "keep-alive",
                        },
                    )
            return await handler(*args, **kwargs)

        return _wrapped

    def _wrap_method(method):
        @wraps(method)
        async def _wrapped(self, *args, **kwargs) -> web.StreamResponse:
            request = self.request
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {method!s}")
            # check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await method(self, *args, **kwargs)
            if not request.get("authenticated", False):
                raise web.HTTPUnauthorized(
                    reason=f"Access Denied to Handler {method!s}",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )
            # 1. Get Session
            session = await _policy_session(request)
            # 2. Extract User Info
            username = None
            user_groups = set()
            try:
                # Try getting from cached session dict
                userinfo = session[AUTH_SESSION_OBJECT]
                username = userinfo.get("username")
                if "groups" in userinfo:
                    user_groups = set(userinfo["groups"])
            except KeyError:
                # Fallback to decoding the User object
                try:
                    user = session.decode("user")
                    username = getattr(user, "username", None)
                    if hasattr(user, "groups"):
                        for g in user.groups:
                            if hasattr(g, "group"):
                                user_groups.add(g.group)
                            elif hasattr(g, "group_name"):
                                user_groups.add(g.group_name)
                except (AttributeError, TypeError, RuntimeError):
                    pass
            # 3. Check Constraints
            # User Check
            if users is not None:
                if not username or username not in users:
                    raise web.HTTPUnauthorized(
                        reason="Access Denied",
                        headers={
                            hdrs.CONTENT_TYPE: content_type,
                            hdrs.CONNECTION: "keep-alive",
                        },
                    )
            # Group Check
            if groups is not None:
                # user_groups must have intersection with allowed groups
                if user_groups.isdisjoint(groups):
                    raise web.HTTPUnauthorized(
                        reason="Access Denied",
                        headers={
                            hdrs.CONTENT_TYPE: content_type,
                            hdrs.CONNECTION: "keep-alive",
                        },
                    )
            return await method(self, *args, **kwargs)

        return _wrapped

    def _wrapper(handler: F):
        # If the handler is a class-based view (subclass of AbstractView), wrap each HTTP method.
        if inspect.isclass(handler) and issubclass(handler, AbstractView):
            for method_name in hdrs.METH_ALL:
                method = getattr(handler, method_name.lower(), None)
                if method is not None and callable(method):
                    setattr(handler, method_name.lower(), _wrap_method(method))
            return handler
        else:
            return _wrap_function(handler)

    return _wrapper


# --------------------------------------------------------------------------
# ABAC: access check against a named Policy.
# --------------------------------------------------------------------------
# NOTE: every ABAC import below is done lazily, inside the functions, because
# ``navigator_auth.abac.decorators`` imports ``_apply_decorator`` from this
# module; importing ABAC at module level would create a circular import.


def _find_request(args: tuple, kwargs: dict) -> Optional[web.Request]:
    """Locate the ``web.Request`` among the arguments of a decorated callable.

    Supports the three call shapes that ``check_access`` must serve:

    * bare function handlers — ``async def handler(request)`` (aiohttp may also
      pass the request in last position),
    * class-based views — ``self`` is an ``AbstractView`` carrying ``.request``,
    * plain class methods — ``self`` exposes a ``request`` attribute.

    Args:
        args: Positional arguments the wrapped callable was called with.
        kwargs: Keyword arguments the wrapped callable was called with.

    Returns:
        The request, or None when no request could be found.
    """
    request = kwargs.get("request")
    if isinstance(request, web.Request):
        return request
    for arg in args:
        if isinstance(arg, web.Request):
            return arg
    if args:
        this = args[0]
        if isinstance(this, AbstractView):
            return this.request
        candidate = getattr(this, "request", None)
        if isinstance(candidate, web.Request):
            return candidate
    return None


def _apply_to_callable(handler: F, wrapper: Callable) -> F:
    """Apply a single (request-resolving) wrapper to a function or a class.

    Unlike :func:`_apply_decorator`, one wrapper serves both functions and
    methods, because the request is resolved at call time by
    :func:`_find_request`.  For classes:

    * class-based views (or any class exposing HTTP-verb methods) get every
      HTTP method wrapped,
    * any other class gets every public coroutine method wrapped
      (``staticmethod``/``classmethod`` members are left untouched).
    """
    if not inspect.isclass(handler):
        return wrapper(handler)
    wrapped_any = False
    for method_name in hdrs.METH_ALL:
        method = getattr(handler, method_name.lower(), None)
        if method is not None and callable(method):
            setattr(handler, method_name.lower(), wrapper(method))
            wrapped_any = True
    if wrapped_any:
        return handler
    # Not a view: protect every public coroutine method of the class.
    for name, member in inspect.getmembers(handler, inspect.iscoroutinefunction):
        if name.startswith("_"):
            continue
        raw = inspect.getattr_static(handler, name, None)
        if isinstance(raw, (staticmethod, classmethod)):
            continue
        setattr(handler, name, wrapper(member))
    return handler


def _get_pdp(request: web.Request) -> Any:
    """Return the ABAC PDP registered on the Application (or None)."""
    pdp = request.app.get("abac")
    if pdp is None:
        guardian = request.app.get("security")
        pdp = getattr(guardian, "pdp", None)
    return pdp


def _pdp_policies(pdp: Any) -> list:
    """Return the policies registered on a PDP as a list.

    ``PDP.policies`` is a method on the real PDP, while some PDP-like objects
    expose it as a plain attribute or property; both shapes are accepted.

    Args:
        pdp: The ABAC PDP (or a PDP-like object).

    Returns:
        The registered policies, or an empty list when none are exposed.
    """
    policies = getattr(pdp, "policies", None)
    if callable(policies):
        policies = policies()
    return list(policies or [])


#: Suffix of the DENY policy ``PolicyAdapter`` derives from ``!`` resources.
_NEGATED_SUFFIX = "_negated"


def _find_policies(pdp: Any, name: str) -> tuple:
    """Find every policy that decides the ABAC name ``name``.

    A name can resolve to several policies: the same name loaded from more
    than one source (DB and YAML), and the ``<name>_negated`` DENY that
    ``PolicyAdapter`` derives from the policy's ``!`` resources. All of them
    must be evaluated, or a DENY is silently skipped.

    The evaluator index is used when it lists every policy per name
    (``get_all_by_name``) and holds ``name``; otherwise ``pdp.policies`` is
    scanned. A last-wins ``get_by_name`` is never used: it hides DENYs.

    Args:
        pdp: The ABAC PDP (or a PDP-like object).
        name: The policy name the handler asked for.

    Returns:
        ``(named, negated)``: the policies called exactly ``name``, and the
        DENY-effect policies called ``<name>_negated``. ``named`` is empty
        when the name is not declared.
    """
    negated_name = f"{name}{_NEGATED_SUFFIX}"
    evaluator = getattr(pdp, "_evaluator", None)
    index = getattr(evaluator, "_index", None) if evaluator is not None else None
    get_all = getattr(index, "get_all_by_name", None) if index is not None else None
    if get_all is not None:
        named = list(get_all(name))
        if named:
            return named, [policy for policy in get_all(negated_name) if _is_deny_policy(policy)]
    scanned = _pdp_policies(pdp)
    named = [policy for policy in scanned if getattr(policy, "name", None) == name]
    negated = [
        policy
        for policy in scanned
        if getattr(policy, "name", None) == negated_name and _is_deny_policy(policy)
    ]
    return named, negated


def _is_deny_policy(policy: Any) -> bool:
    """Tell whether a policy's own effect is DENY (enum or string)."""
    from navigator_auth.abac.policies import PolicyEffect

    effect = getattr(policy, "effect", None)
    if isinstance(effect, PolicyEffect):
        return effect == PolicyEffect.DENY
    return isinstance(effect, str) and effect.strip().lower() == "deny"


def _decider(policy: Any) -> Any:
    """Return ``policy.decide`` when it reflects how the policy evaluates.

    ``ResourcePolicy.decide`` reports whether the policy applied. A subclass
    that overrides ``evaluate`` or ``is_allowed`` is evaluated through those
    instead (``decide`` would bypass the override), like any legacy policy.

    Args:
        policy: A policy of any kind.

    Returns:
        The bound ``decide`` method, or ``None``.
    """
    from navigator_auth.abac.policies.resource_policy import ResourcePolicy

    if not isinstance(policy, ResourcePolicy):
        return None
    cls = type(policy)
    if cls.evaluate is not ResourcePolicy.evaluate or cls.is_allowed is not ResourcePolicy.is_allowed:
        return None
    return policy.decide


def _decide_policies(
    named: list,
    negated: list,
    ctx: Any,
    env: Any,
    action: str,
    resource: str,
    resource_type: Any,
    request_path: Optional[str] = None,
) -> tuple:
    """Combine the policies of one ABAC name: an applicable DENY wins.

    Access is granted when at least one policy called ``name`` allows the
    request and no DENY of the group applies to it:

    * a plain ``ResourcePolicy`` answers DENY both when it denies and when it
      does not apply, so it is evaluated with :meth:`ResourcePolicy.decide`,
      which tells the two apart; only a DENY policy that applies vetoes;
    * any other policy (legacy ``Policy``/``ObjectPolicy``, or a
      ``ResourcePolicy`` subclass overriding ``evaluate``/``is_allowed``)
      decides through its response, as before; a DENY-effect one that answers
      DENY vetoes, since "denied" and "not applicable" cannot be told apart
      (fail closed);
    * a ``<name>_negated`` policy only ever vetoes, never grants. It is checked
      against ``resource`` or, when the caller gave none, against the request
      path as a URI, so ``!`` exclusions hold for name-only checks too.

    With a single policy and no negated companion this is the same decision as
    evaluating that policy alone.

    Args:
        named: The policies called exactly ``name`` (never empty).
        negated: The DENY-effect ``<name>_negated`` policies.
        ctx: The ``EvalContext`` of the request.
        env: The ``Environment``.
        action: Optional action the policies must cover.
        resource: Optional resource name the policies must cover.
        resource_type: The ``ResourceType`` of ``resource``.
        request_path: The request path, used for ``negated`` when ``resource``
            is not given.

    Returns:
        ``(allowed, response)`` — the DENY that applied, the first ALLOW, or
        the last response when nothing allowed.

    Raises:
        Exception: Whatever a policy raised; the caller fails closed.
    """
    allow_response = None
    last_response = None
    for policy in named:
        decide = _decider(policy)
        if decide is not None:
            applies, response = decide(ctx, env, resource_type, resource, action)
            vetoes = applies and _is_deny_policy(policy)
        else:
            response = _evaluate_policy(policy, ctx, env, action, resource, resource_type)
            vetoes = _is_deny_policy(policy) and not _policy_allows(getattr(response, "effect", response))
        last_response = response
        if vetoes:
            return False, response
        if allow_response is None and _policy_allows(getattr(response, "effect", response)):
            allow_response = response
    if allow_response is None:
        return False, last_response
    if negated:
        from navigator_auth.abac.policies.resources import ResourceType

        excluded, excluded_type = (resource, resource_type) if resource else (request_path, ResourceType.URI)
        for policy in negated:
            decide = _decider(policy)
            if decide is not None:
                applies, response = decide(ctx, env, excluded_type, excluded, action)
                if applies:
                    return False, response
                continue
            # Applicability unknown: a DENY that cannot be evaluated counts.
            response = _evaluate_policy(policy, ctx, env, action, excluded, excluded_type)
            if not _policy_allows(getattr(response, "effect", response)):
                return False, response
    return True, allow_response


def _coerce_resource_type(value: Any) -> Any:
    """Coerce a ``ResourceType`` given as string (``"kb"``, ``"KB"``)."""
    from navigator_auth.abac.policies.resources import ResourceType

    if value is None or isinstance(value, ResourceType):
        return value
    if isinstance(value, str):
        try:
            return ResourceType(value.lower())
        except ValueError:
            return ResourceType[value.upper()]
    return value


def _policy_allows(effect: Any) -> bool:
    """Normalize a PolicyResponse effect (enum, str or bool) into a boolean."""
    from navigator_auth.abac.policies import PolicyEffect

    if isinstance(effect, PolicyEffect):
        return bool(effect)
    if isinstance(effect, str):
        return effect.strip().lower() in ("allow", "true", "1")
    if isinstance(effect, (bool, int)):
        return bool(effect)
    return False


async def _abac_eval_context(request: web.Request) -> Any:
    """Build an ``EvalContext`` for the current request, as the PDP does."""
    from navigator_auth.abac.context import EvalContext

    try:
        session = await _identity_or_session(request, new=False)
    except RuntimeError:
        session = None
    user = None
    userinfo = None
    if session is not None:
        try:
            user = session.decode("user")
        except (AttributeError, KeyError, TypeError, RuntimeError):
            user = None
        try:
            userinfo = session[AUTH_SESSION_OBJECT]
        except (KeyError, TypeError):
            userinfo = None
    if user is None and isinstance(userinfo, dict) and userinfo:
        # Same fallback as PDP.authorize(): userinfo stands in for the User.
        user = userinfo
    if user is None:
        user = request.get("user", getattr(request, "user", None))
    return EvalContext(request, user, userinfo, session)


def _evaluate_policy(
    policy: Any,
    ctx: Any,
    env: Any,
    action: str,
    resource: str,
    resource_type: Any,
) -> Any:
    """Evaluate one Policy object, honouring both Policy implementations.

    ``ResourcePolicy`` and the legacy ``Policy`` expose different
    ``is_allowed()`` signatures, so the resource/action arguments are routed
    to whichever one the policy actually understands.  Without any
    resource/action constraint the policy is simply evaluated against the
    context (subject, groups, conditions, scopes and environment).
    """
    is_resource_policy = hasattr(policy, "covers_resource")
    if is_resource_policy:
        if action or resource or resource_type:
            return policy.is_allowed(
                ctx,
                env,
                resource_type=resource_type,
                resource_name=resource,
                action=action,
            )
        return policy.evaluate(ctx, env)
    if action:
        return policy.is_allowed(ctx, env, action=action)
    return policy.evaluate(ctx, env)


async def _check_policies(
    request: web.Request,
    names: list,
    action: str,
    resource: str,
    resource_type: Any,
    require_all: bool,
) -> tuple:
    """Evaluate the named policies for the current request.

    Returns:
        Tuple ``(allowed, reason, response)`` where ``response`` is the last
        ``PolicyResponse`` produced (or None when nothing could be evaluated).
    """
    from navigator_auth.abac.policies import Environment

    pdp = _get_pdp(request)
    if pdp is None:
        logger.error("check_access: ABAC is not enabled on this Application, " "denying access to %s", request.path)
        return False, "ABAC is not enabled on this Application.", None

    try:
        rtype = _coerce_resource_type(resource_type)
    except (KeyError, ValueError):
        logger.error("check_access: unknown resource type %r", resource_type)
        return False, f"Unknown resource type: {resource_type}", None
    if resource and rtype is None:
        from navigator_auth.abac.policies.resources import ResourceType

        rtype = ResourceType.URI

    try:
        ctx = await _abac_eval_context(request)
        env = Environment()
    except Exception as exc:  # noqa: BLE001 - never leak a 500 from a check
        logger.error(
            "check_access: could not build the ABAC context for %s: %s", request.path, exc, exc_info=True
        )
        return False, "Could not build the ABAC evaluation context.", None
    reasons = []
    last_response = None

    for name in names:
        try:
            named, negated = _find_policies(pdp, name)
        except Exception as exc:  # noqa: BLE001 - never leak a 500 from a check
            logger.error("check_access: Policy '%s' lookup failed: %s", name, exc, exc_info=True)
            reasons.append(f"Policy '{name}' could not be looked up.")
            if require_all:
                return False, "; ".join(reasons), None
            continue
        if not named:
            # Fail closed: a policy that is not declared can never grant access.
            logger.error("check_access: Policy '%s' is not declared on ABAC.", name)
            reasons.append(f"Policy '{name}' is not declared on ABAC.")
            if require_all:
                return False, "; ".join(reasons), None
            continue
        try:
            allowed, response = _decide_policies(
                named, negated, ctx, env, action, resource, rtype, request_path=request.path
            )
            reason = str(getattr(response, "response", None) or f"Policy '{name}'")
        except Exception as exc:  # noqa: BLE001 - never leak a 500 from a check
            logger.error("check_access: Policy '%s' failed to evaluate: %s", name, exc, exc_info=True)
            reasons.append(f"Policy '{name}' failed to evaluate.")
            if require_all:
                return False, "; ".join(reasons), None
            continue
        last_response = response
        reasons.append(reason)
        if allowed:
            if not require_all:
                return True, reason, response
        elif require_all:
            return False, reason, response

    if require_all and reasons:
        return True, "; ".join(reasons), last_response
    return False, "; ".join(reasons) or "Access Denied", last_response


async def policy_allows(
    policy: Union[str, list],
    request: web.Request,
    action: str = None,
    resource: str = None,
    resource_type: Any = None,
    require_all: bool = False,
) -> tuple[bool, str, Any]:
    """Evaluate ABAC policies for a request outside a decorator.

    Public, documented wrapper over the fail-closed :func:`_check_policies`
    used by :func:`check_access`, for handlers whose decision depends on data
    known only at request time (e.g. the owner of a row, which is unknown
    until the row has been fetched).

    Like :func:`check_access`, the evaluation **always fails closed**: it
    denies when ABAC is not enabled on the Application, when a named policy
    is not declared on the PDP, and when a policy raises while evaluating.
    A missing policy can therefore only ever remove access, never grant it.

    Args:
        policy: Name of the ABAC Policy, or a list of names. With a list,
            access is granted when **any** of them allows it, unless
            ``require_all`` is True.
        request: The live request whose session and path are evaluated.
        action: Optional action (e.g. ``"identity:read"``) the policy must
            cover for access to be granted.
        resource: Optional resource name the policy must cover (the resource
            type defaults to ``ResourceType.URI`` when none is given).
        resource_type: Optional ``ResourceType`` (or its string value) used
            together with ``resource``.
        require_all: Require every named policy to allow access.

    Returns:
        ``(allowed, reason, response)`` — ``response`` is the last
        ``PolicyResponse`` produced, or ``None`` when nothing was evaluated.
        ``reason`` is always a non-empty string, suitable for an audit
        record. ``allowed`` is ``False`` when ABAC is absent, the policy is
        not declared, or evaluation raised.

    Raises:
        ValueError: ``policy`` resolved to an empty list of names.
    """
    names = [policy] if isinstance(policy, str) else list(policy)
    if not names:
        raise ValueError("policy_allows requires at least one ABAC Policy name.")
    return await _check_policies(request, names, action, resource, resource_type, require_all)


def check_access(
    policy: Union[str, list],
    action: str = None,
    resource: str = None,
    resource_type: Any = None,
    require_all: bool = False,
    content_type: str = "application/json",
) -> Callable:
    """Restrict a Handler to users allowed by an existing ABAC Policy.

    Works like :func:`allowed_groups` or :func:`allowed_programs`, but the
    decision is delegated to a Policy already declared on the ABAC PDP
    (loaded from DB or YAML storage) and looked up **by name**, so the access
    rules live with the policies instead of being hardcoded on the handler.

    Usable on the three handler shapes:

    * bare functions::

        @check_access('view_articles')
        async def handler(request): ...

    * methods of a class (the request is taken from ``self.request``)::

        class ArticleView(web.View):
            @check_access('post_articles')
            async def post(self): ...

    * whole classes (class-based views get every HTTP method protected; any
      other class gets every public coroutine method protected)::

        @check_access('admin_articles')
        class AdminView(web.View): ...

    Args:
        policy: Name of the ABAC Policy — or a list of names.  With a list,
            access is granted when **any** of them allows it, unless
            ``require_all`` is True.
        action: Optional action (``"article:create"``) that the policy must
            cover for access to be granted.
        resource: Optional resource name the policy must cover (defaults the
            resource type to ``ResourceType.URI`` when none is given).
        resource_type: Optional ``ResourceType`` (or its string value, e.g.
            ``"kb"``) used together with ``resource``.
        require_all: Require every named policy to allow access.
        content_type: Content-Type header for the error responses.

    Returns:
        Callable: the decorator to apply to the handler, method or class.

    Raises:
        web.HTTPUnauthorized: the request is not authenticated.
        web.HTTPForbidden: the policy denied access, is not declared on the
            ABAC, or ABAC is not enabled (the check always fails closed).
        ValueError: no ``web.Request`` was found in the handler arguments.
    """
    names = [policy] if isinstance(policy, str) else list(policy)
    if not names:
        raise ValueError("check_access requires at least one ABAC Policy name.")

    def _wrapper(func):
        @wraps(func)
        async def _wrap(*args, **kwargs) -> web.StreamResponse:
            request = _find_request(args, kwargs)
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {func!s}")
            # avoid check on OPTION method:
            if request.method == hdrs.METH_OPTIONS:
                return await func(*args, **kwargs)
            # Short-circuit for explicitly excluded paths (public URLs etc.)
            if _is_path_excluded(request) or getattr(request, "allow_anonymous", False):
                return await func(*args, **kwargs)
            if request.get("authenticated", False) is False:
                raise web.HTTPUnauthorized(
                    reason="Access Denied",
                    headers={
                        hdrs.CONTENT_TYPE: content_type,
                        hdrs.CONNECTION: "keep-alive",
                    },
                )
            allowed, reason, response = await _check_policies(
                request,
                names,
                action,
                resource,
                resource_type,
                require_all,
            )
            if allowed:
                # Expose the decision, as the ABAC middleware does.
                request["policy_response"] = response
                return await func(*args, **kwargs)
            raise web.HTTPForbidden(
                reason=f"Access Denied: {reason}".replace("\n", " "),
                headers={
                    hdrs.CONTENT_TYPE: content_type,
                    hdrs.CONNECTION: "keep-alive",
                },
            )

        return _wrap

    return lambda handler: _apply_to_callable(handler, _wrapper)
