"""OAuth2 scope enforcement for resource handlers.

An OAuth2 access token is a *delegated* credential: it stands for a user, but
only within the scopes that user granted to one client. Being authenticated
with such a token must therefore never be enough on its own to reach a
resource. This module is the single place that decides it:

* ``request_token_scopes`` reads the scopes of the token that authenticated
  the request (request-local, never the shared session).
* ``requires_scopes`` (decorator) and ``ScopeRequiredMixin`` (class-based
  views) declare what a handler needs and enforce it.
* ``enforce_baseline`` is what the authentication middleware calls: a token
  that reaches a handler declaring nothing needs
  ``OAUTH_UNDECLARED_HANDLER_SCOPES``, and a token issued to a public client
  is refused when ``OAUTH_ALLOW_PUBLIC_CLIENTS`` is off.

Requests authenticated by anything else (session cookie, first-party login
token, API key) carry no scopes. They are "first party": the user acting
directly, not through a third-party client.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from functools import partial, wraps
import inspect
from typing import Any, ClassVar, Optional

from aiohttp import hdrs, web
from aiohttp.abc import AbstractView

from . import conf

__all__ = (
    "SCOPES_ATTRIBUTE",
    "ScopeRequirement",
    "ScopeRequiredMixin",
    "declared_scopes",
    "enforce_baseline",
    "enforce_scopes",
    "has_scopes",
    "insufficient_scope",
    "is_scoped_request",
    "request_token_scopes",
    "requires_scopes",
    "scope_exempt",
    "scopes_from_claims",
)

#: Attribute a handler carries once it declares its scope requirement.
SCOPES_ATTRIBUTE = "__required_scopes__"


@dataclass(frozen=True)
class ScopeRequirement:
    """What a handler requires from a scope-limited token.

    Attributes:
        scopes: The scopes the handler names. Empty means "any valid token".
        any_of: When True one of ``scopes`` is enough; otherwise all are needed.
        first_party: Whether a request that carries no scopes at all (session
            cookie, first-party token) is let through.
    """

    scopes: frozenset = frozenset()
    any_of: bool = False
    first_party: bool = True

    def satisfied_by(self, granted: Iterable[str]) -> bool:
        """Return whether ``granted`` meets this requirement."""
        if not self.scopes:
            return True
        granted = frozenset(granted)
        if self.any_of:
            return bool(self.scopes & granted)
        return self.scopes <= granted


def scopes_from_claims(payload: Optional[Mapping[str, Any]]) -> Optional[tuple]:
    """Return the scopes of decoded token claims, or None when it has none.

    A token is scope-limited when it carries a ``scope`` (RFC 6749 string) or
    ``scopes`` (list) claim, or when it was issued to an OAuth2 client
    (``client_id`` and ``jti``). In the last case a missing claim means
    "no scope granted", never "unrestricted".

    Args:
        payload: Decoded claims of a validated token.

    Returns:
        A tuple of scopes for a scope-limited token; None for a first-party one.
    """
    if not payload:
        return None
    raw = payload.get("scopes")
    if raw is None:
        raw = payload.get("scope")
    if raw is None:
        if payload.get("client_id") not in (None, "") and payload.get("jti") not in (None, ""):
            return ()
        return None
    if isinstance(raw, str):
        raw = raw.split()
    if not isinstance(raw, (list, tuple, set, frozenset)):
        return ()
    return tuple(str(scope) for scope in raw if scope)


def _bearer_context(request: Any) -> Optional[Mapping[str, Any]]:
    """Return the request-local context of the bearer token, if any."""
    getter = getattr(request, "get", None)
    if getter is None:
        return None
    context = getter(conf.AUTH_BEARER_CONTEXT_KEY)
    return context if isinstance(context, Mapping) else None


def request_token_scopes(request: Any) -> Optional[frozenset]:
    """Return the scopes of the token that authenticated ``request``.

    Returns:
        The granted scopes for a scope-limited token (possibly empty); None
        when the request is first party and carries no scopes at all.
    """
    context = _bearer_context(request)
    if context is None:
        return None
    scopes = context.get("scopes")
    return None if scopes is None else frozenset(scopes)


def is_scoped_request(request: Any) -> bool:
    """Whether ``request`` was authenticated by a scope-limited token."""
    return request_token_scopes(request) is not None


def has_scopes(request: Any, *scopes: str, any_of: bool = False, first_party: bool = True) -> bool:
    """Return whether ``request`` may use a resource needing ``scopes``.

    Args:
        request: The current request.
        *scopes: The scopes the resource needs.
        any_of: One scope is enough when True; all are needed otherwise.
        first_party: Whether a request without scopes (session, first-party
            token) passes.
    """
    granted = request_token_scopes(request)
    if granted is None:
        return first_party
    return ScopeRequirement(frozenset(scopes), any_of).satisfied_by(granted)


def insufficient_scope(scopes: Iterable[str] = (), content_type: str = "application/json") -> web.HTTPForbidden:
    """Build the RFC 6750 §3.1 ``insufficient_scope`` response (403)."""
    challenge = 'Bearer error="insufficient_scope"'
    needed = " ".join(sorted(scopes))
    if needed:
        challenge += f', scope="{needed}"'
    return web.HTTPForbidden(
        reason="insufficient_scope",
        headers={hdrs.CONTENT_TYPE: content_type, hdrs.WWW_AUTHENTICATE: challenge},
    )


def _enforce(request: Any, requirement: ScopeRequirement, content_type: str = "application/json") -> None:
    """Raise unless ``request`` meets ``requirement``."""
    granted = request_token_scopes(request)
    if granted is None:
        if requirement.first_party:
            return
        raise insufficient_scope(requirement.scopes, content_type)
    if not requirement.satisfied_by(granted):
        raise insufficient_scope(requirement.scopes, content_type)


def enforce_scopes(
    request: Any,
    *scopes: str,
    any_of: bool = False,
    first_party: bool = True,
    content_type: str = "application/json",
) -> None:
    """Raise 403 ``insufficient_scope`` unless ``request`` carries ``scopes``.

    For use inside a handler when the scope depends on the request itself.

    Raises:
        web.HTTPForbidden: The token does not carry the required scopes.
    """
    _enforce(request, ScopeRequirement(frozenset(scopes), any_of, first_party), content_type)


def _unwrap(handler: Any) -> Any:
    """Return the callable behind ``functools.partial`` layers."""
    while isinstance(handler, partial):
        handler = handler.func
    return handler


def declared_scopes(handler: Any, method: str = "") -> Optional[ScopeRequirement]:
    """Return the scope requirement a route handler declares, if any.

    Looks at the handler itself, then (for a class-based view) at the
    ``ScopeRequiredMixin`` attributes and at the method serving ``method``.

    Args:
        handler: The route handler (function, bound method, view class).
        method: The HTTP method of the request.

    Returns:
        The declared requirement, or None when the handler declares nothing.
    """
    handler = _unwrap(handler)
    if handler is None:
        return None
    requirement = getattr(handler, SCOPES_ATTRIBUTE, None)
    if isinstance(requirement, ScopeRequirement):
        return requirement
    if inspect.isclass(handler):
        if issubclass(handler, ScopeRequiredMixin):
            requirement = handler.scope_requirement(method)
            if requirement is not None:
                return requirement
        view_method = getattr(handler, method.lower(), None) if method else None
        requirement = getattr(view_method, SCOPES_ATTRIBUTE, None)
        if isinstance(requirement, ScopeRequirement):
            return requirement
    return None


def _route_handler(request: Any) -> Any:
    """Return the handler the router resolved for ``request``."""
    match_info = getattr(request, "match_info", None)
    return getattr(match_info, "handler", None)


def enforce_baseline(request: Any, handler: Any = None) -> None:
    """Apply the default policy to a request authenticated by an OAuth2 token.

    Called by the authentication layer once the token is validated:

    1. With ``OAUTH_ALLOW_PUBLIC_CLIENTS`` off, a token issued to a public
       client is refused (401).
    2. A handler that declares its scopes enforces them itself.
    3. Any other handler needs ``OAUTH_UNDECLARED_HANDLER_SCOPES``; with that
       setting empty, an authenticated token is enough (legacy behaviour).

    First-party requests are never affected.

    Args:
        request: The authenticated request.
        handler: The route handler; resolved from the request when omitted.

    Raises:
        web.HTTPUnauthorized: Tokens of public clients are disabled.
        web.HTTPForbidden: The token lacks the baseline scopes.
    """
    granted = request_token_scopes(request)
    if granted is None:
        return
    context = _bearer_context(request) or {}
    if not conf.OAUTH_ALLOW_PUBLIC_CLIENTS and context.get("client_type") == "public":
        raise web.HTTPUnauthorized(
            reason="Tokens issued to public clients are not accepted.",
            headers={hdrs.WWW_AUTHENTICATE: 'Bearer error="invalid_token"'},
        )
    if handler is None:
        handler = _route_handler(request)
    if declared_scopes(handler, getattr(request, "method", "") or "") is not None:
        return
    baseline = frozenset(conf.OAUTH_UNDECLARED_HANDLER_SCOPES)
    if baseline and not baseline <= granted:
        raise insufficient_scope(baseline)


def _find_request(args: tuple) -> Optional[web.Request]:
    """Find the request among the positional arguments of a handler."""
    if args and isinstance(args[0], AbstractView):
        return args[0].request
    for arg in args:
        if isinstance(arg, web.BaseRequest):
            return arg
    view_request = getattr(args[0], "request", None) if args else None
    return view_request if isinstance(view_request, web.BaseRequest) else None


def requires_scopes(
    *scopes: str,
    any_of: bool = False,
    first_party: bool = True,
    content_type: str = "application/json",
) -> Callable:
    """Declare and enforce the OAuth2 scopes a handler needs.

    Works on function handlers, on methods of a class-based view and on a
    view class (every HTTP method it defines). The requirement is also
    recorded on the handler, so the authentication middleware knows it is
    declared and does not apply the baseline on top.

    Args:
        *scopes: The required scopes. None at all means "any valid token".
        any_of: One scope is enough when True; all are needed otherwise.
        first_party: Let through requests that carry no scopes (session
            cookie, first-party token). Set False for a resource that only a
            scoped token may use.
        content_type: Content-Type of the error response.

    Raises:
        web.HTTPForbidden: 403 ``insufficient_scope`` (RFC 6750 §3.1).
    """
    requirement = ScopeRequirement(frozenset(scopes), any_of, first_party)

    def _wrap(handler: Callable) -> Callable:
        @wraps(handler)
        async def _wrapped(*args: Any, **kwargs: Any) -> web.StreamResponse:
            request = _find_request(args)
            if request is None:
                raise ValueError(f"web.Request was not found in arguments. {handler!s}")
            if request.method != hdrs.METH_OPTIONS:
                _enforce(request, requirement, content_type)
            return await handler(*args, **kwargs)

        setattr(_wrapped, SCOPES_ATTRIBUTE, requirement)
        return _wrapped

    def _decorate(handler: Any) -> Any:
        if not inspect.isclass(handler):
            return _wrap(handler)
        for method_name in hdrs.METH_ALL:
            method = getattr(handler, method_name.lower(), None)
            if method is not None and callable(method):
                setattr(handler, method_name.lower(), _wrap(method))
        setattr(handler, SCOPES_ATTRIBUTE, requirement)
        return handler

    return _decorate


def scope_exempt(handler: Any) -> Any:
    """Mark a handler as needing no scope from a token.

    For endpoints that gate on the token in their own way (for example an
    OIDC ``userinfo`` endpoint, which filters claims by scope).
    """
    setattr(handler, SCOPES_ATTRIBUTE, ScopeRequirement())
    return handler


class ScopeRequiredMixin:
    """Scope enforcement for class-based views.

    Put it before the view base class and declare the scopes as class
    attributes::

        class Reports(ScopeRequiredMixin, web.View):
            required_scopes = ("reports:read",)
            method_scopes = {"POST": ("reports:write",), "DELETE": ("admin",)}

    ``required_scopes`` applies to every method; ``method_scopes`` replaces it
    for the methods it names. The check runs before the method is dispatched.

    Attributes:
        required_scopes: Scopes every method needs.
        method_scopes: Per-HTTP-method scopes, overriding ``required_scopes``.
        scopes_any_of: One scope is enough when True.
        scopes_first_party: Let through requests that carry no scopes.
    """

    required_scopes: ClassVar[tuple] = ()
    method_scopes: ClassVar[Mapping[str, tuple]] = {}
    scopes_any_of: ClassVar[bool] = False
    scopes_first_party: ClassVar[bool] = True

    @classmethod
    def scope_requirement(cls, method: str) -> Optional[ScopeRequirement]:
        """Return the requirement for ``method``; None when nothing is declared."""
        per_method = {str(key).upper(): value for key, value in (cls.method_scopes or {}).items()}
        scopes = per_method.get(str(method).upper())
        if scopes is None:
            scopes = cls.required_scopes
            if not scopes and not per_method:
                return None
        if isinstance(scopes, str):
            scopes = scopes.split()
        return ScopeRequirement(frozenset(scopes or ()), cls.scopes_any_of, cls.scopes_first_party)

    def check_scopes(self) -> None:
        """Enforce the scopes declared for the current request.

        Raises:
            web.HTTPForbidden: 403 ``insufficient_scope``.
        """
        request = self.request  # type: ignore[attr-defined]
        if request.method == hdrs.METH_OPTIONS:
            return
        requirement = self.scope_requirement(request.method)
        if requirement is not None:
            _enforce(request, requirement)

    async def _iter(self) -> web.StreamResponse:
        """Check the scopes, then dispatch as ``aiohttp.web.View`` does."""
        self.check_scopes()
        return await super()._iter()  # type: ignore[misc]
