"""Authentication exclusions: which requests skip authentication and ABAC."""

import fnmatch
import inspect
from collections.abc import Iterable

from aiohttp import web

from .conf import AUTH_EXCLUDE_LIST_KEY, AUTH_EXCLUDE_METHODS_KEY


#: Set by ``@allow_anonymous`` on the function or view method it wraps.
ANONYMOUS_MARKER = "__allow_anonymous__"


def route_marked(request: web.Request, marker: str) -> bool:
    """Tell whether the handler serving ``request``, or its view method, carries ``marker``."""
    handler = getattr(request.match_info, "handler", None)
    if getattr(handler, marker, False):
        return True
    if not inspect.isclass(handler):
        return False
    return bool(getattr(getattr(handler, request.method.lower(), None), marker, False))


def exclude_methods(app: web.Application, path: str, methods: Iterable[str]) -> None:
    """Exclude ``path`` from authentication for ``methods`` only.

    Methods are added to those already registered for the path. ``GET`` does not imply
    ``HEAD``. Works before and after ``AuthHandler.setup()``.

    Args:
        app: The aiohttp Application.
        path: URL pattern (fnmatch glob).
        methods: HTTP method names, in any case.

    Raises:
        ValueError: ``methods`` is empty or is a plain string.
    """
    if isinstance(methods, (str, bytes)):
        raise ValueError("exclude_methods expects a collection of HTTP methods, not a string.")
    names = {method.upper() for method in methods}
    if not names:
        raise ValueError("exclude_methods needs at least one HTTP method.")
    app.setdefault(AUTH_EXCLUDE_METHODS_KEY, {}).setdefault(path, set()).update(names)


def is_excluded(request: web.Request) -> bool:
    """Tell whether the request skips authentication.

    Args:
        request: The incoming request.

    Returns:
        True when the path matches the exclude list, which covers every method, or a
        method-limited entry registered for the request's method.
    """
    app, path = request.app, request.path
    if any(fnmatch.fnmatch(path, pattern) for pattern in app.get(AUTH_EXCLUDE_LIST_KEY, ())):
        return True
    limited = app.get(AUTH_EXCLUDE_METHODS_KEY) or {}
    return any(request.method in names and fnmatch.fnmatch(path, pattern) for pattern, names in limited.items())
