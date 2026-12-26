"""Standalone TrocToken v2 middleware (access credentials only)."""
import logging
from collections.abc import Callable, Mapping

from aiohttp import web

from navigator_auth import conf
from navigator_auth.exceptions import ConfigError, IdentityStoreUnavailable
from navigator_auth.libs.troc_keys import TrocKeyRing
from navigator_auth.libs.troctoken import TrocTokenCodec
from .unified import UnifiedAuthMiddleware
from .strategies import TrocTokenStrategy


class troctoken_middleware(UnifiedAuthMiddleware):
    """Construct an access validator with a mandatory identity resolver."""

    def __init__(self, user_fn: Callable, protected_routes: tuple):
        """Reject missing resolver or empty protection set. Wrap resolver with active subject matching."""
        if not callable(user_fn) or not protected_routes:
            raise ConfigError("troctoken_middleware requires user_fn and protected_routes")

        async def resolve(claims: dict, request: web.Request):
            """Return the active user that matches the authorized subject."""
            try:
                user = await user_fn(claims, request)
                if not user:
                    raise web.HTTPUnauthorized(reason="Invalid Token")

                user_id = (
                    user.get("user_id")
                    if isinstance(user, Mapping)
                    else getattr(user, "user_id", None)
                )
                from navigator_auth.backends.abstract import user_is_active  # pylint: disable=import-outside-toplevel

                if str(user_id) != claims["sub"] or not user_is_active(user):
                    raise web.HTTPUnauthorized(reason="Invalid Token")
                return user
            except web.HTTPException:
                raise
            except IdentityStoreUnavailable as err:
                logging.getLogger(__name__).error(
                    "TrocToken identity resolution failed: %s", type(err).__name__
                )
                raise web.HTTPServiceUnavailable(
                    reason="Authentication temporarily unavailable"
                ) from err
            except Exception as err:  # pylint: disable=W0718
                logging.getLogger(__name__).error(
                    "TrocToken identity resolution failed: %s", type(err).__name__
                )
                raise web.HTTPServiceUnavailable(
                    reason="Authentication temporarily unavailable"
                ) from err

        codec = TrocTokenCodec(TrocKeyRing.from_config(), conf.TROCTOKEN_MAX_AGE)
        super().__init__(
            strategy=TrocTokenStrategy(codec),
            user_fn=resolve,
            protected_routes=tuple(p for p in protected_routes if p != "/api/v1/login"),
        )
