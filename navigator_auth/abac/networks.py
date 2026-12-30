"""Network evidence derived solely from application-owned subnet matchers."""

from typing import Any

from aiohttp import web

from navigator_auth.authorizations._subnet import SubnetAuthzHandler

SOURCE_NETWORKS = web.AppKey("abac_source_networks", dict[str, SubnetAuthzHandler])
NETWORK_NAMES = frozenset({"powerbi"})


def valid_source_networks(value: Any) -> bool:
    """Only registered network labels can appear in policy conditions."""
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(name, str) and name in NETWORK_NAMES for name in value)
    )


def source_networks(ctx: Any) -> list[str]:
    """Return a stable cache dimension, empty for detached or unconfigured calls."""
    request = getattr(ctx, "request", None)
    app = getattr(request, "app", None)
    if app is None or not getattr(request, "remote", None):
        return []
    matchers = app.get(SOURCE_NETWORKS, {})
    return sorted(name for name, matcher in matchers.items() if matcher.matches_request(request))
