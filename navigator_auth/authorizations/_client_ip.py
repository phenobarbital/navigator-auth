"""Shared helpers to resolve the real client IP behind trusted proxies.

Used by both ``authz_allowed_ips`` (CIDR matching) and ``authz_useragent``
(geo-fencing) so the trusted-proxy / ``X-Forwarded-For`` logic lives in one
place.
"""

import ipaddress
import logging
from collections.abc import Iterable
from aiohttp import web

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_networks(entries: list[str], setting: str) -> tuple[IPNetwork, ...]:
    """Build IP networks from IPs or CIDR ranges, skipping invalid entries.

    Like ``parse_proxies``, a rejected entry is identified by its position
    only: configuration also holds secrets, so its value is never logged.

    Args:
        entries: IP addresses (``10.0.0.5``) or CIDR ranges (``10.0.0.0/24``).
        setting: Name of the setting the entries come from, for the log.

    Returns:
        The valid networks, in order.
    """
    networks: list[IPNetwork] = []
    for position, entry in enumerate(entries, start=1):
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            logging.warning(
                "ignoring invalid IP or CIDR range at position %d of %s",
                position,
                setting,
            )
    return tuple(networks)


class TrustedProxies(set):
    """Trusted proxy addresses: a set of single IPs plus CIDR ranges.

    The set itself holds the single addresses, so it compares equal to a plain
    set when no range is configured. ``address in proxies`` is also true for an
    address inside one of the ``networks`` ranges, and the collection is truthy
    when it holds either kind of entry.

    Args:
        addresses: Single proxy addresses.
        networks: CIDR ranges every address of which is a trusted proxy.
    """

    def __init__(
        self,
        addresses: Iterable[IPAddress] = (),
        networks: Iterable[IPNetwork] = (),
    ) -> None:
        super().__init__(addresses)
        self.networks: tuple[IPNetwork, ...] = tuple(networks)

    def __contains__(self, address: object) -> bool:
        if super().__contains__(address):
            return True
        if not isinstance(address, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            return False
        return any(address in network for network in self.networks)

    def __bool__(self) -> bool:
        return len(self) > 0 or bool(self.networks)

    def __repr__(self) -> str:
        entries = sorted(str(address) for address in self) + [str(network) for network in self.networks]
        return f"TrustedProxies({', '.join(entries)})"


def parse_proxies(entries: list[str]) -> TrustedProxies:
    """Build the trusted proxies from IPs or CIDR ranges, skipping invalid entries.

    An entry is a single address (``10.0.8.15``) or a range (``10.0.8.0/24``,
    IPv4 or IPv6). A range that covers every address (prefix length 0) is
    rejected: it would let any client set its own address through
    ``X-Forwarded-For``.

    Trusted proxies are read from configuration, which is also where secrets
    live, so a rejected entry is identified by its position only — no part of
    its value (not even a prefix) is ever written to the logs.

    Args:
        entries: IP addresses or CIDR ranges.

    Returns:
        The valid entries; ``address in result`` tells whether a peer is trusted.
    """
    addresses: set[IPAddress] = set()
    networks: list[IPNetwork] = []
    for position, entry in enumerate(entries, start=1):
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            logging.warning(
                "authz: ignoring invalid trusted proxy IP or CIDR range at position %d "
                "of ALLOWED_IP_TRUSTED_PROXIES",
                position,
            )
            continue
        if network.prefixlen == 0:
            logging.warning(
                "authz: ignoring trusted proxy range at position %d of "
                "ALLOWED_IP_TRUSTED_PROXIES: it covers every address",
                position,
            )
        elif network.num_addresses == 1:
            addresses.add(network.network_address)
        elif network not in networks:
            networks.append(network)
    return TrustedProxies(addresses, networks)


def _cf_connecting_ip(request: web.Request) -> str | None:
    """Return a validated ``CF-Connecting-IP`` header value, or None.

    Cloudflare sets this header to the original visitor IP at its edge.
    Callers must only trust it when the direct peer is a trusted proxy
    (e.g. a local ``cloudflared`` tunnel) — otherwise it is
    client-spoofable, just like ``X-Forwarded-For``.
    """
    value = request.headers.get("CF-Connecting-IP", "").strip()
    if not value:
        return None
    try:
        ipaddress.ip_address(value)
    except ValueError:
        logging.warning(f"authz: ignoring malformed CF-Connecting-IP: {value!r}")
        return None
    return value


def get_client_ip(
    request: web.Request,
    proxies: set[IPAddress] | TrustedProxies | None = None,
) -> str | None:
    """Extract the real client IP, respecting trusted proxies.

    ``X-Forwarded-For`` and ``CF-Connecting-IP`` are only honored when the
    direct TCP peer (``request.remote``) is a trusted proxy; otherwise the
    headers are attacker-controlled and are ignored in favor of the direct
    peer.

    When honored, the ``X-Forwarded-For`` chain is walked from RIGHT to LEFT
    (closest proxy → original client) and the first address that is **not**
    itself a trusted proxy is returned. A well-behaved proxy appends the
    address it actually observed to the right of the header, so any value a
    malicious client injects stays to the left and is never trusted. This
    closes the ``X-Forwarded-For`` spoofing hole where sending
    ``X-Forwarded-For: <whitelisted-ip>`` would previously bypass the check.

    ``CF-Connecting-IP`` (set by the Cloudflare edge, e.g. behind a
    ``cloudflared`` tunnel) is used as a fallback when ``X-Forwarded-For``
    is absent or contains only trusted proxies.
    """
    remote = request.remote
    if not remote:
        return None
    try:
        remote_addr = ipaddress.ip_address(remote)
    except ValueError:
        return None
    # Only trust forwarding headers when the direct peer is a known proxy.
    if not (proxies and remote_addr in proxies):
        return remote
    forwarded = request.headers.get("X-Forwarded-For", "")
    if not forwarded:
        return _cf_connecting_ip(request) or remote
    # Right-to-left: the first hop that is not a trusted proxy is the client.
    for hop in reversed(forwarded.split(",")):
        hop = hop.strip()
        if not hop:
            continue
        try:
            hop_addr = ipaddress.ip_address(hop)
        except ValueError:
            # A malformed value from an untrusted position; stop trusting the
            # rest of the chain and fall back to the direct peer.
            return remote
        if hop_addr in proxies:
            continue
        return hop
    # Every hop was a trusted proxy: fall back to Cloudflare's edge header
    # before giving up on client information entirely.
    return _cf_connecting_ip(request)


def limiter_client_ip(
    request: web.Request,
    proxies: set[IPAddress] | TrustedProxies | None = None,
) -> str:
    """Return the identity an IP rate limiter keys on.

    Resolves the real client through ``get_client_ip`` (forwarding headers
    are honoured only when the direct peer is a trusted proxy), then falls
    back to the raw peer and finally to ``"unknown"`` so a limiter always
    has a key. With no trusted proxies this is exactly ``request.remote``.

    Args:
        request: The incoming request, or a test double exposing ``remote``.
        proxies: Trusted proxy addresses, normally
            ``parse_proxies(ALLOWED_IP_TRUSTED_PROXIES)``.

    Returns:
        The client IP, the raw peer address, or ``"unknown"``.
    """
    remote = getattr(request, "remote", None)
    if not remote:
        return "unknown"
    return get_client_ip(request, proxies) or remote
