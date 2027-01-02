import base64
import logging
import threading
import time
from collections.abc import Callable
from xml.etree import ElementTree

import requests
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.x509 import load_der_x509_certificate

from ..conf import JWKS_CACHE_TTL, JWKS_KID_REFRESH_MIN_SECONDS

class InvalidToken(Exception):
    pass


class JWKSUnavailable(InvalidToken):
    """The provider document is unavailable and no usable copy is cached."""


_CACHE_MAX: int = 128
_REQUEST_TIMEOUT: tuple[float, float] = (5.0, 10.0)
_now = time.monotonic
_guard = threading.Lock()
_url_locks: dict[str, threading.Lock] = {}
_documents: dict[str, tuple[float, dict]] = {}
_next_forced: dict[str, float] = {}
_next_retry: dict[str, float] = {}


def clear_jwks_cache() -> None:
    """Reset the process-local cache and refresh limits between tests."""
    with _guard:
        for state in (_url_locks, _documents, _next_forced, _next_retry):
            state.clear()


def _bounded_set(state: dict, key, value) -> None:
    """Insert a value and evict the oldest entry when the cache is full."""
    state.pop(key, None)
    state[key] = value
    while len(state) > _CACHE_MAX:
        state.pop(next(iter(state)))


def _validate_discovery(document: dict) -> None:
    """Validate an OpenID discovery document before caching it."""
    if not isinstance(document, dict):
        raise ValueError("Discovery document must be an object")
    if not isinstance(document.get("jwks_uri"), str) or not document["jwks_uri"]:
        raise ValueError("Discovery document has no JWKS URI")


def _validate_jwks(document: dict) -> None:
    """Validate a JWKS document before caching it."""
    if not isinstance(document, dict):
        raise ValueError("JWKS document must be an object")
    keys = document.get("keys")
    if not isinstance(keys, list) or not keys or not all(isinstance(key, dict) and key for key in keys):
        raise ValueError("JWKS document must contain a non-empty list of non-empty key objects")


def _cached_document(url: str, validate: Callable[[dict], None], *, force: bool = False) -> dict:
    """Return a validated provider document using TTL and stale bounds.

    Raises:
        JWKSUnavailable: No fresh document could be fetched and no stale one
            is usable.
    """
    with _guard:
        lock = _url_locks.get(url)
        if lock is None:
            lock = threading.Lock()
            _bounded_set(_url_locks, url, lock)

    with lock:
        now = _now()
        with _guard:
            entry = _documents.get(url)
            next_retry = _next_retry.get(url, 0.0)
            next_forced = _next_forced.get(url, 0.0)

        if entry is not None and not force and now - entry[0] < JWKS_CACHE_TTL:
            return entry[1]

        if force:
            if now < next_forced:
                if entry is not None and now - entry[0] < 2 * JWKS_CACHE_TTL:
                    return entry[1]
                raise JWKSUnavailable(f"Provider document unavailable: {url}")
            with _guard:
                _bounded_set(
                    _next_forced,
                    url,
                    now + JWKS_KID_REFRESH_MIN_SECONDS,
                )

        if now < next_retry:
            if entry is not None and now - entry[0] < 2 * JWKS_CACHE_TTL:
                return entry[1]
            raise JWKSUnavailable(f"Provider document unavailable: {url}")

        response = None
        try:
            response = requests.get(url, timeout=_REQUEST_TIMEOUT)
            response.raise_for_status()
            document = response.json()
            validate(document)
        except Exception as err:
            failed_at = _now()
            logging.debug(
                "Provider document fetch failed for %s (%s, status=%s)",
                url,
                type(err).__name__,
                getattr(response, "status_code", None),
                exc_info=True,
            )
            with _guard:
                _bounded_set(
                    _next_retry,
                    url,
                    failed_at + JWKS_KID_REFRESH_MIN_SECONDS,
                )
                entry = _documents.get(url)
            if entry is not None and failed_at - entry[0] < 2 * JWKS_CACHE_TTL:
                return entry[1]
            raise JWKSUnavailable(f"Provider document unavailable: {url}") from err

        fetched_at = _now()
        with _guard:
            _bounded_set(_documents, url, (fetched_at, document))
            _next_retry.pop(url, None)
        return document


def load_certs(response):
    """Extract token signing certificates."""
    xml_tree = ElementTree.fromstring(response.content)
    cert_nodes = xml_tree.findall(
        "./{urn:oasis:names:tc:SAML:2.0:metadata}RoleDescriptor"
        "[@{http://www.w3.org/2001/XMLSchema-instance}type='fed:SecurityTokenServiceType']"
        "/{urn:oasis:names:tc:SAML:2.0:metadata}KeyDescriptor[@use='signing']"
        "/{http://www.w3.org/2000/09/xmldsig#}KeyInfo"
        "/{http://www.w3.org/2000/09/xmldsig#}X509Data"
        "/{http://www.w3.org/2000/09/xmldsig#}X509Certificate"
    )
    signing_certificates = [node.text for node in cert_nodes]
    new_keys = []
    for cert in signing_certificates:
        logging.debug(f"Loading public key from certificate: {cert}")
        cert_obj = load_der_x509_certificate(base64.b64decode(cert), backend)
        new_keys.append(cert_obj.public_key())
    return new_keys


def ensure_bytes(key):
    if isinstance(key, str):
        key = key.encode("utf-8")
    return key


def decode_value(val):
    decoded = base64.urlsafe_b64decode(ensure_bytes(val) + b"==")
    return int.from_bytes(decoded, "big")


def rsa_pem_from_jwk(jwk):
    return (
        RSAPublicNumbers(n=decode_value(jwk["n"]), e=decode_value(jwk["e"]))
        .public_key(default_backend())
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def _fetch_discovery_meta(tenant_id=None, discovery_url: str = None):
    if not discovery_url:
        if not tenant_id:
            discovery_url = "https://login.microsoftonline.com/common/.well-known/openid-configuration"
        else:
            discovery_url = f"https://login.microsoftonline.com/{tenant_id}/.well-known/openid-configuration"
    logging.debug("Discovery URL: %s", discovery_url)
    return _cached_document(discovery_url, _validate_discovery)


def get_kid(token):
    headers = jwt.get_unverified_header(token)
    if not headers:
        raise InvalidToken("missing headers")
    try:
        return headers["kid"]
    except KeyError:
        return headers["x5t"]


def get_jwks_uri(tenant_id: str = None, discovery_url: str = None):
    meta = _fetch_discovery_meta(tenant_id, discovery_url)
    return meta["jwks_uri"]


def get_jwks(
    tenant_id: str | None = None,
    discovery_url: str | None = None,
    jwks_url: str | None = None,
    *,
    force: bool = False,
) -> dict:
    """Return the JWKS document. Forced fetches respect the per-URI cooldown."""
    uri = jwks_url or get_jwks_uri(tenant_id, discovery_url)
    return _cached_document(uri, _validate_jwks, force=force)


get_jwks.cache_clear = clear_jwks_cache


def get_jwk(
    kid: str,
    tenant_id: str | None = None,
    discovery_url: str | None = None,
    jwks_url: str | None = None,
) -> dict:
    """Resolve a signing key, skipping ``"use": "enc"`` keys, or raise InvalidToken."""
    uri = jwks_url or get_jwks_uri(tenant_id, discovery_url)
    now = _now()
    with _guard:
        entry = _documents.get(uri)
        warm = entry is not None and now - entry[0] < JWKS_CACHE_TTL

    document = get_jwks(tenant_id, discovery_url, uri)
    for jwk in document["keys"]:
        if jwk.get("kid") == kid and jwk.get("use") != "enc":
            return jwk

    if kid and warm:
        document = get_jwks(tenant_id, discovery_url, uri, force=True)
        for jwk in document["keys"]:
            if jwk.get("kid") == kid and jwk.get("use") != "enc":
                return jwk
    raise InvalidToken("Unknown kid")


def get_public_key(token, tenant_id: str = None, discovery_url: str = None, jwks_url: str = None):
    kid = get_kid(token)
    jwk = get_jwk(kid, tenant_id, discovery_url, jwks_url)
    return rsa_pem_from_jwk(jwk)
    # return rsa_pem_from_jwk(get_jwk(get_kid(token)))
