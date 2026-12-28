"""Resource-only verification of delegated Microsoft Entra access tokens (FEAT-144)."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import jwt
from aiohttp import web

from ..conf import (
    AUTH_MECHANISM_ENTRA,
    AUTH_SESSION_OBJECT,
    ENTRA_RESOURCE_AUDIENCES_V1,
    ENTRA_RESOURCE_AUDIENCES_V2,
    ENTRA_RESOURCE_CLIENT_IDS,
    ENTRA_RESOURCE_SCOPE,
    ENTRA_RESOURCE_TENANTS,
)
from ..exceptions import IdentityStoreUnavailable, InvalidAuth, UserNotFound
from ..identity.store import AzureResourceLinkNotFound, IdentityStore
from .abstract import BaseAuthBackend, user_is_active
from .jwksutils import (
    InvalidToken,
    JWKSUnavailable,
    _fetch_discovery_meta,
    get_jwks,
    rsa_pem_from_jwk,
)

MICROSOFT_ISSUER_HOSTS: frozenset[str] = frozenset(
    {"sts.windows.net", "login.microsoftonline.com"}
)
CLOCK_TOLERANCE_SECONDS: int = 30
PUBLISHED_CLAIMS: tuple[str, ...] = (
    "tid",
    "oid",
    "scp",
    "appid",
    "preferred_username",
)
ENTRA_AUDIT_CLAIMS: str = "_navauth_entra_audit_claims"


def _invalid(code: str) -> InvalidAuth:
    """Build an Entra refusal carrying only a safe internal reason code."""
    error = InvalidAuth(code)
    error.code = code
    return error


def _guid(value: Any) -> str | None:
    """Return the canonical form of a string GUID, or ``None``."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return str(UUID(value))
    except (ValueError, AttributeError, TypeError):
        return None


def _version_contract(version: Any, tenant: str) -> dict[str, Any] | None:
    """Return the fixed validation contract for a supported token version."""
    if version == "1.0":
        return {
            "discovery": (
                f"https://login.microsoftonline.com/{tenant}/"
                ".well-known/openid-configuration"
            ),
            "issuer": f"https://sts.windows.net/{tenant}/",
            "audiences": ENTRA_RESOURCE_AUDIENCES_V1,
            "client_claim": "appid",
        }
    if version == "2.0":
        return {
            "discovery": (
                f"https://login.microsoftonline.com/{tenant}/v2.0/"
                ".well-known/openid-configuration"
            ),
            "issuer": f"https://login.microsoftonline.com/{tenant}/v2.0",
            "audiences": ENTRA_RESOURCE_AUDIENCES_V2,
            "client_claim": "azp",
        }
    return None


def _matching_key(document: Mapping[str, Any], kid: str) -> dict[str, Any] | None:
    """Select one compatible RSA signing key by ``kid``."""
    keys = document.get("keys")
    if not isinstance(keys, list):
        return None
    matches = [
        key
        for key in keys
        if isinstance(key, dict)
        and key.get("kid") == kid
        and key.get("kty") == "RSA"
        and key.get("use") in (None, "sig")
        and key.get("alg") in (None, "RS256")
    ]
    return matches[0] if len(matches) == 1 else None


def _load_signing_key(
    discovery_url: str,
    expected_issuer: str,
    tenant: str,
    kid: str,
) -> bytes:
    """Load and validate discovery metadata plus the selected signing key."""
    metadata = _fetch_discovery_meta(discovery_url=discovery_url)
    issuer = metadata.get("issuer")
    if not isinstance(issuer, str) or issuer.replace("{tenantid}", tenant) != expected_issuer:
        raise _invalid("issuer")

    document = get_jwks(discovery_url=discovery_url, jwks_url=metadata["jwks_uri"])
    key = _matching_key(document, kid)
    if key is None:
        document = get_jwks(
            discovery_url=discovery_url,
            jwks_url=metadata["jwks_uri"],
            force=True,
        )
        key = _matching_key(document, kid)
    if key is None:
        raise InvalidToken("Unknown or incompatible kid")

    key_issuer = key.get("issuer")
    if key_issuer is not None:
        if not isinstance(key_issuer, str):
            raise _invalid("issuer")
        if key_issuer.replace("{tenantid}", tenant) != expected_issuer:
            raise _invalid("issuer")
    try:
        return rsa_pem_from_jwk(key)
    except (KeyError, TypeError, ValueError) as error:
        raise InvalidToken("Invalid RSA signing key") from error


def is_microsoft_issuer(token: str) -> bool:
    """True when the unverified ``iss`` host is exactly a Microsoft issuer host."""
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
        issuer = claims.get("iss") if isinstance(claims, Mapping) else None
        return isinstance(issuer, str) and urlsplit(issuer).hostname in MICROSOFT_ISSUER_HOSTS
    except (jwt.PyJWTError, TypeError, ValueError):
        return False


class EntraResourceAuth(BaseAuthBackend):
    """Verify delegated access to a resource without creating a session."""

    _description: str = "Microsoft Entra resource access tokens"

    def configure(self, app: web.Application) -> None:
        """Mount nothing: this backend has no login, callback or exchange route."""

    async def on_startup(self, app: web.Application) -> None:
        """No resources to open."""

    async def on_cleanup(self, app: web.Application) -> None:
        """No resources to close."""

    @property
    def enabled(self) -> bool:
        """False when no resource audience is configured."""
        return bool(ENTRA_RESOURCE_AUDIENCES_V1 or ENTRA_RESOURCE_AUDIENCES_V2)

    async def verify_resource_token(self, token: str) -> dict[str, Any]:
        """Return validated resource claims or raise InvalidAuth.

        Raises:
            InvalidAuth: Any credential failure; ``code`` carries the safe reason.
            JWKSUnavailable: Keys could not be fetched and none is cached.
        """
        if not self.enabled:
            raise _invalid("disabled")
        try:
            header = jwt.get_unverified_header(token)
            unverified = jwt.decode(token, options={"verify_signature": False})
        except (jwt.PyJWTError, TypeError, ValueError) as error:
            raise _invalid("malformed") from error
        if not isinstance(header, Mapping) or not isinstance(unverified, Mapping):
            raise _invalid("malformed")
        if header.get("alg") != "RS256":
            raise _invalid("signature")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            raise _invalid("signature")

        if len(ENTRA_RESOURCE_TENANTS) != 1:
            raise _invalid("disabled")
        tenant = _guid(ENTRA_RESOURCE_TENANTS[0])
        token_tenant = _guid(unverified.get("tid"))
        if tenant is None or token_tenant != tenant:
            raise _invalid("tenant")
        contract = _version_contract(unverified.get("ver"), tenant)
        if contract is None:
            raise _invalid("malformed")
        audiences = contract["audiences"]
        audience = unverified.get("aud")
        if not audiences:
            raise _invalid("disabled")
        if not isinstance(audience, str) or not audience or audience not in audiences:
            raise _invalid("audience")
        if unverified.get("iss") != contract["issuer"]:
            raise _invalid("issuer")

        try:
            loop = asyncio.get_running_loop()
            public_key = await loop.run_in_executor(
                None,
                _load_signing_key,
                contract["discovery"],
                contract["issuer"],
                tenant,
                kid,
            )
            verified = jwt.decode(
                token,
                public_key,
                algorithms=["RS256"],
                options={"require": ["exp", "nbf"], "verify_aud": False},
                leeway=CLOCK_TOLERANCE_SECONDS,
            )
        except JWKSUnavailable:
            raise
        except InvalidAuth:
            raise
        except (
            jwt.ExpiredSignatureError,
            jwt.ImmatureSignatureError,
            jwt.InvalidIssuedAtError,
            jwt.MissingRequiredClaimError,
        ) as error:
            raise _invalid("time") from error
        except (jwt.PyJWTError, InvalidToken, TypeError, ValueError) as error:
            raise _invalid("signature") from error

        if not isinstance(verified, dict):
            raise _invalid("malformed")
        numeric_claims = ("exp", "nbf") + (("iat",) if "iat" in verified else ())
        if any(
            isinstance(verified.get(name), bool)
            or not isinstance(verified.get(name), (int, float))
            for name in numeric_claims
        ):
            raise _invalid("time")
        if verified.get("ver") != unverified.get("ver"):
            raise _invalid("malformed")
        if verified.get("iss") != contract["issuer"]:
            raise _invalid("issuer")
        if verified.get("aud") not in audiences or not isinstance(verified.get("aud"), str):
            raise _invalid("audience")
        if _guid(verified.get("tid")) != tenant:
            raise _invalid("tenant")
        if _guid(verified.get("oid")) is None:
            raise _invalid("malformed")

        client = verified.get(contract["client_claim"])
        if _guid(client) is None:
            raise _invalid("client")
        allowed_clients = {_guid(value) for value in ENTRA_RESOURCE_CLIENT_IDS}
        if allowed_clients and _guid(client) not in allowed_clients:
            raise _invalid("client")
        scope = verified.get("scp")
        if not isinstance(scope, str) or ENTRA_RESOURCE_SCOPE not in scope.split(" "):
            raise _invalid("scope")
        preferred_username = verified.get("preferred_username")
        if preferred_username is not None and not isinstance(preferred_username, str):
            raise _invalid("malformed")
        return verified

    async def resolve_user(
        self,
        request: web.Request,
        claims: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Resolve one verified Azure link to active local userdata."""
        try:
            store = IdentityStore(request.app["authdb"])
            user_id = await store.resolve_azure_resource_user(
                UUID(claims["tid"]),
                UUID(claims["oid"]),
            )
        except AzureResourceLinkNotFound as error:
            raise _invalid("unlinked") from error
        except IdentityStoreUnavailable:
            raise
        except Exception as error:
            self.logger.error(
                "Entra resource identity lookup failed: type=%s tid=%s oid=%s",
                type(error).__name__,
                claims.get("tid"),
                claims.get("oid"),
            )
            raise IdentityStoreUnavailable() from error

        try:
            user = await self.validate_user(userid=user_id)
        except UserNotFound as error:
            raise _invalid("unlinked") from error
        except IdentityStoreUnavailable:
            raise
        except Exception as error:
            self.logger.error(
                "Entra resource user lookup failed: type=%s user_id=%s",
                type(error).__name__,
                user_id,
            )
            raise IdentityStoreUnavailable() from error
        if not user or not user_is_active(user):
            raise _invalid("disabled")

        userdata = self.get_userdata(user)
        session = userdata.get(AUTH_SESSION_OBJECT)
        if not isinstance(session, dict):
            session = {}
        userdata[AUTH_SESSION_OBJECT] = {
            **session,
            "user_id": user_id,
            "auth_method": AUTH_MECHANISM_ENTRA,
        }
        userdata["user_id"] = user_id
        userdata["auth_method"] = AUTH_MECHANISM_ENTRA
        return userdata

    async def check_credentials(self, request: web.Request) -> bool:
        """Authenticate ``request`` from its Bearer token and publish the NA-2 request state."""
        try:
            token = await self.get_payload(request)
        except Exception as error:
            raise _invalid("malformed") from error
        if not isinstance(token, str) or not token:
            raise _invalid("malformed")
        claims = await self.verify_resource_token(token)
        client_claim = "appid" if claims["ver"] == "1.0" else "azp"
        request[ENTRA_AUDIT_CLAIMS] = {
            "tid": claims["tid"],
            "oid": claims["oid"],
            "appid": claims[client_claim],
        }
        userdata = await self.resolve_user(request, claims)
        user = await self.create_user(dict(userdata[AUTH_SESSION_OBJECT]))
        self._set_user_request(request, user, AUTH_MECHANISM_ENTRA)
        request["userdata"] = userdata
        request["entra_claims"] = {
            "tid": claims["tid"],
            "oid": claims["oid"],
            "scp": claims["scp"],
            "appid": claims[client_claim],
            "preferred_username": claims.get("preferred_username"),
        }
        return True
