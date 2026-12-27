"""Shared outbound OAuth2 client for delegated grants (FEAT-142).

The outbound direction only: a local user authorizes an external provider.
The inbound authorization server lives in ``navigator_auth.backends.oauth2``.
"""
from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any, Literal, Optional
from urllib.parse import urlsplit

import aiohttp
from aiohttp import ClientSession, ClientTimeout
from navconfig.logging import logging
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .identity.types import TokenResponse

__all__ = ("OAuth2ProviderDescriptor", "OAuth2ClientError")

logger = logging.getLogger("navigator.oauth2.outbound")

_CODES = frozenset(
    {
        "configuration",
        "invalid_state",
        "access_denied",
        "invalid_grant",
        "invalid_response",
        "temporary",
        "persistence",
        "relink_required",
    }
)
_FORBIDDEN_KEYS = frozenset({"client_id", "client_secret", "redirect_uri"})
_RESERVED_PARAMS = frozenset(
    {
        "client_id",
        "client_secret",
        "redirect_uri",
        "response_type",
        "scope",
        "state",
        "code_challenge",
        "code_challenge_method",
        "resource",
    }
)
_TIMEOUT = ClientTimeout(total=30)


class OAuth2ClientError(Exception):
    """Expose a stable code and retryable flag without token or response material."""

    def __init__(self, code: str, message: str = "", *, retryable: bool = False) -> None:
        if code not in _CODES:
            raise ValueError(f"unknown OAuth2ClientError code {code!r}")
        super().__init__(message or code)
        self.code = code
        self.retryable = retryable


class _IdentityProbe(BaseModel):
    """Trusted endpoint and dotted JSON paths that yield the verified account."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    url: str
    account_id_path: str
    display_name_path: Optional[str] = None
    email_path: Optional[str] = None


class OAuth2ProviderDescriptor(BaseModel):
    """Validate the §2 mapping strictly and report field names without input values."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    provider_id: str
    display_name: str
    authorization_url: str
    token_url: str
    default_scopes: tuple[str, ...]
    client_type: Literal["confidential", "public"] = "confidential"
    pkce: Literal["required", "optional", "none"] = "required"
    revoke_url: Optional[str] = None
    device_authorization_url: Optional[str] = None
    device_pkce: bool = False
    extra_authorize_params: Mapping[str, str] = Field(default_factory=dict)
    identity_probe: Optional[_IdentityProbe] = None
    post_exchange: Optional[str] = None

    @model_validator(mode="before")
    @classmethod
    def _reject_secrets(cls, data: Any) -> Any:
        """Descriptors never carry client credentials or the callback URI."""
        if isinstance(data, Mapping) and _FORBIDDEN_KEYS & set(data):
            raise ValueError("descriptor must not include client credentials or redirect_uri")
        return data

    @model_validator(mode="after")
    def _check(self) -> "OAuth2ProviderDescriptor":
        """Validate endpoint, scope, parameter, and public-client constraints."""
        if not self.provider_id.strip():
            raise ValueError("provider_id must not be empty")
        if not self.default_scopes:
            raise ValueError("default_scopes must not be empty")

        _https_endpoint(self.authorization_url, "authorization_url")
        _https_endpoint(self.token_url, "token_url")
        if self.revoke_url is not None:
            _https_endpoint(self.revoke_url, "revoke_url")
        if self.device_authorization_url is not None:
            _https_endpoint(self.device_authorization_url, "device_authorization_url")
        if self.identity_probe is not None:
            _https_endpoint(self.identity_probe.url, "identity_probe.url")

        if _RESERVED_PARAMS & set(self.extra_authorize_params):
            raise ValueError("extra_authorize_params contains a reserved protocol field")
        if self.client_type == "public" and self.pkce == "none":
            raise ValueError("public clients must use PKCE")
        return self


def _https_endpoint(url: str, field: str) -> str:
    """Return ``url`` unchanged when it is an absolute HTTPS URL without userinfo or fragment."""
    try:
        parsed = urlsplit(url)
    except (TypeError, ValueError):
        raise ValueError(f"{field} must be an absolute HTTPS endpoint") from None
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ValueError(f"{field} must be an absolute HTTPS endpoint")
    return url


def _json_path(document: Any, path: Optional[str]) -> Any:
    """Resolve a dotted path; integer segments index lists; None when absent."""
    if path is None:
        return None
    current = document
    for segment in path.split("."):
        if isinstance(current, Mapping):
            if segment not in current:
                return None
            current = current[segment]
            continue
        if isinstance(current, list):
            try:
                index = int(segment)
            except ValueError:
                return None
            if index < 0 or index >= len(current):
                return None
            current = current[index]
            continue
        return None
    return current


def _token_form(
    grant_type: str,
    *,
    client_id: str,
    client_secret: Optional[str],
    include_secret: bool = True,
    **fields: Any,
) -> dict:
    """Build a token-endpoint form. ``client_secret`` is emitted whenever requested."""
    form = {
        "grant_type": grant_type,
        **{key: value for key, value in fields.items() if value is not None},
        "client_id": client_id,
    }
    if include_secret:
        form["client_secret"] = client_secret
    return form


def _normalize_token(
    payload: Mapping[str, Any],
    *,
    scopes: Optional[list] = None,
    previous_refresh_token: Optional[str] = None,
) -> TokenResponse:
    """Validate a token response, then normalize it before any durable write."""
    if not isinstance(payload, Mapping):
        raise OAuth2ClientError("invalid_response", "invalid token response")

    access_token = payload.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise OAuth2ClientError("invalid_response", "invalid token response")

    token_type = payload.get("token_type")
    if token_type is not None and (
        not isinstance(token_type, str)
        or (token_type and token_type.casefold() != "bearer")
    ):
        raise OAuth2ClientError("invalid_response", "invalid token response")

    token = TokenResponse.from_oauth_response(dict(payload), scopes=scopes)
    if not token.refresh_token and previous_refresh_token:
        token.refresh_token = previous_refresh_token
    return token


async def _post_form(
    session: ClientSession,
    url: str,
    data: Mapping[str, Any],
) -> tuple[int, dict]:
    """POST a form without following redirects; return ``(status, json_object)``."""
    try:
        async with session.post(
            url,
            data=dict(data),
            headers={"Accept": "application/json"},
            timeout=_TIMEOUT,
            allow_redirects=False,
        ) as response:
            status = response.status
            try:
                payload = await response.json()
            except (aiohttp.ContentTypeError, ValueError):
                if 200 <= status < 300:
                    raise OAuth2ClientError("invalid_response", "invalid token response") from None
                if status == 429 or status >= 500:
                    raise OAuth2ClientError(
                        "temporary",
                        "provider temporarily unavailable",
                        retryable=True,
                    ) from None
                return status, {}
            if not isinstance(payload, dict):
                if 200 <= status < 300:
                    raise OAuth2ClientError("invalid_response", "invalid token response")
                if status == 429 or status >= 500:
                    raise OAuth2ClientError(
                        "temporary",
                        "provider temporarily unavailable",
                        retryable=True,
                    )
                return status, {}
    except (aiohttp.ClientError, asyncio.TimeoutError):
        raise OAuth2ClientError("temporary", "provider unreachable", retryable=True) from None
    return status, payload
