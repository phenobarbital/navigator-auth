"""Shared outbound OAuth2 client for delegated grants (FEAT-142).

The outbound direction only: a local user authorizes an external provider.
The inbound authorization server lives in ``navigator_auth.backends.oauth2``.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any, Literal, Optional
from urllib.parse import urlencode, urlsplit

import aiohttp
from aiohttp import ClientSession, ClientTimeout
from navconfig.logging import logging
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .backends.oauth2.pkce import generate_challenge
from .identity.flow_store import IdentityFlowStore
from .identity.store import IdentityStore
from .identity.types import TokenResponse

__all__ = ("StandardOAuth2Manager", "OAuth2ProviderDescriptor", "OAuth2ClientError")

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
_CODE_PREFIX = "oauth2out:code:"
_STATE_TTL = 600
_GRANT_METADATA_KEYS = frozenset(
    {
        "display_name",
        "email",
        "cloud_id",
        "site_url",
        "grant_origin",
        "tenant_id",
        "user_principal_name",
    }
)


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
        not isinstance(token_type, str) or (token_type and token_type.casefold() != "bearer")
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


Hook = Callable[[TokenResponse], Awaitable[dict]]


def _digest(value: str) -> str:
    """Hash a caller binding before it is stored with transient flow state."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class StandardOAuth2Manager:
    """Run delegated authorization against a trusted provider for a verified local user."""

    def __init__(
        self,
        descriptor: OAuth2ProviderDescriptor,
        *,
        client_id: str,
        client_secret: str | None,
        redirect_uri: str,
        session: ClientSession,
        flows: IdentityFlowStore,
        store: IdentityStore,
        hooks: Mapping[str, Hook] | None = None,
    ) -> None:
        """Reject contradictory public/secret settings and unknown hook names before use."""
        self.descriptor = descriptor
        self.provider_id = descriptor.provider_id
        self.logger = logging.getLogger(f"navigator.oauth2.outbound.{descriptor.provider_id}")
        self._client_id = client_id
        self._client_secret = client_secret
        try:
            self._redirect_uri = _https_endpoint(redirect_uri, "redirect_uri")
        except (TypeError, ValueError):
            raise OAuth2ClientError("configuration", "invalid OAuth2 client configuration") from None
        self._session = session
        self._flows = flows
        self._store = store
        self._hook: Hook | None = None

        if not isinstance(client_id, str) or not client_id.strip():
            raise OAuth2ClientError("configuration", "invalid OAuth2 client configuration")
        if descriptor.client_type == "public" and client_secret is not None:
            raise OAuth2ClientError("configuration", "invalid OAuth2 client configuration")
        if descriptor.client_type == "confidential" and not client_secret:
            raise OAuth2ClientError("configuration", "invalid OAuth2 client configuration")

        if descriptor.post_exchange is not None:
            hook = (hooks or {}).get(descriptor.post_exchange)
            if hook is None or not asyncio.iscoroutinefunction(hook):
                raise OAuth2ClientError("configuration", "invalid OAuth2 client configuration")
            self._hook = hook
        if descriptor.identity_probe is None and self._hook is None:
            raise OAuth2ClientError("configuration", "invalid OAuth2 client configuration")

    async def create_authorization_url(
        self,
        *,
        user_id: int,
        binding: str,
        scopes: Sequence[str] | None = None,
        resource: str | None = None,
    ) -> tuple[str, str]:
        """Bind state to owner, browser or channel, registration, URI, scopes and optional resource."""
        if not isinstance(binding, str) or not binding.strip():
            raise OAuth2ClientError("configuration", "a session or channel binding is required")
        requested_scopes = list(self.descriptor.default_scopes if scopes is None else scopes)
        if not all(isinstance(scope, str) for scope in requested_scopes) or not set(requested_scopes).issubset(
            self.descriptor.default_scopes
        ):
            raise OAuth2ClientError("configuration", "requested scopes are not allowed")

        if resource is not None:
            try:
                resource = _https_endpoint(resource, "resource")
            except (TypeError, ValueError):
                raise OAuth2ClientError("configuration", "invalid OAuth2 client configuration") from None

        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64) if self.descriptor.pkce != "none" else None
        record = {
            "user_id": user_id,
            "binding": _digest(binding),
            "provider": self.provider_id,
            "client_id": self._client_id,
            "redirect_uri": self._redirect_uri,
            "scopes": requested_scopes,
            "resource": resource,
            "verifier": verifier,
        }
        await self._flows.set(f"{_CODE_PREFIX}{state}", record, ttl=_STATE_TTL)

        params: dict[str, Any] = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": self._redirect_uri,
            "scope": " ".join(requested_scopes),
            "state": state,
        }
        if verifier is not None:
            params["code_challenge"] = generate_challenge(verifier)
            params["code_challenge_method"] = "S256"
        if resource is not None:
            params["resource"] = resource
        params = {**self.descriptor.extra_authorize_params, **params}
        query = urlencode({key: value for key, value in params.items() if value is not None})
        separator = "&" if "?" in self.descriptor.authorization_url else "?"
        return f"{self.descriptor.authorization_url}{separator}{query}", state

    async def handle_callback(
        self,
        *,
        user_id: int,
        binding: str,
        state: str,
        code: str | None,
    ) -> dict:
        """Consume once, validate the binding, exchange with PKCE and return masked saved metadata."""
        record = await self._flows.getdel(f"{_CODE_PREFIX}{state}") if state else None
        if not isinstance(record, Mapping):
            raise OAuth2ClientError("invalid_state", "invalid OAuth2 callback state")
        required = (
            "user_id",
            "binding",
            "provider",
            "client_id",
            "redirect_uri",
            "scopes",
            "resource",
            "verifier",
        )
        if any(key not in record for key in required):
            raise OAuth2ClientError("invalid_state", "invalid OAuth2 callback state")
        if (
            record.get("provider") != self.provider_id
            or record.get("client_id") != self._client_id
            or record.get("redirect_uri") != self._redirect_uri
            or record.get("user_id") != user_id
            or not isinstance(record.get("binding"), str)
            or not hmac.compare_digest(record["binding"], _digest(binding))
            or not isinstance(record.get("scopes"), list)
            or any(not isinstance(scope, str) for scope in record["scopes"])
            or not set(record["scopes"]).issubset(self.descriptor.default_scopes)
            or (self.descriptor.pkce == "none" and record.get("verifier") is not None)
            or (
                self.descriptor.pkce != "none"
                and (not isinstance(record.get("verifier"), str) or not record["verifier"])
            )
            or (record.get("resource") is not None and not isinstance(record.get("resource"), str))
        ):
            raise OAuth2ClientError("invalid_state", "invalid OAuth2 callback state")
        if record.get("resource") is not None:
            try:
                _https_endpoint(record["resource"], "resource")
            except (TypeError, ValueError):
                raise OAuth2ClientError("invalid_state", "invalid OAuth2 callback state") from None
        if code is None:
            raise OAuth2ClientError("access_denied", "authorization was denied")

        token = await self._exchange_code(code, record)
        metadata = await self._verified_account(token)
        try:
            identity = await self._store.save_delegated_grant(
                user_id,
                self.provider_id,
                token,
                metadata=metadata,
            )
        except Exception:
            raise OAuth2ClientError("persistence", "unable to persist OAuth2 grant") from None
        return self._public(identity, metadata)

    async def _exchange_code(self, code: str, record: Mapping[str, Any]) -> TokenResponse:
        """One exchange attempt; the code is never retried."""
        form = _token_form(
            "authorization_code",
            client_id=self._client_id,
            client_secret=self._client_secret,
            include_secret=self.descriptor.client_type == "confidential",
            code=code,
            redirect_uri=self._redirect_uri,
            code_verifier=record.get("verifier"),
            resource=record.get("resource"),
        )
        try:
            status, payload = await _post_form(self._session, self.descriptor.token_url, form)
        except OAuth2ClientError as error:
            if error.code == "temporary":
                raise OAuth2ClientError("temporary", "provider temporarily unavailable", retryable=False) from None
            raise

        provider_error = payload.get("error")
        if provider_error == "invalid_grant":
            raise OAuth2ClientError("invalid_grant", "authorization code was rejected")
        if status == 429 or status >= 500:
            raise OAuth2ClientError("temporary", "provider temporarily unavailable", retryable=False)
        if status != 200:
            raise OAuth2ClientError("invalid_response", "invalid token response")
        if provider_error is not None:
            raise OAuth2ClientError("invalid_response", "invalid token response")

        scope = payload.get("scope")
        if scope is not None and not isinstance(scope, str):
            raise OAuth2ClientError("invalid_response", "invalid token response")
        try:
            return _normalize_token(
                payload,
                scopes=None if isinstance(scope, str) else list(record["scopes"]),
            )
        except OAuth2ClientError:
            raise
        except (KeyError, TypeError, ValueError):
            raise OAuth2ClientError("invalid_response", "invalid token response") from None

    async def _verified_account(self, token: TokenResponse) -> dict:
        """Account id and display fields from the trusted probe or the registered hook."""
        metadata: dict[str, Any] = {}
        probe = self.descriptor.identity_probe
        if probe is not None:
            try:
                async with self._session.get(
                    probe.url,
                    headers={"Authorization": f"Bearer {token.access_token}"},
                    timeout=_TIMEOUT,
                    allow_redirects=False,
                ) as response:
                    if response.status == 429 or response.status >= 500:
                        raise OAuth2ClientError("temporary", "provider temporarily unavailable", retryable=True)
                    if response.status != 200:
                        raise OAuth2ClientError("invalid_response", "invalid account response")
                    try:
                        payload = await response.json()
                    except (aiohttp.ContentTypeError, ValueError):
                        raise OAuth2ClientError("invalid_response", "invalid account response") from None
            except OAuth2ClientError:
                raise
            except (aiohttp.ClientError, asyncio.TimeoutError):
                raise OAuth2ClientError("temporary", "provider unreachable", retryable=True) from None
            if not isinstance(payload, Mapping):
                raise OAuth2ClientError("invalid_response", "invalid account response")
            account_id = _json_path(payload, probe.account_id_path)
            if probe.display_name_path:
                metadata["display_name"] = _json_path(payload, probe.display_name_path)
            if probe.email_path:
                metadata["email"] = _json_path(payload, probe.email_path)
        else:
            account_id = None

        if self._hook is not None:
            try:
                hook_result = await self._hook(token)
            except OAuth2ClientError:
                raise
            except Exception:
                raise OAuth2ClientError("invalid_response", "invalid account response") from None
            if not isinstance(hook_result, Mapping):
                raise OAuth2ClientError("invalid_response", "invalid account response")
            hook_account_id = hook_result.get("account_id", hook_result.get("provider_user_id"))
            if hook_account_id is not None:
                account_id = hook_account_id
            metadata.update(hook_result)

        # only a scalar identifies an account: str() of an object, list or bool is not an id
        if type(account_id) not in (str, int) or not str(account_id).strip():
            raise OAuth2ClientError("invalid_response", "verified account id is missing")
        token.provider_user_id = str(account_id)
        return {key: str(value) for key, value in metadata.items() if key in _GRANT_METADATA_KEYS and value is not None}

    def _public(self, identity: Any, metadata: Mapping[str, Any]) -> dict:
        """Account id, provider, display data, scopes and expiry. Never token material."""
        masked = self._store.masked(identity)
        return {
            "provider": self.provider_id,
            "account_id": masked["provider_user_id"],
            "display_name": metadata.get("display_name"),
            "email": metadata.get("email"),
            "scopes": masked["scopes"],
            "expires_at": masked["expires_at"],
        }
