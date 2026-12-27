"""Shared outbound OAuth2 client for delegated grants (FEAT-142).

The outbound direction only: a local user authorizes an external provider.
The inbound authorization server lives in ``navigator_auth.backends.oauth2``.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from typing import Any, Literal, Optional
from urllib.parse import urlencode, urlsplit

import aiohttp
from aiohttp import ClientSession, ClientTimeout
from navconfig.logging import logging
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .backends.oauth2.pkce import generate_challenge
from .exceptions import ConfigError, UserNotFound
from .identity.flow_store import IdentityFlowStore
from .identity.refresh import _refresh_locked, _run_to_completion
from .identity.store import (
    _GRANT_METADATA_KEYS,
    IdentityCredentialError,
    IdentityRefreshBusy,
    IdentityStore,
    is_delegated_grant,
)
from .identity.types import TokenResponse

__all__ = ("StandardOAuth2Manager", "OAuth2ProviderDescriptor", "OAuth2ClientError", "load_descriptors")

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
_DEVICE_PREFIX = "oauth2out:device:"
_DEVICE_CLAIM_PREFIX = "oauth2out:device-claim:"
_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
_DEVICE_INTERVAL = 5
_SLOW_DOWN_STEP = 5
_now = time.time


class OAuth2ClientError(Exception):
    """Expose a stable code and retryable flag without token or response material."""

    #: The request timed out, so the provider may or may not have acted on it.
    timed_out = False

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


def _without_input(build: Callable[[], Any]) -> Any:
    """Run a validation and re-raise its errors without any of the input."""
    try:
        return build()
    except ValidationError as error:
        title = error.title
        details = [
            {
                "type": "value_error",
                "loc": item["loc"],
                "input": None,
                "ctx": {"error": ValueError(item["msg"].removeprefix("Value error, "))},
            }
            for item in error.errors(include_url=False, include_input=False)
        ]
    # raised outside the handler, so the original is not kept as __context__
    raise ValidationError.from_exception_data(title, details, hide_input=True)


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

    def __init__(self, /, **data: Any) -> None:
        """Validate, and drop the input from errors: ``errors()``/``json()`` would echo secrets."""
        parent = super()
        _without_input(lambda: parent.__init__(**data))

    @classmethod
    def model_validate(cls, obj: Any, **kwargs: Any) -> "OAuth2ProviderDescriptor":
        """As pydantic's, with no input in the errors."""
        parent = super()
        return _without_input(lambda: parent.model_validate(obj, **kwargs))

    @classmethod
    def model_validate_json(cls, json_data: Any, **kwargs: Any) -> "OAuth2ProviderDescriptor":
        """As pydantic's, with no input in the errors."""
        parent = super()
        return _without_input(lambda: parent.model_validate_json(json_data, **kwargs))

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
        or "#" in url
    ):
        raise ValueError(f"{field} must be an absolute HTTPS endpoint")
    return url


def load_descriptors(entries: Iterable[Mapping[str, Any]]) -> dict[str, OAuth2ProviderDescriptor]:
    """Validate host provider mappings, keyed by ``provider_id``.

    Args:
        entries: One mapping per provider, however the host loaded them.

    Returns:
        The descriptors by ``provider_id``.

    Raises:
        pydantic.ValidationError: A mapping is invalid.
        OAuth2ClientError: ``configuration`` for a repeated ``provider_id``.
    """
    descriptors: dict[str, OAuth2ProviderDescriptor] = {}
    for entry in entries:
        descriptor = OAuth2ProviderDescriptor.model_validate(entry)
        if descriptor.provider_id in descriptors:
            raise OAuth2ClientError("configuration", f"duplicate provider_id: {descriptor.provider_id}")
        descriptors[descriptor.provider_id] = descriptor
    return descriptors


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
    require_bearer: bool = True,
) -> TokenResponse:
    """Validate a token response, then normalize it before any durable write."""
    if not isinstance(payload, Mapping):
        raise OAuth2ClientError("invalid_response", "invalid token response")

    access_token = payload.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise OAuth2ClientError("invalid_response", "invalid token response")

    token_type = payload.get("token_type")
    if (
        require_bearer
        and token_type is not None
        and (not isinstance(token_type, str) or (token_type and token_type.casefold() != "bearer"))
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
    except asyncio.TimeoutError:
        error = OAuth2ClientError("temporary", "provider timed out", retryable=True)
        error.timed_out = True
        raise error from None
    except aiohttp.ClientError:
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

    def _requested_scopes(self, scopes: Sequence[str] | None) -> list[str]:
        """The descriptor's scopes, or a requested subset of them."""
        requested = list(self.descriptor.default_scopes if scopes is None else scopes)
        if not all(isinstance(scope, str) for scope in requested) or not set(requested).issubset(
            self.descriptor.default_scopes
        ):
            raise OAuth2ClientError("configuration", "requested scopes are not allowed")
        return requested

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
        requested_scopes = self._requested_scopes(scopes)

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
        try:
            metadata = await self._verified_account(token)
        except OAuth2ClientError as error:
            # the code is consumed: a retry of this callback cannot succeed
            raise OAuth2ClientError(error.code, str(error), retryable=False) from None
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

    async def start_device_authorization(
        self,
        *,
        user_id: int,
        binding: str,
        scopes: Sequence[str] | None = None,
    ) -> dict:
        """Return public device authorization values under an opaque local handle."""
        url = self.descriptor.device_authorization_url
        if not url:
            raise OAuth2ClientError("configuration", "provider has no device authorization endpoint")
        if not isinstance(binding, str) or not binding.strip():
            raise OAuth2ClientError("configuration", "a session or channel binding is required")

        requested_scopes = self._requested_scopes(scopes)

        verifier = secrets.token_urlsafe(64) if self.descriptor.device_pkce else None
        form: dict[str, Any] = {
            "client_id": self._client_id,
            "scope": " ".join(requested_scopes),
        }
        if self.descriptor.client_type == "confidential":
            form["client_secret"] = self._client_secret
        if verifier is not None:
            form["code_challenge"] = generate_challenge(verifier)
            form["code_challenge_method"] = "S256"

        status, payload = await _post_form(self._session, url, form)
        if status == 429 or status >= 500:
            raise OAuth2ClientError("temporary", "provider temporarily unavailable", retryable=True)
        if status != 200 or payload.get("error") is not None:
            raise OAuth2ClientError("invalid_response", "invalid device authorization response")

        try:
            device_code = payload["device_code"]
            user_code = payload["user_code"]
            verification_uri = payload["verification_uri"]
            provider_expires_in = payload["expires_in"]
            interval = payload.get("interval", _DEVICE_INTERVAL)
            verification_uri_complete = payload.get("verification_uri_complete")
            if (
                not all(isinstance(value, str) and value for value in (device_code, user_code, verification_uri))
                or isinstance(provider_expires_in, bool)
                or not isinstance(provider_expires_in, int)
                or provider_expires_in <= 0
                or isinstance(interval, bool)
                or not isinstance(interval, int)
                or interval <= 0
                or (
                    verification_uri_complete is not None
                    and (not isinstance(verification_uri_complete, str) or not verification_uri_complete)
                )
            ):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise OAuth2ClientError("invalid_response", "invalid device authorization response") from None

        expires_in = min(provider_expires_in, _STATE_TTL)
        now = _now()
        handle = secrets.token_urlsafe(32)
        record = {
            "user_id": user_id,
            "binding": _digest(binding),
            "provider": self.provider_id,
            "device_code": device_code,
            "verifier": verifier,
            "scopes": requested_scopes,
            "interval": interval,
            "expires_at": now + expires_in,
            "next_poll_at": now + interval,
        }
        await self._flows.set(
            f"{_DEVICE_PREFIX}{handle}",
            record,
            ttl=max(1, int(record["expires_at"] - now)),
        )

        result = {
            "handle": handle,
            "verification_uri": verification_uri,
            "user_code": user_code,
            "expires_in": expires_in,
            "interval": interval,
        }
        if verification_uri_complete is not None:
            result["verification_uri_complete"] = verification_uri_complete
        return result

    async def complete_device_authorization(self, handle: str, *, user_id: int, binding: str) -> dict:
        """Poll at most once per due interval and persist a successful grant exactly once."""
        key = f"{_DEVICE_PREFIX}{handle}"
        claim = f"{_DEVICE_CLAIM_PREFIX}{handle}"

        preview = await self._flows.get(key)
        if not isinstance(preview, Mapping):
            active_claim = await self._flows.get(claim)
            if isinstance(active_claim, Mapping):
                interval = active_claim.get("interval", _DEVICE_INTERVAL)
                return {"status": "pending", "interval": interval if isinstance(interval, int) else _DEVICE_INTERVAL}
            # another poll may have restored the record between the two reads
            preview = await self._flows.get(key)
            if not isinstance(preview, Mapping):
                # or a third poll holds it now
                if isinstance(await self._flows.get(claim), Mapping):
                    return {"status": "pending", "interval": _DEVICE_INTERVAL}
                return {"status": "expired"}

        active_claim = await self._flows.get(claim)
        if isinstance(active_claim, Mapping):
            interval = active_claim.get("interval", _DEVICE_INTERVAL)
            return {"status": "pending", "interval": interval if isinstance(interval, int) else _DEVICE_INTERVAL}

        preview_interval = preview.get("interval", _DEVICE_INTERVAL)
        if not isinstance(preview_interval, int) or isinstance(preview_interval, bool) or preview_interval <= 0:
            preview_interval = _DEVICE_INTERVAL

        async def release() -> None:
            """Put the untouched record back and drop the claim."""
            deadline = preview.get("expires_at")
            if isinstance(deadline, (int, float)) and deadline > _now():
                await self._flows.set(key, dict(preview), ttl=max(1, int(deadline - _now())))
            await self._flows.delete(claim)

        try:
            await self._flows.set(
                claim,
                {"interval": preview_interval},
                # outlives the token exchange, the account probe and the save
                ttl=max(1, preview_interval + 3 * int(_TIMEOUT.total or _DEVICE_INTERVAL)),
            )
            record = await self._flows.getdel(key)
            if not isinstance(record, Mapping):
                return {"status": "pending", "interval": preview_interval}

            expires_at = record.get("expires_at")
            if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
                await self._flows.delete(claim)
                raise OAuth2ClientError("invalid_state", "invalid device authorization state")

            async def restore() -> None:
                remaining = max(1, int(expires_at - _now()))
                await self._flows.set(key, dict(record), ttl=remaining)
                await self._flows.delete(claim)

            if (
                record.get("provider") != self.provider_id
                or record.get("user_id") != user_id
                or not isinstance(binding, str)
                or not isinstance(record.get("binding"), str)
                or not hmac.compare_digest(record["binding"], _digest(binding))
            ):
                await restore()
                raise OAuth2ClientError("invalid_state", "invalid device authorization state")

            now = _now()
            if now >= expires_at:
                await self._flows.delete(claim)
                return {"status": "expired"}

            device_code = record.get("device_code")
            verifier = record.get("verifier")
            scopes = record.get("scopes")
            interval = record.get("interval")
            next_poll_at = record.get("next_poll_at")
            if (
                not isinstance(device_code, str)
                or not device_code
                or not isinstance(scopes, list)
                or any(not isinstance(scope, str) for scope in scopes)
                or not set(scopes).issubset(self.descriptor.default_scopes)
                or isinstance(interval, bool)
                or not isinstance(interval, int)
                or interval <= 0
                or isinstance(next_poll_at, bool)
                or not isinstance(next_poll_at, (int, float))
                or (self.descriptor.device_pkce and (not isinstance(verifier, str) or not verifier))
                or (not self.descriptor.device_pkce and verifier is not None)
            ):
                await self._flows.delete(claim)
                raise OAuth2ClientError("invalid_state", "invalid device authorization state")

            if now < next_poll_at:
                await restore()
                return {"status": "pending", "interval": interval}

            form = _token_form(
                _DEVICE_GRANT,
                client_id=self._client_id,
                client_secret=self._client_secret,
                include_secret=self.descriptor.client_type == "confidential",
                device_code=device_code,
                code_verifier=verifier,
            )
            try:
                status, payload = await _post_form(self._session, self.descriptor.token_url, form)
            except OAuth2ClientError as error:
                if error.code != "temporary":
                    await self._flows.delete(claim)
                    raise
                record["next_poll_at"] = _now() + interval + _SLOW_DOWN_STEP
                await restore()
                return {"status": "pending", "interval": interval}
        except asyncio.CancelledError:
            # nothing was issued yet: the flow stays usable
            await _run_to_completion(release())
            raise

        async def settle() -> dict:
            provider_error = payload.get("error")
            if provider_error == "authorization_pending":
                record["next_poll_at"] = _now() + interval
                await restore()
                return {"status": "pending", "interval": interval}
            if provider_error == "slow_down":
                record["interval"] = interval + _SLOW_DOWN_STEP
                record["next_poll_at"] = _now() + record["interval"]
                await restore()
                return {"status": "pending", "interval": record["interval"]}
            if provider_error == "access_denied":
                await self._flows.delete(claim)
                return {"status": "denied"}
            if provider_error == "expired_token":
                await self._flows.delete(claim)
                return {"status": "expired"}
            if status == 429 or status >= 500:
                record["next_poll_at"] = _now() + interval + _SLOW_DOWN_STEP
                await restore()
                return {"status": "pending", "interval": interval}
            if status != 200 or provider_error is not None:
                await self._flows.delete(claim)
                raise OAuth2ClientError("invalid_response", "invalid device token response")

            scope = payload.get("scope")
            if scope is not None and not isinstance(scope, str):
                await self._flows.delete(claim)
                raise OAuth2ClientError("invalid_response", "invalid device token response")
            try:
                token = _normalize_token(payload, scopes=None if isinstance(scope, str) else scopes)
            except OAuth2ClientError:
                await self._flows.delete(claim)
                raise
            except (TypeError, ValueError):
                await self._flows.delete(claim)
                raise OAuth2ClientError("invalid_response", "invalid device token response") from None

            try:
                metadata = await self._verified_account(token)
            except OAuth2ClientError as error:
                # the device code is spent: release the claim and do not invite a retry
                await self._flows.delete(claim)
                raise OAuth2ClientError(error.code, str(error), retryable=False) from None
            try:
                identity = await self._store.save_delegated_grant(
                    user_id,
                    self.provider_id,
                    token,
                    metadata=metadata,
                )
            except Exception:
                await self._flows.delete(claim)
                raise OAuth2ClientError("persistence", "unable to persist OAuth2 grant") from None
            await self._flows.delete(claim)
            return {"status": "completed", **self._public(identity, metadata)}

        return await _run_to_completion(settle())

    async def refresh_identity_tokens(self, refresh_token: str) -> TokenResponse:
        """Exchange under the shared account guard and distinguish invalid_grant from temporary failure.

        The caller holds the account guard; this method performs exactly one provider request.

        Args:
            refresh_token: The stored refresh token of the guarded account.

        Returns:
            The normalized credential; ``refresh_token`` is retained when the provider omits one.

        Raises:
            OAuth2ClientError: ``relink_required``, ``temporary`` or ``invalid_response``.
        """
        form = _token_form(
            "refresh_token",
            client_id=self._client_id,
            client_secret=self._client_secret,
            include_secret=self.descriptor.client_type == "confidential",
            refresh_token=refresh_token,
        )
        try:
            status, payload = await _post_form(self._session, self.descriptor.token_url, form)
        except OAuth2ClientError as error:
            if not error.timed_out:
                raise
            # the provider may have rotated: an immediate retry could be seen as token reuse
            raise OAuth2ClientError("temporary", "provider timed out", retryable=False) from None
        provider_error = payload.get("error")
        if provider_error == "invalid_grant":
            raise OAuth2ClientError("relink_required", "the provider rejected the stored grant")
        if status == 429 or status >= 500:
            raise OAuth2ClientError("temporary", "provider temporarily unavailable", retryable=True)
        scope = payload.get("scope")
        if status != 200 or provider_error is not None or (scope is not None and not isinstance(scope, str)):
            raise OAuth2ClientError("invalid_response", "invalid token response")
        try:
            return _normalize_token(payload, previous_refresh_token=refresh_token)
        except (KeyError, TypeError, ValueError, OverflowError):
            raise OAuth2ClientError("invalid_response", "invalid token response") from None

    async def get_valid_token(self, *, user_id: int, account_id: str, leeway: int = 60) -> TokenResponse:
        """Return a live credential to a trusted caller or fail without switching accounts.

        Args:
            user_id: Verified local user that owns the grant.
            account_id: Exact external account; no other account is ever selected.
            leeway: Refresh when the credential expires within this many seconds.

        Returns:
            The live credential of that account.

        Raises:
            OAuth2ClientError: ``relink_required``, ``temporary``, ``invalid_response``
                or ``persistence``. Nothing is retried here.
        """
        rotation_received = False

        async def refresher(refresh_token: str) -> TokenResponse:
            nonlocal rotation_received
            rotated = await self.refresh_identity_tokens(refresh_token)
            rotation_received = True
            return rotated

        try:
            identity = await self._store.get_for_provider_account(user_id, self.provider_id, account_id)
            if identity is None or not is_delegated_grant(identity):
                raise OAuth2ClientError("relink_required", "no grant for this account")
            token = self._store.decrypt_credential(identity)
            # without a refresh token, a credential that is still valid is all there is
            if not token.is_expiring(leeway=leeway) or not (token.refresh_token or token.is_expiring()):
                return token
            async with self._store.refresh_lock(self.provider_id, user_id, account_id):
                row, _ = await _refresh_locked(self._store, refresher, identity, leeway=leeway, enforce_scopes=True)
            if not is_delegated_grant(row):
                raise OAuth2ClientError("relink_required", "no grant for this account")
            # the stored row, so a waiting worker and this one see the same credential
            return self._store.decrypt_credential(row)
        except OAuth2ClientError:
            raise
        except IdentityRefreshBusy:
            raise OAuth2ClientError("temporary", "another refresh is still in progress", retryable=True) from None
        except (UserNotFound, IdentityCredentialError, ConfigError):
            raise OAuth2ClientError("relink_required", "the grant for this account must be linked again") from None
        except Exception as error:
            self.logger.warning("OAuth2 token read failed (%s)", type(error).__name__)
            if rotation_received:
                # the old refresh token may be spent; the uncommitted secret is never returned
                raise OAuth2ClientError("persistence", "unable to persist the refreshed grant") from None
            raise OAuth2ClientError("temporary", "unable to read the stored grant", retryable=True) from None

    async def revoke(self, *, user_id: int, account_id: str) -> dict:
        """Disconnect locally and report the best-effort remote revocation result separately.

        Args:
            user_id: Verified local user that owns the grant.
            account_id: Exact external account to disconnect.

        Returns:
            ``{"local": "disconnected" | "already_disconnected",
            "remote": "confirmed" | "failed" | "skipped"}``.

        Raises:
            OAuth2ClientError: ``persistence`` when the local disconnect did not commit
                (the provider is not contacted), ``temporary`` when the account is busy.
        """
        try:
            async with self._store.refresh_lock(self.provider_id, user_id, account_id):
                identity = await self._store.get_for_provider_account(user_id, self.provider_id, account_id)
                snapshot = None
                if identity is not None and is_delegated_grant(identity):
                    try:
                        snapshot = self._store.decrypt_credential(identity)
                    except Exception as error:  # an unreadable grant must still be disconnected
                        self.logger.warning("OAuth2 grant cannot be opened (%s)", type(error).__name__)
                changed = await self._store.disconnect_grant(user_id, self.provider_id, account_id)
                remote = "skipped" if snapshot is None else await self._revoke_remote(snapshot)
        except IdentityRefreshBusy:
            raise OAuth2ClientError("temporary", "another refresh is still in progress", retryable=True) from None
        except Exception as error:
            self.logger.warning("OAuth2 disconnect failed (%s)", type(error).__name__)
            raise OAuth2ClientError("persistence", "unable to disconnect the OAuth2 grant") from None
        return {"local": "disconnected" if changed else "already_disconnected", "remote": remote}

    async def _revoke_remote(self, token: TokenResponse) -> str:
        """Best-effort RFC 7009 call. Returns "confirmed", "failed" or "skipped"; never raises."""
        if not self.descriptor.revoke_url:
            return "skipped"
        secret_token = token.refresh_token or token.access_token
        if not secret_token:
            return "skipped"
        form = {
            "token": secret_token,
            "token_type_hint": "refresh_token" if token.refresh_token else "access_token",
            "client_id": self._client_id,
        }
        if self.descriptor.client_type == "confidential":
            form["client_secret"] = self._client_secret
        try:
            # not _post_form: an RFC 7009 success has an empty body, which it rejects as non-JSON
            async with self._session.post(
                self.descriptor.revoke_url,
                data=form,
                headers={"Accept": "application/json"},
                timeout=_TIMEOUT,
                allow_redirects=False,
            ) as response:
                status = response.status
        except Exception as error:
            self.logger.warning("OAuth2 remote revocation failed (%s)", type(error).__name__)
            return "failed"
        if 200 <= status < 300:
            return "confirmed"
        self.logger.warning("OAuth2 remote revocation failed with status %s", status)
        return "failed"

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
