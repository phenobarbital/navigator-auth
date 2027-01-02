from typing import Any, Optional
from collections.abc import Mapping, MutableMapping, Iterator
from types import MappingProxyType
from aiohttp import web
from datamodel import BaseModel

# Lazy import to avoid circular dependency at module load time;
# resolved at first EvalContext construction.
_ABAC_TENANT_TRUST_HEADERS: Optional[bool] = None
_ABAC_TENANT_HEADER_ORG: Optional[str] = None
_ABAC_TENANT_HEADER_CLIENT: Optional[str] = None


def _load_tenant_conf() -> tuple[bool, str, str]:
    """Load tenant config once (avoid circular import at module level)."""
    global _ABAC_TENANT_TRUST_HEADERS, _ABAC_TENANT_HEADER_ORG, _ABAC_TENANT_HEADER_CLIENT
    if _ABAC_TENANT_TRUST_HEADERS is None:
        from navigator_auth.conf import (  # noqa: PLC0415
            ABAC_TENANT_TRUST_HEADERS,
            ABAC_TENANT_HEADER_ORG,
            ABAC_TENANT_HEADER_CLIENT,
        )

        _ABAC_TENANT_TRUST_HEADERS = ABAC_TENANT_TRUST_HEADERS
        _ABAC_TENANT_HEADER_ORG = ABAC_TENANT_HEADER_ORG
        _ABAC_TENANT_HEADER_CLIENT = ABAC_TENANT_HEADER_CLIENT
    return _ABAC_TENANT_TRUST_HEADERS, _ABAC_TENANT_HEADER_ORG, _ABAC_TENANT_HEADER_CLIENT


def _resolve_tenant(
    request: web.Request,
    userinfo: Any,
    org_id: Any,
    client_id: Any,
) -> tuple[int, int]:
    """Resolve tenant pair (org_id, client_id) in priority order.

    Priority:
      1. Explicit kwarg (both must be non-None to form a pair).
      2. Request headers X-Org-Id / X-Client-Id (only when
         ABAC_TENANT_TRUST_HEADERS is True and BOTH headers present).
      3. userinfo dict (both keys must be present and non-None).
      4. Default (1, 1) — global sentinel.

    Always returns a pair of ints; falls back to 1 on coercion failure.
    """
    trust_headers, header_org, header_client = _load_tenant_conf()

    def _coerce(v: Any) -> Optional[int]:
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    # 1. Explicit kwargs
    if org_id is not None and client_id is not None:
        o, c = _coerce(org_id), _coerce(client_id)
        if o is not None and c is not None:
            return o, c

    # 2. Headers (gated by ABAC_TENANT_TRUST_HEADERS; both required)
    if trust_headers:
        h_org = request.headers.get(header_org) if request and hasattr(request, "headers") else None
        h_cli = request.headers.get(header_client) if request and hasattr(request, "headers") else None
        if h_org is not None and h_cli is not None:
            o, c = _coerce(h_org), _coerce(h_cli)
            if o is not None and c is not None:
                return o, c

    # 3. userinfo dict
    if isinstance(userinfo, dict):
        u_org = userinfo.get("org_id")
        u_cli = userinfo.get("client_id")
        if u_org is not None and u_cli is not None:
            o, c = _coerce(u_org), _coerce(u_cli)
            if o is not None and c is not None:
                return o, c

    # 4. Global default
    return 1, 1


ASSURANCE_KEYS = ("mfa", "amr", "auth_method")


def _resource_evidence(payload: Mapping[str, Any]) -> dict:
    """Project the signed ``resource_authorization`` claim of a VALIDATED token.

    Only the claim itself, the token kind and the exact audience are used: never the
    session, a header or the route. Anything absent or inconsistent proves nothing.
    """
    from navigator_auth.conf import is_canonical_resource_uri  # noqa: PLC0415 — lazy, like _load_tenant_conf

    evidence = {"resource_authorized": False, "tenant_id": None, "resource": None}
    proof = payload.get("resource_authorization")
    if not isinstance(proof, Mapping) or set(proof) != {"tenant_id", "resource"}:
        return evidence
    tenant_id, resource = proof["tenant_id"], proof["resource"]
    if type(tenant_id) is not int or tenant_id <= 0 or not is_canonical_resource_uri(resource):
        return evidence
    if any(not isinstance(payload.get(name), str) or not payload.get(name) for name in ("client_id", "jti")):
        return evidence
    # A delegated token names its user; a machine token carries no ``user_id`` at all.
    if "user_id" not in payload:
        marker = "app"
    elif payload["user_id"] not in (None, ""):
        marker = "user"
    else:
        return evidence
    if payload.get("aud") != [marker, resource]:
        return evidence
    return {"resource_authorized": True, "tenant_id": tenant_id, "resource": resource}


def bearer_context_from_claims(payload: Mapping[str, Any]) -> MappingProxyType:
    """Return the immutable request-local assurance of a VALIDATED bearer token.

    Args:
        payload: Decoded claims of a token that already passed signature, expiry,
            revocation and generation checks.

    Returns:
        A read-only mapping with ``user_id``, ``mfa`` (bool), ``amr`` (tuple or None)
        and ``auth_method`` (str or None). Missing claims mean "no fresh factor".
        It also carries the token's own ``scopes`` (tuple, or None for a first-party
        token that has none), ``client_id`` and ``client_type`` of the OAuth2 client.
        ``resource_authorized`` (strict bool), ``tenant_id`` and ``resource`` are the
        signed resource decision, false and None without one. They attest to issuance
        time only and never select the application's tenant.
    """
    from navigator_auth.scopes import scopes_from_claims  # noqa: PLC0415 — lazy: no import cycle at load

    amr = payload.get("amr")
    client_type = payload.get("client_type")
    return MappingProxyType(
        {
            "user_id": payload.get("user_id"),
            "mfa": bool(payload.get("mfa", False)),
            "amr": tuple(str(value) for value in amr) if isinstance(amr, (list, tuple)) and amr else None,
            "auth_method": payload.get("auth_method"),
            "scopes": scopes_from_claims(payload),
            "client_id": payload.get("client_id"),
            "client_type": str(client_type).strip().lower() if client_type else None,
            **_resource_evidence(payload),
        }
    )


def _userinfo_to_dict(userinfo: Any) -> dict:
    """Copy userinfo (Mapping, object or None) into a new dict."""
    if userinfo is None:
        return {}
    if isinstance(userinfo, Mapping):
        return dict(userinfo)
    if isinstance(userinfo, BaseModel):
        try:
            return dict(userinfo.to_dict())
        except Exception:  # noqa: BLE001
            pass
    try:
        return {k: v for k, v in vars(userinfo).items() if not k.startswith("_")}
    except TypeError:
        return {}


def effective_userinfo(request: Any, userinfo: Any) -> Any:
    """Return the userinfo ABAC must evaluate for this request.

    Cookie-only and non-bearer requests: ``userinfo`` unchanged. Bearer requests: a NEW
    dict holding the session userinfo minus ``ASSURANCE_KEYS``, plus the token's own
    ``mfa``/``amr``/``auth_method`` from ``request[AUTH_BEARER_CONTEXT_KEY]``; a bearer
    request without a published context gets no assurance. Never mutates the session.

    The ``scopes`` of a scope-limited token replace whatever the session holds: the
    session is shared by every token of the same identity, so only the token that
    authenticated this request may say what it is allowed to do.
    """
    from navigator_auth.conf import (  # noqa: PLC0415 — lazy, like _load_tenant_conf
        AUTH_BEARER_CONTEXT_KEY,
        AUTH_MECHANISM_BEARER,
        AUTH_MECHANISM_KEY,
    )

    getter = getattr(request, "get", None)
    if getter is None:
        return userinfo
    context = getter(AUTH_BEARER_CONTEXT_KEY)
    if context is None and getter(AUTH_MECHANISM_KEY) != AUTH_MECHANISM_BEARER:
        return userinfo
    base: dict = {k: v for k, v in _userinfo_to_dict(userinfo).items() if k not in ASSURANCE_KEYS}
    if context is None:
        return base
    token_scopes = context.get("scopes") if isinstance(context, Mapping) else None
    if isinstance(token_scopes, (tuple, list, frozenset)):
        base["scopes"] = list(token_scopes)
    token_uid = context.get("user_id")
    session_uid = base.get("user_id")
    if token_uid is not None and session_uid is not None and str(token_uid) != str(session_uid):
        return base
    if context["mfa"]:
        base["mfa"] = True
    if context["amr"] is not None:
        base["amr"] = list(context["amr"])
    if context["auth_method"]:
        base["auth_method"] = context["auth_method"]
    return base


def _identity_field(holder: Any, name: str) -> Any:
    """Read ``name`` from a mapping or an object; ``None`` when it is missing."""
    if holder is None:
        return None
    if isinstance(holder, Mapping):
        return holder.get(name)
    return getattr(holder, name, None)


def subject_is_authenticated(ctx: Any) -> bool:
    """Tell whether ``ctx`` carries a real, authenticated identity.

    This is the signal the policy engine uses for the ``"*"`` group ("any
    authenticated user") of an allow policy.

    Args:
        ctx: An ``EvalContext``, or any object exposing ``userinfo`` / ``user``.

    Returns:
        False when the context or its user is explicitly flagged
        ``is_authenticated=False``, or when neither ``userinfo`` nor ``user``
        names an identity (a non-empty ``username`` or ``user_id`` other than
        ``"anonymous"``). True otherwise. Never raises.
    """
    try:
        user = getattr(ctx, "user", None)
        userinfo = getattr(ctx, "userinfo", None)
        if getattr(ctx, "is_authenticated", None) is False:
            return False
        if _identity_field(user, "is_authenticated") is False:
            return False
        for holder in (userinfo, user):
            for name in ("username", "user_id"):
                value = _identity_field(holder, name)
                if value is not None and value != "" and value != "anonymous":
                    return True
    except Exception:  # noqa: BLE001 — fail closed on a malformed context
        return False
    return False


def snapshot_request_credentials(
    request: Any, user: Any, userinfo: Any
) -> tuple[Optional[str], Optional[tuple[int, str]]]:
    """Read verified request evidence and check every available owner.

    Args:
        request: The current request.
        user: The request's user object, if any.
        userinfo: The session user information, if any.

    Returns:
        ``(mechanism, (owner_id, device_id))``; each part is None when unverified.
    """
    from navigator_auth.conf import (  # noqa: PLC0415 — lazy, like _load_tenant_conf
        AUTH_API_KEY_IDENTITY_KEY,
        AUTH_MECHANISM_APIKEY,
        AUTH_MECHANISM_KEY,
    )
    from navigator_auth.abac.policies.resources import (  # noqa: PLC0415 — import cycle
        _AUTH_METHODS,
        _normalize_api_key_identity,
        CredentialSubjectError,
    )

    getter = getattr(request, "get", None)
    if not callable(getter) or getter("authenticated", False) is not True:
        return None, None

    auth_mechanism = getter(AUTH_MECHANISM_KEY)
    if not isinstance(auth_mechanism, str) or auth_mechanism not in _AUTH_METHODS:
        return None, None
    if auth_mechanism != AUTH_MECHANISM_APIKEY:
        return auth_mechanism, None

    try:
        owner_id, device_id = _normalize_api_key_identity(getter(AUTH_API_KEY_IDENTITY_KEY))
    except CredentialSubjectError:
        return auth_mechanism, None
    if device_id is None:
        return auth_mechanism, None

    def owner_matches(value: Any) -> bool:
        if value is None:
            return True
        if isinstance(value, (bool, float)) or not isinstance(value, (int, str)):
            return False
        try:
            return int(value) == owner_id
        except (TypeError, ValueError):
            return False

    if isinstance(userinfo, Mapping) and not owner_matches(userinfo.get("user_id")):
        return auth_mechanism, None
    if user is not None:
        try:
            user_owner_id = getattr(user, "user_id", None)
        except Exception:  # noqa: BLE001 — malformed identity evidence fails closed
            return auth_mechanism, None
        if not owner_matches(user_owner_id):
            return auth_mechanism, None
    return auth_mechanism, (owner_id, device_id)


class EvalContext(dict, MutableMapping):
    """EvalContext.

    Build The Evaluation Context from Request and User Data.
    Resolves and stores the tenant pair (org_id, client_id) for ABAC scoping.
    """

    def __init__(
        self,
        request: web.Request,
        user: Any,
        userinfo: Any,
        session: Any,
        *args,
        org_id: Any = None,
        client_id: Any = None,
        **kwargs,
    ):
        ## initialize the mutable mapping:
        self.store = {}
        # FEAT-106 review fixes (M9, D9): bearer requests evaluate the validated token's
        # assurance, never the identity-shared session's.
        effective = effective_userinfo(request, userinfo)
        if user is userinfo and effective is not userinfo:
            user = effective  # PDP fallback passes userinfo as the user (pdp.py:405)
        userinfo = effective
        self.store["request"] = request
        self.store["ip_addr"] = request.remote
        self.store["method"] = request.method
        self.store["referer"] = request.headers.get("referer", None)
        self.store["path_qs"] = request.path_qs
        self.store["path"] = request.path
        self.store["headers"] = request.headers
        self.store["url"] = request.rel_url
        try:
            self.store["is_authenticated"] = request.is_authenticated
        except AttributeError:
            # A session userinfo alone is an identity too (PDP.filter_files passes no user).
            self.store["is_authenticated"] = user is not None or bool(userinfo)
        # A user explicitly flagged as not authenticated is never authenticated.
        if _identity_field(user, "is_authenticated") is False:
            self.store["is_authenticated"] = False
        self.store["user"] = user
        if user is None:
            self.store["user_keys"] = []
        elif isinstance(user, BaseModel):
            self.store["user_keys"] = user.get_fields()
        elif isinstance(user, dict):
            self.store["user_keys"] = list(user.keys())
        else:
            self.store["user_keys"] = user.__dict__.keys()
        self.store["userinfo"] = userinfo
        if isinstance(userinfo, dict):
            self.store["userinfo_keys"] = list(userinfo.keys())
        else:
            try:
                self.store["userinfo_keys"] = userinfo.__dict__.keys()
            except AttributeError:
                self.store["userinfo_keys"] = []
        self.store["session"] = session
        # FEAT-101 (Q5): first-class login-method keys for policies.
        if isinstance(userinfo, dict):
            self.store["auth_method"] = userinfo.get("auth_method")
            self.store["mfa"] = bool(userinfo.get("mfa", False))
        else:
            self.store["auth_method"] = getattr(userinfo, "auth_method", None)
            self.store["mfa"] = bool(getattr(userinfo, "mfa", False))

        # Resolve tenant pair (FEAT-092)
        resolved_org, resolved_client = _resolve_tenant(request, userinfo, org_id, client_id)
        self.store["org_id"] = resolved_org
        self.store["client_id"] = resolved_client

        self.update(*args, **kwargs)
        self.store["auth_mechanism"], self.store["api_key_identity"] = snapshot_request_credentials(
            request, user, userinfo
        )
        self._columns = list(self.store.keys())

    def __missing__(self, key):
        return False

    def items(self) -> zip:  # type: ignore
        return zip(self._columns, self.store)

    def keys(self) -> list:
        return self._columns

    def set(self, key, value) -> None:
        self.store[key] = value
        if key not in self._columns:
            self._columns.append(key)

    ### Section: Simple magic methods
    def __len__(self) -> int:
        return len(self.store)

    def __str__(self) -> str:
        return f"<{type(self).__name__}({self.store})>"

    def __repr__(self) -> str:
        return f"<{type(self).__name__}({self.store})>"

    def __contains__(self, key: str) -> bool:
        return key in self._columns

    def __iter__(self) -> Iterator:
        for value in self.store:
            yield value

    def __delitem__(self, key) -> None:
        value = self.store[key]
        del self.store[key]
        self._columns.pop(value, None)

    def __setitem__(self, key, value):
        self.store[key] = value
        if key not in self._columns:
            self._columns.append(key)

    def __getattr__(self, key):
        try:
            return super().__getattribute__("store")[key]
        except KeyError as ex:
            raise AttributeError(key) from ex

    def __setattr__(self, key, value):
        if key == "store":
            super().__setattr__(key, value)
        else:
            self.store[key] = value

    def __delattr__(self, key):
        try:
            del self.store[key]
        except KeyError as ex:
            raise AttributeError(key) from ex
