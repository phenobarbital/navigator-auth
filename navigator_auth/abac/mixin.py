"""Business action checks for async view methods."""

import asyncio
import logging
from collections.abc import Callable, Mapping
from functools import wraps
from inspect import getattr_static, iscoroutinefunction, signature
from types import MappingProxyType
from typing import Any

from aiohttp import hdrs, web

from .policies import Environment, PolicyEffect, PolicyResponse
from .policies.resources import ResourceType

logger = logging.getLogger(__name__)

_DENY_ACTION = "\x00deny"

_CHECKED_KEY = "_abac_action_checked"

_CRUD_ACTIONS = {
    hdrs.METH_GET: "read",
    hdrs.METH_HEAD: "read",
    hdrs.METH_POST: "create",
    hdrs.METH_PUT: "update",
    hdrs.METH_PATCH: "update",
    hdrs.METH_DELETE: "delete",
}


def _validate_action(action: str) -> str:
    """Validate and return a configured business action."""
    if not isinstance(action, str) or not action or action.strip() != action:
        raise ValueError("ABAC actions must be non-empty strings")
    if "*" in action or "?" in action or action.count(":") > 1:
        raise ValueError("ABAC actions cannot contain wildcards or extra separators")
    parts = action.split(":")
    if any(not part or any(char.isspace() for char in part) for part in parts):
        raise ValueError("ABAC action components must be non-empty and whitespace-free")
    return action


def _qualify_action(action: str, namespace: str | None) -> str | None:
    """Return a qualified action, or ``None`` when a short action is unresolved."""
    action = _validate_action(action)
    if ":" in action:
        return action
    return f"{namespace}:{action}" if namespace else None


def _validate_namespace(namespace: object) -> None:
    """Validate a class namespace declaration."""
    if namespace is None:
        return
    if not isinstance(namespace, str) or not namespace or namespace.strip() != namespace:
        raise ValueError("abac_namespace must be None or a non-empty string")
    _validate_action(f"{namespace}:value")


def _response_allowed(response: object) -> bool:
    """Require an explicit ABAC allow effect rather than response truthiness."""
    return isinstance(response, PolicyResponse) and response.effect is PolicyEffect.ALLOW


def _identity_present(request: web.Request, ctx: Any, anonymous_type: type) -> bool:
    """Return whether the request carries an authenticated, non-anonymous identity."""
    user = getattr(ctx, "user", None)
    if not request.get("authenticated", False) or user is None or isinstance(user, anonymous_type):
        return False
    return not isinstance(user, Mapping) or bool(user)


async def _evaluate(
    request: web.Request | None, action: str | None, owner: type | None
) -> tuple[bool, str, PolicyResponse | None]:
    """Run the shared, fail-closed action decision path."""
    if request is None or action is None or action == _DENY_ACTION:
        return False, "forbidden", None

    from navigator_auth import decorators
    from navigator_auth.backends.noauth import AnonymousUser
    from navigator_auth.abac import pdp as pdp_module

    try:
        namespace = getattr(owner, "abac_namespace", None) if owner is not None else None
        qualified = _qualify_action(action, namespace)
        if qualified is None:
            return False, "forbidden", None
        ctx = await decorators._abac_eval_context(request)
        if not _identity_present(request, ctx, AnonymousUser):
            return False, "unauthorized", None
        pdp = decorators._get_pdp(request)
        if pdp is None:
            return False, "forbidden", None
        resource = f"uri:{request.path}"
        if pdp_module.ABAC_TENANT_SQL_FILTERING:
            evaluator = await pdp._get_tenant_evaluator(ctx.org_id, ctx.client_id)
            if (ctx.org_id, ctx.client_id) != (1, 1) and evaluator is pdp._evaluator:
                return False, "forbidden", None
            result = evaluator.check_access(
                ctx,
                ResourceType.URI,
                request.path,
                qualified,
                env=Environment(),
                org_id=ctx.org_id,
                client_id=ctx.client_id,
            )
            response = PolicyResponse(
                effect=result.effect,
                response=result.reason,
                rule=result.matched_policy or "default",
                actions=[qualified],
            )
            pdp._debug_authorization(request, ctx.user, qualified, resource, result)
            await pdp.auditlog(response, ctx.user)
        else:
            response = await pdp.is_allowed(
                request,
                session=ctx.session,
                user=ctx.user,
                org_id=ctx.org_id,
                client_id=ctx.client_id,
                resource=resource,
                action=qualified,
            )
            evaluator = getattr(pdp, "_evaluator", None)
        if not _response_allowed(response):
            return False, "forbidden", response if isinstance(response, PolicyResponse) else None

        policy_name = getattr(owner, "abac_policy", None) if owner is not None else None
        if policy_name:
            index = getattr(evaluator, "_index", None)
            if index is not None:
                named = index.get_all_by_name(policy_name)
                negated = index.get_all_by_name(f"{policy_name}_negated")
            else:
                policies = decorators._pdp_policies(pdp)
                named = [policy for policy in policies if getattr(policy, "name", None) == policy_name]
                negated = [policy for policy in policies if getattr(policy, "name", None) == f"{policy_name}_negated"]

            def tenant_matches(policy: Any) -> bool:
                """Accept global policies and policies of the current tenant axes."""
                return getattr(policy, "org_id", 1) in (1, ctx.org_id) and getattr(policy, "client_id", 1) in (
                    1,
                    ctx.client_id,
                )

            named = [policy for policy in named if tenant_matches(policy)]
            negated = [policy for policy in negated if tenant_matches(policy)]
            if not named:
                return False, "forbidden", response
            allowed, named_response = decorators._decide_policies(
                named, negated, ctx, Environment(), qualified, request.path, ResourceType.URI, request.path
            )
            if not allowed:
                return False, "forbidden", named_response if isinstance(named_response, PolicyResponse) else response
        return True, "allowed", response
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.exception("ABAC action evaluation failed; denying access")
        return False, "forbidden", None


def _method_action(cls: type, method: str, explicit: str | None = None, automatic: bool = False) -> str | None:
    """Resolve the action for one method according to documented precedence."""
    if explicit is not None:
        return explicit
    actions = getattr(cls, "abac_actions", MappingProxyType({}))
    if method.upper() in actions:
        return actions[method.upper()]
    if automatic:
        return _CRUD_ACTIONS.get(method.upper(), _DENY_ACTION)
    return None


def _guard(method: Callable, explicit: str | None = None, verb: str | None = None) -> Callable:
    """Wrap a handler once while retaining its original target metadata.

    ``verb`` is the HTTP handler attribute the guard is bound to; it is used instead of
    ``method.__name__`` so decorators that do not use ``functools.wraps`` still resolve.
    """
    original = getattr(method, "__abac_original__", method)
    if getattr(method, "__abac_guarded__", False):
        if explicit is not None and getattr(method, "__abac_action__", None) != explicit:
            raise ValueError("a guarded handler cannot be re-guarded with a different action")
        return method
    bound_verb = verb or method.__name__

    @wraps(method)
    async def guarded(self, *args, **kwargs):
        """Authorize this call before invoking the original method."""
        owner = type(self)
        action = _method_action(owner, bound_verb, explicit, bool(getattr(owner, "abac_enforce", False)))
        if action is not None:
            request = getattr(self, "request", None)
            # Memoize successful checks per request so a super() call into a guarded
            # parent handler does not evaluate the same decision twice.
            checked = request.setdefault(_CHECKED_KEY, set()) if request is not None else None
            key = (owner, action)
            if checked is None or key not in checked:
                await _enforce(request, action, owner)
                if checked is not None:
                    checked.add(key)
        return await method(self, *args, **kwargs)

    guarded.__abac_guarded__ = True
    guarded.__abac_original__ = original
    guarded.__abac_action__ = explicit
    return guarded


async def _enforce(request: web.Request | None, action: str | None, owner: type | None) -> None:
    """Enforce one action with the public 401/403 classification."""
    allowed, reason, _ = await _evaluate(request, action, owner)
    if allowed:
        return
    if reason == "unauthorized":
        raise web.HTTPUnauthorized()
    raise web.HTTPForbidden()


class ABACMixin:
    """Protect async instance methods using trusted class configuration and self.request."""

    abac_namespace: str | None = None
    abac_enforce: bool = False
    abac_actions: Mapping[str, str] = MappingProxyType({})
    abac_policy: str | None = None

    def __init_subclass__(cls, **kwargs) -> None:
        """Validate declarations, cooperate with bases and guard each effective handler once."""
        super().__init_subclass__(**kwargs)
        _validate_namespace(getattr(cls, "abac_namespace", None))
        if type(getattr(cls, "abac_enforce", False)) is not bool:
            raise TypeError("abac_enforce must be bool")
        policy = getattr(cls, "abac_policy", None)
        if policy is not None and (not isinstance(policy, str) or not policy.strip()):
            raise ValueError("abac_policy must be None or a non-empty string")
        merged: dict[str, str] = {}
        for base in reversed(cls.__mro__):
            actions = base.__dict__.get("abac_actions")
            if actions is None:
                continue
            if not isinstance(actions, Mapping):
                raise TypeError("abac_actions must be a mapping")
            for method, action in actions.items():
                if not isinstance(method, str) or method not in hdrs.METH_ALL:
                    raise ValueError("abac_actions keys must be known uppercase HTTP methods")
                merged[method] = _validate_action(action)
        cls.abac_actions = MappingProxyType(merged)

        for method in hdrs.METH_ALL:
            name = method.lower()
            member = getattr_static(cls, name, None)
            if isinstance(member, (staticmethod, classmethod, property)):
                continue
            target = getattr(cls, name, None)
            if not iscoroutinefunction(target):
                continue
            explicit = getattr(target, "__abac_action__", None)
            automatic = bool(getattr(cls, "abac_enforce", False)) and method != hdrs.METH_OPTIONS
            if (
                name == "connect"
                and len(signature(target).parameters) > 1
                and explicit is None
                and method not in merged
            ):
                automatic = False
            action = _method_action(cls, method, explicit, automatic)
            if action is None:
                continue
            if action != _DENY_ACTION and _qualify_action(action, getattr(cls, "abac_namespace", None)) is None:
                raise ValueError("a namespace is required for short guarded actions")
            if not getattr(target, "__abac_guarded__", False):
                setattr(cls, name, _guard(target, explicit, name))

    async def evaluate_action(self, action: str | None = None) -> tuple[bool, str, PolicyResponse | None]:
        """Return allowed, internal reason and response. Deny missing identity or invalid decisions."""
        request = getattr(self, "request", None)
        if action is None and request is not None:
            action = _method_action(type(self), request.method, automatic=True)
        return await _evaluate(request, action, type(self))

    async def can(self, action: str | None = None) -> bool:
        """Return False on any authorization failure including absent identity."""
        allowed, _, _ = await self.evaluate_action(action)
        return allowed

    async def enforce_action(self, action: str | None = None) -> None:
        """Require a grant or raise HTTPUnauthorized for absent identity, HTTPForbidden otherwise."""
        request = getattr(self, "request", None)
        if action is None and request is not None:
            action = _method_action(type(self), request.method, automatic=True)
        await _enforce(request, action, type(self))


def require_action(action: str) -> Callable:
    """Guard one async instance method, enforcing the same 401/403 contract before entry."""
    action = _validate_action(action)

    def decorate(method: Callable) -> Callable:
        """Bind one explicit action to an async instance method."""
        if getattr(method, "__abac_guarded__", False):
            raise ValueError("require_action cannot be stacked or applied to an already guarded handler")
        if isinstance(method, (staticmethod, classmethod)) or not iscoroutinefunction(method):
            raise TypeError("require_action requires an async instance method")
        return _guard(method, action)

    return decorate
