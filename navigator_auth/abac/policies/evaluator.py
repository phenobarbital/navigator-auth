"""
Efficient Policy Evaluator for AI-Parrot.

Features:
- YAML policy loading with validation
- Indexed lookups by resource type
- LRU caching for repeated evaluations
- Async-compatible design
"""
from __future__ import annotations
from typing import Optional, List, Dict, Set, Tuple, Any
from dataclasses import dataclass, field
from pathlib import Path
from collections import defaultdict
from collections.abc import Mapping
import time
import json
import yaml
import logging
try:
    from navigator_auth.rs_pep import evaluate_single, filter_resources_batch
    _RS_PEP_AVAILABLE = True
except ImportError:
    evaluate_single = None
    filter_resources_batch = None
    _RS_PEP_AVAILABLE = False

from navigator_auth.conf import ABAC_DEFAULT_EFFECT
from navigator_auth.abac.context import EvalContext, subject_is_authenticated
from navigator_auth.abac.networks import source_networks, valid_source_networks
from navigator_auth.abac.policies.environment import Environment
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.resources import (
    _AUTH_METHODS,
    _normalize_api_key_identity,
    CredentialSubjectError,
    ResourceType,
    SubjectSpec,
)
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.adapter import PolicyAdapter

logger = logging.getLogger(__name__)

# (user_id, groups, resource_type, resource_name, action, env, org_id,
#  client_id, scopes, client_uid, authenticated, auth_mechanism,
#  api_key_identity, roles, user_id, attributes) — see PolicyEvaluator._make_cache_key.
CacheKey = Tuple[
    str,
    frozenset,
    str,
    str,
    str,
    str,
    int,
    int,
    frozenset,
    str,
    bool,
    Optional[str],
    Optional[tuple[int, str]],
    frozenset[str],
    str,
    tuple,
]


def _name_list(value: Any) -> list:
    """Return the string group or role names, as the Python engine matches them.

    ``None`` is empty. A non-string item is dropped on its own: passed through,
    it would make the Rust engine discard the whole list.
    """
    return [name for name in value or () if isinstance(name, str)]


def _coerce_default_effect(value: Any) -> str:
    """Normalize a default_effect value to 'allow' or 'deny'.

    Accepts either a string ('allow'/'deny', case-insensitive) or a
    PolicyEffect enum. Kept permissive for backward compatibility with
    callers written against pre-0.20.9 APIs that stored enums.
    """
    if value is None:
        return "deny"
    name = getattr(value, "name", None)
    if isinstance(name, str):
        normalized = name.strip().lower()
        if normalized in ("allow", "deny"):
            return normalized
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("allow", "deny"):
            return normalized
    return "deny"


def _context_items(policy: ResourcePolicy) -> list:
    """Return the ``(key, expected)`` conditions of policy the engine must enforce.

    Empty for a policy loaded without its conditions; never includes is_manager.
    """
    if getattr(policy, "_context_conditions_enforced", True) is False:
        return []
    conditions = getattr(policy, "conditions", None) or {}
    return [(key, value) for key, value in conditions.items() if key != "is_manager"]


def _manager_only(policy: ResourcePolicy) -> bool:
    """Return whether the engine restricts policy to the hierarchy check.

    The flag narrows a policy, so an ALLOW takes any truthy value and a DENY only
    ``True``: a malformed flag never narrows a DENY.
    """
    flags = (policy.conditions.get("is_manager", False), policy._env_conditions.get("is_manager", False))
    if policy.effect == PolicyEffect.ALLOW:
        return any(bool(flag) for flag in flags)
    return any(flag is True for flag in flags)


def _context_conditions(policy: ResourcePolicy) -> dict:
    """Return the conditions the engine enforces for policy (never is_manager).

    Args:
        policy: An indexed policy. Never mutated.

    Returns:
        ``{key: expected}`` with tuples as lists; empty when the policy has none or
        was loaded without its conditions (``_context_conditions_enforced`` is False).

    Raises:
        ValueError: An ALLOW policy carries a condition value the engine cannot enforce.
    """
    enforced: dict = {}
    for key, value in _context_items(policy):
        error = PolicyAdapter._condition_value_error(key, value)  # pylint: disable=W0212
        if error:
            if policy.effect == PolicyEffect.ALLOW:
                raise ValueError(f"Policy '{policy.name}': {error}")
            # Leaving the condition out only makes a DENY wider.
            logger.error(
                "DENY policy '%s' is loaded without a condition, so it denies more than written: %s",
                policy.name,
                error,
            )
            continue
        enforced[key] = list(value) if isinstance(value, tuple) else value
    return enforced


@dataclass
class EvaluationResult:
    """Result of policy evaluation with metadata."""
    allowed: bool
    effect: PolicyEffect
    matched_policy: Optional[str] = None
    reason: str = ""
    evaluation_time_ms: float = 0.0
    cached: bool = False

    def __bool__(self):
        return self.allowed


@dataclass
class FilteredResources:
    """Result of filtering resources by permissions."""
    allowed: List[str] = field(default_factory=list)
    denied: List[str] = field(default_factory=list)
    policies_applied: List[str] = field(default_factory=list)


class PolicyIndex:
    """
    Indexed policy storage for O(1) lookups by resource type.

    Maintains sorted order by priority within each resource type.
    """

    def __init__(self):
        self._by_type: Dict[ResourceType, List[ResourcePolicy]] = defaultdict(list)
        self._by_name: Dict[str, ResourcePolicy] = {}
        # Every policy per name, in load order: the same name can come from
        # more than one source (DB and YAML), and _by_name keeps only the last.
        self._all_by_name: Dict[str, List[ResourcePolicy]] = defaultdict(list)
        self._enforcing: List[ResourcePolicy] = []
        self._all_policies: List[ResourcePolicy] = []
        # Attribute names read by the context conditions of the indexed policies.
        self.condition_keys: Set[str] = set()
        self.uses_source_networks = False

    def add(self, policy: ResourcePolicy) -> None:
        """Add policy to index (call finalize() after batch loading)."""
        self._by_name[policy.name] = policy
        self._all_by_name[policy.name].append(policy)
        self._all_policies.append(policy)

        self.condition_keys.update(key for key, _ in _context_items(policy) if isinstance(key, str))
        if "source_networks" in policy._env_conditions:
            self.uses_source_networks = True

        # Index by resource type
        for resource_type in policy._patterns_by_type.keys():
            self._by_type[resource_type].append(policy)

        # Track enforcing policies
        if policy.enforcing:
            self._enforcing.append(policy)

    def finalize(self) -> None:
        """Sort all policy lists by priority (call once after all adds)."""
        for policies in self._by_type.values():
            policies.sort(key=lambda p: -p.priority)
        self._enforcing.sort(key=lambda p: -p.priority)
        self._all_policies.sort(key=lambda p: -p.priority)

    def get_for_resource_type(self, resource_type: ResourceType) -> List[ResourcePolicy]:
        """Get policies that might apply to this resource type."""
        return self._by_type.get(resource_type, [])

    def get_enforcing(self) -> List[ResourcePolicy]:
        """Get enforcing policies (evaluated first, stop on match)."""
        return self._enforcing

    def get_by_name(self, name: str) -> Optional[ResourcePolicy]:
        """Get the last policy added with this name.

        Several policies can share a name (one per source); use
        :meth:`get_all_by_name` for an authorization decision.
        """
        return self._by_name.get(name)

    def get_all_by_name(self, name: str) -> List[ResourcePolicy]:
        """Get every policy added with this name, in load order.

        Args:
            name: The policy name.

        Returns:
            A new list; empty when no policy has that name.
        """
        return list(self._all_by_name.get(name, ()))

    def all(self) -> List[ResourcePolicy]:
        """Get all policies sorted by priority."""
        return self._all_policies

    def copy(self) -> "PolicyIndex":
        """Return a shallow copy that can change without touching this index.

        The policy objects are shared; the containers are new. Order and the
        ``_by_name`` mapping (last added wins) are kept exactly.

        Returns:
            A new ``PolicyIndex`` with the same contents.
        """
        clone = PolicyIndex()
        clone._by_type = defaultdict(list, {rtype: list(items) for rtype, items in self._by_type.items()})
        clone._by_name = dict(self._by_name)
        clone._all_by_name = defaultdict(list, {name: list(items) for name, items in self._all_by_name.items()})
        clone._enforcing = list(self._enforcing)
        clone._all_policies = list(self._all_policies)
        clone.condition_keys = set(self.condition_keys)
        clone.uses_source_networks = self.uses_source_networks
        return clone


class PolicyLoader:
    """
    Load and validate policies from YAML files.
    """

    @staticmethod
    def load_from_file(path: Path) -> List[ResourcePolicy]:
        """Load policies from YAML file."""
        with open(path, 'r') as f:
            data = yaml.safe_load(f)
        return PolicyLoader.load_from_dict(data)

    @staticmethod
    def _stored_form(policy_data: dict) -> Tuple[dict, dict]:
        """Describe a YAML policy the way the storage path hands it to the adapter.

        Args:
            policy_data: One entry of the YAML ``policies`` list. Never mutated.

        Returns:
            ``(stored, enforced)``. ``stored`` is the mapping for
            ``PolicyAdapter._stored_restriction_error``; ``enforced`` holds the validated native
            conditions consumed by the evaluator.
        """
        conditions_data = policy_data.get('conditions', {})
        context = conditions_data.get('context') or {}
        extra = {
            key: value
            for key, value in conditions_data.items()
            if key not in ('context', 'environment')
        }
        enforced: dict = {}
        if isinstance(context, Mapping):
            context = dict(context)
            if isinstance(context.get('is_manager'), bool):
                enforced['is_manager'] = context.pop('is_manager')
        for key in PolicyAdapter.QUERY_CONDITIONS & extra.keys():
            if PolicyAdapter.valid_query_condition(key, extra[key]):
                enforced[key] = extra[key]
        if isinstance(extra.get('is_manager'), bool):
            enforced['is_manager'] = extra['is_manager']
        stored = {
            'policy_type': 'resource',
            'context': context,
            'conditions': extra,
            'scopes': policy_data.get('scopes'),
            'environment': conditions_data.get('environment'),
        }
        return stored, enforced

    @staticmethod
    def load_from_dict(data: dict) -> List[ResourcePolicy]:
        """Load policies from parsed YAML dict."""
        from navigator_auth.abac.storages.yaml_storage import YAMLStorage

        policies = []
        default_effect = data.get('defaults', {}).get('effect', 'deny')

        for policy_data in data.get('policies', []):
            constrained = False
            try:
                if not isinstance(policy_data, dict):
                    raise TypeError("policy entry must be a mapping")

                constrained = YAMLStorage._check_subjects(policy_data)
                # This reader takes subjects from one place only.
                if SubjectSpec.misplaced_keys(policy_data):
                    raise CredentialSubjectError("Policy subjects belong under subjects")
                subjects_data = policy_data.get("subjects", {})

                # Parse effect
                effect_str = policy_data.get('effect', default_effect)
                effect = PolicyEffect.ALLOW if effect_str == 'allow' else PolicyEffect.DENY

                stored, enforced = PolicyLoader._stored_form(policy_data)
                environment, restriction_error = PolicyAdapter._stored_restriction_error(stored)
                if restriction_error:
                    if effect == PolicyEffect.ALLOW:
                        if constrained:
                            raise CredentialSubjectError("Credential subject policy cannot be skipped")
                        logger.error(
                            "Pre-loaded ALLOW policy '%s' was not loaded: %s",
                            policy_data['name'], restriction_error
                        )
                        continue
                    logger.error(
                        "Pre-loaded DENY policy '%s' was loaded without its restriction, "
                        "so it denies more than written: %s",
                        policy_data['name'], restriction_error
                    )
                # An ALLOW takes the normalised environment (day_of_week -> dow); a DENY keeps
                # what it has always had, because normalising could narrow it.
                if effect == PolicyEffect.ALLOW:
                    environment = environment or {}
                else:
                    environment = stored['environment'] or {}
                policy = ResourcePolicy(
                    name=policy_data['name'],
                    description=policy_data.get('description'),
                    effect=effect,
                    resources=policy_data.get('resources', []),
                    actions=policy_data.get('actions', []),
                    subjects=subjects_data,
                    conditions={} if restriction_error else enforced,
                    environment=environment,
                    priority=policy_data.get("priority", 0),
                    enforcing=policy_data.get("enforcing", False),
                    org_id=policy_data.get("org_id", 1),
                    client_id=policy_data.get("client_id", 1),
                )
                policies.append(policy)
                logger.debug("Loaded policy: %s", policy.name)

            except CredentialSubjectError:
                raise
            except Exception as e:
                if constrained:
                    logger.error(
                        "Failed to load constrained policy '%s' (%s)",
                        policy_data.get("name", "unknown"),
                        type(e).__name__,
                    )
                    raise CredentialSubjectError("Invalid credential subject policy") from None
                logger.error("Failed to load policy %s: %s", policy_data.get("name", "unknown"), e)
                # We log but continue loading other policies
                pass

        return policies

    @staticmethod
    def load_from_directory(directory: Path) -> List[ResourcePolicy]:
        """Load all policy files from directory."""
        policies = []
        for path in directory.glob('*.yaml'):
            policies.extend(PolicyLoader.load_from_file(path))
        for path in directory.glob('*.yml'):
            policies.extend(PolicyLoader.load_from_file(path))
        return policies


class PolicyEvaluator:
    """
    High-performance policy evaluator with caching.

    Features:
    - LRU cache for repeated evaluations
    - Short-circuit on enforcing policies
    - Deny-by-default security model

    Example:
        evaluator = PolicyEvaluator()
        evaluator.load_policies_from_file("policies.yaml")

        result = evaluator.check_access(
            ctx=eval_context,
            resource_type=ResourceType.TOOL,
            resource_name="jira_create",
            action="tool:execute"
        )

        if result.allowed:
            # Execute tool
    """

    @property
    def condition_keys(self) -> frozenset[str]:
        """Return the context attributes used by the current policy snapshot."""
        return frozenset(self._index.condition_keys)

    def __init__(
        self,
        cache_size: int = 1024,
        cache_ttl_seconds: int = 300
    ):
        if not _RS_PEP_AVAILABLE:
            raise RuntimeError(
                "The 'rs_pep' Rust extension is required but not installed. "
                "Install it with: maturin develop --release (from the rs_pep directory)"
            )
        self._index = PolicyIndex()
        self._default_effect = _coerce_default_effect(ABAC_DEFAULT_EFFECT)
        self._cache_size = cache_size
        self._cache_ttl = cache_ttl_seconds
        self._cache: Dict[CacheKey, Tuple[EvaluationResult, float]] = {}
        self._policies_json: str = "[]"
        self._stats = {
            'evaluations': 0,
            'cache_hits': 0,
            'cache_misses': 0
        }

    def load_policies(self, policies: List[ResourcePolicy]) -> None:
        """Add policies to the evaluator, all or nothing.

        The policies are added to a copy of the current index, which is then
        finalized and serialized for the Rust engine. The evaluator switches to
        the new index and JSON only when every step succeeded.

        Args:
            policies: The ``ResourcePolicy`` objects to add.

        Raises:
            Exception: Whatever ``PolicyIndex.add``/``finalize`` or the JSON
                serialization raised. The evaluator is left unchanged.
        """
        policies = list(policies)
        staged = self._index.copy()
        for policy in policies:
            staged.add(policy)
        staged.finalize()
        staged_json = self._serialize_policies_from_index(staged)
        self.swap_index(staged, staged_json)
        logger.info("Loaded %d policies", len(policies))

    def _rebuild_json_cache(self) -> None:
        """Serialize all policies to JSON for Rust engine."""
        self._policies_json = self._serialize_policies_from_index(self._index)

    def _serialize_policies_from_index(self, index: PolicyIndex) -> str:
        """Serialize all policies in an index to JSON for Rust engine.

        Raises:
            CredentialSubjectError: A policy carries credential selectors and
                the native extension cannot enforce them.
            ValueError: A policy carries context conditions and the native
                extension cannot enforce them, or an ALLOW policy carries an
                unsupported condition value.
        """
        policies_data = []
        if index.uses_source_networks:
            import navigator_auth.rs_pep as rs_pep_module

            if getattr(rs_pep_module, "SOURCE_NETWORKS_V1", False) is not True:
                raise CredentialSubjectError("Native source network conditions are unavailable")
        for policy in index.all():
            if "source_networks" in policy._env_conditions:
                networks = policy._env_conditions["source_networks"]
                if not valid_source_networks(networks):
                    raise CredentialSubjectError("Invalid source network condition")
            entry = {
                "name": policy.name,
                "effect": "allow" if policy.effect == PolicyEffect.ALLOW else "deny",
                "resources": [f"{p.resource_type.value if hasattr(p.resource_type, 'value') else p.resource_type}:{p.pattern}"
                              for p in policy._resource_patterns],
                "actions": list(policy._actions),
                "subjects": {
                    "groups": list(policy._subjects.groups),
                    "users": list(policy._subjects.users),
                    "roles": list(policy._subjects.roles),
                    "exclude_groups": list(policy._subjects.exclude_groups),
                    "exclude_users": list(policy._subjects.exclude_users),
                },
                "conditions": {"environment": policy._env_conditions, "is_manager": _manager_only(policy)},
                "priority": policy.priority,
                "enforcing": policy.enforcing,
                # Tenant scope — 1 = global/inheritable sentinel (FEAT-092)
                "org_id": getattr(policy, "org_id", 1),
                "client_id": getattr(policy, "client_id", 1),
            }
            auth_methods = policy._subjects.auth_methods
            api_keys = policy._subjects.api_keys
            if auth_methods is not None or api_keys is not None:
                # Imported here: an older extension must still load legacy policies.
                import navigator_auth.rs_pep as rs_pep_module

                if getattr(rs_pep_module, "CREDENTIAL_SUBJECTS_V1", False) is not True:
                    raise CredentialSubjectError("Native credential subjects are unavailable")
                if auth_methods is not None:
                    entry["subjects"]["auth_methods"] = sorted(auth_methods)
                if api_keys is not None:
                    entry["subjects"]["api_keys"] = [
                        {"user_id": owner} if device is None else {"user_id": owner, "device_id": device}
                        for owner, device in sorted(api_keys, key=lambda k: (k[0], k[1] or ""))
                    ]
            context = _context_conditions(policy)
            if context:
                # Imported here: an older extension must still load policies without conditions.
                import navigator_auth.rs_pep as rs_pep_module

                if getattr(rs_pep_module, "CONTEXT_CONDITIONS_V1", False) is not True:
                    raise ValueError("Native context conditions are unavailable")
                entry["conditions"]["context"] = context
            policies_data.append(entry)
        return json.dumps(policies_data)

    def swap_index(self, new_index: PolicyIndex, new_json: str = None) -> None:
        """Atomically swap policy index and clear cache.

        Args:
            new_index: The new PolicyIndex to replace the current one.
            new_json: Pre-serialized JSON for Rust engine.
                If None, serialization is done automatically.
        """
        if new_json is None:
            new_json = self._serialize_policies_from_index(new_index)
        self._index = new_index
        self._policies_json = new_json
        self._cache.clear()
        self._stats['cache_hits'] = 0
        self._stats['cache_misses'] = 0
        logger.info("Policy index swapped successfully (%d policies)", len(new_index.all()))

    def _build_user_context(self, ctx: EvalContext) -> dict:
        """Normalize identity, memberships and verified evidence for both native calls.

        ``auth_mechanism`` is present only for an authenticated subject with a
        known mechanism; ``api_key_user_id`` and ``api_key_device_id`` are
        present together, only for a valid API-key pair.
        """
        userinfo = getattr(ctx, "userinfo", None)
        user = getattr(ctx, "user", None)
        username = "anonymous"
        if userinfo:
            # Same fallback as ResourcePolicy.matches_subject, then the user_id.
            fallback = getattr(user, "username", None)
            if not isinstance(fallback, str):
                fallback = userinfo.get("user_id", "anonymous")
            username = userinfo.get("username", fallback)
        elif user and hasattr(user, "username"):
            username = user.username

        authenticated = subject_is_authenticated(ctx)
        user_ctx = {
            "username": username,
            "groups": _name_list(userinfo.get("groups")) if userinfo else [],
            "roles": _name_list(userinfo.get("roles")) if userinfo else [],
            # The "*" group of an allow policy only matches an authenticated subject.
            "authenticated": authenticated,
        }

        mechanism = getattr(ctx, "auth_mechanism", None) if authenticated else None
        if not isinstance(mechanism, str) or mechanism not in _AUTH_METHODS:
            return user_ctx
        user_ctx["auth_mechanism"] = mechanism
        if mechanism == "apikey":
            try:
                owner, device = _normalize_api_key_identity(getattr(ctx, "api_key_identity", None))
            except CredentialSubjectError:
                return user_ctx
            if device is not None:
                user_ctx["api_key_user_id"] = owner
                user_ctx["api_key_device_id"] = device
        return user_ctx

    def _condition_attributes(self, ctx: EvalContext) -> dict:
        """Return the scalar request attributes named by the index's context conditions.

        Args:
            ctx: The evaluation context. Each key is read with ``getattr(ctx, key, None)``.

        Returns:
            ``{key: value}`` for values that are a bool, int, finite float or str. Never raises.
        """
        attributes: dict = {}
        for key in self._index.condition_keys:
            try:
                value = getattr(ctx, key, None)
            except Exception:  # noqa: BLE001 — an unreadable attribute is an absent one
                continue
            if PolicyAdapter._is_condition_scalar(value):  # pylint: disable=W0212
                attributes[key] = value
        return attributes

    def _build_env_dict(self, env: Environment, ctx: EvalContext = None) -> dict:
        data = {
            "hour": env.hour,
            "dow": env.dow,
            "is_business_hours": env.is_business_hours,
            "is_weekend": env.is_weekend,
            "day_segment": env.day_segment.value if hasattr(env.day_segment, 'value') else str(env.day_segment),
        }
        # Ignore caller-supplied environment and identity fields for network evidence.
        if self._index.uses_source_networks:
            data["source_networks"] = source_networks(ctx)
        return data

    def load_from_file(self, path: Path) -> None:
        """Load policies from YAML file."""
        policies = PolicyLoader.load_from_file(path)
        self.load_policies(policies)

    def load_from_directory(self, directory: Path) -> None:
        """Load all policies from directory."""
        policies = PolicyLoader.load_from_directory(directory)
        self.load_policies(policies)

    def _make_cache_key(
        self,
        user_id: str,
        user_groups: Set[str],
        resource_type: ResourceType,
        resource_name: str,
        action: str,
        env_dict: dict = None,
        org_id: int = 1,
        client_id: int = 1,
        scope_key: "frozenset[str]" = frozenset(),
        client_uid: str = None,
        authenticated: bool = True,
        *,
        auth_mechanism: Optional[str] = None,
        api_key_identity: Optional[tuple[int, str]] = None,
        roles: "frozenset[str]" = frozenset(),
        owner_id: str = "",
        attributes: tuple = (),
    ) -> CacheKey:
        """Generate cache key for evaluation.

        Tenant (org_id/client_id) is part of the key — two tenants must never
        share a cached decision (security requirement, FEAT-092).

        FEAT-093 TASK-030: ``scope_key`` (frozenset of token scopes) and ``client_uid``
        (the public OAuth client_uid string) are SEPARATE components from the FEAT-092
        tenant ``org_id``/``client_id`` integers.  Same user with different token scopes
        must produce distinct cache keys (regression: §11.4).

        ``authenticated`` is part of the key: the "*" group decides differently for
        an authenticated and an unauthenticated subject with the same username.

        ``auth_mechanism``, ``api_key_identity`` (owner and device, never the
        key itself) and ``roles`` are part of the key: each can change the decision.

        ``attributes`` holds the ``(key, type name, value)`` triples of the request
        attributes named by context conditions; the type keeps ``True`` and ``1`` apart.
        """
        rtype_val = resource_type.value if hasattr(resource_type, 'value') else resource_type
        env_str = json.dumps(env_dict, sort_keys=True) if env_dict else ""
        # A structured tuple, not a digest: dict lookups compare it exactly, so
        # two different requests can never collide (no hash collisions and no
        # delimiter ambiguity), and no identity data is fed through a hash.
        return (
            str(user_id),
            frozenset(user_groups or ()),
            str(rtype_val),
            resource_name,
            action,
            env_str,
            org_id,
            client_id,
            frozenset(scope_key or ()),
            client_uid or "",
            bool(authenticated),
            auth_mechanism,
            api_key_identity,
            frozenset(roles or ()),
            owner_id,
            attributes,
        )

    def _check_cache(self, cache_key: CacheKey) -> Optional[EvaluationResult]:
        """Check cache for previous evaluation result."""
        if cache_key in self._cache:
            result, timestamp = self._cache[cache_key]
            if time.time() - timestamp < self._cache_ttl:
                self._stats['cache_hits'] += 1
                result.cached = True
                return result
            else:
                # Expired
                del self._cache[cache_key]
        self._stats['cache_misses'] += 1
        return None

    def _update_cache(self, cache_key: CacheKey, result: EvaluationResult) -> None:
        """Update cache with evaluation result."""
        # Simple LRU: remove oldest if at capacity
        if len(self._cache) >= self._cache_size:
            try:
                oldest_key = min(self._cache.keys(), key=lambda k: self._cache[k][1])
                del self._cache[oldest_key]
            except ValueError:
                pass # Cache is empty
        self._cache[cache_key] = (result, time.time())

    def invalidate_cache(self, user_id: str = None) -> None:
        """Invalidate cache entries, optionally for specific user.

        Note: user-specific invalidation drops every entry whose subject or
        API-key owner matches; full invalidation clears the whole cache.
        """
        if user_id is not None and user_id != "":
            uid = str(user_id)
            stale = [k for k in self._cache if uid in (k[0], k[14]) or (k[12] is not None and str(k[12][0]) == uid)]
            for key in stale:
                del self._cache[key]
            logger.debug("Cache invalidated for user %s", user_id)
        else:
            self._cache.clear()

    def check_access(
        self,
        ctx: EvalContext,
        resource_type: ResourceType,
        resource_name: str,
        action: str,
        env: Environment = None,
        owner_reports_to: str = None,
        org_id: int = 1,
        client_id: int = 1,
    ) -> EvaluationResult:
        """
        Check if access is allowed for the given resource and action.

        This is the main entry point for permission checks.
        ``org_id`` / ``client_id`` scope this evaluation to a specific tenant
        (default 1 = global; backward compatible with single-tenant deployments).
        """
        start_time = time.perf_counter()
        self._stats['evaluations'] += 1

        # Coerce tenant to int (callers may pass str from session)
        org_id = int(org_id) if org_id is not None else 1
        client_id = int(client_id) if client_id is not None else 1

        # Create environment if not provided
        if env is None:
            env = Environment()
        env_dict = self._build_env_dict(env, ctx)

        # One snapshot drives both the cache key and the evaluation.
        user_ctx = self._build_user_context(ctx)
        attributes = self._condition_attributes(ctx)
        if attributes:
            user_ctx["attributes"] = attributes

        # Check cache (Hierarchy checks are NOT cached easily if owner_reports_to varies)
        # Tenant is included in the cache key for isolation — two tenants must never
        # share a cached decision (security requirement, FEAT-092).
        # FEAT-093 TASK-030: extract scope_key and client_uid from userinfo.
        try:
            token_scopes = ctx.userinfo.get("scopes", []) if ctx.userinfo else []
            scope_key = frozenset(token_scopes)
            # client_uid is the public OAuth client_uid string (str), distinct from
            # the FEAT-092 tenant client_id (int). Stored in userinfo["client_id"]
            # by TASK-029 bearer processing.
            oauth_client_uid = ctx.userinfo.get("client_id", None) if ctx.userinfo else None
        except (AttributeError, TypeError):
            scope_key = frozenset()
            oauth_client_uid = None

        cache_key = None
        if not owner_reports_to:
            api_key_identity = None
            if "api_key_user_id" in user_ctx:
                api_key_identity = (user_ctx["api_key_user_id"], user_ctx["api_key_device_id"])
            cache_key = self._make_cache_key(
                user_ctx["username"],
                set(user_ctx["groups"]),
                resource_type,
                resource_name,
                action,
                env_dict=env_dict,
                org_id=org_id,
                client_id=client_id,
                scope_key=scope_key,
                client_uid=oauth_client_uid,
                authenticated=user_ctx["authenticated"],
                auth_mechanism=user_ctx.get("auth_mechanism"),
                api_key_identity=api_key_identity,
                roles=frozenset(user_ctx["roles"]),
                owner_id=str((getattr(ctx, "userinfo", None) or {}).get("user_id", "")),
                attributes=tuple(sorted((k, type(v).__name__, v) for k, v in attributes.items())),
            )
            cached_result = self._check_cache(cache_key)
            if cached_result:
                return cached_result

        # Complete the context for Rust
        user_ctx["action"] = action
        # Thread tenant into the Rust engine via user_ctx (FEAT-092)
        user_ctx["org_id"] = org_id
        user_ctx["client_id"] = client_id

        # Evaluate via Rust engine (mandatory — no Python fallback per spec)
        try:
            result_dict = evaluate_single(
                self._policies_json,
                f"{resource_type.value if hasattr(resource_type, 'value') else resource_type}:{resource_name}",
                action,
                user_ctx,
                env_dict,
                owner_reports_to=owner_reports_to,
                default_effect=_coerce_default_effect(self._default_effect),
            )

            result = EvaluationResult(
                allowed=result_dict["allowed"],
                effect=PolicyEffect.ALLOW if result_dict["allowed"] else PolicyEffect.DENY,
                matched_policy=result_dict.get("matched_policy"),
                reason=result_dict.get("reason", ""),
            )
        except Exception as e:
            # Fail closed: deny access on Rust engine errors (no silent fallback)
            logger.error(
                "Rust evaluation failed for resource %s:%s — denying access: %s",
                resource_type, resource_name, e
            )
            result = EvaluationResult(
                allowed=False,
                effect=PolicyEffect.DENY,
                matched_policy=None,
                reason=f"Evaluation engine error: {e}",
            )

        # Record timing
        result.evaluation_time_ms = (time.perf_counter() - start_time) * 1000

        # Cache result if it's a standard check
        if cache_key:
            self._update_cache(cache_key, result)

        return result

    def filter_resources(
        self,
        ctx: EvalContext,
        resource_type: ResourceType,
        resource_names: List[str],
        action: str,
        env: Environment = None,
        org_id: int = 1,
        client_id: int = 1,
    ) -> FilteredResources:
        """
        Filter a list of resources by user permissions.

        Efficient batch evaluation via Rust.
        ``org_id`` / ``client_id`` scope filtering to a tenant (default 1 = global).
        """
        if env is None:
            env = Environment()

        # Coerce tenant to int
        org_id = int(org_id) if org_id is not None else 1
        client_id = int(client_id) if client_id is not None else 1

        # Build context for Rust
        user_ctx = self._build_user_context(ctx)
        attributes = self._condition_attributes(ctx)
        if attributes:
            user_ctx["attributes"] = attributes
        user_ctx["action"] = action
        # Thread tenant into the Rust engine via user_ctx (FEAT-092)
        user_ctx["org_id"] = org_id
        user_ctx["client_id"] = client_id
        env_dict = self._build_env_dict(env, ctx)

        # Format resources for Rust: "type:name"
        rtype_prefix = f"{resource_type.value if hasattr(resource_type, 'value') else resource_type}:"
        rust_resources = [f"{rtype_prefix}{name}" for name in resource_names]

        try:
            res_dict = filter_resources_batch(
                self._policies_json,
                rust_resources,
                user_ctx,
                env_dict,
                default_effect=_coerce_default_effect(self._default_effect),
            )

            # Strip type prefix from results
            prefix_len = len(rtype_prefix)
            allowed = [r[prefix_len:] for r in res_dict.get('allowed', [])]
            denied = [r[prefix_len:] for r in res_dict.get('denied', [])]

            return FilteredResources(
                allowed=allowed,
                denied=denied
            )
        except Exception as e:
            # Fail closed: deny all resources on Rust engine errors
            logger.error(
                "Rust batch filter failed — denying all resources: %s", e
            )
            return FilteredResources(
                allowed=[],
                denied=list(resource_names)
            )

    def get_stats(self) -> Dict[str, Any]:
        """Get evaluation statistics."""
        return {
            **self._stats,
            'cache_size': len(self._cache),
            'policy_count': len(self._index.all()),
            'cache_hit_rate': (
                self._stats['cache_hits'] / max(1, self._stats['cache_hits'] + self._stats['cache_misses'])
            )
        }
