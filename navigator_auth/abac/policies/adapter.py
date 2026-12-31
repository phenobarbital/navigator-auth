import re
import logging
import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Optional, List, Tuple, Any
from navigator_auth.abac.networks import valid_source_networks
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.abstract import AbstractPolicy, PolicyEffect
from navigator_auth.abac.policies.obj import ObjectPolicy
from navigator_auth.abac.policies.file import FilePolicy
from navigator_auth.abac.policies.resources import CredentialSubjectError, SubjectSpec

logger = logging.getLogger(__name__)

_CREDENTIAL_KEYS = ("auth_methods", "api_keys")
_CREDENTIAL_NON_RESOURCE_ERROR = "Credential subjects require a resource policy"
_CREDENTIAL_SKIPPED_ERROR = "Credential constrained policy could not be adapted"


@dataclass
class AdapterResult:
    """Represent the outcome of adapting one policy for evaluation.

    Attributes:
        policy: The primary adapted policy when adaptation succeeds.
        warnings: Non-fatal conversion warnings.
        additional_policies: Derived policies, such as a negated-resource DENY.
        skipped: Whether the input could not be safely adapted.
        reason: The reason adaptation was skipped.
    """

    policy: Optional[ResourcePolicy] = None
    warnings: List[str] = field(default_factory=list)
    additional_policies: List[ResourcePolicy] = field(default_factory=list)
    skipped: bool = False
    reason: str = ""


class PolicyAdapter:
    """Converts classic policy dicts to ResourcePolicy at load time."""

    QUERY_CONDITIONS = frozenset({"query_program_id", "query_program_slug", "query_tenant"})

    @staticmethod
    def valid_query_condition(key: str, value: Any) -> bool:
        """Validate typed metadata supplied by the host for a stored query."""
        if key not in PolicyAdapter.QUERY_CONDITIONS or PolicyAdapter._condition_value_error(key, value):
            return False
        items = value if isinstance(value, (list, tuple)) else (value,)
        if key == "query_program_id":
            return all(type(item) is int for item in items)
        return all(isinstance(item, str) and item.strip() == item and item for item in items)

    # HTTP method -> action mapping
    METHOD_ACTION_MAP = {
        "GET": "uri:read",
        "HEAD": "uri:read",
        "POST": "uri:write",
        "PUT": "uri:write",
        "PATCH": "uri:write",
        "DELETE": "uri:delete",
    }

    # Regex metacharacters for detection
    RE_METAS = r"[\^\$\(\)\+\{\}\[\]\|\?\\]"

    @staticmethod
    def _tenant(policy_dict: dict) -> Tuple[int, int]:
        """Extract and coerce tenant pair from policy dict. Defaults to (1, 1)."""

        def _coerce(v: Any) -> int:
            try:
                return int(v)
            except (TypeError, ValueError):
                return 1

        return (
            _coerce(policy_dict.get("org_id", 1)),
            _coerce(policy_dict.get("client_id", 1)),
        )

    @staticmethod
    def _convert_urn(urn_str: str) -> Tuple[str, bool]:
        """Convert URN to type:pattern format. Returns (converted, is_negated)."""
        negated = urn_str.startswith("!")
        if negated:
            urn_str = urn_str[1:]

        if urn_str.startswith("urn:uri:"):
            # urn:uri:/api/v1/... -> uri:/api/v1/...
            return f"uri:{urn_str[8:]}", negated
        elif urn_str.startswith("urn:"):
            # urn:namespace:type::parts -> type:parts
            parts = urn_str[4:].split("::", 1)
            prefix_parts = parts[0].split(":")
            # Last part of prefix is the type
            rtype = prefix_parts[-1]
            rname = parts[1] if len(parts) > 1 else "*"
            return f"{rtype}:{rname}", negated
        elif ":" in urn_str:
            # Already in type:pattern format
            return urn_str, negated
        else:
            # Bare resource name -> uri: type
            return f"uri:{urn_str}", negated

    @staticmethod
    def _validate_resource(resource: str) -> Optional[str]:
        """Validate resource pattern. Returns warning if invalid."""
        try:
            type_str, pattern = resource.split(":", 1)
            # If it's a regex (detected by metacharacters), try to compile it
            if re.search(PolicyAdapter.RE_METAS, pattern):
                try:
                    re.compile(pattern)
                except re.error as e:
                    return f"Invalid regex pattern '{pattern}': {e}"
            return None
        except ValueError:
            return f"Invalid resource format (missing colon): {resource}"

    @staticmethod
    def _has_credential_selectors(policy_dict: Mapping) -> bool:
        """Tell whether a stored policy names a credential selector.

        Presence decides, not truthiness: an empty or null selector is still a
        constraint. Classic rows are flat, so top-level keys count as well.

        Args:
            policy_dict: The stored policy mapping. Never mutated.

        Returns:
            True when ``auth_methods`` or ``api_keys`` is present.
        """
        subjects = policy_dict.get("subjects")
        return any(
            key in policy_dict or (isinstance(subjects, Mapping) and key in subjects) for key in _CREDENTIAL_KEYS
        )

    @staticmethod
    def _check_credential_policy(policy_dict: Mapping) -> None:
        """Reject a credential constrained row that conversion would not keep.

        Args:
            policy_dict: A stored policy mapping naming a credential selector.

        Raises:
            CredentialSubjectError: The row is not a resource policy, carries a
                selector outside ``subjects`` or has malformed subjects. The
                message never includes input values.
        """
        if policy_dict.get("policy_type", "policy") != "resource" or any(
            key in policy_dict for key in _CREDENTIAL_KEYS
        ):
            raise CredentialSubjectError(_CREDENTIAL_NON_RESOURCE_ERROR)
        try:
            SubjectSpec.from_dict(policy_dict["subjects"])
        except CredentialSubjectError:
            raise
        except Exception:  # pylint: disable=W0703
            raise CredentialSubjectError(_CREDENTIAL_SKIPPED_ERROR) from None

    @staticmethod
    def adapt(policy_dict: dict) -> AdapterResult:
        """Convert a storage policy dictionary into evaluator policies.

        Args:
            policy_dict: A classic, file, object, or resource policy mapping.

        Returns:
            The adapted policy result. Conversion failures are represented by a
            skipped result rather than raised to the caller. Stored ALLOW
            policies with unenforceable restrictions are skipped; stored DENY
            policies are retained with a warning so they cannot be narrowed.
        """
        try:
            policy_type = policy_dict.get("policy_type", "policy")
            if policy_type == "resource":
                result = PolicyAdapter._adapt_resource(policy_dict)
            elif policy_type == "file":
                result = PolicyAdapter._adapt_file(policy_dict)
            elif policy_type == "object":
                result = PolicyAdapter._adapt_object(policy_dict)
            else:
                result = PolicyAdapter._adapt_classic(policy_dict)
        except Exception as e:
            return AdapterResult(skipped=True, reason=f"Unexpected error during adaptation: {e}")
        if result.skipped or result.policy is None:
            return result

        environment, error = PolicyAdapter._stored_restriction_error(policy_dict)
        is_allow = result.policy.effect == PolicyEffect.ALLOW
        if error is None:
            # Only an ALLOW takes the normalised environment: renaming an ignored
            # day_of_week on a DENY would narrow a DENY that applies at all times today.
            if is_allow and environment is not None:
                result.policy._env_conditions = environment  # pylint: disable=W0212
            return result
        if is_allow:
            logger.error("Stored ALLOW policy '%s' was not loaded: %s", result.policy.name, error)
            # Keep the derived "_negated" DENY: dropping it could open what another ALLOW grants.
            return AdapterResult(
                skipped=True,
                reason=error,
                warnings=result.warnings,
                additional_policies=result.additional_policies,
            )
        logger.error(
            "Stored DENY policy '%s' was loaded without its restriction, so it denies more than written: %s",
            result.policy.name,
            error,
        )
        # Loaded without its conditions: the evaluator must not send them to the engine.
        result.policy._context_conditions_enforced = False  # pylint: disable=W0212
        result.warnings.append(error)
        return result

    @staticmethod
    def _adapt_resource(policy_dict: dict) -> AdapterResult:
        """Pass-through for already correct ResourcePolicy format."""
        # Ensure effect is enum
        effect = policy_dict.get("effect", PolicyEffect.ALLOW)
        if isinstance(effect, str):
            effect = PolicyEffect.ALLOW if effect.upper() == "ALLOW" else PolicyEffect.DENY

        org_id, client_id = PolicyAdapter._tenant(policy_dict)

        try:
            # Re-initialize to ensure it's a valid ResourcePolicy
            p = ResourcePolicy(
                name=policy_dict["name"],
                effect=effect,
                description=policy_dict.get("description"),
                resources=policy_dict.get("resources"),
                actions=policy_dict.get("actions"),
                subjects=policy_dict.get("subjects"),
                conditions=policy_dict.get("conditions"),
                environment=policy_dict.get("environment"),
                priority=policy_dict.get("priority", 0),
                enforcing=policy_dict.get("enforcing", False),
                org_id=org_id,
                client_id=client_id,
            )
            return AdapterResult(policy=p)
        except Exception as e:
            return AdapterResult(skipped=True, reason=f"Error parsing resource policy: {e}")

    @staticmethod
    def _adapt_classic(policy_dict: dict) -> AdapterResult:
        """Convert classic Policy dict.

        An ALLOW policy with any invalid resource (``!`` ones included) is returned
        skipped, with no policies: dropping the pattern would widen the grant, and an
        empty resource list is unrestricted for the engine. A DENY policy keeps its
        valid resources and carries a warning, so no restriction is lost.

        A dict naming a credential selector is returned skipped whatever its
        effect: this projection would drop the constraint and widen the rule.
        """
        if PolicyAdapter._has_credential_selectors(policy_dict):
            return AdapterResult(skipped=True, reason=_CREDENTIAL_NON_RESOURCE_ERROR)

        warnings = []
        name = policy_dict.get("name", "unnamed")

        # 0. Tenant
        org_id, client_id = PolicyAdapter._tenant(policy_dict)

        # 1. Effect
        effect_str = str(policy_dict.get("effect", "ALLOW")).upper()
        effect = PolicyEffect.ALLOW if effect_str == "ALLOW" else PolicyEffect.DENY

        # 2. Resources & Negated
        raw_resources = policy_dict.get("resource") or policy_dict.get("resources") or []
        if isinstance(raw_resources, str):
            raw_resources = [raw_resources]

        final_resources = []
        negated_resources = []
        for r in raw_resources:
            conv, is_negated = PolicyAdapter._convert_urn(r)
            warning = PolicyAdapter._validate_resource(conv)
            if warning:
                warnings.append(warning)
                continue  # Skip invalid patterns

            if is_negated:
                negated_resources.append(conv)
            else:
                final_resources.append(conv)

        # Dropping an invalid pattern from an ALLOW widens it: the engine reads an empty
        # resource list as unrestricted, and a lost "!" resource loses its DENY. A DENY is
        # kept, because skipping it would remove a restriction.
        if warnings and effect == PolicyEffect.ALLOW:
            return AdapterResult(
                skipped=True,
                reason="invalid resources in ALLOW policy: " + "; ".join(warnings),
                warnings=warnings,
            )

        # 3. Actions
        raw_actions = policy_dict.get("actions") or []
        if isinstance(raw_actions, str):
            raw_actions = [raw_actions]
        final_actions = []
        for a in raw_actions:
            if ":" in a:
                final_actions.append(a)
            else:
                # Map method to uri: action if possible
                mapped = PolicyAdapter.METHOD_ACTION_MAP.get(a.upper())
                if mapped:
                    final_actions.append(mapped)
                else:
                    final_actions.append(f"uri:{a.lower()}")

        # 4. Subjects
        raw_subject = policy_dict.get("subject") or []
        if isinstance(raw_subject, str):
            raw_subject = [raw_subject]

        def names(value) -> set:
            items = [value] if isinstance(value, str) else value or []
            return {item for item in items if isinstance(item, str)}

        subjects_data = {"groups": names(policy_dict.get("groups")), "users": names(raw_subject)}
        # Only YAML policies carry these: the DB table has no columns for them.
        for key in ("roles", "exclude_groups", "exclude_users"):
            subjects_data[key] = names(policy_dict.get(key))
        subjects = SubjectSpec.from_dict(subjects_data)

        # 5. Conditions: none reach the engine; adapt() handles policies that carry them.
        conditions = {}

        # 6. Create Policy
        try:
            p = ResourcePolicy(
                name=name,
                effect=effect,
                description=policy_dict.get("description"),
                resources=final_resources,
                actions=final_actions,
                subjects=subjects,
                conditions=conditions,
                environment=policy_dict.get("environment"),
                priority=policy_dict.get("priority", 0),
                enforcing=policy_dict.get("enforcing", False),
                org_id=org_id,
                client_id=client_id,
            )
            # 7. Handle Negated Resources (create separate DENY policies)
            # Negated deny inherits the SAME tenant as the parent (security requirement).
            if negated_resources:
                deny_policy = ResourcePolicy(
                    name=f"{name}_negated",
                    effect=PolicyEffect.DENY,
                    description=f"Deny policy for negated resources of {name}",
                    resources=negated_resources,
                    actions=final_actions,
                    subjects=subjects,
                    conditions=conditions,
                    environment=policy_dict.get("environment"),
                    priority=policy_dict.get("priority", 0) + 1,  # Higher priority
                    enforcing=True,  # Enforce the deny
                    org_id=org_id,
                    client_id=client_id,
                )
                return AdapterResult(policy=p, warnings=warnings, additional_policies=[deny_policy])

            return AdapterResult(policy=p, warnings=warnings)
        except Exception as e:
            return AdapterResult(skipped=True, reason=f"Error creating ResourcePolicy: {e}", warnings=warnings)

    @staticmethod
    def _adapt_file(policy_dict: dict) -> AdapterResult:
        """Convert FilePolicy dict."""
        # FilePolicy already handles resources correctly in _adapt_classic
        # but we might want to ensure they are interpreted as uri:
        return PolicyAdapter._adapt_classic(policy_dict)

    @staticmethod
    def _adapt_object(policy_dict: dict) -> AdapterResult:
        """Convert ObjectPolicy dict."""
        policy_dict = policy_dict.copy()
        obj_type = policy_dict.get("type", "object")
        objects = policy_dict.get("objects") or []
        if isinstance(objects, str):
            objects = [objects]

        policy_dict["resources"] = PolicyAdapter._object_resources(objects, obj_type)
        return PolicyAdapter._adapt_classic(policy_dict)

    @staticmethod
    def _object_resources(objects: List[str], obj_type: str) -> List[str]:
        """Convert ObjectPolicy object names to classic resource strings.

        Shared by ``_adapt_object`` (storage) and ``from_policy`` (programmatic)
        so both paths build the same resources.

        Args:
            objects: Object names, ``type:pattern`` strings or URNs.
            obj_type: Resource type prefixed to bare names.

        Returns:
            ``f"{obj_type}:{name}"`` for a bare name; any value containing ``:``
            (``type:pattern`` or ``urn:...``) unchanged.
        """
        return [obj if (":" in obj or obj.startswith("urn:")) else f"{obj_type}:{obj}" for obj in objects]

    # Environment keys the Rust engine evaluates (rs_pep/src/lib.rs:241-247). The
    # engine silently ignores any other key, so from_policy rejects it instead.
    ENGINE_ENV_KEYS = frozenset({"hour", "dow", "is_business_hours", "is_weekend", "day_segment", "source_networks"})
    # Native ResourcePolicy environments may also carry is_manager, which
    # PolicyEvaluator._serialize_policies_from_index lifts into
    # conditions.is_manager (evaluator.py:271).
    NATIVE_ENV_KEYS = ENGINE_ENV_KEYS | frozenset({"is_manager"})

    # Resource type accepted for ObjectPolicy(type=...) when resolving objects=.
    OBJECT_TYPE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")

    @staticmethod
    def _classic_resource_error(raw_resources: List[str]) -> Optional[str]:
        """Validate every classic resource, negated ones included.

        Args:
            raw_resources: ``AbstractPolicy.raw_resources`` (URNs, ``type:pattern``
                strings or bare paths; a leading ``!`` marks a negated resource).

        Returns:
            None when every resource converts and validates (an empty list is
            valid: unrestricted, existing semantics); otherwise the first problem.
        """
        for raw in raw_resources:
            converted, _negated = PolicyAdapter._convert_urn(raw)
            warning = PolicyAdapter._validate_resource(converted)
            if warning:
                return f"invalid resource {raw!r}: {warning}"
        return None

    @staticmethod
    def _resolve_objects(policy: AbstractPolicy) -> Tuple[Optional[List[str]], Optional[str]]:
        """Resolve a programmatic policy's ``objects=`` into classic resources.

        Every case where the objects would otherwise be dropped, retyped,
        de-negated or flattened is rejected instead.

        Args:
            policy: The policy given to :meth:`from_policy`. Never mutated.

        Returns:
            ``(None, None)`` when the policy has no objects; ``(resources, None)``
            with validated ``type:pattern`` strings; ``(None, reason)`` otherwise.
        """
        objects = policy.objects
        if not objects:
            return None, None
        if isinstance(policy, FilePolicy) or not isinstance(policy, ObjectPolicy):
            return None, "objects= is only supported on ObjectPolicy"
        if policy.raw_resources:
            return None, "resource= and objects= cannot be combined (objects= would be ignored)"
        if isinstance(objects, str):
            objects = [objects]
        # A dict would lose its values and a set its order; only plain names are converted.
        if not isinstance(objects, (list, tuple)) or not all(isinstance(obj, str) and obj for obj in objects):
            return None, f"unsupported objects shape: {objects!r} (expected a list of non-empty strings)"
        negated = [obj for obj in objects if obj.startswith("!")]
        if negated:
            return None, f"negated objects are not supported: {negated!r}; use resource=['!...'] instead"
        obj_type = policy.attributes.get("type", "object")
        # A plain identifier only: "!x" would turn every object into a negated
        # (DENY) resource and "urn" would re-parse "urn:<name>" as a wildcard URN.
        if (
            not isinstance(obj_type, str)
            or not PolicyAdapter.OBJECT_TYPE_RE.fullmatch(obj_type)
            or obj_type.lower() == "urn"
        ):
            return None, f"unsupported object type for objects=: {obj_type!r}"
        resources = PolicyAdapter._object_resources(list(objects), obj_type)
        for obj, resource in zip(objects, resources):
            error = PolicyAdapter._classic_resource_error([resource])
            if error:
                return None, f"invalid object {obj!r}: {error}"
        return resources, None

    @staticmethod
    def _normalize_environment(environment: Any) -> Tuple[Optional[dict], Optional[str]]:
        """Copy and validate a classic environment mapping for the Rust engine.

        ``day_of_week`` becomes ``dow``; equal values under both keys are accepted,
        conflicting values rejected. Only ``ENGINE_ENV_KEYS`` are accepted.

        Args:
            environment: ``AbstractPolicy.environment`` (None or a mapping). Never mutated.

        Returns:
            ``(normalized, None)`` on success (``normalized`` is None when there is no
            environment) or ``(None, reason)`` on rejection.
        """
        if not environment:
            return None, None
        if not isinstance(environment, Mapping):
            return None, f"unsupported environment shape: {type(environment).__name__}"
        env = dict(environment)
        if "day_of_week" in env:
            alias = env.pop("day_of_week")
            if "dow" in env and env["dow"] != alias:
                return None, "conflicting environment values for 'dow' and 'day_of_week'"
            env["dow"] = alias
        unknown = sorted(set(env) - PolicyAdapter.ENGINE_ENV_KEYS)
        if unknown:
            return None, f"unsupported environment keys: {', '.join(unknown)}"
        for key, value in env.items():
            error = PolicyAdapter._environment_value_error(key, value)
            if error:
                return None, error
        return env, None

    @staticmethod
    def _environment_value_error(key: str, value: Any) -> Optional[str]:
        """Check one environment value against what the policy evaluator honours.

        Shared by the classic (``_normalize_environment``) and native
        (``_resource_policy_error``) checks. Assumes ``key`` is already known.

        Args:
            key: An ``ENGINE_ENV_KEYS`` or ``NATIVE_ENV_KEYS`` key.
            value: The policy's expected value for ``key``.

        Returns:
            None when supported, otherwise the rejection reason.
        """
        if key == "source_networks":
            valid = valid_source_networks(value)
        elif key in {"hour", "dow"}:
            if isinstance(value, bool):
                valid = False
            elif isinstance(value, int):
                valid = True
            elif isinstance(value, list):
                valid = bool(value) and all(isinstance(item, int) and not isinstance(item, bool) for item in value)
            elif isinstance(value, Mapping):
                valid = (
                    bool(value)
                    and set(value).issubset({"min", "max"})
                    and all(isinstance(item, (int, float)) and not isinstance(item, bool) for item in value.values())
                )
            else:
                valid = False
        elif key in {"is_business_hours", "is_weekend"}:
            valid = isinstance(value, bool) or (
                isinstance(value, list) and bool(value) and all(isinstance(item, bool) for item in value)
            )
        elif key == "is_manager":
            valid = isinstance(value, bool)
        else:
            valid = isinstance(value, str) or (
                isinstance(value, list) and bool(value) and all(isinstance(item, str) for item in value)
            )
        if not valid:
            return f"unsupported value for environment key {key!r}: {value!r}"
        return None

    @staticmethod
    def _stored_environment(environment: Any) -> Tuple[Optional[dict], Optional[str]]:
        """Normalise a stored policy's environment for the evaluator.

        Args:
            environment: The stored environment (None or a mapping). Never mutated.

        Returns:
            ``(environment, None)`` with ``day_of_week`` renamed to ``dow`` and ``is_manager``
            kept, or ``(None, reason)`` when a key or value is not enforced.
        """
        if not isinstance(environment, Mapping) or "is_manager" not in environment:
            return PolicyAdapter._normalize_environment(environment)
        # PolicyEvaluator lifts environment.is_manager for every policy type, but
        # _normalize_environment rejects it: check it here so it is not lost.
        rest = dict(environment)
        is_manager = rest.pop("is_manager")
        error = PolicyAdapter._environment_value_error("is_manager", is_manager)
        if error:
            return None, error
        normalized, error = PolicyAdapter._normalize_environment(rest)
        if error:
            return None, error
        return {**(normalized or {}), "is_manager": is_manager}, None

    @staticmethod
    def _stored_restriction_error(policy_dict: dict) -> Tuple[Optional[dict], Optional[str]]:
        """Find restrictions of a stored policy that the evaluator does not enforce.

        Args:
            policy_dict: The stored policy mapping. Never mutated.

        Returns:
            ``(normalized environment, None)`` when everything is enforced, otherwise
            ``(None, reason)`` naming every lost restriction. Never raises: an
            unexpected error is returned as the reason.
        """
        try:
            conditions = policy_dict.get("conditions")
            if policy_dict.get("policy_type", "policy") == "resource" and isinstance(conditions, Mapping):
                # The evaluator enforces a native policy's boolean is_manager.
                conditions = {
                    key: value
                    for key, value in conditions.items()
                    if not (key == "is_manager" and isinstance(value, bool))
                    and not PolicyAdapter.valid_query_condition(key, value)
                }
            lost = [
                label
                for label, value in (
                    ("context", policy_dict.get("context")),
                    ("conditions", conditions),
                    ("scopes", policy_dict.get("scopes")),
                )
                if value
            ]
            reasons = []
            if lost:
                reasons.append(f"{', '.join(lost)} restrictions are not enforced by the policy evaluator")
            environment, error = PolicyAdapter._stored_environment(policy_dict.get("environment"))
            if error:
                reasons.append(error)
            if reasons:
                return None, "; ".join(reasons)
            return environment, None
        except Exception as exc:  # pylint: disable=W0703
            return None, f"cannot validate restrictions: {exc}"

    @staticmethod
    def _is_condition_scalar(item: Any) -> bool:
        """Return whether the engine can hold ``item`` as a condition or attribute value.

        Args:
            item: An expected condition value or a request attribute.

        Returns:
            True for a bool, signed 64-bit int, finite float or UTF-8 encodable str.
            A larger int or a lone surrogate would make the engine reject the policy JSON.
        """
        if isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                return False
            return True
        if isinstance(item, int):
            return -(2**63) <= item < 2**63
        return isinstance(item, float) and math.isfinite(item)

    @staticmethod
    def _condition_value_error(key: Any, value: Any) -> Optional[str]:
        """Return why a ResourcePolicy condition cannot be enforced, or None.

        Args:
            key: The condition key, which must be a non-empty string.
            value: A bool for is_manager; otherwise a scalar bool, signed 64-bit
                int, finite float or str, or a non-empty list or tuple of those
                scalars. Strings and the key must be encodable as UTF-8.

        Returns:
            None when the engine can compare the value, otherwise a reason.
        """

        valid_scalar = PolicyAdapter._is_condition_scalar
        if not isinstance(key, str) or not key or not valid_scalar(key):
            return f"unsupported condition key: {key!r}"

        if key == "is_manager":
            valid = isinstance(value, bool)
        elif isinstance(value, (list, tuple)):
            valid = bool(value) and all(valid_scalar(item) for item in value)
        else:
            valid = valid_scalar(value)
        if not valid:
            return f"unsupported value for condition key {key!r}: {value!r}"
        return None

    @staticmethod
    def _resource_policy_error(policy: ResourcePolicy) -> Optional[str]:
        """Validate a native ResourcePolicy's restrictions without reinterpreting them.

        Unlike classic policies, no alias is normalised: the policy is passed
        through unchanged, so ``day_of_week`` is rejected rather than rewritten.

        Args:
            policy: The ResourcePolicy given to :meth:`from_policy`. Never mutated.

        Returns:
            None when every restriction is honoured, otherwise the rejection reason.
        """
        lost = [label for label, value in (("context", policy.context), ("scopes", policy.scopes)) if value]
        lost += policy._dropped_restrictions  # pylint: disable=W0212
        if lost:
            return f"{', '.join(lost)} restrictions are not enforced by the policy evaluator"
        env = policy._env_conditions  # pylint: disable=W0212
        if env:
            if not isinstance(env, Mapping):
                return f"unsupported environment shape: {type(env).__name__}"
            unknown = sorted(str(key) for key in set(env) - PolicyAdapter.NATIVE_ENV_KEYS)
            if unknown:
                hint = " (use 'dow' instead of 'day_of_week')" if "day_of_week" in unknown else ""
                return f"unsupported environment keys: {', '.join(unknown)}{hint}"
            for key, value in env.items():
                error = PolicyAdapter._environment_value_error(key, value)
                if error:
                    return error
        for key, value in policy.conditions.items():
            error = PolicyAdapter._condition_value_error(key, value)
            if error:
                return error
        return None

    @staticmethod
    def from_policy(policy: AbstractPolicy) -> AdapterResult:
        """Adapt a programmatic policy object for the PolicyEvaluator.

        ``ResourcePolicy`` passes through unchanged when its native environment
        uses only ``NATIVE_ENV_KEYS`` with supported values. ``FilePolicy`` -> "file",
        ``ObjectPolicy`` -> "object", any other ``AbstractPolicy`` -> "policy": they
        are converted to the classic policy dict (``resource`` = ``raw_resources``,
        or the resolved ``objects=`` of an ``ObjectPolicy``) and passed to
        :meth:`adapt` only after validation.

        Args:
            policy: The policy object to adapt. It is never mutated.

        Returns:
            AdapterResult: the policy (plus a ``<name>_negated`` DENY for ``!``
            resources) on success; ``skipped=True`` with ``reason`` and no policies
            when a context/conditions/scopes restriction, an invalid resource, an
            unsupported or invalid ``objects=`` value (combined with ``resource=``,
            negated, non-string, or on a non-``ObjectPolicy``) or an unsupported
            environment condition would be lost. Never raises.
        """
        if isinstance(policy, ResourcePolicy):
            try:
                error = PolicyAdapter._resource_policy_error(policy)
            except Exception as exc:  # pylint: disable=W0703
                error = f"cannot validate restrictions: {exc}"
            if error:
                return AdapterResult(skipped=True, reason=f"Policy '{policy.name}': {error}")
            return AdapterResult(policy=policy)
        if not isinstance(policy, AbstractPolicy):
            return AdapterResult(skipped=True, reason=f"not a policy object: {type(policy).__name__}")
        name = policy.name
        try:
            restricted = [
                label
                for label, value in (
                    ("context", policy.context),
                    ("conditions", policy.conditions),
                    ("scopes", policy.scopes),
                )
                if value
            ]
            if restricted:
                return AdapterResult(
                    skipped=True,
                    reason=(
                        f"Policy '{name}': classic {', '.join(restricted)} restrictions are not "
                        "enforced by the policy evaluator; use subject/groups instead"
                    ),
                )
            object_resources, error = PolicyAdapter._resolve_objects(policy)
            if error:
                return AdapterResult(skipped=True, reason=f"Policy '{name}': {error}")
            error = PolicyAdapter._classic_resource_error(policy.raw_resources)
            if error:
                return AdapterResult(skipped=True, reason=f"Policy '{name}': {error}")
            environment, error = PolicyAdapter._normalize_environment(policy.environment)
            if error:
                return AdapterResult(skipped=True, reason=f"Policy '{name}': {error}")
            if isinstance(policy, FilePolicy):
                policy_type = "file"
            elif isinstance(policy, ObjectPolicy):
                policy_type = "object"
            else:
                policy_type = "policy"
            policy_dict = {
                "policy_type": policy_type,
                "name": name,
                "description": policy.description,
                "effect": "ALLOW" if policy.effect == PolicyEffect.ALLOW else "DENY",
                # _resolve_objects guarantees raw_resources is empty when objects= is set.
                "resource": object_resources if object_resources is not None else list(policy.raw_resources),
                "actions": [f"{action.object}:{action.action}" for action in policy.actions],
                "subject": list(policy.subject or []),
                "groups": list(policy.groups or []),
                "context": {},
                "environment": environment,
                "priority": policy.priority,
                "enforcing": policy.enforcing,
                # Already resolved into "resource"; _adapt_object must not rebuild them.
                "objects": None,
                "org_id": policy.attributes.get("org_id", 1),
                "client_id": policy.attributes.get("client_id", 1),
            }
        except Exception as exc:  # pylint: disable=W0703
            return AdapterResult(skipped=True, reason=f"Policy '{name}': cannot convert: {exc}")
        result = PolicyAdapter.adapt(policy_dict)
        if result.skipped:
            return result
        if result.warnings:
            return AdapterResult(skipped=True, reason=f"Policy '{name}': " + "; ".join(result.warnings))
        return result

    @staticmethod
    def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:
        """Convert a batch of storage policy dictionaries.

        Args:
            policy_dicts: Policy mappings loaded from storage.

        Returns:
            A pair containing the successfully adapted policies (including any
            derived policies) and warnings for policies that were skipped or
            adapted with warnings.

        Raises:
            CredentialSubjectError: A credential constrained row is invalid or
                could not be adapted. No partial batch is returned.
        """
        policy_dicts = list(policy_dicts)
        constrained = [isinstance(d, Mapping) and PolicyAdapter._has_credential_selectors(d) for d in policy_dicts]
        # Misshapen subjects fail the batch: skipping the row would drop a DENY.
        for d in policy_dicts:
            if isinstance(d, Mapping) and d.get("policy_type") == "resource":
                SubjectSpec.check_shape(d.get("subjects"))
                # DB rows carry empty flat columns; a filled one would be ignored.
                if any(d[key] for key in SubjectSpec.misplaced_keys(d)):
                    raise CredentialSubjectError("Policy subjects belong under subjects")
        # Preflight every constrained row, so nothing is converted for a bad batch.
        for d, is_constrained in zip(policy_dicts, constrained):
            if is_constrained:
                PolicyAdapter._check_credential_policy(d)

        all_policies = []
        all_warnings = []
        for d, is_constrained in zip(policy_dicts, constrained):
            result = PolicyAdapter.adapt(d)
            # A skipped constrained rule (a DENY above all) must not leave broader grants active.
            if is_constrained and (result.skipped or result.policy is None):
                raise CredentialSubjectError(_CREDENTIAL_SKIPPED_ERROR)
            if result.skipped:
                all_warnings.append(f"Skipped policy '{d.get('name')}': {result.reason}")
            if result.policy:
                all_policies.append(result.policy)
            # A skipped ALLOW still contributes its derived "_negated" DENY.
            all_policies.extend(result.additional_policies)
            for w in result.warnings:
                if result.skipped and w in result.reason:
                    continue  # already reported in the "Skipped policy" line
                all_warnings.append(f"Policy '{d.get('name')}': {w}")

        return all_policies, all_warnings
