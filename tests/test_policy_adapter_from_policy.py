"""Tests for PolicyAdapter.from_policy and AbstractPolicy.raw_resources (FEAT-109 M1)."""

import copy
from types import MappingProxyType

import pytest

from navigator_auth.abac.policies import FilePolicy, ObjectPolicy, Policy, PolicyEffect
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.resource_policy import ResourcePolicy


def _resources(policy: ResourcePolicy) -> list[str]:
    """Return ``type:pattern`` strings of an adapted policy."""
    return [
        f"{pattern.resource_type.value if hasattr(pattern.resource_type, 'value') else pattern.resource_type}:{pattern.pattern}"
        for pattern in policy._resource_patterns
    ]


def test_raw_resources_captured():
    """A string, list, and no resource retain the intended raw values."""
    string_policy = Policy(name="string", resource="urn:uri:/a")
    supplied_resources = ["urn:uri:/b"]
    list_policy = Policy(name="list", resource=supplied_resources)
    unrestricted_policy = Policy(name="unrestricted")

    supplied_resources.append("urn:uri:/c")

    assert string_policy.raw_resources == ["urn:uri:/a"]
    assert len(string_policy.resources) == 1
    assert list_policy.raw_resources == ["urn:uri:/b"]
    assert unrestricted_policy.raw_resources == []


def test_from_policy_resource_policy_passthrough():
    """ResourcePolicy instances remain unchanged."""
    resource_policy = ResourcePolicy(name="rp", resources=["tool:*"], actions=["tool:execute"])

    assert PolicyAdapter.from_policy(resource_policy).policy is resource_policy


def test_from_policy_classic_uri_regex():
    """Classic URI regex policies preserve resources and groups."""
    result = PolicyAdapter.from_policy(Policy(name="admin", resource=["urn:uri:/admin.*$"], groups=["admin"]))

    assert not result.skipped
    assert _resources(result.policy) == ["uri:/admin.*$"]
    assert result.policy._subjects.groups == {"admin"}


def test_from_policy_object_policy_urn():
    """Object-policy URNs become evaluator resource patterns."""
    result = PolicyAdapter.from_policy(
        ObjectPolicy(name="deploy", resource=["urn:navigator:deployment::*"], actions=["deployment:approve"])
    )

    assert not result.skipped
    assert _resources(result.policy) == ["deployment:*"]
    assert result.policy._actions == {"deployment:approve"}


def test_from_policy_negated_resource():
    """Negated resources generate a higher-priority enforcing deny policy."""
    result = PolicyAdapter.from_policy(Policy(name="api", resource=["urn:uri:/api/.*", "!urn:uri:/api/admin.*"]))

    assert not result.skipped
    assert result.additional_policies[0].name == "api_negated"
    assert result.additional_policies[0].effect == PolicyEffect.DENY


@pytest.mark.parametrize("resources", [["urn:uri:/admin["], ["!urn:uri:/admin["], ["urn:uri:/ok", "urn:uri:/bad["]])
def test_from_policy_invalid_regex_skipped(resources):
    """Any invalid positive or negated regex rejects the whole policy."""
    result = PolicyAdapter.from_policy(Policy(name="bad", resource=resources))

    assert result.skipped and result.reason
    assert result.policy is None and result.additional_policies == []


@pytest.mark.parametrize("policy_class", [Policy, ObjectPolicy, FilePolicy])
@pytest.mark.parametrize("effect", [PolicyEffect.ALLOW, PolicyEffect.DENY])
@pytest.mark.parametrize(
    ("restriction", "value"),
    [("context", {"department": "engineering"}), ("conditions", {"method": "GET"}), ("scopes", ["read"])],
)
def test_from_policy_unsupported_restrictions_rejected(policy_class, effect, restriction, value):
    """Unsupported classic restrictions are rejected for every policy type and effect."""
    result = PolicyAdapter.from_policy(policy_class(name="restricted", effect=effect, **{restriction: value}))

    assert result.skipped
    assert restriction in result.reason
    assert result.policy is None and result.additional_policies == []


def test_from_policy_environment_normalization():
    """Environment aliases normalize while unsupported engine shapes are rejected."""
    environment = {"day_of_week": [1, 2, 3, 4, 5], "hour": {"min": 9, "max": 17}}
    policy = Policy(name="hours", environment=environment)
    before = copy.deepcopy(policy.environment)

    result = PolicyAdapter.from_policy(policy)

    assert not result.skipped
    assert result.policy._env_conditions == {"dow": [1, 2, 3, 4, 5], "hour": {"min": 9, "max": 17}}
    assert policy.environment == before
    assert not PolicyAdapter.from_policy(Policy(name="aliases", environment={"day_of_week": 1, "dow": 1})).skipped

    invalid_environments = [
        {"day_of_week": 1, "dow": 2},
        {"unknown": True},
        {"hour": range(9, 17)},
        {"hour": {"min": 9, "foo": 1}},
        {"hour": True},
        {"is_weekend": "yes"},
    ]
    for invalid_environment in invalid_environments:
        rejected = PolicyAdapter.from_policy(Policy(name="invalid", environment=invalid_environment))
        assert rejected.skipped
        assert rejected.policy is None and rejected.additional_policies == []


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"objects": ["report_*"]}, ["object:report_*"]),
        ({"objects": "report_*"}, ["object:report_*"]),
        ({"objects": ("a", "b")}, ["object:a", "object:b"]),
        ({"objects": ["x"], "type": "deployment"}, ["deployment:x"]),
        ({"objects": ["urn:navigator:deployment::prod"]}, ["deployment:prod"]),
    ],
)
def test_from_policy_objects_converted(kwargs, expected):
    """Valid objects= become type:pattern resources; type= is honoured."""
    result = PolicyAdapter.from_policy(ObjectPolicy(name="objs", actions=["object:read"], **kwargs))

    assert not result.skipped, result.reason
    assert _resources(result.policy) == expected
    assert result.additional_policies == []


@pytest.mark.parametrize("effect", [PolicyEffect.ALLOW, PolicyEffect.DENY])
@pytest.mark.parametrize(
    ("policy_class", "kwargs"),
    [
        (ObjectPolicy, {"objects": ["bad["]}),
        (ObjectPolicy, {"resource": ["urn:uri:/a"], "objects": ["secret"]}),
        (ObjectPolicy, {"objects": ["!x"]}),
        (ObjectPolicy, {"objects": {"deployment": ["a", "b"]}}),
        (ObjectPolicy, {"objects": [5]}),
        (ObjectPolicy, {"objects": [""]}),
        (ObjectPolicy, {"objects": ["x"], "type": ""}),
        (ObjectPolicy, {"objects": ["x"], "type": "a:b"}),
        (ObjectPolicy, {"objects": ["x"], "type": "!deployment"}),
        (ObjectPolicy, {"objects": ["x"], "type": "urn"}),
        (ObjectPolicy, {"objects": ["x"], "type": "dep loy"}),
        (ObjectPolicy, {"objects": ["x"], "type": "dep*"}),
        (ObjectPolicy, {"objects": ["x"], "type": 5}),
        (Policy, {"objects": ["x"]}),
        (FilePolicy, {"objects": ["x"]}),
    ],
)
def test_from_policy_objects_rejected(policy_class, kwargs, effect):
    """objects= that would be dropped, retyped, de-negated or invalid rejects the policy."""
    policy = policy_class(name="objs", effect=effect, **kwargs)
    before = copy.deepcopy(policy.objects)

    result = PolicyAdapter.from_policy(policy)

    assert result.skipped
    assert "object" in result.reason.lower()
    assert result.policy is None and result.additional_policies == []
    assert policy.objects == before


@pytest.mark.parametrize(
    "environment",
    [
        {"is_business_hours": True},
        {"is_manager": True},
        {"dow": [0, 1, 2, 3, 4], "hour": {"min": 8, "max": 18}},
        {"day_segment": "morning"},
    ],
)
def test_from_policy_resource_policy_environment_valid(environment):
    """Valid native environments pass through as the same, unmodified object."""
    resource_policy = ResourcePolicy(name="rp", resources=["tool:*"], environment=environment)
    before = copy.deepcopy(resource_policy._env_conditions)

    result = PolicyAdapter.from_policy(resource_policy)

    assert not result.skipped, result.reason
    assert result.policy is resource_policy
    assert resource_policy._env_conditions == before


@pytest.mark.parametrize(
    "environment",
    [
        {"weekday": 1},
        {"day_of_week": 1},
        {"hour": "nine"},
        {"hour": True},
        {"is_manager": "yes"},
        {"is_weekend": "no"},
        ["dow"],
    ],
)
def test_from_policy_resource_policy_environment_rejected(environment):
    """Unknown keys and unsupported shapes reject a native ResourcePolicy."""
    result = PolicyAdapter.from_policy(ResourcePolicy(name="rp", resources=["tool:*"], environment=environment))

    assert result.skipped
    assert result.reason
    assert result.policy is None and result.additional_policies == []
    if environment == {"day_of_week": 1}:
        assert "'dow'" in result.reason


@pytest.mark.parametrize(
    "conditions",
    [
        {"mfa": True},
        {"auth_method": ["otp", "passkey"]},
        {"is_manager": True},
        {"level": 2},
        {"level": (1, 2.5, False, "3")},
    ],
)
def test_from_policy_resource_policy_conditions_valid(conditions):
    """Supported conditions pass through as the same, unmodified object."""
    resource_policy = ResourcePolicy(name="rp", resources=["tool:*"], conditions=conditions)
    before = copy.deepcopy(resource_policy.conditions)

    result = PolicyAdapter.from_policy(resource_policy)

    assert not result.skipped
    assert result.policy is resource_policy
    assert resource_policy.conditions == before


@pytest.mark.parametrize("effect", [PolicyEffect.ALLOW, PolicyEffect.DENY])
@pytest.mark.parametrize(
    "conditions",
    [
        {"mfa": None},
        {"x": {"a": 1}},
        {"x": []},
        {"x": [[1]]},
        {"x": float("nan")},
        {"x": [float("inf")]},
        {"x": 2**63},
        {"x": [-(2**63) - 1]},
        {"x": 10**400},
        {"x": "\ud800"},
        {"\ud800": True},
        {"is_manager": "yes"},
        {"is_manager": 1},
        {"": True},
        {5: True},
    ],
)
def test_from_policy_resource_policy_conditions_rejected(effect, conditions):
    """A condition the engine cannot enforce rejects a native ResourcePolicy."""
    result = PolicyAdapter.from_policy(
        ResourcePolicy(name="rp", resources=["tool:*"], effect=effect, conditions=conditions)
    )

    assert result.skipped
    assert "condition" in result.reason
    assert repr(next(iter(conditions))) in result.reason
    assert result.policy is None and result.additional_policies == []


@pytest.mark.parametrize("effect", [PolicyEffect.ALLOW, PolicyEffect.DENY])
@pytest.mark.parametrize(
    "restriction, label",
    [
        ({"context": {"mfa": True}}, "context"),
        ({"scopes": ["admin"]}, "scopes"),
        ({"conditions": MappingProxyType({"mfa": True})}, "non-dict conditions"),
        ({"context": MappingProxyType({"mfa": True})}, "non-dict context"),
        ({"groups": ["admins"]}, "groups="),
        ({"groups": []}, "groups="),
        ({"subject": ["bob"]}, "subject="),
        ({"subject": ("bob",)}, "subject="),
        ({"objects": {"uri": "/x"}}, "objects="),
        ({"resource": "tool:other"}, "resource="),
        ({"users": ["bob"]}, "users="),
    ],
)
def test_from_policy_resource_policy_dropped_restrictions_rejected(effect, restriction, label):
    """A restriction the evaluator would silently ignore rejects a native ResourcePolicy."""
    result = PolicyAdapter.from_policy(ResourcePolicy(name="rp", resources=["tool:*"], effect=effect, **restriction))

    assert result.skipped
    assert f"{label} restrictions are not enforced" in result.reason
    assert result.policy is None and result.additional_policies == []


def test_stored_deny_keeps_no_conditions():
    """A stored DENY retained with unenforced conditions is marked for the serializer."""
    result = PolicyAdapter.adapt(
        {
            "policy_type": "resource",
            "name": "d",
            "effect": "DENY",
            "resources": ["tool:*"],
            "conditions": {"mfa": True},
        }
    )

    assert not result.skipped
    assert result.warnings
    assert result.policy._context_conditions_enforced is False
    assert ResourcePolicy(name="fresh")._context_conditions_enforced is True
