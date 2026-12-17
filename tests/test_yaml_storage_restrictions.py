"""YAMLStorage passes every restriction to PolicyAdapter (FEAT-121 M2)."""

import pytest
import yaml

from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.storages.yaml_storage import YAMLStorage


def _parse(tmp_path, **policy) -> dict:
    """Write one YAML policy and return its parsed dict."""
    path = tmp_path / "policy.yaml"
    data = {"name": "p", "effect": "allow", "resources": ["uri:/a"], "actions": ["uri:read"], **policy}
    path.write_text(yaml.safe_dump({"version": "1.0", "policies": [data]}))
    parsed = YAMLStorage._parse_file(path)
    assert len(parsed) == 1
    return parsed[0]


@pytest.mark.parametrize("policy_type", ["policy", "resource"])
@pytest.mark.parametrize(
    "extra,field",
    [({"scopes": ["read"]}, "scopes"), ({"conditions": {"username": "alice"}}, "conditions")],
)
def test_yaml_scopes_and_extra_conditions_reach_adapter(tmp_path, policy_type, extra, field):
    """ALLOW restrictions retained by YAMLStorage are skipped by the adapter."""
    result = PolicyAdapter.adapt(_parse(tmp_path, policy_type=policy_type, **extra))

    assert result.skipped
    assert field in result.reason


@pytest.mark.parametrize("policy_type", ["policy", "resource"])
@pytest.mark.parametrize(
    "extra,field",
    [({"scopes": ["read"]}, "scopes"), ({"conditions": {"username": "alice"}}, "conditions")],
)
def test_yaml_deny_scopes_and_extra_conditions_are_loaded(tmp_path, policy_type, extra, field):
    """DENY restrictions retained by YAMLStorage remain loaded by the adapter."""
    result = PolicyAdapter.adapt(_parse(tmp_path, effect="deny", policy_type=policy_type, **extra))

    assert not result.skipped
    assert result.policy is not None
    assert field in result.warnings[0]


@pytest.mark.parametrize("policy_type", ["policy", "resource"])
def test_yaml_output_unchanged_without_extras(tmp_path, policy_type):
    """Existing context and environment mappings retain their prior output."""
    conditions = {"context": {"username": "alice"}, "environment": {"hour": 9}}

    parsed = _parse(tmp_path, policy_type=policy_type, conditions=conditions)

    assert parsed["conditions"] == conditions["context"]
    assert parsed["environment"] == conditions["environment"]
    assert parsed["scopes"] == []
    if policy_type == "policy":
        assert parsed["context"] == conditions["context"]


@pytest.mark.parametrize("policy_type", ["policy", "resource"])
def test_yaml_non_mapping_context_with_extra_is_not_dropped(tmp_path, policy_type):
    """A non-mapping context is wrapped before extra conditions are merged."""
    parsed = _parse(
        tmp_path,
        effect="deny",
        policy_type=policy_type,
        conditions={"context": ["x"], "username": "alice"},
    )
    result = PolicyAdapter.adapt(parsed)

    assert parsed["conditions"] == {"context": ["x"], "username": "alice"}
    assert not result.skipped
    assert result.policy is not None


def test_yaml_native_is_manager_condition_is_enforced(tmp_path):
    """Native is_manager conditions are retained for evaluator enforcement."""
    parsed = _parse(
        tmp_path,
        policy_type="resource",
        conditions={"is_manager": True},
    )
    result = PolicyAdapter.adapt(parsed)

    assert not result.skipped
    assert result.policy is not None
    assert result.policy.conditions == {"is_manager": True}
