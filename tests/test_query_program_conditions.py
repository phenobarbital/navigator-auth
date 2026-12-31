"""Exercise the same query constraints through startup and YAML reload."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml
from aiohttp import web

from navigator_auth.abac.context import EvalContext
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.evaluator import PolicyEvaluator, PolicyLoader
from navigator_auth.abac.policies.resources import CredentialSubjectError, ResourceType
from navigator_auth.abac.storages.yaml_storage import YAMLStorage


def _write(tmp_path: Path, conditions: dict) -> Path:
    """Create one resource grant for a test user."""
    path = tmp_path / "scope.yaml"
    rule = dict(
        name="scope",
        effect="allow",
        resources=["slug:*"],
        actions=["slug:execute"],
        subjects={"groups": ["pokemon"]},
        conditions=conditions,
        enforcing=True,
    )
    path.write_text(yaml.safe_dump({"policies": [rule]}))
    return path


@pytest.mark.parametrize("reload", [False, True])
def test_query_conditions(tmp_path: Path, reload: bool) -> None:
    """Require every attribute on the same definition, even for cached slugs."""
    conditions = {"query_program_id": [123, 1], "query_program_slug": "pokemon", "query_tenant": ["pokemon"]}
    path = _write(tmp_path, conditions)
    if reload:
        policies = [PolicyAdapter.adapt(row).policy for row in YAMLStorage._parse_file(path)]
    else:
        policies = PolicyLoader.load_from_file(path)
    evaluator = PolicyEvaluator()
    evaluator.load_policies(policies)
    assert evaluator.condition_keys == conditions.keys()
    request = MagicMock(spec=web.Request)
    request.get.return_value = None
    info = {"username": "demo", "groups": ["pokemon"], "query_program_id": 123}
    ctx = EvalContext(request, info, info, None)

    def allowed() -> bool:
        """Check the same identity and slug each time."""
        return evaluator.check_access(ctx, ResourceType.SLUG, "report", "slug:execute").allowed

    ctx.set("query_tenant", "pokemon")
    ctx.set("query_program_slug", "pokemon")
    assert not allowed()
    for value in (123, 1, 999, 123):
        ctx.set("query_program_id", value)
        assert allowed() == (value in (123, 1))
    ctx.set("query_tenant", "other")
    assert not allowed()
    ctx.set("query_tenant", "pokemon")
    ctx.set("query_program_slug", "other")
    assert not allowed()


@pytest.mark.parametrize(
    "conditions",
    [
        {"query_program_id": True},
        {"query_program_id": [1, "123"]},
        {"query_tenant": []},
        {"query_program_slug": " "},
        {"context": {"query_program_id": 123}},
        {"environment": {"query_tenant": "pokemon"}},
    ],
)
def test_invalid_condition(tmp_path: Path, conditions: dict) -> None:
    """Refuse invalid values and locations with both readers."""
    path = _write(tmp_path, conditions)
    for reader in (PolicyLoader.load_from_file, YAMLStorage._parse_file):
        with pytest.raises(CredentialSubjectError):
            reader(path)
