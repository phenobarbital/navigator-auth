"""Tests for PolicyLoader's fail-closed handling of unenforceable restrictions (FEAT-123)."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml
from aiohttp import web

from navigator_auth.abac.context import EvalContext
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.environment import Environment
from navigator_auth.abac.policies.evaluator import PolicyEvaluator, PolicyLoader
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.abac.storages.yaml_storage import YAMLStorage

ROOT = Path(__file__).resolve().parent.parent


def _doc(effect: str, scopes=None, **conditions) -> dict:
    """One-policy YAML document with the given effect and `conditions` block."""
    policy = {
        "name": "p",
        "effect": effect,
        "resources": ["uri:/admin"],
        "actions": ["uri:read"],
        "subjects": {"users": ["alice"]},
    }
    if conditions:
        policy["conditions"] = conditions
    if scopes is not None:
        policy["scopes"] = scopes
    return {"policies": [policy]}


# (id, kwargs for _doc, expected field named in the log)
RESTRICTED = [
    ("context", {"context": {"username": "alice"}}, "context"),
    ("extra_conditions", {"department": "it"}, "conditions"),
    ("scopes", {"scopes": ["read"]}, "scopes"),
    ("bad_day_value", {"environment": {"day_of_week": "monday"}}, "dow"),
    ("unknown_env_key", {"environment": {"weather": "rain"}}, "weather"),
]
IDS = [r[0] for r in RESTRICTED]


@pytest.mark.parametrize("_id,kwargs,_field", RESTRICTED, ids=IDS)
def test_loader_allow_with_restriction_is_skipped(_id, kwargs, _field):
    assert PolicyLoader.load_from_dict(_doc("allow", **kwargs)) == []


@pytest.mark.parametrize("_id,kwargs,_field", RESTRICTED, ids=IDS)
def test_loader_deny_with_restriction_is_kept(_id, kwargs, _field):
    kwargs = dict(kwargs)
    data = _doc("deny", **kwargs)
    policies = PolicyLoader.load_from_dict(data)
    assert len(policies) == 1
    assert policies[0].effect == PolicyEffect.DENY
    written = kwargs.get("environment") or {}
    assert policies[0]._env_conditions == written


def test_loader_enforceable_restrictions_still_load():
    assert len(PolicyLoader.load_from_dict(_doc("allow"))) == 1
    ctx = PolicyLoader.load_from_dict(_doc("allow", context={"is_manager": True}))
    assert len(ctx) == 1 and ctx[0].conditions == {"is_manager": True}
    cond = PolicyLoader.load_from_dict(_doc("allow", is_manager=True))
    assert len(cond) == 1 and cond[0].conditions == {"is_manager": True}
    biz = PolicyLoader.load_from_dict(_doc("allow", environment={"is_business_hours": True}))
    assert len(biz) == 1 and biz[0]._env_conditions == {"is_business_hours": True}
    allow = PolicyLoader.load_from_dict(_doc("allow", environment={"day_of_week": [1, 2]}))
    assert allow[0]._env_conditions == {"dow": [1, 2]}
    deny = PolicyLoader.load_from_dict(_doc("deny", environment={"day_of_week": [1, 2]}))
    assert deny[0]._env_conditions == {"day_of_week": [1, 2]}


def test_loader_does_not_mutate_input():
    data = _doc("allow", context={"is_manager": True}, environment={"day_of_week": [1]})
    before = yaml.safe_dump(data)
    PolicyLoader.load_from_dict(data)
    assert yaml.safe_dump(data) == before


@pytest.mark.parametrize("_id,kwargs,field", RESTRICTED, ids=IDS)
def test_loader_restriction_errors_are_logged(_id, kwargs, field, caplog):
    for effect in ("allow", "deny"):
        caplog.clear()
        with caplog.at_level(logging.ERROR, logger="navigator_auth.abac.policies.evaluator"):
            PolicyLoader.load_from_dict(_doc(effect, **kwargs))
        messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
        assert any("'p'" in m and field in m for m in messages), messages


def _default_pack_names() -> set:
    names = set()
    directory = ROOT / "navigator_auth" / "abac" / "default_policies"
    for path in list(directory.glob("*.yaml")) + list(directory.glob("*.yml")):
        data = yaml.safe_load(path.read_text()) or {}
        names.update(p["name"] for p in data.get("policies", []))
    return names


def test_loader_default_packs_all_load():
    policies = PolicyLoader.load_from_directory(ROOT / "navigator_auth" / "abac" / "default_policies")
    assert {p.name for p in policies} == _default_pack_names()


def test_loader_matches_storage_path(tmp_path):
    (tmp_path / "main.yaml").write_text(
        yaml.safe_dump(
            {
                "policies": [
                    {
                        "name": "ok",
                        "effect": "allow",
                        "resources": ["uri:/a"],
                        "actions": ["uri:read"],
                        "subjects": {"users": ["alice"]},
                    },
                    {
                        "name": "ctx",
                        "effect": "allow",
                        "resources": ["uri:/b"],
                        "actions": ["uri:read"],
                        "subjects": {"users": ["alice"]},
                        "conditions": {"context": {"username": "alice"}},
                    },
                ]
            }
        )
    )
    loader_names = {p.name for p in PolicyLoader.load_from_directory(tmp_path)}
    loop = asyncio.new_event_loop()
    try:
        dicts = loop.run_until_complete(YAMLStorage(directory=str(tmp_path)).load_policies())
    finally:
        loop.close()
    adapter_policies, _ = PolicyAdapter.adapt_batch(dicts)
    assert loader_names == {p.name for p in adapter_policies} == {"ok"}


def _ctx(username: str, groups=None) -> EvalContext:
    request = MagicMock(spec=web.Request)
    request.path = "/admin"
    request.method = "GET"
    info = {"username": username, "groups": list(groups or [])}

    class User:
        def __init__(self):
            self.username = username
            self.groups = list(groups or [])
            self.id = 1

    return EvalContext(request, User(), info, None)


@pytest.mark.parametrize(
    "label,extra",
    [
        ("context", {"conditions": {"context": {"username": "alice"}}}),
        ("scopes", {"scopes": ["admin"]}),
        ("dow", {"conditions": {"environment": {"day_of_week": [9]}}}),
    ],
    ids=["context", "scopes", "dow"],
)
def test_preloaded_evaluator_denies_user_outside_context(tmp_path, label, extra):
    policy = {
        "name": f"p_{label}",
        "effect": "allow",
        "resources": ["uri:/admin"],
        "actions": ["uri:read"],
        "subjects": {"users": ["alice"]},
        **extra,
    }
    path = tmp_path / f"{label}.yaml"
    path.write_text(yaml.safe_dump({"policies": [policy]}))
    evaluator = PolicyEvaluator()
    evaluator.load_from_file(path)
    result = evaluator.check_access(_ctx("bob"), ResourceType.URI, "/admin", "uri:read", Environment())
    assert result.allowed is False
