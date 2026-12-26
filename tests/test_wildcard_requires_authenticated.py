"""The ``"*"`` group of an allow policy only matches an authenticated subject."""
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from navigator_auth.abac.context import EvalContext, subject_is_authenticated
from navigator_auth.abac.policies.abstract import PolicyEffect
from navigator_auth.abac.policies.evaluator import PolicyEvaluator
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.resources import ResourceType, SubjectSpec

PATH = "/api/v1/things"


def _request() -> MagicMock:
    """Build a request double without an ``is_authenticated`` attribute, like aiohttp's."""
    request = MagicMock(spec=["remote", "method", "headers", "path_qs", "path", "rel_url", "get"])
    request.remote = "10.0.0.1"
    request.method = "GET"
    request.headers = {}
    request.path_qs = PATH
    request.path = PATH
    request.rel_url = PATH
    request.get = lambda key, default=None: default
    return request


def _policy(name: str, effect: PolicyEffect, groups: list | None) -> ResourcePolicy:
    """Build a URI policy for every path and the read action."""
    return ResourcePolicy(
        name=name,
        effect=effect,
        resources=["uri:*"],
        actions=["uri:read"],
        subjects={"groups": groups} if groups is not None else {},
        priority=1,
    )


def _evaluator(*policies: ResourcePolicy, default_effect: str = "deny") -> PolicyEvaluator:
    """Build an evaluator holding ``policies``."""
    evaluator = PolicyEvaluator()
    evaluator._default_effect = default_effect  # pylint: disable=W0212
    evaluator.load_policies(list(policies))
    return evaluator


def _ctx(user=None, userinfo=None) -> EvalContext:
    """Build an EvalContext over a request double."""
    return EvalContext(_request(), user, userinfo, None)


ALICE = {"username": "alice", "groups": ["staff"]}
UNAUTHENTICATED = [
    pytest.param(None, None, id="no-identity"),
    pytest.param(SimpleNamespace(username="alice", is_authenticated=False), None, id="user-flagged-false"),
    pytest.param(SimpleNamespace(username="alice", is_authenticated=False), dict(ALICE), id="flagged-false-with-userinfo"),
    pytest.param({"username": "alice", "is_authenticated": False}, dict(ALICE), id="dict-user-flagged-false"),
    pytest.param(None, {"username": "anonymous", "groups": []}, id="anonymous-username"),
    pytest.param(None, {"username": "", "groups": ["staff"]}, id="empty-username"),
]
AUTHENTICATED = [
    pytest.param(dict(ALICE), dict(ALICE), id="userinfo-as-user"),
    pytest.param(None, dict(ALICE), id="userinfo-only"),
    pytest.param(SimpleNamespace(username="alice", is_authenticated=True), None, id="user-object"),
    pytest.param(None, {"user_id": 35, "groups": []}, id="user-id-only"),
]


@pytest.mark.parametrize("user,userinfo", UNAUTHENTICATED)
def test_subject_is_not_authenticated(user, userinfo):
    assert subject_is_authenticated(_ctx(user, userinfo)) is False


@pytest.mark.parametrize("user,userinfo", AUTHENTICATED)
def test_subject_is_authenticated(user, userinfo):
    assert subject_is_authenticated(_ctx(user, userinfo)) is True


def test_subject_check_fails_closed_on_malformed_context():
    assert subject_is_authenticated(None) is False
    assert subject_is_authenticated(EvalContext.__new__(EvalContext)) is False


def test_explicit_context_flag_wins():
    ctx = _ctx(dict(ALICE), dict(ALICE))
    ctx.is_authenticated = False
    assert subject_is_authenticated(ctx) is False


def test_eval_context_honours_user_flag():
    assert _ctx(SimpleNamespace(username="alice", is_authenticated=False), None).is_authenticated is False
    assert _ctx(SimpleNamespace(username="alice", is_authenticated=True), None).is_authenticated is True
    assert _ctx(None, dict(ALICE)).is_authenticated is True
    assert _ctx(None, None).is_authenticated is False


@pytest.mark.parametrize("user,userinfo", UNAUTHENTICATED)
def test_wildcard_allow_denies_unauthenticated_subject(user, userinfo):
    evaluator = _evaluator(_policy("allow_uri_authenticated", PolicyEffect.ALLOW, ["*"]))
    ctx = _ctx(user, userinfo)

    result = evaluator.check_access(ctx, ResourceType.URI, PATH, "uri:read")
    assert result.allowed is False
    assert result.matched_policy is None

    filtered = evaluator.filter_resources(ctx, ResourceType.URI, [PATH], "uri:read")
    assert filtered.allowed == []
    assert filtered.denied == [PATH]


@pytest.mark.parametrize("user,userinfo", AUTHENTICATED)
def test_wildcard_allow_accepts_authenticated_subject(user, userinfo):
    evaluator = _evaluator(_policy("allow_uri_authenticated", PolicyEffect.ALLOW, ["*"]))
    ctx = _ctx(user, userinfo)

    result = evaluator.check_access(ctx, ResourceType.URI, PATH, "uri:read")
    assert result.allowed is True
    assert result.matched_policy == "allow_uri_authenticated"
    assert evaluator.filter_resources(ctx, ResourceType.URI, [PATH], "uri:read").allowed == [PATH]


def test_wildcard_deny_still_covers_unauthenticated_subject():
    evaluator = _evaluator(_policy("deny_all", PolicyEffect.DENY, ["*"]), default_effect="allow")
    result = evaluator.check_access(_ctx(None, None), ResourceType.URI, PATH, "uri:read")
    assert result.allowed is False
    assert result.matched_policy == "deny_all"


def test_explicit_group_still_matches_flagged_user():
    """Only the wildcard depends on authentication; a named group matches as before."""
    evaluator = _evaluator(_policy("allow_staff", PolicyEffect.ALLOW, ["staff"]))
    ctx = _ctx(SimpleNamespace(username="alice", is_authenticated=False), dict(ALICE))
    assert evaluator.check_access(ctx, ResourceType.URI, PATH, "uri:read").allowed is True


def test_cached_decision_is_not_shared_across_authentication_state():
    evaluator = _evaluator(_policy("allow_uri_authenticated", PolicyEffect.ALLOW, ["*"]))
    allowed = evaluator.check_access(_ctx(dict(ALICE), dict(ALICE)), ResourceType.URI, PATH, "uri:read")
    flagged = _ctx(SimpleNamespace(username="alice", is_authenticated=False), dict(ALICE))
    denied = evaluator.check_access(flagged, ResourceType.URI, PATH, "uri:read")
    assert allowed.allowed is True
    assert denied.allowed is False
    assert denied.cached is False


def test_python_subject_spec_mirrors_engine():
    spec = SubjectSpec.from_dict({"groups": ["*"]})
    assert spec.matches_user("alice", set()) is True
    assert spec.matches_user("alice", set(), authenticated=False) is False

    allow = _policy("allow_any", PolicyEffect.ALLOW, ["*"])
    deny = _policy("deny_any", PolicyEffect.DENY, ["*"])
    anonymous = {"username": "anonymous", "groups": []}
    assert allow.matches_subject(_ctx(None, dict(anonymous))) is False
    assert allow.matches_subject(_ctx(None, dict(ALICE))) is True
    assert deny.matches_subject(_ctx(None, dict(anonymous))) is True
