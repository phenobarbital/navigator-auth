"""Business action checks for views."""

import asyncio
import subprocess
import sys
from unittest.mock import AsyncMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth import decorators
from navigator_auth.abac import ABACMixin, require_action
from navigator_auth.abac.policies import PolicyEffect, PolicyResponse


class _Context:
    """Small evaluator context double for action-boundary tests."""

    def __init__(self) -> None:
        self.user = {"id": "user"}
        self.session = None
        self.org_id = 1
        self.client_id = 1


class _PDP:
    """PDP double that records explicit action and URI arguments."""

    def __init__(self, response: PolicyResponse) -> None:
        self.response = response
        self.is_allowed = AsyncMock(return_value=response)
        self._evaluator = object()


def _response(effect: PolicyEffect) -> PolicyResponse:
    """Create a minimal policy response."""
    return PolicyResponse(effect=effect, response="decision", rule="test", actions=[])


class TestActionUnit:
    """Observe primary checks and handler side effects separately."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("method", "expected"),
        [
            ("GET", "read"),
            ("HEAD", "read"),
            ("POST", "create"),
            ("PUT", "update"),
            ("PATCH", "update"),
            ("DELETE", "delete"),
        ],
    )
    async def test_action_resolution(self, monkeypatch: pytest.MonkeyPatch, method: str, expected: str) -> None:
        """Check exact action, URI and call count."""
        pdp = _PDP(_response(PolicyEffect.ALLOW))
        request = make_mocked_request(method, "/items/4", app=web.Application())
        request["authenticated"] = True
        request.app["abac"] = pdp
        monkeypatch.setattr(decorators, "_abac_eval_context", AsyncMock(return_value=_Context()))

        class View(ABACMixin, web.View):
            abac_namespace = "item"
            abac_enforce = True

            async def get(self):
                return web.Response()

            async def head(self):
                return web.Response()

            async def post(self):
                return web.Response()

            async def put(self):
                return web.Response()

            async def patch(self):
                return web.Response()

            async def delete(self):
                return web.Response()

        view = View(request)
        await getattr(view, method.lower())()
        assert pdp.is_allowed.await_count == 1
        assert pdp.is_allowed.await_args.kwargs["action"] == f"item:{expected}"
        assert pdp.is_allowed.await_args.kwargs["resource"] == "uri:/items/4"

    @pytest.mark.asyncio
    async def test_decision_boundary(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Distinguish identity, authorization and application failures."""
        request = make_mocked_request("POST", "/invoices", app=web.Application())
        request["authenticated"] = True
        pdp = _PDP(_response(PolicyEffect.DENY))
        request.app["abac"] = pdp
        monkeypatch.setattr(decorators, "_abac_eval_context", AsyncMock(return_value=_Context()))
        called = False

        class View(web.View):
            @require_action("invoice:approve")
            async def post(self):
                nonlocal called
                called = True
                return web.Response()

        with pytest.raises(web.HTTPForbidden):
            await View(request).post()
        assert not called
        assert pdp.is_allowed.await_count == 1

        request["authenticated"] = False
        with pytest.raises(web.HTTPUnauthorized):
            await View(request).post()
        assert pdp.is_allowed.await_count == 1

        monkeypatch.setattr(decorators, "_abac_eval_context", AsyncMock(side_effect=asyncio.CancelledError()))
        with pytest.raises(asyncio.CancelledError):
            await View(request).post()

    def test_declarations(self) -> None:
        """Reject invalid declarations at the documented stage."""
        with pytest.raises(ValueError):
            require_action("bad action")
        with pytest.raises(TypeError):
            require_action("read")(lambda self: None)
        with pytest.raises(TypeError):

            class InvalidFlag(ABACMixin):
                abac_enforce = 1

        with pytest.raises(ValueError):

            class MissingNamespace(ABACMixin):
                abac_actions = {"GET": "read"}

                async def get(self):
                    return web.Response()

    def test_import_order(self) -> None:
        """Load decorators and the package in both orders in fresh interpreters."""
        worktree = __file__.rsplit("/tests/", maxsplit=1)[0]
        commands = [
            "import sys; sys.path.insert(0, '.'); import navigator_auth.decorators; from navigator_auth.abac import ABACMixin, Policy, PolicyEffect, require_action",
            "import sys; sys.path.insert(0, '.'); from navigator_auth.abac import ABACMixin, Policy, PolicyEffect, require_action; import navigator_auth.decorators",
        ]
        for code in commands:
            completed = subprocess.run(
                [sys.executable, "-c", code], check=False, capture_output=True, cwd=worktree, text=True
            )
            assert completed.returncode == 0, completed.stderr
