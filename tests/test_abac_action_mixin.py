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
        self._evaluator = object()
        self.evaluate_resource = AsyncMock(return_value=(response, self._evaluator))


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
        assert pdp.evaluate_resource.await_count == 1
        assert pdp.evaluate_resource.await_args.kwargs["action"] == f"item:{expected}"
        assert pdp.evaluate_resource.await_args.kwargs["resource_name"] == "/items/4"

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
        assert pdp.evaluate_resource.await_count == 1

        request["authenticated"] = False
        with pytest.raises(web.HTTPUnauthorized):
            await View(request).post()
        assert pdp.evaluate_resource.await_count == 1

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


class TestActionDispatch:
    """Verify real policy decisions and observable view effects."""

    @pytest.mark.asyncio
    async def test_view_dispatch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Exercise CRUD, explicit, inherited, framework, and error dispatch paths."""
        from aiohttp.test_utils import TestClient, TestServer
        from navigator.views import BaseView
        from navigator_auth.abac.context import EvalContext

        from tests.conftest import build_evaluator_from_dicts

        users_delete = AsyncMock(return_value=web.Response(text="deleted"))
        users_read = AsyncMock(return_value=web.Response(text="read"))
        archived = AsyncMock(return_value=web.Response(text="archived"))
        approved = AsyncMock(return_value=web.Response(text="approved"))
        failing = AsyncMock(side_effect=RuntimeError("service failure"))

        policies = [
            {
                "name": "user_read",
                "effect": "ALLOW",
                "resource": ["uri:/api/v2/admin/users**", "uri:/api/v2/admin/broken"],
                "actions": ["user:read"],
                "groups": ["readers"],
                "priority": 10,
            },
            {
                "name": "user_delete",
                "effect": "ALLOW",
                "resource": ["uri:/api/v2/admin/users**"],
                "actions": ["user:delete"],
                "groups": ["deleters"],
                "priority": 10,
            },
            {
                "name": "user_archive",
                "effect": "ALLOW",
                "resource": ["uri:/api/v2/admin/archived**"],
                "actions": ["user:archive"],
                "groups": ["deleters"],
                "priority": 10,
            },
            {
                "name": "invoice_approval",
                "effect": "ALLOW",
                "resource": ["uri:/api/v2/invoices**"],
                "actions": ["invoice:approve"],
                "groups": ["approvers"],
                "priority": 10,
            },
        ]
        evaluator = build_evaluator_from_dicts(policies)

        class Users(ABACMixin, web.View):
            abac_namespace = "user"
            abac_enforce = True

            async def get(self):
                return await users_read(self.request)

            async def delete(self):
                return await users_delete(self.request)

        class ArchivedUsers(Users):
            abac_actions = {"DELETE": "archive"}

            async def delete(self):
                return await archived(self.request)

        class Invoices(web.View):
            @require_action("invoice:approve")
            async def post(self):
                return await approved(self.request)

        class BrokenUsers(ABACMixin, web.View):
            abac_namespace = "user"
            abac_enforce = True

            async def get(self):
                return await failing(self.request)

        class DatabaseView(ABACMixin, BaseView):
            abac_namespace = "user"
            abac_enforce = True

        assert not getattr(DatabaseView.connect, "__abac_guarded__", False)

        app = web.Application()
        app["abac"] = type("PDPStub", (), {})()
        app["abac"]._evaluator = evaluator
        app["abac"].is_allowed = AsyncMock()

        @web.middleware
        async def identity(request, handler):
            request["authenticated"] = request.headers.get("X-Authenticated", "1") == "1"
            request["user"] = {"id": "alice"}
            return await handler(request)

        app.middlewares.append(identity)
        app.router.add_route("*", "/api/v2/admin/users/{user_id}", Users)
        app.router.add_route("*", "/api/v2/admin/archived/{user_id}", ArchivedUsers)
        app.router.add_route("*", "/api/v2/invoices/{invoice_id}", Invoices)
        app.router.add_route("*", "/api/v2/admin/broken", BrokenUsers)

        async def context(request):
            group = request.headers.get("X-Group", "")
            userinfo = {"username": "alice", "groups": [group] if group else []}
            session = {decorators.AUTH_SESSION_OBJECT: userinfo}
            return EvalContext(request, request["user"], userinfo, session)

        monkeypatch.setattr(decorators, "_abac_eval_context", context)
        monkeypatch.setattr("socket.gethostbyname", lambda _name: "127.0.0.1")
        from navigator_auth.abac import pdp as pdp_module

        monkeypatch.setattr(pdp_module, "ABAC_TENANT_SQL_FILTERING", False)
        from navigator_auth.abac.pdp import PDP

        app["abac"] = PDP(storage=type("Storage", (), {})(), evaluator=evaluator)

        async with TestClient(TestServer(app)) as client:
            response = await client.get("/api/v2/admin/users/42", headers={"X-Group": "readers"})
            assert response.status == 200
            users_read.assert_awaited_once()

            response = await client.delete("/api/v2/admin/users/42", headers={"X-Group": "readers"})
            assert response.status == 403
            assert users_delete.await_count == 0

            response = await client.delete("/api/v2/admin/users/42", headers={"X-Group": "deleters"})
            assert response.status == 200
            users_delete.assert_awaited_once()

            response = await client.delete("/api/v2/admin/archived/42", headers={"X-Group": "deleters"})
            assert response.status == 200
            archived.assert_awaited_once()

            response = await client.post("/api/v2/invoices/7", headers={"X-Group": "approvers"})
            assert response.status == 200
            approved.assert_awaited_once()

            response = await client.get("/api/v2/admin/users/42", headers={"X-Authenticated": "0"})
            assert response.status == 401
            assert users_read.await_count == 1

            response = await client.post("/api/v2/admin/users/42", headers={"X-Group": "deleters"})
            assert response.status == 405
            assert "POST" not in response.headers.get("Allow", "")

            response = await client.get("/api/v2/admin/broken", headers={"X-Group": "readers"})
            assert response.status == 500
            failing.assert_awaited_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("sql_filtering", [False, True])
    async def test_named_tenant_isolation(self, monkeypatch: pytest.MonkeyPatch, sql_filtering: bool) -> None:
        """Deny foreign grants and failed tenant lookups in both evaluator modes."""
        from unittest.mock import MagicMock

        from navigator_auth.abac import pdp as pdp_module
        from navigator_auth.abac.context import EvalContext
        from navigator_auth.abac.pdp import PDP
        from tests.conftest import build_evaluator_from_dicts

        monkeypatch.setattr(pdp_module, "ABAC_TENANT_SQL_FILTERING", sql_filtering)
        monkeypatch.setattr("socket.gethostbyname", lambda _name: "127.0.0.1")
        service = AsyncMock(return_value=web.Response(text="ok"))
        policies = [
            {
                "name": "tenant_read",
                "effect": "ALLOW",
                "resource": ["uri:/tenant/items**"],
                "actions": ["item:read"],
                "groups": ["members"],
                "org_id": 9,
                "client_id": 3,
            },
            {
                "name": "global_read",
                "effect": "ALLOW",
                "resource": ["uri:/tenant/items**"],
                "actions": ["item:read"],
                "groups": ["members"],
                "org_id": 1,
                "client_id": 1,
            },
        ]
        evaluator = build_evaluator_from_dicts(policies)
        storage = MagicMock()
        pdp = PDP(storage=storage, evaluator=evaluator)
        tenant_evaluator = build_evaluator_from_dicts([policies[1]])
        scoped_evaluator = build_evaluator_from_dicts(policies)

        async def tenant_loader(org_id, client_id):
            if (org_id, client_id) == (9, 3):
                return scoped_evaluator
            return tenant_evaluator

        pdp._build_tenant_evaluator = tenant_loader
        request = make_mocked_request("GET", "/tenant/items/1", app=web.Application())
        request["authenticated"] = True
        request["user"] = {"id": "alice"}
        userinfo = {"username": "alice", "groups": ["members"]}
        context = EvalContext(
            request,
            request["user"],
            userinfo,
            {decorators.AUTH_SESSION_OBJECT: userinfo},
            org_id=9,
            client_id=3,
        )
        monkeypatch.setattr(decorators, "_abac_eval_context", AsyncMock(return_value=context))

        class TenantView(ABACMixin, web.View):
            abac_namespace = "item"
            abac_enforce = True
            abac_policy = "tenant_read"

            async def get(self):
                return await service(self.request)

        request.app["abac"] = pdp
        allowed = TenantView(request)
        await allowed.get()
        service.assert_awaited_once()

        def fresh_request():
            fresh = make_mocked_request("GET", "/tenant/items/1", app=request.app)
            fresh["authenticated"] = True
            fresh["user"] = {"id": "alice"}
            return fresh

        context.org_id = 10
        context.client_id = 3
        with pytest.raises(web.HTTPForbidden):
            await TenantView(fresh_request()).get()
        assert service.await_count == 1

        if sql_filtering:
            pdp._tenant_evaluators.clear()
            pdp._build_tenant_evaluator = AsyncMock(side_effect=RuntimeError("database unavailable"))
            context.org_id = 9
            with pytest.raises(web.HTTPForbidden):
                await TenantView(fresh_request()).get()
            assert service.await_count == 1

    @pytest.mark.asyncio
    async def test_bearer_context(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Keep assurance and scope decisions isolated for the same identity."""
        from navigator_auth.abac.context import EvalContext, bearer_context_from_claims, effective_userinfo
        from navigator_auth.conf import AUTH_BEARER_CONTEXT_KEY, AUTH_MECHANISM_BEARER, AUTH_MECHANISM_KEY
        from navigator_auth.abac.decorators import scope_required
        from navigator_auth.abac.policies.evaluator import PolicyEvaluator

        pdp = _PDP(_response(PolicyEffect.ALLOW))
        request = make_mocked_request("GET", "/secure", app=web.Application())
        request["authenticated"] = True
        request["user"] = {"id": "alice"}
        request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_BEARER
        request[AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims(
            {"user_id": "alice", "mfa": True, "amr": ["mfa"], "auth_method": "webauthn"}
        )
        request.app["abac"] = pdp
        base_userinfo = {"username": "alice", "groups": ["members"], "scopes": ["items:read"], "mfa": False}
        effective = effective_userinfo(request, base_userinfo)
        assert effective["mfa"] is True
        assert effective["amr"] == ["mfa"]
        assert base_userinfo["mfa"] is False

        async def context(current_request):
            return EvalContext(current_request, current_request["user"], effective, None)

        monkeypatch.setattr(decorators, "_abac_eval_context", context)
        from navigator_auth.abac import decorators as abac_decorators

        monkeypatch.setattr(
            abac_decorators,
            "get_session",
            AsyncMock(return_value={decorators.AUTH_SESSION_OBJECT: base_userinfo}),
        )

        class SecureView(web.View):
            @scope_required("items:read")
            @require_action("item:read")
            async def get(self):
                return web.Response(text="ok")

        await SecureView(request).get()
        assert pdp.evaluate_resource.await_count == 1

        request[AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims({"user_id": "alice", "scopes": []})
        base_userinfo["scopes"] = []
        pdp.evaluate_resource.reset_mock()
        with pytest.raises(web.HTTPForbidden) as error:
            await SecureView(request).get()
        assert error.value.reason == "insufficient_scope"
        assert pdp.evaluate_resource.await_count == 0

        cache = PolicyEvaluator()
        first = cache._make_cache_key(
            "alice", {"members"}, "uri", "/secure", "item:read", scope_key=frozenset({"items:read"})
        )
        second = cache._make_cache_key("alice", {"members"}, "uri", "/secure", "item:read", scope_key=frozenset())
        assert first != second


class TestUnmappedVerbs:
    """Automatic mode must not leave non-CRUD handlers open."""

    def test_trace_is_guarded_and_denied(self) -> None:
        """A TRACE handler is guarded and denies in automatic mode."""

        class View(ABACMixin, web.View):
            abac_namespace = "item"
            abac_enforce = True

            async def trace(self):
                return web.Response()

            async def options(self):
                return web.Response()

        assert getattr(View.trace, "__abac_guarded__", False)
        assert not getattr(View.options, "__abac_guarded__", False)

    @pytest.mark.asyncio
    async def test_trace_denied_at_runtime(self) -> None:
        """Calling the guarded TRACE handler raises 403 without side effects."""
        request = make_mocked_request("TRACE", "/x", app=web.Application())
        request["authenticated"] = True

        class View(ABACMixin, web.View):
            abac_namespace = "item"
            abac_enforce = True

            async def trace(self):
                raise AssertionError("handler must not run")

        with pytest.raises(web.HTTPForbidden):
            await View(request).trace()

    @pytest.mark.asyncio
    async def test_connect_without_arguments_denied(self) -> None:
        """A zero-argument CONNECT handler is an HTTP handler and is denied."""
        request = make_mocked_request("CONNECT", "/x", app=web.Application())
        request["authenticated"] = True

        class View(ABACMixin, web.View):
            abac_namespace = "item"
            abac_enforce = True

            async def connect(self):
                raise AssertionError("handler must not run")

        with pytest.raises(web.HTTPForbidden):
            await View(request).connect()

    @pytest.mark.asyncio
    async def test_mapped_trace_is_evaluated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """An explicit mapping replaces the automatic denial."""
        pdp = _PDP(_response(PolicyEffect.ALLOW))
        request = make_mocked_request("TRACE", "/x", app=web.Application())
        request["authenticated"] = True
        request.app["abac"] = pdp
        monkeypatch.setattr(decorators, "_abac_eval_context", AsyncMock(return_value=_Context()))

        class View(ABACMixin, web.View):
            abac_namespace = "item"
            abac_enforce = True
            abac_actions = {"TRACE": "trace"}

            async def trace(self):
                return web.Response()

        response = await View(request).trace()
        assert response.status == 200
        assert pdp.evaluate_resource.await_count == 1
        assert pdp.evaluate_resource.await_args.kwargs["action"] == "item:trace"


class TestGuardBehavior:
    """Guard memoization, re-guarding and verb binding."""

    @pytest.mark.asyncio
    async def test_super_call_checked_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A super() call into a guarded parent handler evaluates the decision once."""
        pdp = _PDP(_response(PolicyEffect.ALLOW))
        request = make_mocked_request("GET", "/items/1", app=web.Application())
        request["authenticated"] = True
        request.app["abac"] = pdp
        monkeypatch.setattr(decorators, "_abac_eval_context", AsyncMock(return_value=_Context()))

        class Base(ABACMixin, web.View):
            abac_namespace = "item"
            abac_enforce = True

            async def get(self):
                return web.Response()

        class Child(Base):
            async def get(self):
                return await super().get()

        await Child(request).get()
        assert pdp.evaluate_resource.await_count == 1

    def test_require_action_rejects_guarded_handler(self) -> None:
        """Applying require_action over an already guarded handler raises."""

        with pytest.raises(ValueError):

            class View(ABACMixin, web.View):
                abac_namespace = "item"
                abac_enforce = True

                @require_action("item:other")
                async def get(self):
                    return web.Response()

            require_action("item:x")(View.get)

    @pytest.mark.asyncio
    async def test_wraps_less_decorator_still_guarded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A handler wrapped without functools.wraps is guarded under its verb."""
        pdp = _PDP(_response(PolicyEffect.ALLOW))
        request = make_mocked_request("DELETE", "/items/1", app=web.Application())
        request["authenticated"] = True
        request.app["abac"] = pdp
        monkeypatch.setattr(decorators, "_abac_eval_context", AsyncMock(return_value=_Context()))

        def passthrough(func):
            async def inner(self):
                return await func(self)

            return inner

        class View(ABACMixin, web.View):
            abac_namespace = "item"
            abac_enforce = True

            @passthrough
            async def delete(self):
                return web.Response()

        response = await View(request).delete()
        assert response.status == 200
        assert pdp.evaluate_resource.await_count == 1
        assert pdp.evaluate_resource.await_args.kwargs["action"] == "item:delete"
