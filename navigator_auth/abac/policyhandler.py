from typing import Mapping, Optional
from aiohttp import web
from datamodel import BaseModel
from navigator_auth.handlers.guards import OwnerOrSuperuserGuard
from navigator_auth.handlers.model import ModelHandler
from navigator_auth.abac.storages.pg import ModelPolicy
from navigator_auth.abac.decorators import groups_protected


class PolicyHandler(OwnerOrSuperuserGuard, ModelHandler):
    """
    CRUD Handler for ABAC Policies, guarded with separate read and write policies.
    """
    model: BaseModel = ModelPolicy
    model_name: str = "policies"
    name: str = "Policies"
    pk: str = "policy_id"

    owner_column: Optional[str] = None
    requires_superuser: bool = False
    policy_name: str = "abac_policies_admin_access"
    action_policies: Mapping[str, str] = {
        action: "abac_policies_write_access"
        for action in ("policy:create", "policy:update", "policy:delete")
    }
    superuser_actions: frozenset = frozenset({"policy:read", *action_policies})
    privileged_columns: frozenset = frozenset({"policy_id", "created_at", "updated_at"})
    writable_by_admin: frozenset = frozenset({
        "policy_type", "name", "resource", "actions", "method", "effect", "groups",
        "context", "environment", "objects", "objects_attr", "description", "enforcing",
        "priority", "org_id", "client_id", "scopes", "enabled",
    })

    async def _client_keys(self) -> frozenset:
        """Return raw object keys of the JSON body, or raise 400."""
        try:
            data = await self.json_data()
        except Exception:  # pylint: disable=W0703
            data = None
        if not isinstance(data, dict):
            self.error(response={"error": "A JSON object body is required"}, status=400)
        return frozenset(data)

    async def head(self) -> web.Response:
        """Authorize read before model dispatch."""
        await self.authorize_row("policy:read", None)
        return await super().head()

    async def get(self) -> web.Response:
        """Authorize read before model dispatch."""
        await self.authorize_row("policy:read", None)
        return await super().get()

    async def put(self) -> web.Response:
        """Authorize create before model dispatch."""
        keys = await self._client_keys()
        await self.authorize_row("policy:create", None, payload=keys, creating=True)
        return await super().put()

    async def patch(self) -> web.Response:
        """Authorize update before model dispatch."""
        keys = await self._client_keys()
        await self.authorize_row("policy:update", None, payload=keys)
        return await super().patch()

    async def post(self) -> web.Response:
        """Authorize create and update before model dispatch."""
        keys = await self._client_keys()
        await self.authorize_row("policy:create", None, payload=keys, creating=True)
        await self.authorize_row("policy:update", None, payload=keys)
        return await super().post()

    async def delete(self) -> web.Response:
        """Authorize delete before model dispatch."""
        await self.authorize_row("policy:delete", None)
        return await super().delete()

    @groups_protected(groups=['superuser'])
    async def reload(self, request: web.Request) -> web.Response:
        """Hot-reload policies from Storage."""
        pdp = request.app.get('abac')
        if not pdp:
            return self.error(
                reason="ABAC System is not Installed.",
                status=503
            )
        try:
            count = await pdp.reload_policies()
            return self.json_response(
                response={
                    "message": "Policies reloaded successfully",
                    "reloaded": count
                },
                status=202
            )
        except Exception as exc:
            return self.error(
                reason=f"Failed to reload policies: {exc}",
                status=500
            )
