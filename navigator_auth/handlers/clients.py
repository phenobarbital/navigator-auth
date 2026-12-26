"""Tenant clients: public collection reads, superuser writes, no deletion (FEAT-133)."""

import re
from typing import Any, Optional

from aiohttp import hdrs, web
from navigator.applications.base import BaseApplication
from navigator.views.model import NotSet

from ..abac.required_policies import require_policy
from ..conf import AUTH_TENANT_CLIENT_MODEL
from ..decorators import first_party_only
from ..exclusions import exclude_methods
from ..models import TenantClient
from .guard_hooks import GuardedModelViewHooks
from .guards import OwnerOrSuperuserGuard
from .handler import ModelHandler
from .redaction import redact_rows, redact_schema

_FILTER_VALUE = re.compile(r"[A-Za-z0-9._-]{1,254}")
_CLIENT_ID = re.compile(r"[0-9]+")


class ClientManager(OwnerOrSuperuserGuard, GuardedModelViewHooks, ModelHandler):
    """Tenant clients: public collection reads, superuser writes, no deletion.

    Attributes:
        model: The TenantClient model class.
        model_name: Configurable model path (AUTH_TENANT_CLIENT_MODEL).
        name: Human-readable name for the handler.
        pk: Primary key column name.
        action_object: ABAC action object prefix.
        owner_column: None means no owner exists; superuser path only.
        policy_name: ABAC policy governing admin access.
        superuser_actions: Actions the admin path may take.
        credential_columns: Columns that must never be serialized.
        public_columns: The serialization allowlist.
        public_filters: Query parameters accepted as filters.
        writable_by_admin: Columns the admin path may update.
        creatable_by_admin: Columns the admin path may set when creating.
        privileged_columns: Columns no CRUD path may write.
    """

    model = TenantClient
    model_name: str = AUTH_TENANT_CLIENT_MODEL
    name: str = "Clients"
    pk: str = "client_id"
    action_object: str = "client"
    owner_column: Optional[str] = None
    policy_name: str = "clients_admin_access"
    superuser_actions = frozenset({"client:read", "client:create", "client:update"})
    credential_columns = frozenset({"client_secret"})
    public_columns = frozenset(
        {
            "client_id",
            "client",
            "client_name",
            "client_slug",
            "subdomain_prefix",
            "is_active",
            "auth_backends",
            "attributes",
            "branding",
            "slideshow",
        }
    )
    public_filters: frozenset[str] = frozenset({"subdomain_prefix", "client_slug"})
    writable_by_admin = frozenset(
        {
            "client_name",
            "description",
            "client_slug",
            "subdomain_prefix",
            "is_active",
            "auth_backends",
            "attributes",
            "branding",
            "slideshow",
            "client_logo_uri",
            "policy_uri",
        }
    )
    creatable_by_admin = writable_by_admin | frozenset({"client"})
    privileged_columns = frozenset({"client_id", "client_uid", "client_secret", "user_id", "created_at", "created_by"})

    @classmethod
    def configure(cls, app: Any = None, path: str = "/api/v1/clients", **kwargs) -> None:
        """Register the routes, the public collection GET and the required policy.

        Args:
            app: The navigator Application or aiohttp Application.
            path: URL path prefix for the routes.
            **kwargs: Passed to the parent configure.
        """
        super().configure(app, path, **kwargs)
        webapp = app.get_app() if isinstance(app, BaseApplication) else app
        if webapp is None:
            return
        exclude_methods(webapp, path, (hdrs.METH_GET,))
        require_policy(webapp, cls.policy_name, path)

    def get_parameters(self) -> list:
        """Return [args, meta, qp, fields] with validated input.

        Validates:
            - id: must be ASCII digits only (if present and non-empty).
            - qp: only public_filters are kept; values must match _FILTER_VALUE.

        Raises:
            web.HTTPBadRequest: Invalid id or filter value.
        """
        args, meta, qp, fields = super().get_parameters()
        # Validate id: drop empty, validate non-empty
        if args.get("id") == "":
            args.pop("id", None)
        elif args.get("id"):
            if not _CLIENT_ID.fullmatch(args["id"]):
                self.error(response={"error": "Invalid primary key"}, status=400)
        # Validate filters: keep only public_filters, validate values
        clean_qp = {}
        for key, value in (qp or {}).items():
            if key in self.public_filters:
                if isinstance(value, str) and _FILTER_VALUE.fullmatch(value):
                    clean_qp[key] = value
                else:
                    self.error(response={"error": "Invalid filter"}, status=400)
        return [args, meta, clean_qp, fields]

    @first_party_only()
    async def _require_first_party(self) -> None:
        """Refuse an OAuth2 client's token; the public collection never calls this."""

    @first_party_only()
    async def put(self) -> web.Response:
        """Create through the guarded base view, first-party only."""
        return await super().put()

    @first_party_only()
    async def post(self) -> web.Response:
        """Write through the guarded base view, first-party only."""
        return await super().post()

    async def _pre_get(self, *args, **kwargs) -> bool:
        """Collection: public. By id: any authenticated user. :meta: superuser rule."""
        params = self.get_args()
        if params.get("meta") or params.get("id"):
            await self._require_first_party()
        if params.get("meta"):
            return await super()._pre_get(*args, **kwargs)
        if params.get("id"):
            await self.acting_user()
        return True

    async def _get_meta_info(self, meta: str, fields: list) -> Optional[web.Response]:
        """Serve ``:meta`` without the credential columns.

        The base view serves ``:meta`` from the raw model schema, which lists them.
        """
        if meta == ":meta":
            return self.json_response(redact_schema(self.model.schema(as_dict=True), self.credential_columns))
        return await super()._get_meta_info(meta, fields)

    @first_party_only()
    async def head(self) -> web.Response:
        """Keep the credential columns out of ``X-Columns``."""
        response = await super().head()
        schema = redact_schema(self.model.schema(as_dict=True), self.credential_columns)
        response.headers["X-Columns"] = f"{list(schema['properties'])!r}"
        return response

    @first_party_only()
    async def patch(self) -> web.Response:
        """Keep the credential columns out of the ``PATCH :meta`` column list."""
        if self.get_args().get("meta") == ":meta":
            await self._pre_patch()
            return self.json_response([name for name in self.model.__fields__ if name not in self.credential_columns])
        return await super().patch()

    async def _model_response(
        self, response: Any, fields: Optional[list] = None, headers: Optional[dict] = None, status: int = 200
    ) -> web.Response:
        """Serialize only public_columns, intersected with fields."""
        if not response:
            return await super()._model_response(response, fields=fields, headers=headers, status=status)
        return self.json_response(redact_rows(response, self.public_columns, fields), headers=headers, status=status)

    async def _put_response(self, result: Any, status: int = 200, fields: Optional[list] = None) -> web.Response:
        """Project the created row(s) before the base response."""
        return await super()._put_response(
            redact_rows(result, self.public_columns, fields), status=status, fields=fields
        )

    async def _post_response(self, result: Any, status: int = 200, fields: Optional[list] = None) -> web.Response:
        """Project the written row(s) before the base response."""
        return await super()._post_response(
            redact_rows(result, self.public_columns, fields), status=status, fields=fields
        )

    async def _patch_response(self, result: Any, status: int = 202) -> web.Response:
        """Project the updated row(s) before the base response."""
        return await super()._patch_response(redact_rows(result, self.public_columns), status=status)

    async def _patch_created_by(self, value: Any, column: Any, **kwargs) -> Any:
        """An update never changes the creator."""
        raise NotSet()

    async def delete(self) -> web.Response:
        """Clients are never deleted through this endpoint."""
        raise web.HTTPMethodNotAllowed(
            hdrs.METH_DELETE, [hdrs.METH_GET, hdrs.METH_HEAD, hdrs.METH_POST, hdrs.METH_PUT, hdrs.METH_PATCH]
        )
