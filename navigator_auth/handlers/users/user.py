from typing import Optional

from asyncdb.models import Model
from navigator.views.model import NotSet
from ...decorators import first_party_only
from ...models import User
from ...conf import AUTH_USER_MODEL, AUTH_USER_VIEW
from ...events import ProfileUpdated, UserCreated, UserUpdated, publish
from ...events.dispatcher import new_trace
from ...events.types import user_fields
from ...security_state.active import forget_user
from ...security_state.store import increment_generation
from ..recovery.handler import PasswordRecoveryHandler
from ..guard_hooks import GuardedModelViewHooks
from ..guards import OwnerOrSuperuserGuard
from ..handler import ModelHandler


@first_party_only()
class UserManager(OwnerOrSuperuserGuard, GuardedModelViewHooks, ModelHandler):
    """User CRUD behind the owner-or-superuser guard (FEAT-107).

    Guard first in the MRO, as ``UserIdentityHandler`` (userattrs.py:363).

    * An owner may PATCH ``writable_by_owner`` on their own row.
    * A policy-approved superuser (``users_admin_access``) may PATCH/POST
      ``writable_by_admin`` and create through PUT with ``creatable_by_admin``.
    * ``privileged_columns`` are writable by NO CRUD path. Flags go through
      ``POST /api/v1/users/{id}/role`` (``users:grant_role``); passwords through
      ``UserSession.password_change`` / ``password_reset``. A user created here
      has no password until a superuser calls ``password_reset``.
    * Reads: a non-superuser sees only their own row.
    """

    model: Model = User
    get_model: Model = AUTH_USER_VIEW
    name: str = "Users"
    model_name: str = AUTH_USER_MODEL
    pk: str = "user_id"

    action_object: str = "user"
    owner_column: Optional[str] = "user_id"
    policy_name: str = "users_admin_access"
    superuser_actions = frozenset({"user:read", "user:create", "user:update", "user:delete"})
    writable_by_owner = frozenset({"first_name", "last_name", "display_name", "title", "avatar", "timezone"})
    writable_by_admin = writable_by_owner | frozenset({"is_active", "email", "alt_email"})
    #: username is set once, at creation, and never updated.
    creatable_by_admin = writable_by_admin | frozenset({"username"})
    privileged_columns = frozenset(
        {"is_superuser", "user_role", "is_staff", "password", "userid", "user_id", "created_at", "last_login"}
    )

    def required_by_put(self):
        """PUT creates on this base (navigator model.py:996-1007): subset creatable_by_admin."""
        return ["first_name", "last_name", "username", "email"]

    def required_by_post(self):
        """POST is an admin upsert (approved for create AND update): subset writable_by_admin."""
        return ["first_name", "last_name", "display_name"]

    async def _del_primary_data(self, args: dict):
        """Authorize the DELETE, then refuse deleting the acting user's own account.

        Account deletion through generic CRUD is destructive and can lock out
        the last administrator, so nobody (owner or admin) may remove their own
        row here (issue:36eea6f94200).
        """
        objid = await super()._del_primary_data(args)
        user_id, _ = await self.acting_user()
        if str(objid) == str(user_id):
            await self.audit_decision("user:delete", False, user_id, "self-delete through CRUD is not allowed")
            self._refuse()
        return objid

    @staticmethod
    def _event_rows(result):
        """Normalize a single or bulk write result into rows."""
        if isinstance(result, (list, tuple)):
            return result
        return (result,)

    async def _publish_created(self, result) -> None:
        """Publish one creation event per inserted row."""
        actor_id, _ = await self.acting_user()
        for row in self._event_rows(result):
            fields = user_fields(row)
            if fields:
                publish(
                    self.request.app,
                    # LifecycleEvent supplies trace_context. CI lints without navigator-eventbus.
                    # pylint: disable-next=unexpected-keyword-arg
                    UserCreated(trace_context=new_trace(), created_by=actor_id, **fields),
                )

    async def _put_response(self, result, status: int = 200, fields: list = None):
        """Emit one creation event per successful insert, preserving the response."""
        if status == 201:
            try:
                await self._publish_created(result)
            except Exception as exc:
                self.logger.warning("Unable to publish user creation event: %s", type(exc).__name__)
        return await super()._put_response(result, status=status, fields=fields)

    async def _post_response(self, result, status: int = 200, fields: list = None):
        """Emit creation or update after a successful POST."""
        if status == 202:
            await self._revoke_if_disabled(result)
        try:
            if status == 201:
                await self._publish_created(result)
            elif status == 202:
                await self._publish_update(result)
        except Exception as exc:
            self.logger.warning("Unable to publish user write event: %s", type(exc).__name__)
        return await super()._post_response(result, status=status, fields=fields)

    async def _patch_response(self, result, status: int = 202):
        """Emit an update after a successful PATCH."""
        if status == 202:
            await self._revoke_if_disabled(result)
            try:
                await self._publish_update(result)
            except Exception as exc:
                self.logger.warning("Unable to publish user update event: %s", type(exc).__name__)
        return await super()._patch_response(result, status=status)

    async def _revoke_if_disabled(self, result) -> None:
        """Kill the sessions and tokens of every user this write disabled.

        Best effort: the auth middleware already refuses a disabled user, so a
        revocation failure is logged and does not fail the write.
        """
        if "is_active" not in (self._guard_write_keys or ()):
            return
        for row in self._event_rows(result):
            fields = user_fields(row)
            if not fields:
                continue
            app = self.request.app
            forget_user(app, fields["user_id"])
            if fields.get("is_active") is not False:
                continue
            try:
                async with await app["authdb"].acquire() as conn:
                    await increment_generation(conn, fields["user_id"])
                await PasswordRecoveryHandler.session_revoker().revoke_user(self.request, fields, strict=True)
            except Exception as exc:  # pylint: disable=W0703
                self.logger.error(
                    "Unable to revoke credentials of disabled user %s: %s", fields["user_id"], type(exc).__name__
                )

    async def _publish_update(self, result) -> None:
        """Publish the owner profile or administrative update event."""
        actor_id, _ = await self.acting_user()
        changed_fields = tuple(sorted(self._guard_write_keys or ()))
        for row in self._event_rows(result):
            fields = user_fields(row)
            if not fields:
                continue
            event_type = ProfileUpdated if fields["user_id"] == actor_id else UserUpdated
            publish(
                self.request.app,
                event_type(
                    trace_context=new_trace(),
                    actor_user_id=actor_id,
                    changed_fields=changed_fields,
                    **fields,
                ),
            )

    async def _set_created_by(self, value, column, **kwargs):
        return await self.get_userid(session=self._session)

    async def _set_display_name(self, value, column, **kwargs):
        data = kwargs.get("data")
        if not value:
            try:
                return f"{data['first_name']} {data['last_name']}"
            except (KeyError, TypeError) as exc:
                raise NotSet(f"{exc}") from exc
        return value
