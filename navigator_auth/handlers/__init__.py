from aiohttp import web
from ..conf import AUTH_EXCLUDE_LIST_KEY, SECURITY_CONFIG_HANDLER
from .. import conf as auth_conf
from ..abac.required_policies import require_policy
from .guards import _GRANT_ROLE_POLICY
from .permissions import PermissionHandler
from .users import UserManager, UserSession
from .users.role import UserRoleHandler
from .groups import GroupManager, GroupPermissionManager, UserGroupManager
from .userattrs import UserAccountHandler, UserIdentityHandler
from .user_identities import (
    UserIdentitiesHandler,
    IdentityCredentialHandler,
    IdentityLinkHandler,
    IdentitiesManageView,
)
from .partners import PartnerKeyHandler
from .apikeys import APIKeyHandler
from .recovery.handler import PasswordRecoveryHandler
from .config import ConfigHandler
from .allowed_ips import AllowedIPHandler
from .client_access import ClientAccessHandler
from .session_invalidation import SessionInvalidationHandler
from .mfa import setup_mfa_routes


_GEN_TOKEN_PATH = "/api/v2/user/gen_token/"


async def apply_gen_token_headers(request: web.Request, response: web.StreamResponse) -> None:
    """Forbid caching of every response of the impersonation token routes.

    Registered on ``app.on_response_prepare`` so middleware refusals (CSRF, authentication) carry it too.

    Args:
        request: Current request.
        response: Response about to be sent.
    """
    if request.path.startswith(_GEN_TOKEN_PATH):
        response.headers["Cache-Control"] = "no-store"


## TODO migration of login/logout handlers:
def setup_handlers(app: web.Application, router: web.RouteDef) -> None:
    ### Model permissions:
    router.add_view(r"/api/v1/permissions/{id:.*}", PermissionHandler, name="api_permissions_id")
    router.add_view(r"/api/v1/permissions{meta:\:?.*}", PermissionHandler, name="api_permissions")
    ## Groups:
    GroupManager.configure(app, "/api/v1/groups")
    # User Group:
    UserGroupManager.configure(app, "/api/v1/user_groups")
    GroupPermissionManager.configure(app, "/api/v1/group_permissions")
    UserGroupManager.configure(app, "/api/v1/usergroups")
    ### User Methods:
    # User:
    # Literal role route must precede the generic users view.
    router.add_view(r"/api/v1/users/{id:\d+}/role", UserRoleHandler, name="api_user_role")
    router.add_view("/api/v1/users/sessions/revoke", SessionInvalidationHandler, name="api_users_sessions_revoke")
    UserManager.configure(app, "/api/v1/users")
    # User Account:
    router.add_view(r"/api/v1/user_accounts/{id:.*}", UserAccountHandler, name="api_auth_useraccount_id")
    router.add_view(r"/api/v1/user_accounts{meta:\:?.*}", UserAccountHandler, name="api_auth_useraccount")
    # Partner Key Authentication Management
    router.add_view(r"/api/v1/partner/tokens/{id:.*}", PartnerKeyHandler, name="api_auth_partnerkey_id")
    router.add_view(r"/api/v1/partner/tokens{meta:\:?.*}", PartnerKeyHandler, name="api_auth_partnerkey")
    # API keys: users manage their own, superusers any
    router.add_view(r"/api/v1/api_keys/{id:.*}", APIKeyHandler, name="api_auth_apikeys_id")
    router.add_view(r"/api/v1/api_keys{meta:\:?.*}", APIKeyHandler, name="api_auth_apikeys")
    # User Account:
    router.add_view(r"/api/v1/user_identity/{id:.*}", UserIdentityHandler, name="api_auth_useridentity_id")
    router.add_view(r"/api/v1/user_identity{meta:\:?.*}", UserIdentityHandler, name="api_auth_useridentity")
    ### Identity Vault (linked external credentials):
    # literal segments must be registered before the {identity_id} route.
    router.add_view("/api/v1/user/identities/manage", IdentitiesManageView, name="api_user_identities_manage")
    router.add_view(
        r"/api/v1/user/identities/link/{provider:[a-z0-9_]+}", IdentityLinkHandler, name="api_user_identities_link"
    )
    router.add_view(
        r"/api/v1/user/identities/{provider:[a-z0-9_]+}/credential",
        IdentityCredentialHandler,
        name="api_user_identity_credential",
    )
    router.add_view(
        r"/api/v1/user/identities/{identity_id:[0-9a-fA-F-]{36}}", UserIdentitiesHandler, name="api_user_identities_id"
    )
    router.add_view("/api/v1/user/identities", UserIdentitiesHandler, name="api_user_identities")
    ## ABAC policies the admin paths above evaluate. They fail closed (403)
    ## when the policy is not loaded; the PDP warns about them at startup.
    for label, handler in (
        ("/api/v1/permissions", PermissionHandler),
        ("/api/v1/groups", GroupManager),
        ("/api/v1/user_groups", UserGroupManager),
        ("/api/v1/usergroups", UserGroupManager),
        ("/api/v1/group_permissions", GroupPermissionManager),
        ("/api/v1/users", UserManager),
        ("/api/v1/users/{id}/role", UserRoleHandler),
        ("/api/v1/user_accounts", UserAccountHandler),
        ("/api/v1/partner/tokens", PartnerKeyHandler),
        ("/api/v1/api_keys", APIKeyHandler),
        ("/api/v1/user_identity", UserIdentityHandler),
        ("/api/v1/user/identities", UserIdentitiesHandler),
    ):
        require_policy(app, handler.policy_name, label)
    # Changes touching a protected group (superuser, security_admin, ...).
    for label in ("/api/v1/groups", "/api/v1/user_groups", "/api/v1/usergroups"):
        require_policy(app, _GRANT_ROLE_POLICY, f"{label} (protected groups)")
    ### User Session Methods:
    usr = UserSession()
    router.add_get("/api/v2/user/logout", usr.logout, allow_head=True)
    router.add_delete("/api/v2/user/logout", usr.logout)
    router.add_get("/api/v2/user/session", usr.user_session, allow_head=True)
    router.add_get("/api/v2/user/profile", usr.user_profile, allow_head=True)
    router.add_put("/api/v2/user/in_session", usr.in_session)
    router.add_post("/api/v2/user/set_password", usr.password_change)
    router.add_post("/api/v2/user/password_reset/{userid:.*}", usr.password_reset)
    router.add_post(r"/api/v2/user/invitation/{userid:\d+}", usr.invitation_resend)
    router.add_post("/api/v2/user/gen_token/{userid:.*}", usr.gen_token)
    router.add_delete("/api/v2/user/gen_token/{impersonation_id}", usr.end_token)
    app.on_response_prepare.append(apply_gen_token_headers)

    ## Password Recovery (FEAT-098): three-step, HMAC-signed flow.
    # The literal /confirm segment must be registered before {token}, or
    # "confirm" would be captured as a token (same ordering problem solved
    # above for the identity routes).
    router.add_view("/api/v1/password-recovery/confirm", PasswordRecoveryHandler, name="api_password_recovery_confirm")
    router.add_view(
        r"/api/v1/password-recovery/{token}", PasswordRecoveryHandler, name="api_password_recovery_validate"
    )
    router.add_view("/api/v1/password-recovery", PasswordRecoveryHandler, name="api_password_recovery_request")
    # Legacy aliases: /forgot-password -> step 1, /reset-password -> step 3.
    router.add_view(r"/api/v1/forgot-password", PasswordRecoveryHandler, name="api_forgot_password")
    router.add_view(r"/api/v1/reset-password", PasswordRecoveryHandler, name="api_reset_password")

    ## Invitation set-password page (FEAT-125): anonymous, single-use link.
    # Local import: invitation storage reuses handlers.recovery.store (cycle).
    from ..invitations.handler import ROUTE_NAME, InvitationHandler, apply_invitation_headers

    router.add_view(r"/auth/welcome/{token}", InvitationHandler, name=ROUTE_NAME)
    # AuthHandler seeds the list first; setdefault keeps setup_handlers usable on a bare application.
    app.setdefault(AUTH_EXCLUDE_LIST_KEY, []).append("/auth/welcome/*")
    app.on_response_prepare.append(apply_invitation_headers)

    ## Second factor for BasicAuth (FEAT-106): routes are absent when disabled.
    if auth_conf.AUTH_BASIC_2FA_ENABLED:
        setup_mfa_routes(app, router)

    ## Security: Environment/Config debug (superuser only, GET only):
    ## Disabled by default; enable via SECURITY_CONFIG_HANDLER env flag.
    if SECURITY_CONFIG_HANDLER is True:
        router.add_get("/api/v1/security/config", ConfigHandler, name="api_security_config", allow_head=False)

    ## OAuth2 per-client access gate (FEAT-095 TASK-042, superuser only):
    router.add_view(r"/api/v1/oauth2/clients/{client_uid}/access", ClientAccessHandler, name="api_oauth2_client_access")

    ## Security: Add public IPs to allowed_ips backend (superuser only, POST only):
    router.add_post("/api/v1/security/allowed_ips", AllowedIPHandler, name="api_security_allowed_ips")
