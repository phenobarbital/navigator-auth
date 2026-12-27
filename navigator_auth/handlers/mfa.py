"""Second-factor HTTP surface (FEAT-106, spec §3 Module 10).

Only ``verify()`` turns a factor into a session. Every verification and resend
runs under the per-user PostgreSQL advisory lock (MfaSecurity.user_lock), held
through session creation, so it serializes with every MFA security transition.
Codes, challenge tokens and device tokens are never logged (AC14).
"""

import logging
import functools
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, Optional

from aiohttp import web
from asyncdb.exceptions import NoDataFound

from navigator_auth.authorizations._client_ip import limiter_client_ip, parse_proxies
from navigator_auth.conf import ALLOWED_IP_TRUSTED_PROXIES, AUTH_EXCLUDE_LIST_KEY, AUTH_OTP_CHALLENGE_TTL
from navigator_auth.abac.required_policies import require_policy
from navigator_auth.decorators import first_party_only, policy_allows
from navigator_auth.exceptions import IdentityStoreUnavailable, InvalidAuth, MFARefused, UserNotFound
from navigator_auth.libs.passwords import run_password_work
from navigator_auth.mfa.login import SecondFactorGate, VerifyRefused
from navigator_auth.mfa.exceptions import MfaStorageError
from navigator_auth.mfa.services import MFA_APP_KEY, MfaServices, mfa_services_lease
from navigator_auth.mfa.notify import notify_security_event
from navigator_auth.mfa.state import usable_email
from navigator_auth.mfa.store import ENROLLMENT_TTL
from navigator_auth.mfa.types import (
    MFA_DEVICE_TOKEN_KEY,
    EnrollmentAuthorization,
    MfaAuditEntry,
    MfaSecurityNotice,
    MfaState,
    PROVIDER_EMAIL,
    PROVIDER_TOTP,
    MfaChallenge,
)
from navigator_auth.responses import JSONResponse
from navigator_session import AUTH_SESSION_OBJECT, get_session

logger = logging.getLogger("navigator.auth.mfa")

MFA_PREFIX = "/auth/mfa"
#: ABAC policy gating the admin disenroll route (``mfa:disenroll``).
MFA_ADMIN_POLICY = "mfa_admin_access"
NO_STORE = {"Cache-Control": "no-store"}


def _error(code: str, status: int, **extra: Any) -> web.Response:
    """Return a uniform JSON error without sensitive values."""
    return JSONResponse({"error": code, **extra}, status=status, headers=NO_STORE)


async def _json_body(request: web.Request) -> dict:
    """Return the JSON object body, or an empty dict for anything else."""
    try:
        body = await request.json()
    except Exception:  # pylint: disable=W0718 -- malformed JSON is an invalid request.
        return {}
    return body if isinstance(body, dict) else {}


_TRUSTED_PROXIES = parse_proxies(ALLOWED_IP_TRUSTED_PROXIES)


def _remote(request: web.Request) -> str:
    """Return the client IP the MFA limiter keys on, honouring trusted proxies."""
    return limiter_client_ip(request, _TRUSTED_PROXIES)


def _with_mfa_services(
    method: Callable[..., Awaitable[web.Response]],
) -> Callable[..., Awaitable[web.Response]]:
    """Hold an MFA services lease for the whole handler invocation."""

    @functools.wraps(method)
    async def wrapper(self: Any, request: web.Request) -> web.Response:
        # Older endpoint test doubles used a lightweight service namespace before
        # TASK-173 introduced leases. Real services always take the leased path.
        try:
            slot = request.app.get(MFA_APP_KEY) if request.app is not None else None
            current = getattr(slot, "services", None)
            if current is not None and not isinstance(current, MfaServices):
                return await method(self, request, current)
            async with mfa_services_lease(request.app) as services:
                return await method(self, request, services)
        except MFARefused as err:
            return JSONResponse(err.payload(), status=err.status, headers=NO_STORE)
        except MfaStorageError:
            return _error("mfa_unavailable", 503)

    return wrapper


def setup_mfa_routes(app: web.Application, router: Any) -> None:
    """Register the sessionless MFA challenge and verification routes."""
    handler = MfaHandler()
    router.add_post(f"{MFA_PREFIX}/challenge", handler.challenge, name="mfa_challenge")
    router.add_post(f"{MFA_PREFIX}/verify", handler.verify, name="mfa_verify")
    excluded = app[AUTH_EXCLUDE_LIST_KEY]
    for path in (f"{MFA_PREFIX}/challenge", f"{MFA_PREFIX}/verify"):
        if path not in excluded:
            excluded.append(path)
    management = first_party_only()
    router.add_post(f"{MFA_PREFIX}/totp/enroll", management(handler.enroll_totp), name="mfa_totp_enroll")
    router.add_post(f"{MFA_PREFIX}/totp/confirm", management(handler.confirm_totp), name="mfa_totp_confirm")
    router.add_delete(f"{MFA_PREFIX}/totp", management(handler.disenroll_totp), name="mfa_totp_disenroll")
    router.add_post(f"{MFA_PREFIX}/backup-codes", management(handler.backup_codes), name="mfa_backup_codes")
    # Session-only, read-only; NOT in AUTH_EXCLUDE_LIST_KEY.
    router.add_get(f"{MFA_PREFIX}/status", management(handler.status), name="mfa_status", allow_head=False)
    # Registered AFTER the literal /totp DELETE; NOT in AUTH_EXCLUDE_LIST_KEY.
    router.add_delete(rf"{MFA_PREFIX}/{{user_id:\d+}}", management(handler.admin_disenroll), name="mfa_admin_disenroll")
    require_policy(app, MFA_ADMIN_POLICY, f"DELETE {MFA_PREFIX}/{{user_id}}")


class MfaHandler:
    """Challenge resend and verification (management routes added by TASK-141/142)."""

    @_with_mfa_services
    async def verify(self, request: web.Request, services: Optional[MfaServices]) -> web.Response:
        """POST /auth/mfa/verify through the shared second-factor gate."""
        if services is None or not services.available:
            return _error("mfa_unavailable", 503)
        body = await _json_body(request)

        async def _issue(user: Any, extra: dict) -> dict:
            """Open the Basic session inside the gate's user lock."""
            return await services.backend.open_session(request, user, extra={"auth_method": "basic", **extra})

        try:
            result = await SecondFactorGate(services).verify(
                request,
                body.get("challenge"),
                body.get("provider"),
                body.get("code"),
                _issue,
                remember_device=bool(body.get("remember_device")),
                device_label=str(body.get("device_label") or ""),
            )
        except VerifyRefused as err:
            return _error(err.code, err.status, **err.extra)
        except web.HTTPException:
            raise
        except Exception as err:  # pylint: disable=W0718 -- security dependencies fail closed.
            logger.error("MFA verify: refused, dependency failure: %s", type(err).__name__)
            return _error("mfa_unavailable", 503)
        session = result.session
        if result.device is not None:
            session[MFA_DEVICE_TOKEN_KEY] = result.device
        guard = getattr(services.backend, "_login_guard", None)
        if guard is not None:
            await guard.second_factor_completed(body["challenge"])
        return await request.app["auth"].finalize_login(request, session)

    async def _session_user(self, request: web.Request, services: Optional[MfaServices]) -> tuple[Any, Any, Any]:
        """Return MFA services, the live session, and its fresh user record."""
        if services is None or not services.available:
            raise web.HTTPServiceUnavailable(text='{"error": "mfa_unavailable"}', content_type="application/json")
        if not request.get("authenticated", False):
            raise web.HTTPUnauthorized(text='{"error": "session_required"}', content_type="application/json")
        session = await get_session(request, new=False)
        if session is None:
            raise web.HTTPUnauthorized(text='{"error": "session_required"}', content_type="application/json")
        session_data = session.get(AUTH_SESSION_OBJECT, {}) if hasattr(session, "get") else {}
        user_id = getattr(getattr(request, "user", None), "user_id", None) or session_data.get("user_id")
        if user_id is None:
            raise web.HTTPUnauthorized(text='{"error": "session_required"}', content_type="application/json")
        try:
            record = await services.backend._idp.user_from_id(int(user_id))
        except IdentityStoreUnavailable as err:
            raise MfaStorageError("MFA account lookup unavailable") from err
        except UserNotFound as err:
            # Older IdPs wrap dependency errors in UserNotFound. Only missing rows invalidate a session.
            if err.__cause__ is not None and not isinstance(err.__cause__, NoDataFound):
                raise MfaStorageError("MFA account lookup unavailable") from err
            raise web.HTTPUnauthorized(text='{"error": "session_required"}', content_type="application/json")
        return services, session, record

    @staticmethod
    async def _fresh_password_ok(services: Any, record: Any, password: Optional[str]) -> bool:
        """Check the password supplied in this request against the stored hash, off the event loop."""
        if not password:
            return False
        try:
            stored = record["password"] if isinstance(record, dict) else getattr(record, "password", None)
            username = record.get("username") if isinstance(record, dict) else getattr(record, "username", None)
            return await run_password_work(
                services.backend._idp.check_password, stored, password, login=username
            )
        except (InvalidAuth, ValueError, TypeError, AttributeError):
            return False

    async def _strong_factor_proof(
        self, request: web.Request, services: Any, session: Any, record: Any, body: dict
    ) -> bool:
        """Accept current TOTP, an unused backup code, or a fresh passkey session."""
        uid = int(record["user_id"] if isinstance(record, dict) else getattr(record, "user_id"))
        code = body.get("code")
        if code and await services.providers[PROVIDER_TOTP].verify(request, record, code):
            return True
        backup_code = body.get("backup_code")
        if backup_code and await services.backup_codes.consume(uid, backup_code):
            return True
        session_data = session.get(AUTH_SESSION_OBJECT, {}) if hasattr(session, "get") else {}
        created = getattr(session, "created", 0)
        return (
            session_data.get("auth_method") == "passkey" and int(time.time()) - int(created) <= AUTH_OTP_CHALLENGE_TTL
        )

    async def _security_context(self, services: Any, record: Any, conn: Any) -> tuple[Any, MfaState, bool, str]:
        """Return policy, state, strong-factor status, and the current context digest."""
        evaluation = await services.evaluate(record, conn=conn)
        return evaluation.policy, evaluation.state, evaluation.has_strong_factor, evaluation.context_digest

    async def _revalidate(
        self, request: web.Request, services: MfaServices, conn: Any, token: str, record: MfaChallenge
    ) -> tuple[Any, Any] | web.Response:
        """Adapt the resend endpoint to the shared gate revalidation helper."""
        try:
            return await SecondFactorGate(services)._revalidate(conn, token, record)
        except VerifyRefused as err:
            return _error(err.code, err.status, **err.extra)

    @_with_mfa_services
    async def challenge(self, request: web.Request, services: Optional[MfaServices]) -> web.Response:
        """POST /auth/mfa/challenge resends an email OTP without resetting expiry or attempts."""
        if services is None or not services.available:
            return _error("mfa_unavailable", 503)
        token = (await _json_body(request)).get("challenge")
        if not isinstance(token, str) or not token:
            return _error("invalid_request", 400)
        try:
            preview = await services.store.peek(token)
            if preview is None:
                return _error("invalid_challenge", 401)
            async with services.security.user_lock(preview.user_id) as conn:
                record = await services.store.peek(token)
                if record is None:
                    return _error("invalid_challenge", 401)
                revalidated = await self._revalidate(request, services, conn, token, record)
                if isinstance(revalidated, web.Response):
                    return revalidated
                user, evaluation = revalidated
                if not await services.user_limiter.check(str(record.user_id)) or not await services.ip_limiter.check(
                    _remote(request)
                ):
                    return _error("rate_limited", 429)
                if PROVIDER_EMAIL in record.providers and PROVIDER_EMAIL in evaluation.providers:
                    issued = await services.providers[PROVIDER_EMAIL].challenge(request, user)
                    if await services.store.replace_email_code(token, issued["code_hash"]) is None:
                        return _error("invalid_challenge", 401)
                expires_in = await services.store.remaining_ttl(token)
        except web.HTTPException:
            raise
        except Exception as err:  # pylint: disable=W0718 -- security dependencies fail closed.
            logger.error("MFA challenge resend: refused, dependency failure: %s", type(err).__name__)
            return _error("mfa_unavailable", 503)
        return JSONResponse({"status": "accepted", "expires_in": expires_in}, status=202, headers=NO_STORE)

    @_with_mfa_services
    async def enroll_totp(self, request: web.Request, services: Optional[MfaServices]) -> web.Response:
        """Start a pending, session-bound TOTP enrolment."""
        services, session, record = await self._session_user(request, services)
        body = await _json_body(request)
        uid = int(record["user_id"] if isinstance(record, dict) else getattr(record, "user_id"))
        if not await services.user_limiter.check(f"mgmt:{uid}") or not await services.ip_limiter.check(
            _remote(request)
        ):
            return _error("rate_limited", 429)
        if not await self._fresh_password_ok(services, record, body.get("password")):
            return _error("invalid_credentials", 403)
        try:
            if await services.state.has_strong_factor(record) and not await self._strong_factor_proof(
                request, services, session, record, body
            ):
                return _error("strong_factor_proof_required", 403)
            async with services.security.user_lock(uid) as conn:
                policy, state, _, digest = await self._security_context(services, record, conn)
                version = await services.security.current_version(conn, uid)
                authorization = EnrollmentAuthorization(
                    user_id=uid,
                    session_id=session.session_id,
                    security_version=version,
                    context_digest=digest,
                    expires_at=datetime.now(timezone.utc) + timedelta(seconds=ENROLLMENT_TTL),
                )
                payload = await services.providers[PROVIDER_TOTP].start_enrollment(record, authorization)
                await services.security.write_audit(
                    conn,
                    MfaAuditEntry(
                        actor_user_id=uid,
                        target_user_id=uid,
                        org_id=policy.org_id or None,
                        action="totp_enroll_start",
                        old_state=state.value,
                        new_state=state.value,
                        method="totp",
                        outcome="pending",
                    ),
                )
            return JSONResponse(payload, status=201, headers=NO_STORE)
        except MfaStorageError:
            return _error("mfa_unavailable", 503)

    @_with_mfa_services
    async def confirm_totp(self, request: web.Request, services: Optional[MfaServices]) -> web.Response:
        """Confirm a pending TOTP seed and atomically install it."""
        services, session, record = await self._session_user(request, services)
        body = await _json_body(request)
        token, code = body.get("enrollment_token"), body.get("code")
        if not isinstance(token, str) or not token or not isinstance(code, str) or not code:
            return _error("invalid_body", 400)
        uid = int(record["user_id"] if isinstance(record, dict) else getattr(record, "user_id"))
        if not await services.user_limiter.check(f"enroll:{uid}") or not await services.ip_limiter.check(
            _remote(request)
        ):
            return _error("rate_limited", 429)
        try:
            async with services.security.user_lock(uid) as conn:
                policy, old_state, _, digest = await self._security_context(services, record, conn)
                result = await services.providers[PROVIDER_TOTP].confirm_enrollment_result(
                    record, code, token, session.session_id, conn=conn, context_digest=digest
                )
                if not result.confirmed:
                    raise _EnrollmentFailed(result.attempts_remaining)
                await services.security.bump_version(conn, uid)
                await services.trusted_devices.revoke_all(uid, "totp_enrolled", conn=conn)
                codes = None
                if await services.backup_codes.remaining(uid, conn=conn) == 0:
                    codes = await services.backup_codes.generate(uid, conn=conn)
                await services.security.write_audit(
                    conn,
                    MfaAuditEntry(
                        actor_user_id=uid,
                        target_user_id=uid,
                        org_id=policy.org_id or None,
                        action="totp_confirm",
                        old_state=old_state.value,
                        new_state="totp",
                        method="totp",
                        outcome="success",
                    ),
                )
            payload = {"status": "confirmed"}
            if codes:
                payload["backup_codes"] = codes
            return JSONResponse(payload, status=200, headers=NO_STORE)
        except _EnrollmentFailed as err:
            if err.remaining < 0:
                return _error("invalid_enrollment", 400)
            return _error("invalid_code", 400, attempts_remaining=max(err.remaining, 0))
        except MfaStorageError:
            return _error("mfa_unavailable", 503)

    @_with_mfa_services
    async def disenroll_totp(self, request: web.Request, services: Optional[MfaServices]) -> web.Response:
        """Disenrol TOTP after fresh password and proof; guard the last factor under the lock (AC20)."""

        services, session, record = await self._session_user(request, services)
        body = await _json_body(request)
        uid = int(record["user_id"] if isinstance(record, dict) else getattr(record, "user_id"))
        if not await services.user_limiter.check(f"mgmt:{uid}") or not await services.ip_limiter.check(
            _remote(request)
        ):
            return _error("rate_limited", 429)
        if not await self._fresh_password_ok(services, record, body.get("password")):
            return _error("invalid_credentials", 403)
        try:
            if not await services.providers[PROVIDER_TOTP].is_enrolled(record):
                return _error("not_enrolled", 404)
            proof = body.get("code")
            valid = bool(proof and await services.providers[PROVIDER_TOTP].verify(request, record, proof))
            if not valid and body.get("backup_code"):
                valid = await services.backup_codes.consume(uid, body["backup_code"])
        except MfaStorageError:
            return _error("mfa_unavailable", 503)
        if not valid:
            return _error("strong_factor_proof_required", 403)
        try:
            async with services.security.user_lock(uid) as conn:
                policy, old_state, _, _ = await self._security_context(services, record, conn)
                if await services.state.requires_strong_factor(record, policy) and (
                    await services.state.passkey_count(uid, conn=conn) == 0
                ):
                    raise _StrongFactorRequired()
                await services.providers[PROVIDER_TOTP].disenroll(record, conn=conn)
                await services.backup_codes.invalidate_all(uid, conn=conn)
                await services.security.bump_version(conn, uid)
                await services.trusted_devices.revoke_all(uid, "totp_disenrolled", conn=conn)
                await services.security.write_audit(
                    conn,
                    MfaAuditEntry(
                        actor_user_id=uid,
                        target_user_id=uid,
                        org_id=policy.org_id or None,
                        action="totp_disenroll",
                        old_state=old_state.value,
                        new_state="none",
                        method="totp",
                        outcome="success",
                    ),
                )
            await notify_security_event(
                MfaSecurityNotice(
                    email=usable_email(record),
                    display_name=str(getattr(record, "display_name", "") or ""),
                    username=str(getattr(record, "username", uid)),
                    event="totp_disenrolled",
                    occurred_at=datetime.now(timezone.utc),
                    actor=None,
                )
            )
            return JSONResponse({"status": "disenrolled"}, status=200, headers=NO_STORE)
        except _StrongFactorRequired:
            return _error("strong_factor_required", 409)
        except MfaStorageError:
            return _error("mfa_unavailable", 503)

    @_with_mfa_services
    async def backup_codes(self, request: web.Request, services: Optional[MfaServices]) -> web.Response:
        """Generate replacement backup codes after a fresh strong-factor proof (AC19)."""
        services, session, record = await self._session_user(request, services)
        body = await _json_body(request)
        uid = int(record["user_id"] if isinstance(record, dict) else getattr(record, "user_id"))
        if not await services.user_limiter.check(f"mgmt:{uid}") or not await services.ip_limiter.check(
            _remote(request)
        ):
            return _error("rate_limited", 429)
        if not await self._fresh_password_ok(services, record, body.get("password")):
            return _error("invalid_credentials", 403)
        try:
            if not await services.state.has_strong_factor(record):
                return _error("strong_factor_required", 403)
            if not await self._strong_factor_proof(request, services, session, record, body):
                return _error("strong_factor_proof_required", 403)
        except MfaStorageError:
            return _error("mfa_unavailable", 503)
        try:
            async with services.security.user_lock(uid) as conn:
                policy, state, _, _ = await self._security_context(services, record, conn)
                codes = await services.backup_codes.generate(uid, conn=conn)
                await services.security.write_audit(
                    conn,
                    MfaAuditEntry(
                        actor_user_id=uid,
                        target_user_id=uid,
                        org_id=policy.org_id or None,
                        action="backup_codes_regenerate",
                        old_state=state.value,
                        new_state=state.value,
                        method="backup",
                        outcome="success",
                    ),
                )
            return JSONResponse({"backup_codes": codes, "count": len(codes)}, status=201, headers=NO_STORE)
        except MfaStorageError:
            return _error("mfa_unavailable", 503)

    @_with_mfa_services
    async def status(self, request: web.Request, services: Optional[MfaServices]) -> web.Response:
        """GET /auth/mfa/status — read-only second-factor summary of the session's own user.

        Lets a client render a "Security" page without guessing from refusals: whether a
        TOTP is confirmed, how many passkeys and unused backup codes exist, how many
        trusted devices are live, and the effective tenant policy. Changes nothing, takes
        no lock, consumes no limiter budget, and never returns a seed, code, token,
        organization id or context digest.

        Returns:
            ``200`` with the summary; ``401`` without a session; ``503 mfa_unavailable``
            when MFA storage cannot be read.
        """
        services, _, record = await self._session_user(request, services)
        uid = int(record["user_id"] if isinstance(record, dict) else getattr(record, "user_id"))
        try:
            # Built from the read primitives, NOT services.evaluate(): evaluate() runs the
            # login state machine, which refuses an enforced superuser without a strong
            # factor -- exactly the user who most needs this page to enrol one.
            async with await services.db_pool.acquire() as conn:
                policy = await services.resolver.effective(record, conn=conn)
                facts = await services.state.factor_facts(record, conn=conn)
                passkeys = await services.state.passkey_count(uid, conn=conn)
                backup_remaining = await services.backup_codes.remaining(uid, conn=conn)
            trusted = await services.trusted_devices.list_active(uid)
            required = await services.state.requires_strong_factor(record, policy)
        except MfaStorageError:
            return _error("mfa_unavailable", 503)
        return JSONResponse(
            {
                "totp": facts.totp_confirmed,
                "passkeys": passkeys,
                "has_strong_factor": facts.has_strong_factor,
                "backup_codes_remaining": backup_remaining,
                "trusted_devices": len(trusted),
                "policy": {"mode": policy.mode.value, "remember_days": policy.remember_days},
                "strong_factor_required": required,
                # True when a password login is refused until a TOTP or passkey is registered.
                "login_blocked": required and not facts.has_strong_factor,
            },
            status=200,
            headers=NO_STORE,
        )

    async def _audit_denied(self, services: Any, actor_id: int, target_id: int, reason: str) -> None:
        """Durable record of a refused admin disenrolment. Best effort: never changes the response."""
        try:
            async with services.security.user_lock(target_id) as conn:
                await services.security.write_audit(
                    conn,
                    MfaAuditEntry(
                        actor_user_id=actor_id,
                        target_user_id=target_id,
                        org_id=None,
                        action="admin_disenroll",
                        method="admin",
                        outcome="denied",
                        detail={"reason": reason},
                    ),
                )
        except Exception as err:  # pylint: disable=W0718 -- a denial stays a 403.
            logger.warning("MFA admin disenroll: denial audit not written: %s", type(err).__name__)

    @_with_mfa_services
    async def admin_disenroll(self, request: web.Request, services: Optional[MfaServices]) -> web.Response:
        """DELETE /auth/mfa/{user_id} -- switch a user's OTP off and nothing else (AC16, AC26).

        Gated by ABAC ``mfa:disenroll`` (policy ``mfa_admin_access``) AND tenant
        ownership. Disables TOTP, invalidates backup codes (D21), bumps the security
        version, revokes trusted devices, audits, then notifies the target.
        """
        services, _, actor = await self._session_user(request, services)
        actor_id = int(actor["user_id"] if isinstance(actor, dict) else getattr(actor, "user_id"))
        target_id = int(request.match_info["user_id"])
        if target_id == actor_id:
            await self._audit_denied(services, actor_id, target_id, "self_target")
            return _error("self_disenroll_forbidden", 403)
        allowed, reason, _ = await policy_allows(
            MFA_ADMIN_POLICY, request, action="mfa:disenroll", resource=request.path
        )
        if not allowed:
            await self._audit_denied(services, actor_id, target_id, f"abac: {reason}")
            return _error("forbidden", 403)
        try:
            actor_orgs = set(await services.resolver.memberships(actor_id))
            target_orgs = set(await services.resolver.memberships(target_id))
        except MfaStorageError:
            return _error("mfa_unavailable", 503)
        if not target_orgs or not target_orgs <= actor_orgs:
            await self._audit_denied(services, actor_id, target_id, "foreign_tenant")
            return _error("forbidden", 403)
        try:
            record = await services.backend._idp.user_from_id(target_id)
        except UserNotFound:
            return _error("not_found", 404)
        try:
            async with services.security.user_lock(target_id) as conn:
                old = "totp" if await services.state.totp_confirmed(target_id, conn=conn) else "none"
                await services.providers[PROVIDER_TOTP].disenroll(record, conn=conn)
                dropped = await services.backup_codes.invalidate_all(target_id, conn=conn)
                await services.security.bump_version(conn, target_id)
                revoked = await services.trusted_devices.revoke_all(target_id, "admin_disenroll", conn=conn)
                await services.security.write_audit(
                    conn,
                    MfaAuditEntry(
                        actor_user_id=actor_id,
                        target_user_id=target_id,
                        org_id=min(target_orgs),
                        action="admin_disenroll",
                        old_state=old,
                        new_state="none",
                        method="admin",
                        outcome="success",
                        detail={
                            "orgs": sorted(target_orgs),
                            "backup_codes_invalidated": dropped,
                            "devices_revoked": revoked,
                        },
                    ),
                )
        except MfaStorageError:
            return _error("mfa_unavailable", 503)

        def _read(source: Any, name: str, default: Any) -> Any:
            """Read a field from a dict-like or attribute-style user record."""
            if isinstance(source, dict):
                return source.get(name, default)
            return getattr(source, name, default)

        await notify_security_event(
            MfaSecurityNotice(
                email=usable_email(record),
                display_name=str(_read(record, "display_name", "") or ""),
                username=str(_read(record, "username", target_id)),
                event="admin_disenrolled",
                occurred_at=datetime.now(timezone.utc),
                actor=str(_read(actor, "username", actor_id)),
            )
        )
        return JSONResponse({"status": "disenrolled", "user_id": target_id}, status=200, headers=NO_STORE)


class _EnrollmentFailed(Exception):
    """Internal rollback sentinel for failed enrollment confirmation."""

    def __init__(self, remaining: int) -> None:
        self.remaining = remaining


class _StrongFactorRequired(Exception):
    """Internal rollback sentinel when TOTP removal would leave no strong factor (AC20)."""
