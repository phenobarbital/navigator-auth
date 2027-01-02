from typing import List, Optional, Union, Any, Tuple
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import asyncio
import contextlib
from aiohttp import web
from navconfig.logging import logger
from navigator_session import SessionData
from navigator_auth.conf import (
    AUTH_SESSION_OBJECT,
    ABAC_RELOAD_INTERVAL,
    ABAC_TENANT_SQL_FILTERING,
    ABAC_DEBUG_AUTHORIZATION,
    POLICY_STORAGE_DIR,
)
from navigator_auth.exceptions import PolicyReloadError
from .policies import (
    Policy,
    PolicyEffect,
    PolicyResponse,
)
from .policies.adapter import PolicyAdapter
from .policies.abstract import AbstractPolicy
from .policies.evaluator import PolicyEvaluator, PolicyIndex
from .policies.resource_policy import ResourcePolicy
from .policies.resources import CredentialSubjectError, ResourceType
from .errors import PreconditionFailed, AccessDenied
from .context import EvalContext
from .guardian import Guardian, PEP
from .policyhandler import PolicyHandler, PolicyReloadView
from .storages.abstract import AbstractStorage
from .storages.yaml_storage import YAMLStorage
from .required_policies import require_policy, required_policies
from .audit import AuditContext, AuditLog, _audit_context
from .middleware import abac_middleware
from ..middlewares.protected_paths import install_protected_paths

# Maximum number of per-tenant evaluator instances kept in the LRU.
_TENANT_EVALUATOR_LRU_SIZE = 128
_CREDENTIAL_SUBJECT_FAILURE = "Invalid credential subject policy"


@dataclass(frozen=True)
class ReloadStatus:
    """Latest reload attempt and last successful reload, in UTC.

    A source that fails while loading at startup is recorded as a failed attempt.
    """

    last_attempt_at: Optional[datetime] = None
    last_success_at: Optional[datetime] = None
    last_error: Optional[str] = None
    policies: int = 0


def _client_info(request: web.Request) -> dict:
    """Extract the requesting client's identity for authorization debugging.

    Returns the User-Agent plus the IP/host information of whoever issued the
    authorization request: the direct peer IP (``request.remote``), any
    proxy-forwarded client IP (``X-Forwarded-For`` / ``X-Real-IP``) and the
    ``Host`` the request targeted.
    """
    if request is None:
        return {}
    try:
        headers = request.headers
    except AttributeError:
        headers = {}
    return {
        "user_agent": headers.get("User-Agent", "unknown"),
        "remote_ip": getattr(request, "remote", None),
        "forwarded_for": headers.get("X-Forwarded-For"),
        "real_ip": headers.get("X-Real-IP"),
        "host": headers.get("Host", getattr(request, "host", None)),
        "method": getattr(request, "method", None),
        "path": getattr(request, "path_qs", getattr(request, "path", None)),
        "referer": headers.get("Referer"),
    }


async def find_deny_policy(ctx, policies):
    for policy in policies:
        answer = await policy.allowed(ctx)
        if answer.effect == PolicyEffect.DENY:
            return answer
    return None


# Default of evaluate_resource(user=...): tells an omitted user from a resolved None.
_CTX_USER: Any = object()


class PDP:
    """ABAC Policy Decision Point implementation."""

    def __init__(
        self,
        storage: AbstractStorage,
        policies: Optional[Iterable[AbstractPolicy]] = None,
        yaml_storage: Optional[YAMLStorage] = None,
        evaluator: Optional[PolicyEvaluator] = None,
    ):
        """Create the PDP.

        Args:
            storage: Storage the policies are loaded from on startup and reload.
            policies: Policies to register with ``add_policy``: any iterable
                (list, tuple, generator, set). ``None`` registers nothing.
            yaml_storage: Optional YAML policy storage.
            evaluator: Shared evaluator to use instead of a new one.

        Raises:
            TypeError: ``policies`` is a string, bytes, a mapping or not iterable.
            ValueError: ``add_policy`` rejected one of ``policies``.
        """
        self._policies: list = []
        # Policies registered through add_policy / policies=: enforced by the
        # evaluator and kept across reload_policies() and tenant evaluators.
        self._registered: list[ResourcePolicy] = []
        ### Loading an Storage and registering for Load Policies.
        self.storage = storage
        self.yaml_storage = yaml_storage
        self.logger = logger
        self._auditlog = AuditLog()
        self._evaluator: PolicyEvaluator = evaluator if evaluator is not None else PolicyEvaluator()
        self._reload_task: Optional[asyncio.Task] = None
        self._reload_lock = asyncio.Lock()
        self._reload_status = ReloadStatus()
        self._generation = 0
        self._published = False
        # Per-tenant evaluator LRU (ABAC_TENANT_SQL_FILTERING mode).
        # Keyed by (org_id, client_id) tuple; evicts LRU entries when full.
        self._tenant_evaluators: OrderedDict[Tuple[int, int], PolicyEvaluator] = OrderedDict()
        # Register constructor policies last: add_policy needs the evaluator and
        # the tenant LRU created above. The caller's list is not aliased.
        if policies is not None:
            if isinstance(policies, (str, bytes, Mapping)) or not isinstance(policies, Iterable):
                raise TypeError(f"PDP policies= must be an iterable of policies, got {type(policies).__name__}")
            for policy in policies:
                self.add_policy(policy)

    @property
    def evaluator(self) -> PolicyEvaluator:
        """Return the evaluator that decides authorization requests.

        Returns:
            The shared ``PolicyEvaluator`` used unless tenant SQL filtering
            selects a per-tenant evaluator.
        """

        return self._evaluator

    @property
    def reload_status(self) -> ReloadStatus:
        """Return the immutable reload record."""

        return self._reload_status

    def policies(self):
        """Return the locally registered adapted policies.

        Returns:
            The compatibility list of ``ResourcePolicy`` objects. Authorization
            decisions are made by the evaluator.
        """
        return self._policies

    def add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]:
        """Register a policy so ``PDP.authorize`` enforces it.

        Args:
            policy: A classic ``Policy``/``ObjectPolicy``/``FilePolicy`` or a
                ``ResourcePolicy``.

        Returns:
            The ``ResourcePolicy`` objects loaded into the evaluator: the adapted
            policy plus its ``<name>_negated`` DENY when it has ``!`` resources.

        Raises:
            ValueError: ``PolicyAdapter.from_policy`` rejected the policy (the
                message carries its reason), a policy with the same name is
                already registered or already loaded in the evaluator (from
                storage, YAML or a pre-loaded evaluator), or the evaluator
                failed to load it (the original error is chained). Nothing is
                changed when it raises.
        """
        name = getattr(policy, "name", repr(policy))
        result = PolicyAdapter.from_policy(policy)
        if result.skipped:
            raise ValueError(f"Policy '{name}' cannot be registered: {result.reason}")
        adapted = [p for p in [result.policy, *result.additional_policies] if p is not None]
        registered_names = {registered.name for registered in self._registered}
        loaded_names = {loaded.name for loaded in self._evaluator._index.all()}
        adapted_names: set[str] = set()
        for adapted_policy in adapted:
            if adapted_policy.name in registered_names or adapted_policy.name in adapted_names:
                raise ValueError(f"Policy name '{adapted_policy.name}' is already registered")
            if adapted_policy.name in loaded_names:
                raise ValueError(f"Policy name '{adapted_policy.name}' is already loaded in the evaluator")
            adapted_names.add(adapted_policy.name)
        for warning in result.warnings:
            self.logger.warning("Policy adaptation warning: %s", warning)
        try:
            self._evaluator.load_policies(adapted)
        except CredentialSubjectError:
            raise
        except Exception as exc:
            raise ValueError(f"Policy '{name}' cannot be loaded into the evaluator: {exc}") from exc
        self._registered.extend(adapted)
        self._policies.extend(adapted)
        self._evaluator.invalidate_cache()
        self._generation += 1
        self._invalidate_tenant_evaluators()
        self.sorted_policies()
        return adapted

    def _has_external_policies(self) -> bool:
        """Tell whether the evaluator holds policies not registered via ``add_policy``.

        Returns:
            True when any policy in the evaluator index is not (by identity) in
            ``self._registered`` — i.e. the evaluator was pre-loaded externally.
        """
        registered = {id(policy) for policy in self._registered}
        return any(id(policy) not in registered for policy in self._evaluator._index.all())

    def _warn_registered_name_collisions(self, policies: list[ResourcePolicy], source: str) -> None:
        """Log a WARNING for each policy whose name is also a registered policy's name.

        Both policies stay loaded and enforced. By-name checks
        (``check_access`` / ``policy_allows``) evaluate every policy with the
        name and an applicable DENY wins.

        Args:
            policies: Policies about to be loaded from storage.
            source: Where they come from, for the log message.
        """
        registered_names = {policy.name for policy in self._registered}
        for name in sorted({policy.name for policy in policies} & registered_names):
            self.logger.warning(
                "Policy name '%s' from %s is also a registered policy; both are enforced "
                "and by-name checks combine them (an applicable DENY wins). Rename one.",
                name,
                source,
            )

    def _warn_duplicate_names(self, policies: list[ResourcePolicy], source: str, loaded: Iterable[str] = ()) -> None:
        """Log a WARNING for each storage policy name that is not unique.

        A name is reported when it appears more than once in ``policies`` or is
        already in ``loaded``. Registered policies are left to
        :meth:`_warn_registered_name_collisions`. All copies stay loaded; by-name
        checks combine them and an applicable DENY wins.

        Args:
            policies: Policies about to be loaded.
            source: Where they come from, for the log message.
            loaded: Names of the storage policies already loaded.
        """
        registered = {policy.name for policy in self._registered}
        seen: set[str] = set()
        duplicated: set[str] = set()
        for policy in policies:
            if policy.name in seen:
                duplicated.add(policy.name)
            seen.add(policy.name)
        duplicated |= seen & set(loaded)
        for name in sorted(duplicated - registered):
            self.logger.warning(
                "Policy name '%s' is loaded more than once (%s); every copy is enforced and "
                "by-name checks (check_access / policy_allows) combine them, an applicable "
                "DENY wins. Rename one.",
                name,
                source,
            )

    def sorted_policies(self):
        """Sort locally registered policies by priority in place.

        Returns:
            None. The compatibility list returned by :meth:`policies` is
            reordered; evaluator ordering is unchanged.
        """
        self._policies.sort(key=lambda policy: policy.priority)

    async def _load_policies(self):
        # Guard: if the evaluator was pre-populated externally (e.g. by
        # setup_pbac / enable_pbac loading via PolicyLoader), skip the
        # on-startup storage load to avoid duplicating or corrupting
        # policies with a second parse that may use a different schema.
        if self._has_external_policies():
            self.logger.info(
                "Evaluator already has %d policies loaded externally; "
                "skipping on-startup storage load to prevent duplicates.",
                len(self._evaluator._index.all()),
            )
            return

        attempt = datetime.now(timezone.utc)
        errors: list[str] = []
        sources: list[tuple[str, list[dict]]] = []

        def record_credential_failure(exc: CredentialSubjectError) -> None:
            """Record a credential failure without exposing selector values."""
            self.logger.error(
                "Error loading policies (%s): %s",
                type(exc).__name__,
                _CREDENTIAL_SUBJECT_FAILURE,
            )
            self._reload_status = ReloadStatus(
                last_attempt_at=attempt,
                last_success_at=self._reload_status.last_success_at,
                last_error=_CREDENTIAL_SUBJECT_FAILURE,
                policies=self._reload_status.policies,
            )

        # Load policies from DB storage
        try:
            policies = await self.storage.load_policies()
            if policies:
                sources.append(("DB storage", list(policies)))
        except CredentialSubjectError as exc:
            record_credential_failure(exc)
            raise
        except Exception as exc:
            self.logger.error("Error loading policies from DB storage: %s", exc)
            errors.append(f"DB storage: {exc}")

        # Load policies from YAML storage (if configured)
        if self.yaml_storage is not None:
            try:
                yaml_policies = await self.yaml_storage.load_policies()
                if yaml_policies:
                    sources.append(("YAML storage", list(yaml_policies)))
            except CredentialSubjectError as exc:
                record_credential_failure(exc)
                raise
            except Exception as exc:
                self.logger.error(f"Error loading policies from YAML storage: {exc}")
                errors.append(f"YAML storage: {exc}")

        # Try each source on a scratch evaluator first: an unrelated bad row drops
        # only its own source, while a credential error still publishes nothing.
        staged: list[dict] = []
        loaded_sources: list[str] = []
        scratch = PolicyEvaluator()
        try:
            scratch.load_policies(list(self._evaluator._index.all()))
            for source, rows in sources:
                try:
                    scratch.load_policies(PolicyAdapter.adapt_batch(rows)[0])
                except CredentialSubjectError:
                    raise
                except Exception as exc:
                    self.logger.error("Error loading policies from %s: %s", source, exc)
                    errors.append(f"{source}: {exc}")
                else:
                    loaded_sources.append(source)
                    staged.extend(rows)
        except CredentialSubjectError as exc:
            record_credential_failure(exc)
            raise
        try:
            label = loaded_sources[0] if len(loaded_sources) == 1 else "DB and YAML storage"
            self._load_policy_dicts(staged, label)
        except CredentialSubjectError as exc:
            record_credential_failure(exc)
            raise
        except Exception as exc:
            self.logger.error("Error loading policies from %s: %s", label, exc)
            errors.append(f"{label}: {exc}")

        if errors:
            self._reload_status = ReloadStatus(last_attempt_at=attempt, last_error="; ".join(errors))

        self._policies.sort(key=lambda policy: policy.priority)

    def _load_policy_dicts(self, policies: list, source: str = "storage"):
        """Convert policy dicts and load them into the evaluator.

        The evaluator is loaded first, so a load failure also leaves the
        compatibility list ``self._policies`` unchanged.

        Args:
            policies: Raw policy dicts from a storage backend.
            source: Label used in name-collision warnings.
        """
        resource_policies, warnings = PolicyAdapter.adapt_batch(policies)
        for w in warnings:
            self.logger.warning("Policy adaptation warning: %s", w)
        self._warn_registered_name_collisions(resource_policies, source)
        self._warn_duplicate_names(
            resource_policies, source, loaded=(policy.name for policy in self._evaluator._index.all())
        )

        # Load into evaluator (all or nothing).
        self._evaluator.load_policies(resource_policies)

        # Also keep them in self._policies for backward compatibility
        # (mostly for filter_files which still uses them)
        self._policies.extend(resource_policies)

    async def _get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:
        """Retry builds crossing a publication before returning or caching.

        Only active when ``ABAC_TENANT_SQL_FILTERING`` is ``True``.  The LRU is
        bounded by ``_TENANT_EVALUATOR_LRU_SIZE``; the oldest entry is evicted
        when the cache is full.  Global scope ``(1, 1)`` is served by the shared
        evaluator directly (no separate entry).

        Builds filter the committed snapshot after publication. A build crossed
        by a publication is retried up to three builds per lookup; exhaustion
        returns the current shared evaluator without caching a stale result.
        Ordinary build errors also fall back to the shared evaluator.
        """
        if org_id == 1 and client_id == 1:
            return self._evaluator

        key = (org_id, client_id)
        for attempt in range(3):
            if key in self._tenant_evaluators:
                # LRU: move to end (most recently used)
                self._tenant_evaluators.move_to_end(key)
                return self._tenant_evaluators[key]

            generation = self._generation
            try:
                tenant_ev = await self._build_tenant_evaluator(org_id, client_id)
            except CredentialSubjectError:
                raise
            except Exception as exc:
                if generation != self._generation:
                    continue
                self.logger.warning("Tenant build failed for (%s, %s): %s", org_id, client_id, exc)
                return self._evaluator
            if generation != self._generation:
                continue

            # Evict oldest entry if LRU is full
            if len(self._tenant_evaluators) >= _TENANT_EVALUATOR_LRU_SIZE:
                self._tenant_evaluators.popitem(last=False)

            self._tenant_evaluators[key] = tenant_ev
            return tenant_ev

        self.logger.warning("Tenant build superseded for (%s, %s)", org_id, client_id)
        return self._evaluator

    async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:
        """Filter the published index or use lazy storage before publication."""
        if self._published:
            index = self._evaluator._index
            ev = PolicyEvaluator()
            ev.load_policies(
                [
                    policy
                    for policy in index.all()
                    if policy.org_id in (1, org_id) and policy.client_id in (1, client_id)
                ]
            )
            return ev

        policy_dicts = []

        # DB: only global + this tenant (parameterized query in pgStorage)
        db_policies = await self.storage.load_policies(
            org_id=org_id,
            client_id=client_id,
        )
        if db_policies:
            policy_dicts.extend(db_policies)

        # YAML layer is always fully loaded (usually small)
        if self.yaml_storage is not None:
            try:
                yaml_policies = await self.yaml_storage.load_policies()
                if yaml_policies:
                    policy_dicts.extend(yaml_policies)
            except CredentialSubjectError:
                raise
            except Exception as exc:
                self.logger.warning("Tenant evaluator: YAML load failed: %s", exc)

        resource_policies, warnings = PolicyAdapter.adapt_batch(policy_dicts)
        for w in warnings:
            self.logger.warning("Tenant evaluator adapt warning: %s", w)

        # Registered policies reach every tenant evaluator; tenant scoping stays
        # with the engine (org_id/client_id on each ResourcePolicy).
        resource_policies.extend(self._registered)

        ev = PolicyEvaluator()
        ev.load_policies(resource_policies)
        self.logger.debug(
            "Built per-tenant evaluator for (%s, %s): %d policies",
            org_id,
            client_id,
            len(resource_policies),
        )
        return ev

    def _invalidate_tenant_evaluators(self) -> int:
        """Clear the per-tenant evaluator LRU.  Called by reload_policies."""
        count = len(self._tenant_evaluators)
        self._tenant_evaluators.clear()
        self.logger.debug("Invalidated %d per-tenant evaluator(s)", count)
        return count

    def get_evaluator_for(self, org_id: int = 1, client_id: int = 1) -> PolicyEvaluator:
        """Synchronous helper for tests — returns the shared evaluator.

        In async contexts use ``_get_tenant_evaluator`` instead.
        The shared evaluator always has the global policy set and is the
        correct fallback when SQL filtering is disabled.
        """
        if not ABAC_TENANT_SQL_FILTERING:
            return self._evaluator
        # For sync callers, return shared evaluator (tenant LRU requires async)
        return self._evaluator

    def missing_required_policies(self, app: web.Application) -> dict[str, set[str]]:
        """Return the policies the Application's handlers need but are not loaded.

        Handlers declare their policies with
        :func:`navigator_auth.abac.required_policies.require_policy`. A policy
        counts as loaded when the decorators can find it by name: in the
        evaluator index or in the registered policy list.

        Args:
            app: The Application whose declared policies are checked.

        Returns:
            ``{policy_name: {required_by, ...}}`` for every missing policy.
        """
        loaded = {policy.name for policy in self._evaluator._index.all()}
        loaded.update(getattr(policy, "name", None) for policy in self._policies)
        return {name: users for name, users in required_policies(app).items() if name not in loaded}

    def _warn_missing_required_policies(self, app: web.Application) -> None:
        """Log a WARNING for every declared policy that is not loaded.

        Args:
            app: The Application whose declared policies are checked.
        """
        for name, users in sorted(self.missing_required_policies(app).items()):
            self.logger.warning(
                "ABAC policy '%s' is required by %s but is not loaded: those requests "
                "will be denied. The packs in navigator_auth/abac/default_policies/ "
                "define it; load the pack through PDP storage, e.g. "
                "PDP(yaml_storage=YAMLStorage(POLICY_STORAGE_DIR)) with the pack in %s.",
                name,
                ", ".join(sorted(users)),
                POLICY_STORAGE_DIR,
            )

    async def on_startup(self, app: web.Application):
        """Signal Handler for loading Policies from Storage."""
        # Call the _load_policies function
        await self._load_policies()
        self._published = True
        self._generation += 1
        self._invalidate_tenant_evaluators()
        try:
            self._warn_missing_required_policies(app)
        except Exception as exc:  # noqa: BLE001 - a diagnostic must never stop startup
            self.logger.error("ABAC: could not check required policies: %s", exc)
        # Register evaluator for handler-level access
        app["policy_evaluator"] = self._evaluator
        # Start periodic reload if configured (must be in async context)
        if ABAC_RELOAD_INTERVAL > 0:
            self._reload_task = asyncio.ensure_future(self._periodic_reload())

    async def on_shutdown(self, app: web.Application):
        if self._reload_task:
            self._reload_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._reload_task
        await self.storage.close()
        if self.yaml_storage is not None:
            await self.yaml_storage.close()

    async def reload_policies(self) -> int:
        """Reload every source atomically or raise PolicyReloadError or CredentialSubjectError."""
        async with self._reload_lock:
            attempt = datetime.now(timezone.utc)

            async def read_sources() -> list[dict]:
                """Read both configured slots without touching the live evaluator."""
                policy_dicts: list[dict] = []
                sources = ((self.storage, "DB storage"), (self.yaml_storage, "YAML storage"))
                for storage, source in sources:
                    if storage is None:
                        continue
                    try:
                        if isinstance(storage, YAMLStorage):
                            policies = await storage.reload()
                        else:
                            policies = await storage.load_policies()
                    except asyncio.CancelledError:
                        raise
                    except CredentialSubjectError:
                        raise
                    except Exception as exc:
                        raise PolicyReloadError(source, exc) from exc
                    if policies:
                        policy_dicts.extend(policies)
                return policy_dicts

            reader = asyncio.create_task(read_sources())
            try:
                policy_dicts = await asyncio.shield(reader)
                resource_policies, warnings = PolicyAdapter.adapt_batch(policy_dicts)
                for warning in warnings:
                    self.logger.warning("Reload warning: %s", warning)
                self._warn_registered_name_collisions(resource_policies, "storage reload")
                self._warn_duplicate_names(resource_policies, "storage reload")
                resource_policies.extend(self._registered)

                new_index = PolicyIndex()
                for policy in resource_policies:
                    new_index.add(policy)
                new_index.finalize()
                new_json = self._evaluator._serialize_policies_from_index(new_index)
                count = len(resource_policies)
                success_status = ReloadStatus(
                    last_attempt_at=attempt,
                    last_success_at=datetime.now(timezone.utc),
                    policies=count,
                )
            except asyncio.CancelledError:
                reader.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await reader
                raise
            except CredentialSubjectError as exc:
                self.logger.error(
                    "Policy reload failed (%s): %s",
                    type(exc).__name__,
                    _CREDENTIAL_SUBJECT_FAILURE,
                )
                self._reload_status = ReloadStatus(
                    last_attempt_at=attempt,
                    last_success_at=self._reload_status.last_success_at,
                    last_error=_CREDENTIAL_SUBJECT_FAILURE,
                    policies=self._reload_status.policies,
                )
                raise
            except Exception as exc:
                error = exc if isinstance(exc, PolicyReloadError) else PolicyReloadError("policy index", exc)
                self.logger.error("Policy reload failed: %s", error)
                self._reload_status = ReloadStatus(
                    last_attempt_at=attempt,
                    last_success_at=self._reload_status.last_success_at,
                    last_error=str(error),
                    policies=self._reload_status.policies,
                )
                if error is exc:
                    raise
                raise error from exc

            self._evaluator.swap_index(new_index, new_json)
            self._policies = resource_policies
            self._published = True
            self._generation += 1
            self._invalidate_tenant_evaluators()
            self._reload_status = success_status
            self.logger.info("Hot-reloaded %d policies", count)
            return count

    async def _periodic_reload(self):
        """Background task for periodic policy reload."""
        if ABAC_RELOAD_INTERVAL <= 0:
            return

        self.logger.info("Starting periodic ABAC reload (interval: %ds)", ABAC_RELOAD_INTERVAL)
        while True:
            try:
                await asyncio.sleep(ABAC_RELOAD_INTERVAL)
                await self.reload_policies()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.logger.error("Error during periodic policy reload: %s", exc)

    def setup(self, app: web.Application):
        if isinstance(app, web.Application):
            self.app = app  # register the app into the Extension
        elif hasattr(app, "get_app"):
            self.app = app.get_app()
        else:
            raise TypeError(f"Invalid type for Application Setup: {app}:{type(app)}")
        ### Also creates a PEP (Policy Enforcing Point) on backend
        self.app["security"] = Guardian(pdp=self)
        ## and the PDP itself:
        self.app["abac"] = self
        # startup operations over storage backend
        self.app.on_startup.append(self.on_startup)
        # cleanup operations over storage backend
        self.app.on_shutdown.append(self.on_shutdown)
        # First, so a failing cleanup registered earlier cannot skip the audit drain.
        self.app.on_cleanup.insert(0, self.on_cleanup)

        # the backend add a middleware to the app
        mdl = self.app.middlewares
        # add the ABAC middleware. It must run after the authentication
        # middlewares: appended here it already does when AuthHandler.setup()
        # ran first; otherwise AuthHandler.setup() moves it behind them.
        mdl.append(abac_middleware)
        # System paths stay closed whatever the policies say (and even when
        # the PDP is used without AuthHandler).
        install_protected_paths(self.app)
        ### create the API endpoint for this ABAC
        pep = PEP()
        self.app.router.add_post("/api/v1/abac/reload", PolicyReloadView)
        self.app.router.add_post("/api/v1/abac/authorize", pep.authorize)
        self.app.router.add_get("/api/v1/abac/authorize", pep.authorize)
        self.app.router.add_post("/api/v1/abac/is_allowed", pep.is_allowed)
        self.app.router.add_post("/api/v1/abac/check", pep.check)
        ## Policy Handler:
        require_policy(self.app, "abac_policies_admin_access", "/api/v1/abac/policies")
        require_policy(self.app, "abac_policies_admin_access", "/api/v1/abac/reload")
        require_policy(self.app, "abac_policies_write_access", "/api/v1/abac/policies (writes)")
        self.app.router.add_view(r"/api/v1/abac/policies/{id:.*}", PolicyHandler, name="api_abac_policies_id")
        self.app.router.add_view(r"/api/v1/abac/policies/{meta:\:?.*}", PolicyHandler, name="api_abac_policies")
        ## end
        self.logger.debug(" == ABAC is Started == ")

    async def authorize(
        self,
        request: web.Request,
        session: SessionData = None,
        user: Any = None,
        effect: PolicyEffect = PolicyEffect.ALLOW,
    ):
        """Authorize a request against the applicable policy evaluator.

        Args:
            request: The incoming HTTP request.
            session: Optional authentication session data.
            user: Optional resolved user; session user information is used when
                omitted.
            effect: The requested policy effect.

        Returns:
            The matching ``PolicyResponse`` when access is allowed.

        Raises:
            AccessDenied: If a matching policy denies access.
            PreconditionFailed: If no policy allows the request.
        """
        try:
            userinfo = session[AUTH_SESSION_OBJECT]
        except (KeyError, TypeError):
            userinfo = None
        # Fallback: use userinfo as user when user object is missing
        if user is None and isinstance(userinfo, dict) and userinfo:
            user = userinfo
        ctx = EvalContext(request, user, userinfo, session)

        # Map HTTP method to action
        action = PolicyAdapter.METHOD_ACTION_MAP.get(request.method, "uri:read")

        # Select evaluator: per-tenant (when SQL filtering enabled) or shared
        if ABAC_TENANT_SQL_FILTERING:
            evaluator = await self._get_tenant_evaluator(ctx.org_id, ctx.client_id)
        else:
            evaluator = self._evaluator

        # Delegate to evaluator (pass resolved tenant from context)
        result = evaluator.check_access(
            ctx,
            ResourceType.URI,
            request.path,
            action,
            org_id=ctx.org_id,
            client_id=ctx.client_id,
        )

        # auditlog expects an object with effect, response, rule
        # EvaluationResult has allowed, effect, matched_policy, reason
        response = PolicyResponse(
            effect=result.effect, response=result.reason, rule=result.matched_policy or "default", actions=[action]
        )

        self._debug_authorization(request, user, action, request.path, result)
        try:
            context = _audit_context(
                request,
                "authorize",
                org_id=ctx.org_id,
                client_id=ctx.client_id,
                action=action,
                policy=response.rule,
                resource_type=ResourceType.URI.value,
            )
        except Exception:  # noqa: BLE001 - telemetry context is best effort
            context = {"source": "authorize"}
        await self.auditlog(response, user, context=context)

        if not result.allowed:
            if result.matched_policy:
                raise AccessDenied(f"Access Denied: {result.reason}")
            else:
                raise PreconditionFailed("No Matching Policies were found, Deny access.")

        return response

    def _debug_authorization(self, request, user, action, resource, result):
        """Emit an explicit debug line for an authorization decision.

        Gated by ``ABAC_DEBUG_AUTHORIZATION``.  Logs the decision alongside the
        requesting client's User-Agent and IP/host information so operators can
        trace *who* (and from where) requested a given authorization.
        """
        if not ABAC_DEBUG_AUTHORIZATION:
            return
        info = _client_info(request)
        username = getattr(user, "username", None)
        if username is None and isinstance(user, dict):
            username = user.get("username") or user.get("email")
        if username is None:
            username = str(user) if user is not None else "anonymous"
        decision = "ALLOW" if getattr(result, "allowed", False) else "DENY"
        self.logger.debug(
            "ABAC AUTHZ [%s] user=%s action=%s resource=%s "
            "policy=%s reason=%s | User-Agent=%r remote_ip=%s "
            "forwarded_for=%s real_ip=%s host=%s method=%s path=%s",
            decision,
            username,
            action,
            resource,
            getattr(result, "matched_policy", None) or "default",
            getattr(result, "reason", None),
            info.get("user_agent"),
            info.get("remote_ip"),
            info.get("forwarded_for"),
            info.get("real_ip"),
            info.get("host"),
            info.get("method"),
            info.get("path"),
        )

    ## Audit Log
    async def on_cleanup(self, app: web.Application) -> None:
        """Close the PDP audit sink after requests drain."""
        try:
            await self._auditlog.aclose()
        except Exception as exc:  # runs first: never skip the cleanups registered after it
            self.logger.warning("Audit cleanup failed: %s", type(exc).__name__)

    async def auditlog(
        self,
        answer: PolicyResponse,
        user: Any,
        *,
        context: AuditContext | None = None,
    ) -> None:
        """Preserve the audited actor, effect and the existing failure boundary."""
        try:
            self.logger.notice(f"Policy: {answer}")
            await self._auditlog.log(answer, PolicyEffect(answer.effect).name, user, context=context)
        except Exception as exc:
            self.logger.warning("Error saving policy Log: %s", type(exc).__name__)

    async def allowed_groups(
        self,
        request: web.Request,
        session: SessionData = None,
        user: Any = None,
        groups: list = None,
        effect: PolicyEffect = PolicyEffect.ALLOW,
    ):
        try:
            userinfo = session[AUTH_SESSION_OBJECT]
        except (KeyError, TypeError):
            raise AccessDenied("Access Denied: no session information available")
        member = False
        if "groups" in userinfo:
            member = bool(not set(userinfo["groups"]).isdisjoint(groups))
        elif user and hasattr(user, "groups"):
            for group in user.groups:
                if group.group in groups:
                    member = True
                    break
        if member is True:
            return effect
        else:
            raise AccessDenied("Access Denied")

    async def filter_files(self, request: web.Request, files: list[str], session: SessionData = None, user: Any = None):
        try:
            userinfo = session[AUTH_SESSION_OBJECT]
        except (KeyError, TypeError):
            userinfo = None
        if user is None and isinstance(userinfo, dict) and userinfo:
            user = userinfo
        ctx = EvalContext(request, user, userinfo, session)
        # Select evaluator: per-tenant (when SQL filtering enabled) or shared
        if ABAC_TENANT_SQL_FILTERING:
            evaluator = await self._get_tenant_evaluator(ctx.org_id, ctx.client_id)
        else:
            evaluator = self._evaluator
        # Delegate to the PolicyEvaluator (Rust-backed) for URI filtering.
        # Each file is treated as a URI resource for policy evaluation.
        result = evaluator.filter_resources(
            ctx,
            ResourceType.URI,
            files,
            "uri:read",
            org_id=ctx.org_id,
            client_id=ctx.client_id,
        )
        if not result.allowed and not result.denied:
            raise PreconditionFailed("No Matching Policies were found, Deny access.")
        return result.allowed

    async def evaluate_resource(
        self,
        request: web.Request,
        ctx: EvalContext,
        resource_type: Union[ResourceType, str],
        resource_name: str,
        action: str,
        *,
        user: Any = _CTX_USER,
        owner_reports_to: Optional[str] = None,
        require_tenant_evaluator: bool = False,
    ) -> Tuple[PolicyResponse, PolicyEvaluator]:
        """Decide one action on one resource and audit the decision.

        Args:
            request: The incoming HTTP request (used for diagnostics only).
            ctx: Evaluation context carrying the resolved tenant pair.
            resource_type: Resource type, or a string for custom types.
            resource_name: Resource name matched against the policies.
            action: Qualified action.
            user: User recorded in the audit log; ``ctx.user`` when omitted; ``None`` is kept.
            owner_reports_to: Optional manager of the resource owner.
            require_tenant_evaluator: Deny instead of using the shared evaluator when
                the evaluator of a non-global tenant cannot be built.

        Returns:
            The decision and the evaluator that took it, so callers can apply further
            checks against the same policies.

        Raises:
            web.HTTPForbidden: ``require_tenant_evaluator`` is set and the tenant
                evaluator is unavailable.
        """
        if ABAC_TENANT_SQL_FILTERING:
            evaluator = await self._get_tenant_evaluator(ctx.org_id, ctx.client_id)
            is_global = (ctx.org_id, ctx.client_id) == (1, 1)
            if require_tenant_evaluator and not is_global and evaluator is self._evaluator:
                raise AccessDenied("Access Denied: tenant policies are unavailable")
        else:
            evaluator = self._evaluator

        result = evaluator.check_access(
            ctx,
            resource_type,
            resource_name,
            action,
            owner_reports_to=owner_reports_to,
            org_id=ctx.org_id,
            client_id=ctx.client_id,
        )
        response = PolicyResponse(
            effect=result.effect, response=result.reason, rule=result.matched_policy or "default", actions=[action]
        )
        audited = ctx.user if user is _CTX_USER else user
        self._debug_authorization(request, audited, action, f"{resource_type}:{resource_name}", result)
        try:
            resource_value = resource_type.value if isinstance(resource_type, ResourceType) else resource_type
            resource_id = None if resource_value == ResourceType.URI.value else resource_name
            context = _audit_context(
                request,
                "resource",
                org_id=ctx.org_id,
                client_id=ctx.client_id,
                action=action,
                policy=response.rule,
                resource_type=resource_value,
                resource_id=resource_id,
            )
        except Exception:  # noqa: BLE001 - telemetry context is best effort
            context = {"source": "resource"}
        await self.auditlog(response, audited, context=context)
        return response, evaluator

    async def is_allowed(
        self,
        request: web.Request,
        session: SessionData = None,
        user: Any = None,
        org_id: Any = None,
        client_id: Any = None,
        **kwargs,
    ):
        try:
            userinfo = session[AUTH_SESSION_OBJECT]
        except (KeyError, TypeError):
            userinfo = None
        if user is None and isinstance(userinfo, dict) and userinfo:
            user = userinfo
        ctx = EvalContext(request, user, userinfo, session, org_id=org_id, client_id=client_id)

        obj = kwargs.get("resource", None)
        action = kwargs.get("action", "uri:read")
        owner_reports_to = kwargs.get("owner_reports_to")

        if not obj:
            # If no resource specified, we use URI authorization from request
            return await self.authorize(request, session, user)

        # Extract resource type and name from "type:name" or assume URI
        if isinstance(obj, str):
            if ":" in obj:
                try:
                    rtype_str, rname = obj.split(":", 1)
                    try:
                        rtype = ResourceType(rtype_str)
                    except ValueError:
                        # Fallback for custom types
                        rtype = rtype_str
                except (ValueError, KeyError):
                    rtype = ResourceType.URI
                    rname = obj
            else:
                rtype = ResourceType.URI
                rname = obj
        else:
            raise ValueError(f"Invalid type for Resource: {obj}:{type(obj)}")

        response, _ = await self.evaluate_resource(
            request, ctx, rtype, rname, action, user=user, owner_reports_to=owner_reports_to
        )
        return response

    async def filter_obj(
        self,
        request: web.Request,
        objects: Union[str, list],
        _type: str,
        session: SessionData = None,
        user: Any = None,
        effect: PolicyEffect = PolicyEffect.ALLOW,
    ):
        try:
            userinfo = session[AUTH_SESSION_OBJECT]
        except (KeyError, TypeError):
            userinfo = None
        if user is None and isinstance(userinfo, dict) and userinfo:
            user = userinfo
        ctx = EvalContext(request, user, userinfo, session)
        if not isinstance(objects, list):
            objects = [objects]

        # Map the object type to a ResourceType (fallback to the string)
        try:
            resource_type = ResourceType(_type)
        except ValueError:
            resource_type = _type

        # Select evaluator: per-tenant (when SQL filtering enabled) or shared
        if ABAC_TENANT_SQL_FILTERING:
            evaluator = await self._get_tenant_evaluator(ctx.org_id, ctx.client_id)
        else:
            evaluator = self._evaluator

        # Delegate to the PolicyEvaluator for batch filtering (pass resolved tenant)
        result = evaluator.filter_resources(
            ctx,
            resource_type,
            objects,
            f"{_type}:read",
            org_id=ctx.org_id,
            client_id=ctx.client_id,
        )
        if not result.allowed and not result.denied:
            raise PreconditionFailed("No Matching Policies were found, Deny access.")

        # Build response compatible with legacy callers
        response = PolicyResponse(
            effect=effect if result.allowed else PolicyEffect.DENY,
            response="Filtered by PolicyEvaluator",
            rule="evaluator",
            actions=[f"{_type}:read"],
        )
        try:
            context = _audit_context(
                request,
                "filter",
                org_id=ctx.org_id,
                client_id=ctx.client_id,
                action=f"{_type}:read",
                policy=response.rule,
                resource_type=_type,
            )
        except Exception:  # noqa: BLE001 - telemetry context is best effort
            context = {"source": "filter"}
        await self.auditlog(response, user, context=context)

        if not result.allowed:
            raise AccessDenied(f"Access Denied: no allowed objects of type '{_type}'")
        return response
