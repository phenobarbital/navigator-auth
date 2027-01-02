"""OAuth2 token/code storage backends.

FEAT-093:
  TASK-024 — mark_used() for single-use code enforcement (B5).
              user_id round-tripped through OauthAuthorizationCode.
  TASK-026 — RefreshTokenStorage extended: revoke_token, revoke_chain,
              list_tokens (for cascade revocation on grant revoke).
  TASK-027 — GrantStorage (consent) and AccessTokenStorage (jti revoke).

FEAT-094:
  TASK-032 — DeviceCodeStorage ABC + Memory/Redis/Postgres tiers;
              registered in get_device_code_storage() factory.
"""

from datetime import datetime, timezone
import asyncio
import hashlib
import json
import logging
import random
from typing import Any, Optional
from weakref import WeakValueDictionary

from ...exceptions import ConfigError
from ...conf import REDIS_URL, OAUTH_CODE_TTL, OAUTH_CODE_CLAIM_TTL, OAUTH_ACCESS_TOKEN_TTL

try:
    import redis.asyncio as redis
except ImportError:
    raise ImportError(
        "redis>=4.2.0 with asyncio support is required. " "Install it with: pip install 'redis[asyncio]>=4.2'"
    )


logger = logging.getLogger(__name__)

#: Seconds the issuance indexes outlive the code receipt, for outstanding cleanup.
ISSUANCE_INDEX_GRACE = 3600

#: Grant fields that envelope version 3 added to version 2.
_PROVENANCE_FIELDS = ("tenant_id", "resource_consent", "device_origin")

#: Optimistic attempts on the target indexes, which every publisher of one resource writes.
_TARGET_ATTEMPTS = 24
#: One publication per resource at a time inside this process.
_PUBLISH_LOCKS: "WeakValueDictionary[str, asyncio.Lock]" = WeakValueDictionary()
_TARGET_BATCH_SIZE = 32
# The bearer verifier allows 30 seconds of leeway.
_JTI_EXPIRY_BUFFER_MS = 31_000
_RESOURCE_WITHDRAWN = "resource_withdrawn"


def _target_key(tenant_id: int, resource: str, *owner: str) -> str:
    """Hash the unambiguous tuple so Redis keys never contain resource URIs."""
    digest = hashlib.sha256(json.dumps((tenant_id, resource, *owner)).encode("utf-8")).hexdigest()
    return f"oauth2:target:{digest}"


def _expiry_ms(expires_at: datetime) -> int:
    """Round up to a Redis millisecond so a key cannot expire early."""
    return int(expires_at.timestamp() * 1000) + 1


async def _redis_now_ms(pipe) -> int:
    seconds, microseconds = await pipe.time()
    return seconds * 1000 + microseconds // 1000


async def _confirm_target_writes(pipe) -> None:
    """Reject missing writes while permitting Redis' integer zero for updates."""
    expected = len(pipe)
    results = await pipe.execute()
    if len(results) != expected or any(result is not True and type(result) is not int for result in results):
        raise RuntimeError("OAuth target writes were not confirmed")


async def _target_backoff(attempt: int) -> None:
    """Spread out writers that lost an optimistic race, so they do not collide again."""
    await asyncio.sleep(random.uniform(0, min(0.001 * 2**attempt, 0.05)))


async def _publish_target(
    redis_client, target: tuple[int, str], client_uid: str, *args, **kwargs
) -> bool:
    """Commit a targeted record and its indexes, queueing behind local writers of the same resource."""
    pairs = _target_key(*target)
    lock = _PUBLISH_LOCKS.get(pairs)
    if lock is None:
        lock = _PUBLISH_LOCKS[pairs] = asyncio.Lock()
    async with lock:
        return await _commit_target(redis_client, target, client_uid, *args, **kwargs)


async def _commit_target(
    redis_client,
    target: tuple[int, str],
    client_uid: str,
    family: str,
    member: str,
    deadline: int,
    key: str,
    payload: str,
    *,
    existing=None,
    legacy_keys=(),
) -> bool:
    """Commit a targeted record, its indexes and any existing indexes together."""
    pairs = _target_key(*target)
    index = f"{_target_key(*target, client_uid)}:{family}"
    for attempt in range(_TARGET_ATTEMPTS):
        try:
            async with redis_client.pipeline(transaction=True) as pipe:
                await pipe.watch(key, pairs, index, *(legacy_key for legacy_key, _ in legacy_keys))
                previous = await pipe.get(key)
                if previous is not None and previous != payload:
                    raise RuntimeError("OAuth target credential already exists")
                # Redis EXEC does not roll back earlier writes on a command error.
                for legacy_key, expected_type in legacy_keys:
                    if await pipe.type(legacy_key) not in ("none", expected_type):
                        raise RuntimeError("Invalid OAuth credential index")
                now = await _redis_now_ms(pipe)
                if deadline <= now:
                    raise RuntimeError("OAuth credential expired before publication")
                latest_index = await pipe.zrange(index, -1, -1, withscores=True)
                latest_pair = await pipe.zrange(pairs, -1, -1, withscores=True)
                index_deadline = max(deadline, int(latest_index[0][1])) if latest_index else deadline
                pairs_deadline = max(deadline, int(latest_pair[0][1])) if latest_pair else deadline
                pipe.multi()
                pipe.set(key, payload, pxat=deadline)
                if existing is not None:
                    existing(pipe)
                pipe.zremrangebyscore(index, "-inf", now)
                pipe.zadd(index, {member: deadline})
                pipe.pexpireat(index, index_deadline)
                pipe.zremrangebyscore(pairs, "-inf", now)
                pipe.zadd(pairs, {client_uid: deadline}, gt=True)
                pipe.pexpireat(pairs, pairs_deadline)
                await _confirm_target_writes(pipe)
                return True
        except redis.WatchError:
            await _target_backoff(attempt)
        except (redis.RedisError, ValueError, OverflowError):
            raise RuntimeError("OAuth target publication failed") from None
    raise RuntimeError("OAuth target publication did not commit")


def _issuance_keys(issuance_id: str) -> tuple[str, str, str]:
    """Return the binding, refresh-index and jti-index keys of one issuance."""
    base = f"oauth2:issuance:{issuance_id}"
    return base, f"{base}:refresh", f"{base}:jtis"


def _refresh_member(token: str) -> str:
    """Track unique descendants without duplicating refresh credentials in the binding."""
    return f"refresh:{hashlib.sha256(token.encode('utf-8')).hexdigest()}"


def _now() -> datetime:
    return datetime.now()


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _dump_grant(grant: Any) -> str:
    """Serialize a grant in its own envelope version, with the client reduced to client_id.

    New grants are written as version 3; a version 2 record that is rewritten stays
    version 2, so a rewrite never promotes it. Workers that only read version 2
    refuse version 3, so upgrade every reader first, or drain approvals and issuance
    and upgrade all workers together.

    Raises:
        RuntimeError: A version 2 grant carries provenance that version 2 cannot store.
    """
    data = grant.model_dump(mode="json")
    data["client_id"] = data.pop("client")["client_id"]
    if grant.envelope_version == 2:
        provenance = [data.pop(name) for name in _PROVENANCE_FIELDS]
        if any(value is not None and value is not False for value in provenance):
            raise RuntimeError("Inconsistent grant record")
    return json.dumps(data)


def _load_grant(model: Any, raw: str, field: str, expected: str) -> Any:
    """Parse a stored grant.

    Returns:
        The grant, or None for an envelope version this build does not accept.

    Raises:
        RuntimeError: The live record is malformed or does not match its key.
    """
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise RuntimeError("Unreadable grant record")
    version = data.get("envelope_version")
    if type(version) is not int or version not in (2, 3):
        logger.warning("Rejected a grant record with an unsupported envelope version")
        return None
    # A persisted record must not inherit constructor defaults (notably a
    # fresh deadline, generation zero or loss of the issuance identifier).
    required = set(model.model_fields) - {"client"}
    if version == 2:
        # Version 2 never stored provenance: a record that claims some is damaged.
        if not data.keys().isdisjoint(_PROVENANCE_FIELDS):
            raise RuntimeError("Unreadable grant record")
        required.difference_update(_PROVENANCE_FIELDS)
    if "client" in data or not required.issubset(data):
        raise RuntimeError("Unreadable grant record")
    data["client"] = {"client_id": data.pop("client_id", None)}
    try:
        grant = model(**data)
    except ValueError:
        # from None: a ValidationError prints the payload it rejected.
        raise RuntimeError("Unreadable grant record") from None
    if getattr(grant, field) != expected:
        raise RuntimeError("Inconsistent grant record")
    return grant


# ---------------------------------------------------------------------------
# Authorization Code Storage (Redis)
# ---------------------------------------------------------------------------


class AuthorizationCodeStorage:
    """Redis-backed authorization code store.

    TASK-024: Codes are marked ``used=True`` and then deleted after exchange (B5).
    """

    def __init__(self, dsn: str = None):
        if not dsn:
            dsn = REDIS_URL
        self.redis = redis.from_url(dsn, decode_responses=True)
        self.prefix = "oauth2:code:"

    async def save_code(self, code):
        """Save an OauthAuthorizationCode; auto-expire at code.expires_at."""

        key = f"{self.prefix}{code.code}"

        if not code.expires_at:
            return False

        # TTL = remaining seconds until expiry.
        remaining = code.expires_at - _now()
        ttl = max(int(remaining.total_seconds()), 1)

        data = _dump_grant(code)
        await self.redis.set(key, data, ex=ttl)
        return True

    async def get_code(self, code: str):
        """Retrieve a code object by the code string."""
        from .models import OauthAuthorizationCode  # avoid circular import

        if ":" in code:
            # Issued codes are URL-safe strings; this would address a claim: or used: marker.
            return None
        data = await self.redis.get(f"{self.prefix}{code}")
        if not data:
            return None
        return _load_grant(OauthAuthorizationCode, data, "code", code)

    async def mark_used(self, code: str) -> bool:
        """Consume a code atomically (B5 single-use enforcement).

        A ``SET NX`` marker decides the winner, so exactly one caller per code
        gets ``True`` however many redeem it concurrently (FEAT-108). The marker
        lives at least as long as the code, and the record update only rewrites
        a key that still exists, so a late writer can never resurrect a code for
        a second consumer. The record gets its ``used`` flag and ``used_at``
        timestamp in place; the caller must call delete_code() afterwards.

        Returns:
            bool: ``True`` for the single caller that consumed the code;
            ``False`` when it was already consumed or no longer exists.
        """
        obj = await self.get_code(code)
        if not obj or obj.used:
            return False
        remaining = 0
        if obj.expires_at:
            remaining = int((obj.expires_at - _now()).total_seconds()) + 1
        marker_ttl = max(OAUTH_CODE_TTL, remaining)
        if not await self.redis.set(f"{self.prefix}used:{code}", "1", nx=True, ex=marker_ttl):
            return False
        obj.used = True
        obj.used_at = _now()
        # Re-save with a very short TTL (5 s) to propagate state before deletion;
        # ``xx`` writes only over a live key, never re-creating a deleted code.
        key = f"{self.prefix}{code}"
        await self.redis.set(key, _dump_grant(obj), ex=5, xx=True)
        return True

    @staticmethod
    def _receipt_key(code: str) -> str:
        """Key a receipt by digest: the raw code is never stored after consumption."""
        return f"oauth2:code-receipt:{hashlib.sha256(code.encode('utf-8')).hexdigest()}"

    async def get_receipt(self, code: str) -> Any:
        """Return the OauthCodeReceipt of a consumed code, or None once it expired."""
        from .models import OauthCodeReceipt  # avoid circular import

        raw = await self.redis.get(self._receipt_key(code))
        if not raw:
            return None
        try:
            receipt = OauthCodeReceipt.model_validate_json(raw)
        except ValueError as exc:
            details = getattr(exc, "errors", lambda **_: [])(
                include_url=False,
                include_context=False,
                include_input=False,
            )
            error_code = details[0].get("type") if details else "unknown"
            logger.error(
                "Unreadable code receipt receipt_key=%s error_type=%s error_code=%s",
                self._receipt_key(code),
                type(exc).__name__,
                error_code,
            )
            raise RuntimeError("Unreadable code receipt") from None
        return receipt if receipt.expires_at > _now() else None

    async def consume_with_receipt(self, code: str, expected: Any, issuance_id: str) -> bool:
        """Atomically consume the bound live code and save proof. False means contention, storage errors propagate."""
        from .models import OauthAuthorizationCode, OauthCodeReceipt  # avoid circular import

        key, receipt_key = f"{self.prefix}{code}", self._receipt_key(code)
        async with self.redis.pipeline(transaction=True) as pipe:
            try:
                await pipe.watch(key, receipt_key)
                raw = await pipe.get(key)
                if not raw or await pipe.exists(receipt_key):
                    return False
                current = _load_grant(OauthAuthorizationCode, raw, "code", code)
                if current is None or current.used or current != expected:
                    return False
                # The original Redis TTL may be shorter than the model deadline.
                remaining = min(await pipe.pttl(key), int((current.expires_at - _now()).total_seconds() * 1000))
                if remaining <= 0:
                    return False
                receipt = OauthCodeReceipt(
                    issuance_id=issuance_id,
                    client_id=current.client.client_id,
                    **current.model_dump(
                        include={
                            "user_id",
                            "generation",
                            "redirect_uri",
                            "redirect_uri_supplied",
                            "code_challenge",
                            "code_challenge_method",
                            "expires_at",
                        }
                    ),
                )
                base = _issuance_keys(issuance_id)[0]
                pipe.multi()
                pipe.set(receipt_key, receipt.model_dump_json(), px=remaining)
                pipe.hset(
                    base,
                    mapping={"user_id": receipt.user_id, "client_id": receipt.client_id},
                )
                pipe.expire(base, remaining // 1000 + ISSUANCE_INDEX_GRACE)
                pipe.delete(key)
                await pipe.execute()
                return True
            except redis.WatchError:
                return False

    async def delete_code(self, code: str):
        """Delete a code from Redis."""
        key = f"{self.prefix}{code}"
        await self.redis.delete(key)

    def _claim_key(self, code: str) -> str:
        """A claim can outlive consumption, so its key must not retain the code."""
        return f"{self.prefix}claim:{hashlib.sha256(code.encode('utf-8')).hexdigest()}"

    async def claim_code(self, code: str, ttl: Optional[int] = None) -> bool:
        """Atomically claim the right to redeem ``code`` (FEAT-108).

        Args:
            code: The authorization code being redeemed.
            ttl: Claim lifetime in seconds; ``None`` uses ``OAUTH_CODE_CLAIM_TTL``.

        Returns:
            bool: ``True`` when this caller now holds the claim.
        """
        ttl = OAUTH_CODE_CLAIM_TTL if ttl is None else int(ttl)
        return bool(await self.redis.set(self._claim_key(code), "1", nx=True, ex=ttl))

    async def release_claim(self, code: str) -> None:
        """Drop the claim so a client can retry after a transient outage (FEAT-108)."""
        await self.redis.delete(self._claim_key(code))


# ---------------------------------------------------------------------------
# Refresh Token Storage (Redis) — TASK-026 extended
# ---------------------------------------------------------------------------


class RefreshTokenStorage:
    """Redis-backed refresh token store.

    TASK-026 additions:
        revoke_token(token, reason) — mark one token as revoked.
        revoke_chain(token)         — find the chain root and revoke all siblings.
        list_tokens(user_id)        — return all live tokens for a user.
    """

    prefix = "oauth2:refresh:"

    def __init__(self, dsn: str = None):
        if not dsn:
            dsn = REDIS_URL
        self.redis = redis.from_url(dsn, decode_responses=True)
        # Secondary index: user_id -> set of refresh_token strings.
        self.user_index_prefix = "oauth2:refresh:user:"

    async def save_token(self, token):
        """Persist an OauthRefreshToken; TTL follows sliding expiry."""
        key = f"{self.prefix}{token.refresh_token}"

        if not token.expires_at:
            return False

        remaining = token.expires_at - _now()
        ttl = max(int(remaining.total_seconds()), 1)

        # Issuance holds the user's lock. A short-lived refresh must not
        # shorten the index lifetime of a longer-lived sibling.
        user_key = f"{self.user_index_prefix}{token.user_id}"
        abs_remaining = token.absolute_expires_at - _now()
        abs_ttl = max(int(abs_remaining.total_seconds()), ttl, await self.redis.ttl(user_key))

        def existing_indexes(pipe):
            pipe.sadd(user_key, token.refresh_token)
            pipe.expire(user_key, abs_ttl)
            if token.issuance_id:
                base, family, _ = _issuance_keys(token.issuance_id)
                pipe.sadd(family, token.refresh_token)
                pipe.expire(family, OAUTH_CODE_TTL + ISSUANCE_INDEX_GRACE)
                pipe.hset(base, _refresh_member(token.refresh_token), "1")
                pipe.expire(base, OAUTH_CODE_TTL + ISSUANCE_INDEX_GRACE)

        payload = _dump_grant(token)
        if token.tenant_id is not None and token.resource:
            legacy_keys = [(user_key, "set")]
            if token.issuance_id:
                base, family, _ = _issuance_keys(token.issuance_id)
                legacy_keys.extend(((base, "hash"), (family, "set")))
            return await _publish_target(
                self.redis,
                (token.tenant_id, token.resource),
                token.client.client_id,
                "refresh",
                token.refresh_token,
                _expiry_ms(token.expires_at),
                key,
                payload,
                existing=existing_indexes,
                legacy_keys=legacy_keys,
            )
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.set(key, payload, ex=ttl)
            existing_indexes(pipe)
            await pipe.execute()

        return True

    async def get_token(self, refresh_token: str):
        """Retrieve an OauthRefreshToken by value."""
        from .models import OauthRefreshToken  # avoid circular import

        data = await self.redis.get(f"{self.prefix}{refresh_token}")
        if not data:
            return None
        return _load_grant(OauthRefreshToken, data, "refresh_token", refresh_token)

    async def delete_token(self, refresh_token: str):
        """Hard-delete a refresh token from Redis."""
        key = f"{self.prefix}{refresh_token}"
        await self.redis.delete(key)

    async def revoke_token(self, refresh_token: str, reason: str = "revoked") -> bool:
        """Soft-revoke a single refresh token.

        Sets ``revoked=True`` and ``revoked_reason`` in the stored record,
        preserving the data for reuse-detection (TASK-026).
        """

        obj = await self.get_token(refresh_token)
        if not obj:
            return False

        key = f"{self.prefix}{refresh_token}"
        if obj.tenant_id is not None and obj.resource:
            return await self._revoke_target_refresh(key, refresh_token, reason)
        await self.redis.set(key, self.revoked_value(obj, reason), ex=300)
        return True

    async def _revoke_target_refresh(self, key: str, token: str, reason: str) -> bool:
        """Retain the indexed lifetime and any concurrent resource withdrawal."""
        from .models import OauthRefreshToken

        for attempt in range(_TARGET_ATTEMPTS):
            try:
                async with self.redis.pipeline(transaction=True) as pipe:
                    await pipe.watch(key)
                    raw = await pipe.get(key)
                    grant = _load_grant(OauthRefreshToken, raw, "refresh_token", token) if raw else None
                    if grant is None:
                        return False
                    if grant.revoked_reason == _RESOURCE_WITHDRAWN:
                        return True
                    pipe.multi()
                    pipe.set(key, self.revoked_value(grant, reason), xx=True, keepttl=True)
                    await _confirm_target_writes(pipe)
                    return True
            except redis.WatchError:
                await _target_backoff(attempt)
            except redis.RedisError:
                raise RuntimeError("OAuth refresh revocation failed") from None
        raise RuntimeError("OAuth refresh revocation did not commit")

    @staticmethod
    def revoked_value(grant, reason: str) -> str:
        """Serialize the same soft revocation for single-token and atomic family writes."""
        grant.revoked = True
        grant.revoked_at = _now()
        grant.revoked_reason = reason
        return _dump_grant(grant)

    async def revoke_chain(self, refresh_token: str) -> None:
        """Revoke every refresh token in the same family.

        On reuse-detection the entire token family must be invalidated, not
        just the ancestors reachable via ``parent_token``. We therefore revoke
        ALL live tokens that belong to the same ``(user_id, client_id)`` pair,
        which guarantees every descendant (and sibling) is also killed. This
        mirrors the in-memory implementation used in the tests.

        Used when a replayed / reused token is detected (TASK-026).
        Also called by the per-app grant revocation endpoint (TASK-027).
        """
        root = await self.get_token(refresh_token)
        if not root:
            return

        # Identify the client owning this token (None-safe).
        root_client = getattr(getattr(root, "client", None), "client_id", None)

        # Do not rely on the secondary index to find the presented token.
        # Revoke it last so a partial failure remains retryable.
        for obj in await self.list_tokens(root.user_id):
            obj_client = getattr(getattr(obj, "client", None), "client_id", None)
            if obj.refresh_token == refresh_token or obj.revoked:
                continue
            if root_client is not None and obj_client == root_client:
                await self.revoke_token(obj.refresh_token, "cascade")
        if not root.revoked:
            await self.revoke_token(refresh_token, "cascade")

    async def list_tokens(self, user_id: int) -> list:
        """Return all non-expired OauthRefreshToken objects for a user.

        Used by grant revocation to cascade-revoke all of a user's tokens
        for a specific client (TASK-027).
        """
        user_key = f"{self.user_index_prefix}{user_id}"
        token_ids = await self.redis.smembers(user_key)

        tokens = []
        for tid in token_ids:
            obj = await self.get_token(tid)
            if obj:
                tokens.append(obj)
            else:
                # Token expired — clean up the index.
                await self.redis.srem(user_key, tid)

        return tokens


# ---------------------------------------------------------------------------
# Grant Storage (durable consent records, TASK-027)
# ---------------------------------------------------------------------------


class GrantStorage:
    """Redis-backed durable consent buckets for each user and registration."""

    _TRANSACTION_ATTEMPTS = 3

    def __init__(self, dsn: str = None):
        if not dsn:
            dsn = REDIS_URL
        self.redis = redis.from_url(dsn, decode_responses=True)
        self.prefix = "oauth2:grant:"
        self.bucket_prefix = "oauth2:grant-buckets:"
        # Index: user_id -> set of client_ids with grants.
        self.user_index_prefix = "oauth2:grant:user:"

    @staticmethod
    def _bucket_field(resource: str | None) -> str:
        """Encode targets as JSON strings and the no-target bucket as JSON null."""
        return json.dumps(resource)

    @classmethod
    def _decode_bucket(cls, raw: str | None, user_id: int, client_id: str, field: str, *, legacy: bool = False) -> Any:
        """Read a consent record only when it matches the owner and bucket."""
        from .models import OauthGrant  # avoid circular import

        if raw is None:
            return None
        try:
            grant = OauthGrant.model_validate_json(raw, strict=True)
        except ValueError:
            return None
        required = {"user_id", "client_id", "scopes", "revoked"}
        if not legacy:
            required.add("resource")
        if (
            not required.issubset(grant.model_fields_set)
            or type(user_id) is not int
            or grant.user_id <= 0
            or grant.user_id != user_id
            or not grant.client_id
            or grant.client_id != client_id
            or grant.resource == ""
            or cls._bucket_field(grant.resource) != field
            or any(not isinstance(scope, str) for scope in grant.scopes)
        ):
            return None
        return grant

    async def _write_buckets(self, user_id: int, client_id: str, update: dict[str, str] | None = None) -> None:
        """Migrate any legacy consent and apply an optional one-bucket write."""
        legacy_key = f"{self.prefix}{user_id}:{client_id}"
        bucket_key = f"{self.bucket_prefix}{user_id}:{client_id}"
        user_key = f"{self.user_index_prefix}{user_id}"
        no_target = self._bucket_field(None)

        for _ in range(self._TRANSACTION_ATTEMPTS):
            try:
                async with self.redis.pipeline(transaction=True) as pipe:
                    await pipe.watch(legacy_key, bucket_key, user_key)
                    legacy_type = await pipe.type(legacy_key)
                    if legacy_type == "none" and update is None:
                        return
                    # Check types before EXEC, which does not roll back individual command errors.
                    bucket_type = await pipe.type(bucket_key)
                    if (
                        legacy_type not in {"none", "string"}
                        or bucket_type not in {"none", "hash"}
                        or await pipe.type(user_key) not in {"none", "set"}
                    ):
                        raise RuntimeError("Invalid OAuth consent storage format")

                    writes = dict(update or {})
                    if (
                        legacy_type == "string"
                        and no_target not in writes
                        and not await pipe.hexists(bucket_key, no_target)
                    ):
                        raw = await pipe.get(legacy_key)
                        grant = self._decode_bucket(raw, user_id, client_id, no_target, legacy=True)
                        if grant and not grant.revoked and grant.revoked_at is None:
                            writes[no_target] = grant.model_dump_json()

                    pipe.multi()
                    if writes:
                        pipe.sadd(user_key, client_id)
                        pipe.hset(bucket_key, mapping=writes)
                    elif bucket_type == "none":
                        pipe.srem(user_key, client_id)
                    if legacy_type == "string":
                        pipe.delete(legacy_key)
                    await pipe.execute()
                    return
            except redis.WatchError:
                continue
            except (redis.RedisError, UnicodeError):
                raise RuntimeError("OAuth consent write failed") from None
        raise RuntimeError("OAuth consent write did not commit")

    async def save_grant(self, grant) -> bool:
        """Atomically update one validated bucket and its user index."""
        data = grant.model_dump_json()
        field = self._bucket_field(grant.resource)
        if self._decode_bucket(data, grant.user_id, grant.client_id, field) is None:
            raise ValueError("Invalid OAuth consent grant")
        await self._write_buckets(grant.user_id, grant.client_id, {field: data})
        return True

    async def get_grant(self, user_id: int, client_id: str, *, resource: str | None = None):
        """Return the active grant for the exact resource bucket, if any."""
        if resource is None:
            await self._write_buckets(user_id, client_id)
        key = f"{self.bucket_prefix}{user_id}:{client_id}"
        field = self._bucket_field(resource)
        try:
            data = await self.redis.hget(key, field)
        except UnicodeError:
            return None
        except redis.RedisError:
            raise RuntimeError("OAuth consent lookup failed") from None
        grant = self._decode_bucket(data, user_id, client_id, field)
        if grant and not grant.revoked and grant.revoked_at is None:
            return grant
        return None

    async def revoke_grant(self, user_id: int, client_id: str) -> bool:
        """Withdraw every bucket and the legacy value for one registration."""
        legacy_key = f"{self.prefix}{user_id}:{client_id}"
        bucket_key = f"{self.bucket_prefix}{user_id}:{client_id}"
        user_key = f"{self.user_index_prefix}{user_id}"
        for _ in range(self._TRANSACTION_ATTEMPTS):
            try:
                async with self.redis.pipeline(transaction=True) as pipe:
                    await pipe.watch(user_key)
                    if await pipe.type(user_key) not in {"none", "set"}:
                        raise RuntimeError("Invalid OAuth consent storage format")
                    pipe.multi()
                    pipe.delete(legacy_key, bucket_key)
                    pipe.srem(user_key, client_id)
                    removed, _ = await pipe.execute()
                    return bool(removed)
            except redis.WatchError:
                continue
            except redis.RedisError:
                raise RuntimeError("OAuth consent revocation failed") from None
        raise RuntimeError("OAuth consent revocation did not commit")

    async def list_grants(self, user_id: int) -> list:
        """List every active consent bucket belonging to the user."""
        user_key = f"{self.user_index_prefix}{user_id}"
        grants = []
        try:
            for client_id in await self.redis.smembers(user_key):
                await self._write_buckets(user_id, client_id)
                key = f"{self.bucket_prefix}{user_id}:{client_id}"
                for field, raw in (await self.redis.hgetall(key)).items():
                    grant = self._decode_bucket(raw, user_id, client_id, field)
                    if grant and not grant.revoked and grant.revoked_at is None:
                        grants.append(grant)
        except (redis.RedisError, UnicodeError):
            raise RuntimeError("OAuth consent listing failed") from None
        return grants


# ---------------------------------------------------------------------------
# Access Token Record Storage (jti revocation, TASK-027)
# ---------------------------------------------------------------------------


class AccessTokenStorage:
    """Redis-backed jti record store for access token revocation (TASK-027)."""

    def __init__(self, dsn: str = None):
        if not dsn:
            dsn = REDIS_URL
        self.redis = redis.from_url(dsn, decode_responses=True)
        self.prefix = "oauth2:jti:"
        self.revoked_prefix = "oauth2:jti:revoked:"
        self._refresh_store: Optional[RefreshTokenStorage] = None

    def bind_reuse_stores(self, codes: AuthorizationCodeStorage, refresh: RefreshTokenStorage) -> None:
        """The built-in transaction only understands the Redis grant and index layout."""
        if type(refresh) is not RefreshTokenStorage or type(codes) is not AuthorizationCodeStorage:
            raise ConfigError("Code reuse requires the built-in Redis code and refresh stores")
        pool = self.redis.connection_pool
        for store in (codes, refresh):
            other = store.redis.connection_pool
            if other.connection_class != pool.connection_class or other.connection_kwargs != pool.connection_kwargs:
                raise ConfigError("Code reuse requires one Redis connection configuration and database")
        self._refresh_store = refresh

    async def save(self, record) -> bool:
        """Persist an OauthAccessTokenRecord keyed by jti."""
        key = f"{self.prefix}{record.jti}"
        if record.tenant_id is not None and record.resource:
            return await _publish_target(
                self.redis,
                (record.tenant_id, record.resource),
                record.client_id,
                "jtis",
                str(record.jti),
                _expiry_ms(record.expires_at) + _JTI_EXPIRY_BUFFER_MS,
                key,
                record.model_dump_json(),
            )
        remaining = record.expires_at - _now()
        ttl = max(int(remaining.total_seconds()), 1)
        await self.redis.set(key, record.model_dump_json(), ex=ttl)
        return True

    async def save_grant_token(self, record) -> bool:
        """Index OAuth user tokens separately from first-party login records."""
        now = _now()
        ttl = max(int((record.expires_at - now).total_seconds()) + 31, 1)
        index = f"oauth2:grant-jtis:{record.user_id}:{record.client_id}"

        def existing_indexes(pipe):
            pipe.zremrangebyscore(index, "-inf", now.timestamp())
            pipe.zadd(index, {str(record.jti): now.timestamp() + ttl})
            pipe.expire(index, max(ttl, OAUTH_ACCESS_TOKEN_TTL + 31))
            if record.issuance_id:
                base, _, family = _issuance_keys(record.issuance_id)
                pipe.zadd(family, {str(record.jti): now.timestamp() + ttl})
                pipe.expire(family, OAUTH_CODE_TTL + ISSUANCE_INDEX_GRACE)
                pipe.hset(base, f"jti:{record.jti}", "1")
                pipe.expire(base, OAUTH_CODE_TTL + ISSUANCE_INDEX_GRACE)

        key = f"{self.prefix}{record.jti}"
        payload = record.model_dump_json()
        if record.tenant_id is not None and record.resource:
            legacy_keys = [(index, "zset")]
            if record.issuance_id:
                base, _, family = _issuance_keys(record.issuance_id)
                legacy_keys.extend(((base, "hash"), (family, "zset")))
            return await _publish_target(
                self.redis,
                (record.tenant_id, record.resource),
                record.client_id,
                "jtis",
                str(record.jti),
                _expiry_ms(record.expires_at) + _JTI_EXPIRY_BUFFER_MS,
                key,
                payload,
                existing=existing_indexes,
                legacy_keys=legacy_keys,
            )
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.set(key, payload, ex=ttl)
            existing_indexes(pipe)
            await pipe.execute()
        return True

    async def revoke_grant_tokens(self, user_id: int, client_id: str) -> None:
        """Revoke one user/client grant under the provider's issuance lock."""
        index = f"oauth2:grant-jtis:{user_id}:{client_id}"
        now = _now().timestamp()
        entries = await self.redis.zrangebyscore(index, now, "+inf", withscores=True)
        async with self.redis.pipeline(transaction=True) as pipe:
            for jti, expiry in entries:
                pipe.set(f"{self.revoked_prefix}{jti}", "1", ex=int(expiry - now) + 1)
            pipe.delete(index)
            await pipe.execute()

    async def revoke_code_family(self, user_id: int, client_id: str, issuance_id: str) -> None:
        """Under the owner lock verify all bindings, revoke only indexed descendants and raise on incomplete writes."""
        from .models import OauthAccessTokenRecord, OauthRefreshToken  # avoid circular import

        refresh = self._refresh_store
        if refresh is None:
            raise RuntimeError("Code reuse stores have not been bound")
        base, refresh_index, jti_index = _issuance_keys(issuance_id)
        async with refresh.redis.pipeline(transaction=True) as pipe:
            for _ in range(3):
                try:
                    await pipe.watch(base, refresh_index, jti_index)
                    binding = await pipe.hgetall(base)
                    if binding.get("user_id") != str(user_id) or binding.get("client_id") != client_id:
                        raise RuntimeError("Issuance binding unavailable")
                    refreshes = await pipe.smembers(refresh_index)
                    # Never filter on an unverified score. A damaged score could hide a live JTI.
                    jtis = await pipe.zrange(jti_index, 0, -1, withscores=True)
                    members = {_refresh_member(token) for token in refreshes}
                    members.update(f"jti:{jti}" for jti, _ in jtis)
                    if binding.keys() - {"user_id", "client_id"} != members:
                        raise RuntimeError("Inconsistent issuance index")
                    now = _now()
                    live = []
                    for value in refreshes:
                        key = f"{refresh.prefix}{value}"
                        await pipe.watch(key)
                        stored = await pipe.get(key)
                        if not stored:
                            continue
                        grant = _load_grant(OauthRefreshToken, stored, "refresh_token", value)
                        if grant is None or (grant.user_id, grant.client.client_id, grant.issuance_id) != (
                            user_id,
                            client_id,
                            issuance_id,
                        ):
                            raise RuntimeError("Inconsistent issuance index")
                        if not grant.revoked:
                            live.append((key, grant))
                    for jti, expiry in jtis:
                        key = f"{self.prefix}{jti}"
                        await pipe.watch(key)
                        stored = await pipe.get(key)
                        if stored is None and expiry < now.timestamp():
                            continue
                        try:
                            record = OauthAccessTokenRecord.model_validate_json(stored)
                        except ValueError:
                            raise RuntimeError("Access record unavailable") from None
                        if (str(record.jti), record.user_id, record.client_id, record.issuance_id) != (
                            jti,
                            user_id,
                            client_id,
                            issuance_id,
                        ) or not 30 <= expiry - record.expires_at.timestamp() <= 31:
                            raise RuntimeError("Inconsistent issuance index")
                    pipe.multi()
                    for key, grant in live:
                        lifetime = {"keepttl": True} if grant.tenant_id is not None and grant.resource else {"ex": 300}
                        pipe.set(key, refresh.revoked_value(grant, "reuse_detected"), **lifetime)
                    for jti, expiry in jtis:
                        if expiry >= now.timestamp():
                            pipe.set(f"{self.revoked_prefix}{jti}", "1", ex=int(expiry - now.timestamp()) + 1)
                    await pipe.execute()
                    return
                except redis.WatchError:
                    continue
        raise RuntimeError("Issuance revocation did not commit")

    async def revoke_resource_tokens(self, tenant_id: int, resource: str, *, client_uid: str | None) -> tuple[int, int]:
        """Return confirmed access and refresh counts after a durable policy withdrawal.

        A resource withdrawal includes implicit registrations found in the resource
        index. Policy must block publication for the selected target during cleanup.

        Raises:
            RuntimeError: Cleanup was incomplete and must be retried.
        """
        pairs = _target_key(tenant_id, resource)
        total_jtis = total_refresh = 0
        try:
            while True:
                owner = client_uid
                if owner is None:
                    owners = await self.redis.zrange(pairs, 0, 0)
                    if not owners:
                        return total_jtis, total_refresh
                    owner = owners[0]
                jtis, refreshes = await self._drain_target_pair(tenant_id, resource, owner, pairs)
                total_jtis += jtis
                total_refresh += refreshes
                if client_uid is not None:
                    return total_jtis, total_refresh
        except (redis.RedisError, ValueError, OverflowError):
            raise RuntimeError("OAuth target cleanup failed") from None

    async def _drain_target_pair(self, tenant_id: int, resource: str, client_uid: str, pairs: str) -> tuple[int, int]:
        owner = (tenant_id, resource, client_uid)
        base = _target_key(*owner)
        indexes = (f"{base}:jtis", f"{base}:refresh")
        totals = [0, 0]
        while True:
            for attempt in range(_TARGET_ATTEMPTS):
                try:
                    async with self.redis.pipeline(transaction=True) as pipe:
                        # Not ``pairs``: a publication of this owner also writes its indexes.
                        await pipe.watch(*indexes)
                        rows = [await pipe.zrange(key, 0, _TARGET_BATCH_SIZE - 1, withscores=True) for key in indexes]
                        member_deadline = await pipe.zscore(pairs, client_uid)
                        if not any(rows):
                            if member_deadline is None:
                                return totals[0], totals[1]
                            if member_deadline > await _redis_now_ms(pipe):
                                raise RuntimeError("OAuth target credential indexes unavailable")
                        confirmed = [0, 0]
                        writes = []
                        for family, entries in enumerate(rows):
                            for member, score in entries:
                                write = await self._target_revocation(
                                    pipe, owner, member, score, is_refresh=family == 1
                                )
                                if write is not None:
                                    confirmed[family] += 1
                                    if write[2]:
                                        writes.append(write)
                        pipe.multi()
                        for key, value, options in writes:
                            pipe.set(key, value, **options)
                        if writes:
                            await _confirm_target_writes(pipe)
                    # Preserve the cursor if any mandatory revocation write failed, including
                    # a partial EXEC. The confirmed writes are idempotent on a later retry.
                    complete = await self._advance_target_batch(pairs, client_uid, indexes, rows)
                except redis.WatchError:
                    await _target_backoff(attempt)
                    continue
                for family, count in enumerate(confirmed):
                    totals[family] += count
                if complete:
                    return totals[0], totals[1]
                break
            else:
                raise RuntimeError("OAuth target cleanup did not commit")

    async def _target_revocation(
        self, pipe, owner: tuple[int, str, str], member: str, score: float, *, is_refresh: bool
    ) -> tuple[str, str | None, dict[str, int | bool]] | None:
        """Prepare a mandatory write only after validating identity, expiry and live storage."""
        from .models import OauthAccessTokenRecord, OauthRefreshToken

        if is_refresh:
            prefix = self._refresh_store.prefix if self._refresh_store is not None else RefreshTokenStorage.prefix
        else:
            prefix = self.prefix
        key = f"{prefix}{member}"
        await pipe.watch(key)
        raw = await pipe.get(key)
        if raw is None:
            if score <= await _redis_now_ms(pipe):
                return None
            raise RuntimeError("OAuth target credential unavailable")
        if is_refresh:
            record = _load_grant(OauthRefreshToken, raw, "refresh_token", member)
            if record is None:
                raise RuntimeError("OAuth target credential unavailable")
            identity = (record.tenant_id, record.resource, record.client.client_id)
            deadline = _expiry_ms(record.expires_at)
        else:
            data = json.loads(raw)
            if not isinstance(data, dict) or not OauthAccessTokenRecord.model_fields.keys() <= data.keys():
                raise RuntimeError("OAuth target credential unavailable")
            record = OauthAccessTokenRecord.model_validate(data)
            identity = (record.tenant_id, record.resource, record.client_id)
            deadline = _expiry_ms(record.expires_at) + _JTI_EXPIRY_BUFFER_MS
            if str(record.jti) != member:
                raise RuntimeError("OAuth target credential ownership mismatch")
        if identity != owner or deadline != score:
            raise RuntimeError("OAuth target credential index mismatch")
        ttl = await pipe.pttl(key)
        now = await _redis_now_ms(pipe)
        if deadline <= now:
            return None
        if ttl <= 0 or ttl + now < deadline:
            raise RuntimeError("OAuth target credential lifetime is too short")
        if is_refresh:
            if record.revoked and record.revoked_reason == _RESOURCE_WITHDRAWN:
                return key, None, {}
            # A withdrawn parent must stop triggering the older user/client-wide rotation cascade.
            return key, RefreshTokenStorage.revoked_value(record, _RESOURCE_WITHDRAWN), {"xx": True, "keepttl": True}
        marker = f"{self.revoked_prefix}{member}"
        await pipe.watch(marker)
        marker_ttl = await pipe.pttl(marker)
        if marker_ttl == -1:
            return marker, None, {}
        marker_deadline = await _redis_now_ms(pipe) + marker_ttl
        return marker, "1", {"pxat": max(deadline, marker_deadline)}

    async def _advance_target_batch(self, pairs: str, owner: str, indexes, rows) -> bool:
        """Advance only a confirmed batch and retire its pair when both indexes are drained."""
        async with self.redis.pipeline(transaction=True) as pipe:
            await pipe.watch(*indexes)
            complete = True
            for key, entries in zip(indexes, rows):
                if entries != await pipe.zrange(key, 0, _TARGET_BATCH_SIZE - 1, withscores=True):
                    raise redis.WatchError
                if await pipe.zcard(key) > len(entries):
                    complete = False
            pipe.multi()
            for key, entries in zip(indexes, rows):
                if entries:
                    pipe.zrem(key, *(member for member, _ in entries))
            if complete:
                pipe.zrem(pairs, owner)
            await _confirm_target_writes(pipe)
            return complete

    async def get(self, jti: str):
        """Fetch an OauthAccessTokenRecord by jti."""
        from .models import OauthAccessTokenRecord  # avoid circular import

        key = f"{self.prefix}{jti}"
        data = await self.redis.get(key)
        if data:
            try:
                return OauthAccessTokenRecord(**json.loads(data))
            except Exception as e:
                logger.error("Error decoding access token record from Redis: %s", e)
        return None

    async def revoke(self, jti: str, ttl: Optional[int] = None) -> bool:
        """Mark a jti revoked.

        Args:
            jti: The token identifier.
            ttl: Marker lifetime in seconds. When given it is used as is (minimum 1) and
                no stored record is needed. When None, the current behaviour is kept.

        Returns:
            True once the marker is written.
        """
        if ttl is not None:
            ttl = max(int(ttl), 1)
        else:
            # Keep the revoked marker alive for as long as the JWT can still be valid.
            rec = await self.get(jti)
            if rec:
                remaining = rec.expires_at - _now()
                ttl = max(int(remaining.total_seconds()), 300)
            else:
                ttl = 3600  # Fallback TTL.

        revoked_key = f"{self.revoked_prefix}{jti}"
        await self.redis.set(revoked_key, "1", ex=ttl)
        return True

    async def is_revoked(self, jti: str) -> bool:
        """Return True if the jti is in the revocation set."""
        revoked_key = f"{self.revoked_prefix}{jti}"
        return bool(await self.redis.exists(revoked_key))


# ---------------------------------------------------------------------------
# Device Code Storage (FEAT-094 TASK-032)
# ---------------------------------------------------------------------------


class MemoryDeviceCodeStorage:
    """In-memory DeviceCodeStorage for tests and single-process deployments.

    Key design:
      - Keyed by device_code (primary lookup).
      - Secondary index keyed by user_code for the verification page lookup.
      - No TTL enforcement in memory — callers use poll_decision to check
        expires_at.
    """

    def __init__(self):
        self._by_device_code: dict = {}
        self._by_user_code: dict = {}
        self._lock = asyncio.Lock()

    @staticmethod
    def _user_code_key(user_code: str) -> str:
        """Return the canonical key used by the user-code index."""
        return user_code.upper().replace("-", "").replace(" ", "")

    @staticmethod
    def _copy(dc):
        """Return a detached device-code snapshot."""
        return dc.model_copy(deep=True)

    @staticmethod
    def _valid_replacement(expected, replacement) -> bool:
        """Validate the device-code CAS transition and immutable fields."""
        from .models import DeviceCodeStatus

        immutable = (
            "device_code",
            "user_code",
            "client_id",
            "client_pk",
            "scopes",
            "tenant_id",
            "resource",
            "code_challenge",
            "code_challenge_method",
            "issued_at",
            "expires_at",
        )
        if any(getattr(expected, field) != getattr(replacement, field) for field in immutable):
            return False
        transitions = {
            DeviceCodeStatus.PENDING: {DeviceCodeStatus.PENDING, DeviceCodeStatus.APPROVED, DeviceCodeStatus.DENIED},
            DeviceCodeStatus.APPROVED: {DeviceCodeStatus.CONSUMED},
        }
        return replacement.status in transitions.get(expected.status, set())

    async def save(self, dc) -> bool:
        """Persist an OauthDeviceCode record."""
        dc = self._copy(dc)
        async with self._lock:
            self._by_device_code[dc.device_code] = dc
            self._by_user_code[self._user_code_key(dc.user_code)] = dc.device_code
        return True

    async def get_by_device_code(self, device_code: str):
        """Return an OauthDeviceCode by device_code, or None."""
        async with self._lock:
            dc = self._by_device_code.get(device_code)
            return self._copy(dc) if dc is not None else None

    async def get_by_user_code(self, user_code: str):
        """Return an OauthDeviceCode by (normalised) user_code, or None."""
        async with self._lock:
            device_code = self._by_user_code.get(self._user_code_key(user_code))
            dc = self._by_device_code.get(device_code) if device_code else None
            return self._copy(dc) if dc is not None else None

    async def update(self, dc) -> bool:
        """Update a stored OauthDeviceCode record (status/user_id/interval etc.)."""
        dc = self._copy(dc)
        async with self._lock:
            if dc.device_code not in self._by_device_code:
                return False
            old = self._by_device_code[dc.device_code]
            self._by_device_code[dc.device_code] = dc
            # Rebuild user_code index entry in case user_code changed (shouldn't
            # happen in practice, but be safe).
            self._by_user_code.pop(self._user_code_key(old.user_code), None)
            self._by_user_code[self._user_code_key(dc.user_code)] = dc.device_code
        return True

    async def compare_and_set_device(self, expected, replacement) -> bool:
        """Atomically replace a matching unexpired snapshot. Reject stale or illegal writes."""
        if replacement.expires_at <= _now() or not self._valid_replacement(expected, replacement):
            return False
        async with self._lock:
            current = self._by_device_code.get(expected.device_code)
            if current is None or current != expected or current.expires_at <= _now():
                return False
            self._by_device_code[expected.device_code] = self._copy(replacement)
            return True

    async def delete(self, device_code: str) -> bool:
        """Remove a device code record from storage."""
        async with self._lock:
            dc = self._by_device_code.pop(device_code, None)
            if dc:
                self._by_user_code.pop(self._user_code_key(dc.user_code), None)
            return dc is not None


class RedisDeviceCodeStorage:
    """Redis-backed DeviceCodeStorage.

    Primary key: oauth2:device:<device_code>
    Secondary index: oauth2:device:user:<user_code_upper> → device_code
    TTL driven by dc.expires_at.
    """

    def __init__(self, dsn: str = None):
        if not dsn:
            dsn = REDIS_URL
        self.redis = redis.from_url(dsn, decode_responses=True)
        self.prefix = "oauth2:device:"
        self.user_index_prefix = "oauth2:device:user:"

    async def save(self, dc) -> bool:
        """Persist an OauthDeviceCode with TTL derived from expires_at."""
        key = f"{self.prefix}{dc.device_code}"
        remaining = dc.expires_at - _now()
        ttl = max(int(remaining.total_seconds()), 1)
        data = dc.model_dump_json()
        await self.redis.set(key, data, ex=ttl)
        user_key = f"{self.user_index_prefix}{dc.user_code.upper().replace('-', '').replace(' ', '')}"
        await self.redis.set(user_key, dc.device_code, ex=ttl)
        return True

    async def get_by_device_code(self, device_code: str):
        """Retrieve an OauthDeviceCode by device_code."""
        from .models import OauthDeviceCode  # avoid circular import

        key = f"{self.prefix}{device_code}"
        data = await self.redis.get(key)
        if data:
            try:
                return OauthDeviceCode.model_validate_json(data)
            except Exception as e:
                logger.error("Error decoding device code from Redis: %s", e)
        return None

    async def get_by_user_code(self, user_code: str):
        """Retrieve an OauthDeviceCode by (normalised) user_code."""
        key = user_code.upper().replace("-", "").replace(" ", "")
        user_key = f"{self.user_index_prefix}{key}"
        device_code = await self.redis.get(user_key)
        if device_code:
            return await self.get_by_device_code(device_code)
        return None

    async def update(self, dc) -> bool:
        """Update a stored OauthDeviceCode (re-save with remaining TTL)."""
        key = f"{self.prefix}{dc.device_code}"
        user_key = f"{self.user_index_prefix}{dc.user_code.upper().replace('-', '').replace(' ', '')}"
        remaining = dc.expires_at - _now()
        ttl = max(int(remaining.total_seconds()), 1)
        await self.redis.set(key, dc.model_dump_json(), ex=ttl)
        # Also refresh the secondary user_code index TTL.
        await self.redis.expire(user_key, ttl)
        return True

    async def compare_and_set_device(self, expected, replacement) -> bool:
        """Atomically replace a matching unexpired snapshot. Reject stale or illegal writes."""
        if replacement.expires_at <= _now() or not MemoryDeviceCodeStorage._valid_replacement(expected, replacement):
            return False
        key = f"{self.prefix}{expected.device_code}"
        async with self.redis.pipeline() as pipe:
            try:
                await pipe.watch(key)
                raw = await pipe.get(key)
                if not raw:
                    return False
                from .models import OauthDeviceCode

                current = OauthDeviceCode.model_validate_json(raw)
                if current != expected or current.expires_at <= _now():
                    return False
                ttl = await pipe.ttl(key)
                if ttl <= 0:
                    return False
                pipe.multi()
                pipe.set(key, replacement.model_dump_json(), ex=ttl)
                result = await pipe.execute()
                return bool(result and result[0])
            except redis.WatchError:
                return False

    async def delete(self, device_code: str) -> bool:
        """Remove a device code record from Redis."""
        dc = await self.get_by_device_code(device_code)
        key = f"{self.prefix}{device_code}"
        await self.redis.delete(key)
        if dc:
            user_key = f"{self.user_index_prefix}{dc.user_code.upper().replace('-', '').replace(' ', '')}"
            await self.redis.delete(user_key)
        return True


# ---------------------------------------------------------------------------
# Factory helpers (backend.py uses these)
# ---------------------------------------------------------------------------


def get_refresh_token_storage(storage_type: str = "redis", dsn: str = None) -> RefreshTokenStorage:
    """Return an appropriate RefreshTokenStorage.

    Currently only Redis is implemented; the argument is reserved for future
    Postgres/memory variants.
    """
    return RefreshTokenStorage(dsn=dsn or REDIS_URL)


def get_grant_storage(storage_type: str = "redis", dsn: str = None) -> GrantStorage:
    """Return an appropriate GrantStorage."""
    return GrantStorage(dsn=dsn or REDIS_URL)


def get_access_token_storage(storage_type: str = "redis", dsn: str = None) -> AccessTokenStorage:
    """Return an appropriate AccessTokenStorage."""
    return AccessTokenStorage(dsn=dsn or REDIS_URL)


def get_device_code_storage(storage_type: str = "redis", dsn: str = None):
    """Return an appropriate DeviceCodeStorage.

    - ``memory`` : MemoryDeviceCodeStorage (tests / single-process)
    - ``redis``  : RedisDeviceCodeStorage  (default; device codes are short-TTL)
    - ``postgres``: falls back to Redis for device codes (no postgres tier yet)
    """
    if storage_type == "memory":
        return MemoryDeviceCodeStorage()
    # redis and postgres both use Redis for device codes
    return RedisDeviceCodeStorage(dsn=dsn or REDIS_URL)
