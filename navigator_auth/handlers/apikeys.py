"""API key management (FEAT-138): users manage their own keys, superusers any key."""

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import UUID, uuid4

import asyncpg
from aiohttp import hdrs, web
from asyncdb.models import Column

from ..conf import (
    APIKEY_ROTATION_GRACE_HOURS,
    AUTH_DEFAULT_ISSUER,
    AUTH_MECHANISM_BEARER,
    AUTH_MECHANISM_COOKIE,
    AUTH_MECHANISM_KEY,
)
from ..decorators import first_party_only
from ..exceptions import AuthException
from ..libs.apikey_jwt import encode_apikey_jwt
from ..libs.cipher import Cipher
from ..libs.hmac_keys import _independent_secret
from ..libs.json import json_decoder, json_encoder
from ..libs.safe_model import SafeModel
from .guards import OwnerOrSuperuserGuard
from .model import ModelHandler
from .redaction import redact_rows, redact_schema

MIN_DURATION_DAYS: int = 90
DEFAULT_DURATION_DAYS: int = 180
MAX_DURATION_DAYS: int = 730
MAX_GRACE_HOURS: int = 720

_COLUMNS = (
    "device_id, user_id, name, issuer, created_at, updated_at, created_by, revoked, duration_days, expires_at, "
    "rotated_from"
)

#: Unique index that lets a key have one successor at most (identity migration 010).
_LINEAGE_INDEX = "uq_api_keys_rotated_from"


#: Largest value of the INTEGER ``user_id`` column.
_MAX_INTEGER = 2**31 - 1


class APIKey(SafeModel):
    """Row of ``auth.api_keys``; fills ``api_key``, ``jti`` and a non-JWT placeholder in ``token``."""

    device_id: UUID = Column(required=True, primary_key=True, db_default="auto")
    user_id: int = Column(required=True)
    name: str = Column(required=True)
    issuer: str = Column(required=False)
    token: str = Column(required=False, repr=False)
    api_key: str = Column(required=False, repr=False)
    jti: str = Column(required=False, repr=False)
    created_at: datetime = Column(required=False)
    updated_at: datetime = Column(required=False)
    created_by: str = Column(required=False)
    revoked: bool = Column(required=False, default=False)
    duration_days: int = Column(required=False, default=DEFAULT_DURATION_DAYS)
    expires_at: datetime = Column(required=False)
    rotated_from: Optional[UUID] = Column(required=False, default=None)

    def __post_init__(self) -> None:
        super().__post_init__()
        self.issuer = self.issuer or AUTH_DEFAULT_ISSUER
        if not self.token:
            self.token = f"disabled:{secrets.token_urlsafe(32)}"
        if not self.jti:
            self.jti = secrets.token_urlsafe(32)
        if not self.api_key:
            data = {"user_id": self.user_id, "device_id": str(self.device_id)}
            self.api_key = Cipher(_independent_secret("AUTH_DEVICE_API_KEY"), type="AES").encode(json_encoder(data))

    def jwt(self) -> str:
        """Return the bearer JWT of this row; it is never stored."""
        return encode_apikey_jwt(
            user_id=self.user_id, device_id=self.device_id, jti=self.jti, expires_at=self.expires_at
        )

    class Meta:
        name = "api_keys"
        schema = "auth"
        strict = True
        connection = None


@first_party_only()
class APIKeyHandler(OwnerOrSuperuserGuard, ModelHandler):
    """CRUD over ``auth.api_keys``. Not marked for API keys: a key cannot manage keys."""

    model: Any = APIKey
    name: str = "API Key"
    pk: list[str] = ["device_id"]
    owner_column: Optional[str] = "user_id"
    credential_columns = frozenset({"api_key", "token", "jti"})
    public_columns = frozenset(_COLUMNS.split(", "))
    policy_name: str = "api_keys_admin_access"
    superuser_actions = frozenset({"apikey:read", "apikey:create", "apikey:revoke", "apikey:rotate"})

    def _device_id(self) -> Optional[UUID]:
        """Return the URL key id, or ``None`` for the collection route."""
        value = self.match_parameters(self.request).get("id")
        if not value:
            return None
        try:
            return UUID(value)
        except ValueError:
            self.error(response={"error": "Not Found"}, status=404)

    def _integer(self, value: Any, field: str) -> int:
        """Return a JSON integer or digit string; reject booleans and other values."""
        # Length first: int() itself raises on a very long digit string.
        if isinstance(value, str) and value.isdecimal() and len(value) <= len(str(_MAX_INTEGER)):
            value = int(value)
        if type(value) is not int or not 0 <= value <= _MAX_INTEGER:
            self.error(
                response={"error": f"{field} must be a positive integer no greater than {_MAX_INTEGER}"}, status=400
            )
        return value

    async def _fetch(self, method: str, sql: str, *args: Any) -> Any:
        """Run one statement; map every database failure to a sanitized 503."""
        try:
            async with await self.request.app["authdb"].acquire() as conn:
                return await getattr(conn, method)(sql, *args)
        except Exception as err:  # pylint: disable=W0703
            code = getattr(err, "sqlstate", None) or getattr(err, "code", None) or "unknown"
            subject_id = args[0] if args else "unknown"
            self.logger.error(
                f"API keys: database error operation={method} type={type(err).__name__} "
                f"code={code} subject_id={subject_id}"
            )
            raise web.HTTPServiceUnavailable(reason="API key store unavailable") from err

    async def _load(self, device_id: UUID) -> Optional[dict]:
        """Return the public columns of one key."""
        row = await self._fetch(
            "fetch_one",
            f"SELECT {_COLUMNS} FROM auth.api_keys WHERE device_id = $1",
            device_id,
        )
        return dict(row) if row else None

    async def put(self) -> web.Response:
        """Create a key and return ``api_key`` for this response only."""
        if self._device_id():
            raise web.HTTPMethodNotAllowed(self.request.method, ["GET", "HEAD", "DELETE"])
        caller, _ = await self.acting_user()
        body = await self.json_data()
        allowed = {"name", "duration_days", "user_id"}
        if not isinstance(body, dict) or not set(body).issubset(allowed):
            self.error(response={"error": "Invalid API key data"}, status=400)
        name = body.get("name")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 60:
            self.error(response={"error": "name must be a non-empty string of at most 60 characters"}, status=400)

        user_id = self._integer(body.get("user_id", caller), "user_id")
        await self.authorize_row("apikey:create", user_id)
        days = body.get("duration_days", DEFAULT_DURATION_DAYS)
        if type(days) is not int or not MIN_DURATION_DAYS <= days <= MAX_DURATION_DAYS:
            self.error(
                response={"error": f"duration_days must be between {MIN_DURATION_DAYS} and {MAX_DURATION_DAYS}"},
                status=400,
            )
        now = datetime.now(timezone.utc)
        key = APIKey(
            device_id=uuid4(),
            user_id=user_id,
            name=name.strip(),
            created_at=now,
            updated_at=now,
            created_by=str(caller),
            duration_days=days,
            expires_at=now + timedelta(days=days),
        )
        sql = (
            "INSERT INTO auth.api_keys "
            "(device_id, user_id, name, issuer, token, api_key, created_at, updated_at, created_by, revoked, "
            "duration_days, expires_at, jti) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) "
            f"RETURNING {_COLUMNS}"
        )
        row = await self._fetch(
            "fetch_one",
            sql,
            key.device_id,
            key.user_id,
            key.name,
            key.issuer,
            key.token,
            key.api_key,
            key.created_at,
            key.updated_at,
            key.created_by,
            key.revoked,
            key.duration_days,
            key.expires_at,
            key.jti,
        )
        if not row:
            self.logger.error(f"API keys: insert returned no row subject_id={key.device_id}")
            raise web.HTTPServiceUnavailable(reason="API key store unavailable")
        response = redact_rows(dict(row), self.public_columns)
        return self.json_response({**response, "api_key": key.api_key, "jwt": key.jwt()}, status=201)

    async def post(self) -> web.Response:
        """Create a key, or rotate one when the path is ``{device_id}/rotate``."""
        raw = self.match_parameters(self.request).get("id") or ""
        if raw.endswith("/rotate"):
            try:
                device_id = UUID(raw[: -len("/rotate")])
            except ValueError:
                self.error(response={"error": "Not Found"}, status=404)
            return await self.rotate(device_id)
        return await self.put()

    async def rotate(self, device_id: UUID) -> web.Response:
        """Issue the successor of a live key and schedule the end of the old one.

        Both writes happen in one transaction on one connection, with the predecessor row locked.

        Args:
            device_id: The key to replace.

        Returns:
            201 with the successor, its one-time ``api_key`` and ``previous_expires_at``.

        Raises:
            web.HTTPBadRequest: Invalid body.
            web.HTTPForbidden: The request does not come from a first-party session.
            web.HTTPNotFound: No such key, or the caller may not rotate it.
            web.HTTPConflict: The key is revoked, expired or already rotated.
            web.HTTPServiceUnavailable: The key store failed; nothing was changed.
        """
        self._require_session_credential()
        caller, _ = await self.acting_user()
        changes = await self._rotation_body()
        result: Optional[dict] = None
        try:
            async with await self.request.app["authdb"].acquire() as conn:
                # The asyncpg connection: its errors raise and its transaction rolls back on cancellation.
                result = await self._rotate_locked(conn.get_connection(), device_id, caller, changes)
        except web.HTTPException:
            raise
        except Exception as err:  # pylint: disable=W0703
            code = getattr(err, "sqlstate", None) or getattr(err, "code", None) or "unknown"
            self.logger.error(
                f"API keys: database error operation=rotate type={type(err).__name__} "
                f"code={code} subject_id={device_id}"
            )
            # After the commit the successor exists: its one-time key must still reach the caller.
            if result is None:
                if isinstance(err, asyncpg.exceptions.UniqueViolationError) and err.constraint_name == _LINEAGE_INDEX:
                    raise self._not_rotatable() from err
                raise web.HTTPServiceUnavailable(reason="API key store unavailable") from err
        return self.json_response(result, status=201, headers={"Cache-Control": "no-store"})

    def _require_session_credential(self) -> None:
        """Refuse API keys and resource credentials, also when a session cookie comes with them."""
        request = self.request
        mechanism = request.get(AUTH_MECHANISM_KEY)
        if (
            mechanism not in (None, AUTH_MECHANISM_COOKIE, AUTH_MECHANISM_BEARER)
            or "X-API-KEY" in request.headers
            or "apikey" in request.rel_url.query
            or (hdrs.AUTHORIZATION in request.headers and mechanism != AUTH_MECHANISM_BEARER)
        ):
            self.error(response={"error": "Forbidden"}, status=403)

    async def _rotation_body(self) -> dict:
        """Return the validated rotation body; an omitted body is an empty one."""
        raw = await self.request.read()
        if not raw:
            return {}
        try:
            body = json_decoder(raw)
        except AuthException:
            body = None
        if not isinstance(body, dict) or not set(body).issubset({"name", "duration_days", "grace_hours"}):
            self.error(response={"error": "Invalid API key data"}, status=400)
        if "name" in body:
            name = body["name"]
            if not isinstance(name, str) or not name.strip() or len(name.strip()) > 60:
                self.error(response={"error": "name must be a non-empty string of at most 60 characters"}, status=400)
            body["name"] = name.strip()
        for field, low, high in (
            ("duration_days", MIN_DURATION_DAYS, MAX_DURATION_DAYS),
            ("grace_hours", 0, MAX_GRACE_HOURS),
        ):
            if field in body and (type(body[field]) is not int or not low <= body[field] <= high):
                self.error(response={"error": f"{field} must be between {low} and {high}"}, status=400)
        return body

    def _not_rotatable(self) -> web.HTTPConflict:
        """Return the 409 of a spent predecessor (``BaseHandler.error`` has no 409)."""
        return web.HTTPConflict(text=json_encoder({"error": "apikey_not_rotatable"}), content_type="application/json")

    async def _rotate_locked(self, conn: Any, device_id: UUID, caller: int, changes: dict) -> dict:
        """Replace one key inside a transaction of ``conn``; return the response body once committed."""
        async with conn.transaction():
            old = await conn.fetchrow(
                "SELECT user_id, name, duration_days, expires_at, revoked FROM auth.api_keys "
                "WHERE device_id = $1 FOR UPDATE",
                device_id,
            )
            owner = old["user_id"] if old else None
            await self.authorize_row("apikey:rotate", owner, not_found_on_deny=True)
            if old is None:
                self.error(response={"error": "Not Found"}, status=404)
            # Sampled after the lock: a key may expire while this request waits for it.
            now = await conn.fetchval("SELECT clock_timestamp()")
            if old["revoked"] or (old["expires_at"] is not None and old["expires_at"] <= now):
                raise self._not_rotatable()
            # A fresh statement: it sees a successor committed while this one waited for the lock.
            if await conn.fetchval("SELECT 1 FROM auth.api_keys WHERE rotated_from = $1", device_id):
                raise self._not_rotatable()
            days = changes.get("duration_days", old["duration_days"])
            grace = changes.get("grace_hours", APIKEY_ROTATION_GRACE_HOURS)
            key = APIKey(
                device_id=uuid4(),
                user_id=owner,
                name=changes.get("name", old["name"]),
                created_at=now,
                updated_at=now,
                created_by=str(caller),
                duration_days=days,
                expires_at=now + timedelta(days=days),
                rotated_from=device_id,
            )
            row = await conn.fetchrow(
                "INSERT INTO auth.api_keys "
                "(device_id, user_id, name, issuer, token, api_key, created_at, updated_at, created_by, revoked, "
                "duration_days, expires_at, rotated_from, jti) "
                "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) "
                f"RETURNING {_COLUMNS}",
                key.device_id,
                key.user_id,
                key.name,
                key.issuer,
                key.token,
                key.api_key,
                key.created_at,
                key.updated_at,
                key.created_by,
                key.revoked,
                key.duration_days,
                key.expires_at,
                key.rotated_from,
                key.jti,
            )
            ended = await conn.fetchrow(
                "UPDATE auth.api_keys SET expires_at = LEAST(expires_at, $2), updated_at = $3, revoked = $4 "
                "WHERE device_id = $1 RETURNING expires_at",
                device_id,
                now + timedelta(hours=grace),
                now,
                grace == 0,
            )
            if not row or not ended:
                raise RuntimeError("rotation write affected no row")
        successor = redact_rows(dict(row), self.public_columns)
        return {**successor, "api_key": key.api_key, "jwt": key.jwt(), "previous_expires_at": ended["expires_at"]}

    async def get(self) -> web.Response:
        """List the caller's keys, or read one key by id."""
        caller, _ = await self.acting_user()
        if self.match_parameters(self.request).get("meta") == ":meta":
            return self.json_response(redact_schema(self.model.schema(as_dict=True), self.credential_columns))
        if device_id := self._device_id():
            row = await self._load(device_id)
            await self.authorize_row("apikey:read", row and row["user_id"], not_found_on_deny=True)
            if row is None:
                self.error(response={"error": "Not Found"}, status=404)
            return self.json_response(redact_rows(row, self.public_columns))
        owner = self._integer(self.query_parameters(request=self.request).get("user_id", caller), "user_id")
        await self.authorize_row("apikey:read", owner)
        rows = await self._fetch(
            "fetch_all",
            f"SELECT {_COLUMNS} FROM auth.api_keys WHERE user_id = $1 ORDER BY created_at DESC",
            owner,
        )
        result = [dict(row) for row in (rows or [])]
        return self.json_response(redact_rows(result, self.public_columns))

    async def head(self) -> web.Response:
        """Guard a read and omit credential columns from ``X-Columns``."""
        caller, _ = await self.acting_user()
        await self.authorize_row("apikey:read", caller)
        response = await super().head()
        schema = redact_schema(self.model.schema(as_dict=True), self.credential_columns)
        response.headers["X-Columns"] = f"{list(schema['properties'])!r}"
        return response

    async def delete(self) -> web.Response:
        """Revoke a key without deleting its row."""
        await self.acting_user()
        device_id = self._device_id()
        row = await self._load(device_id) if device_id else None
        owner = row and row["user_id"]
        await self.authorize_row("apikey:revoke", owner, not_found_on_deny=True)
        if row is None:
            self.error(response={"error": "Not Found"}, status=404)
        updated = await self._fetch(
            "fetch_one",
            f"UPDATE auth.api_keys SET revoked = TRUE, updated_at = now() "
            f"WHERE device_id = $1 AND user_id = $2 RETURNING {_COLUMNS}",
            device_id,
            owner,
        )
        if not updated:
            self.error(response={"error": "Not Found"}, status=404)
        return self.json_response(redact_rows(dict(updated), self.public_columns))

    async def patch(self) -> web.Response:
        """Refuse edits because keys may only be created or revoked."""
        raise web.HTTPMethodNotAllowed("PATCH", ["GET", "HEAD", "PUT", "POST", "DELETE"])
