# Ejemplos de consumo

`$API` es la URL del servicio, por ejemplo `https://api.example.com`. Todos los valores son sintéticos.

- [Login y sesión](#login-y-sesión) · [Segundo factor](#segundo-factor-otp) · [Passkeys](#passkeys)
- [API keys](#api-keys) · [TrocToken](#troctoken) · [OAuth2](#oauth2) · [Token exchange](#token-exchange) · [Auditoría](#auditoría-auditlog-y-opentelemetry)

## Login y sesión

```bash
curl -sS -X POST "$API/api/v1/login" \
  -H 'Content-Type: application/json' -H 'X-Auth-Method: BasicAuth' \
  -d '{"username": "ana", "password": "<contraseña>"}'
```

La respuesta incluye `token`, `refresh_token`, `expires_in`, `expires_at` y `token_type`.

```bash
curl -sS "$API/api/v1/user/session" -H "Authorization: Bearer $TOKEN"      # datos de la sesión

curl -sS -X POST "$API/api/v1/auth/token" -H 'Content-Type: application/json' \
  -d '{"refresh_token": "<refresh>"}'                                      # renovar: devuelve un refresh nuevo

curl -sS -X POST "$API/api/v1/logout" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"end_session": true}'           # cerrar también la sesión
```

| Estado en login | Significado |
|---|---|
| `400` | Petición mal formada, o contraseña en la URL |
| `401` | Credenciales inválidas, o segundo factor pendiente si trae `mfa_required` |
| `403` | Cuenta deshabilitada o acceso denegado |
| `429` | Demasiados intentos; espere `Retry-After` segundos |
| `503` | Redis, base de datos o MFA no disponibles |

Con `AUTH_BASIC_SECURITY=true` la contraseña viaja cifrada: véase
[basic-encrypted-login.md](../../wiki/users/basic-encrypted-login.md).

Un superusuario puede cerrar todas las sesiones, tokens y API keys de otros usuarios. Repita la llamada hasta recibir `200`:

```bash
curl -sS -X POST "$API/api/v1/users/sessions/revoke" -H "Authorization: Bearer $ADMIN" \
  -H 'Content-Type: application/json' -d '{"user_ids": [42], "reason": "token filtrado"}'
```

## Segundo factor (OTP)

```js
const json = { 'Content-Type': 'application/json' }

export async function login(username, password, askCode) {
  const res = await fetch(`${API}/api/v1/login`, {
    method: 'POST', credentials: 'include',
    headers: { ...json, 'X-Auth-Method': 'BasicAuth' },
    body: JSON.stringify({ username, password })
  })
  const body = await res.json().catch(() => ({}))
  if (res.status === 401 && body.mfa_required) {
    const { provider, code } = await askCode(body.providers, body.preferred)  // totp | backup | email
    const verify = await fetch(`${API}/auth/mfa/verify`, {
      method: 'POST', credentials: 'include', headers: json,
      body: JSON.stringify({ challenge: body.challenge, provider, code, remember_device: false })
    })
    if (!verify.ok) throw new Error(`mfa ${verify.status}`)
    return verify.json()                                                     // igual que un login normal
  }
  if (!res.ok) throw new Error(`login ${res.status}`)
  return body
}
```

Alta de TOTP con sesión iniciada:

```bash
curl -sS -X POST "$API/auth/mfa/totp/enroll" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"password": "<contraseña>"}'
# 201 {"enrollment_token", "uri", "secret_b32", "expires_in"}: pinte "uri" como QR

curl -sS -X POST "$API/auth/mfa/totp/confirm" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"enrollment_token": "<token>", "code": "123456"}'
# 200 {"status": "confirmed", "backup_codes": [...]}: solo se muestran una vez
```

Pantallas, errores y códigos de respaldo: [totp_2fa_setup_and_frontend.md](../totp_2fa_setup_and_frontend.md).

## Passkeys

El alta necesita una sesión; el login, no.

```js
export async function passkeyLogin(username) {
  const opts = await (await fetch(`${API}/api/v1/auth/passkey/login/options`, {
    method: 'POST', headers: json, body: JSON.stringify(username ? { username } : {})
  })).json()
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(opts.publicKey)
  })
  const res = await fetch(`${API}/api/v1/login`, {
    method: 'POST', credentials: 'include',
    headers: { ...json, 'X-Auth-Method': 'PasskeyAuth' },
    body: JSON.stringify({ challenge_id: opts.challenge_id, credential: credential.toJSON() })
  })
  if (!res.ok) throw new Error(`passkey ${res.status}`)
  return res.json()
}

export async function passkeyRegister(token, label) {
  const headers = { ...json, Authorization: `Bearer ${token}` }
  const opts = await (await fetch(`${API}/api/v1/auth/passkey/register/options`, {
    method: 'POST', headers, body: '{}'
  })).json()
  const credential = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(opts)
  })
  return fetch(`${API}/api/v1/auth/passkey/register/verify`, {
    method: 'POST', headers, body: JSON.stringify({ credential: credential.toJSON(), label })
  })
}
```

El origen de la página debe estar en `PASSKEY_RELYING_PARTIES`. Más detalles: [passkey_frontend.md](../passkey_frontend.md).

## API keys

```bash
# Crear, con sesión o bearer. "api_key" aparece solo en esta respuesta
curl -sS -X PUT "$API/api/v1/api_keys" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name": "reporting", "duration_days": 180}'

# Usar, en una ruta marcada con @allow_apikeys()
curl -sS "$API/api/v1/reports" -H "X-API-KEY: $API_KEY"

# Listar y revocar
curl -sS "$API/api/v1/api_keys" -H "Authorization: Bearer $TOKEN"
curl -sS -X DELETE "$API/api/v1/api_keys/<device_id>" -H "Authorization: Bearer $TOKEN"
```

- El cuerpo admite solo `name` (hasta 60 caracteres), `duration_days` (90 a 730) y `user_id`.
- Cada usuario gestiona sus keys. Un superusuario puede gestionar las de otro con `user_id` y la política `api_keys_admin_access`.
- Una key no se edita ni se prorroga: cree otra y revoque la anterior.

| Respuesta | Causa |
|---|---|
| `401 apikey_invalid` | Desconocida, revocada o creada antes de 1.0.0 |
| `401 apikey_expired` | Caducada |
| `403 apikey_not_allowed` | La ruta no admite API keys |
| `403 user_disabled` | El dueño está deshabilitado |
| `503` | Base de datos no disponible o migración sin aplicar |

## TrocToken

### Enlace de acceso para un usuario

```bash
curl -sS -X POST "$API/api/v2/user/gen_token/42" -H "Authorization: Bearer $SUPERUSER"
# {"token": "<ticket>", "expires_at": 1800000300}

curl -sS "$API/api/v1/login?auth=<ticket>"                                       # devuelve JSON
# https://api.example.com/api/v1/login?auth=<ticket>&redirect_uri=https://app.example.com/  redirige
```

El ticket sirve una vez. `redirect_uri` debe pertenecer a `AUTH_TRUSTED_DOMAINS`.

### Token de acceso emitido por un partner

El partner recibe de plataforma `kid`, `issuer`, `audience` y su clave de 32 bytes. Solo puede actuar por los usuarios
de la lista `subjects` de esa clave.

```python
import base64, json, os, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def issue_access_token(*, kid: str, key: str, issuer: str, audience: str, user_id: int, ttl: int = 120) -> str:
    """Emite un TrocToken v2 de acceso. ttl no puede superar TROCTOKEN_MAX_AGE (300 s)."""
    secret = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
    now = int(time.time())
    header = {"alg": "dir", "enc": "A256GCM", "typ": "troctoken-v2", "kid": kid}
    claims = {
        "iss": issuer, "aud": audience, "purpose": "access", "sub": str(user_id),
        "iat": now, "exp": now + ttl, "jti": b64u(os.urandom(16)),
    }
    protected = b64u(json.dumps(header, separators=(",", ":")).encode())
    iv = os.urandom(12)  # nuevo en cada token: repetirlo rompe el cifrado
    sealed = AESGCM(secret).encrypt(iv, json.dumps(claims, separators=(",", ":")).encode(), protected.encode())
    return ".".join([protected, "", b64u(iv), b64u(sealed[:-16]), b64u(sealed[-16:])])
```

```bash
curl -sS "$API/api/v1/reports" -H "Authorization: TrocToken $ACCESS_TOKEN"
```

También vale `?auth=<token>`, pero no las dos formas a la vez. `X-Token` responde `403`.

## OAuth2

Descubrimiento: `GET $API/.well-known/oauth-authorization-server` y `GET $API/.well-known/oauth-protected-resource`.

`/oauth2/token` acepta solo `application/x-www-form-urlencoded`; con JSON responde `415`. Un cliente confidencial se
autentica con Basic o con `client_id` y `client_secret` en el formulario.

### Crear el cliente

```bash
# Servicio a servicio
navauth oauth2 client create --tenant 1 --name etl --scope read --grant-type client_credentials

# Web o móvil, con PKCE y sin secreto
navauth oauth2 client create --tenant 1 --name spa --scope read --scope offline_access \
  --redirect-uri https://app.example.com/callback --public

# Dispositivo o panel sin navegador propio
navauth oauth2 client create --tenant 1 --name panel --scope read --public \
  --grant-type urn:ietf:params:oauth:grant-type:device_code
```

El secreto se muestra una vez. Los scopes deben existir en `OAUTH_SCOPES`.

### Authorization code + PKCE

```js
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

export async function startLogin() {
  const verifier = b64u(crypto.getRandomValues(new Uint8Array(32)))
  const state = b64u(crypto.getRandomValues(new Uint8Array(16)))
  const challenge = b64u(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)))
  sessionStorage.setItem('oauth', JSON.stringify({ verifier, state }))
  location.assign(`${API}/oauth2/authorize?` + new URLSearchParams({
    response_type: 'code', client_id: CLIENT_ID, redirect_uri: REDIRECT_URI,
    scope: 'read offline_access', state, code_challenge: challenge, code_challenge_method: 'S256'
  }))
}

export async function finishLogin() {
  const params = new URLSearchParams(location.search)
  const { verifier, state } = JSON.parse(sessionStorage.getItem('oauth') ?? '{}')
  sessionStorage.removeItem('oauth')
  if (!state || params.get('state') !== state) throw new Error('state')
  const res = await fetch(`${API}/oauth2/token`, {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'authorization_code', code: params.get('code'), client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI, code_verifier: verifier
    })
  })
  if (!res.ok) throw new Error((await res.json()).error)
  return res.json()
}
```

Canjee el código **una sola vez**. Un segundo intento, aunque sea legítimo, revoca los tokens de esa emisión.

### Refresh, client credentials y revocación

```bash
curl -sS "$API/oauth2/token" -d grant_type=refresh_token -d client_id="$CID" -d refresh_token="$RT"
curl -sS "$API/oauth2/token" -u "$CID:$SECRET" -d grant_type=client_credentials -d scope=read
curl -sS "$API/oauth2/introspect" -u "$CID:$SECRET" -d token="$AT"
curl -sS "$API/oauth2/revoke" -u "$CID:$SECRET" -d token="$AT"
```

- Cada refresh devuelve un refresh token nuevo. Reutilizar el anterior revoca la cadena.
- `introspect` solo informa de los tokens del **mismo cliente**; para los demás responde `{"active": false}`. Un servidor
  de recursos independiente debe validar con `/oauth2/jwks`, que requiere firma asimétrica.

### Device flow

```bash
curl -sS "$API/oauth2/device_authorization" -d client_id="$CID" -d scope=read \
  -d code_challenge="$CHALLENGE" -d code_challenge_method=S256
# Muestre user_code y verification_uri. Consulte cada "interval" segundos:
curl -sS "$API/oauth2/token" -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
  -d client_id="$CID" -d device_code="$DEVICE_CODE" -d code_verifier="$VERIFIER"
```

| `error` | Qué hacer |
|---|---|
| `authorization_pending` | Seguir esperando |
| `slow_down` | Sumar 5 s al intervalo |
| `access_denied` | Parar |
| `expired_token` | Empezar de nuevo |

Un cliente público no puede pedir `offline_access` en este flujo.

### Registro dinámico (DCR)

Solo si `OAUTH_DCR_POLICY` lo permite. No admite `client_credentials`.

```bash
curl -sS -X POST "$API/oauth2/register" -H 'Content-Type: application/json' \
  -d '{"client_name": "mcp", "redirect_uris": ["https://client.example.com/cb"], "token_endpoint_auth_method": "none"}'
```

## Token exchange

Para una aplicación que ya tiene un token de Azure, Google o GitHub emitido **para esta misma aplicación**. El usuario
debe existir: nunca se crea.

```bash
curl -sS -X POST "$API/api/v1/login" -H 'X-Auth-Method: TokenExchangeAuth' -H 'Content-Type: application/json' \
  -d '{"provider": "azure", "token": "<access token>", "id_token": "<id_token>"}'
```

## Auditoría: AuditLog y OpenTelemetry

navigator-auth audita sin código adicional. El destino lo eligen las variables de entorno
([plataforma.md](plataforma.md#auditoría-con-opentelemetry)).

| Qué se registra | `event.name` en OTEL | Cómo reconocerlo |
|---|---|---|
| Decisiones del PDP y de los handlers administrativos | `auth.access.decision` | `auth.decision` = `ALLOW` o `DENY` |
| Uso de una API key | `auth.access.decision` | `auth.policy` = `apikey_usage` |
| Login fallido | `auth.login.failed` | `auth.failure.kind` |
| Login completado | `auth.login.succeeded` | `http.route` |

Los logins se auditan solos cuando OTEL está activo. Sin OTEL, ponga `NAVAUTH_AUDIT_LOGIN_FAILURES=true` y
`NAVAUTH_AUDIT_LOGIN_SUCCESSES=true`.

### Registrar una decisión propia

Cree **un** `AuditLog` por aplicación, no uno por petición, y ciérrelo: sin `aclose()` se pierden los registros en cola.

```python
from collections.abc import AsyncIterator
from types import SimpleNamespace

from aiohttp import web
from navigator_auth.abac.audit import AuditLog
from navigator_auth.abac.policies import PolicyEffect
from navigator_auth.abac.policies.abstract import PolicyResponse

AUDIT = web.AppKey("audit", AuditLog)


async def audit_ctx(app: web.Application) -> AsyncIterator[None]:
    """Abre la auditoría al arrancar y vacía su cola al parar."""
    app[AUDIT] = AuditLog()
    yield
    await app[AUDIT].aclose()


async def audit_export(
    request: web.Request, *, user_id: int, username: str, org_id: int, client_id: int, report_id: int, allowed: bool
) -> None:
    """Registra quién exportó un informe."""
    status = "ALLOW" if allowed else "DENY"
    answer = PolicyResponse(
        effect=PolicyEffect[status],
        response=f"export report {report_id}",
        rule="report_export",
        actions=["report:export"],
    )
    await request.app[AUDIT].log(
        answer,
        status,
        SimpleNamespace(id=user_id, username=username),
        tenant=f"{org_id}:{client_id}",
        context={
            "source": "direct", "org_id": org_id, "client_id": client_id, "action": "report:export",
            "resource_type": "report", "resource_id": report_id, "method": request.method,
        },
    )

# Al crear la aplicación: app.cleanup_ctx.append(audit_ctx)
```

- `status` debe ser `"ALLOW"` o `"DENY"`. Con otro valor no se exporta a OTEL.
- Pase el usuario como objeto con `id` y `username`. Un `dict` se guardaría **entero**, como texto, en `username`.
- No ponga secretos ni datos personales en `response`: se guarda en SQL, Influx, Mongo y el log. OTEL no lo exporta.
- `context` va solo a OTEL y acepta una lista cerrada de campos. Los demás se descartan.
- `log()` puede lanzar una excepción si falla el backend primario. Decida si eso debe detener la operación.

### Leer la auditoría

```python
rows = await app[AUDIT].query(tenant="2:7", status="DENY", rule="report_export", limit=50)
```

- Solo funciona con backends SQL. En los demás devuelve `[]`, y también si hay un error de conexión: **una lista vacía
  no demuestra que no haya registros**.
- `tenant` es obligatorio, y navigator-auth **no lo rellena** en sus propios registros (decisiones del PDP, logins y API
  keys). Con `query()` solo verá lo que su código escribió con `tenant`. Para lo demás consulte la tabla:

```sql
SELECT "timestamp", status, username, message
  FROM audit_log
 WHERE rule = 'apikey_usage' AND "timestamp" > now() - interval '1 day'
 ORDER BY "timestamp" DESC;
```

Esa consulta cruza tenants: resérvela a operadores.

### Buscar en Loki

```logql
{service_name="navigator-auth"} | event_name="auth.login.failed"
{service_name="navigator-auth"} | event_name="auth.access.decision" | auth_policy="apikey_usage" | auth_decision="DENY"
```

En OTEL, un uso de API key lleva el usuario y el resultado, pero no el id de la key, la ruta ni la IP. Ese detalle está
solo en el mensaje del backend primario. Si lo necesita, use SQL con copia a OTEL.
