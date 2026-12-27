# Adaptar un repositorio a navigator-auth 1.0.0

Instrucciones para un agente que trabaja en un repo consumidor. Siga los pasos en orden.

## Reglas

- No ejecute `navauth self upgrade` sin `--check` contra una base de datos compartida. Lo ejecuta plataforma.
- No escriba secretos en el código, los tests ni los logs. Pida a plataforma las variables que falten.
- No añada compatibilidad con TrocToken v1 ni con las API keys antiguas.
- No use `CASCADE` para resolver un fallo de migración.

## 1. Dependencias

```toml
dependencies = [
    "navigator-auth[passkey,otel]>=1.0.0,<2",  # quite los extras que no use
    "navigator-session>=1.2.0",
]
```

OTP/TOTP viene en el paquete base: no existe un extra `otp`. Compruebe la versión **instalada**, no solo la declarada:

```bash
python -c "import importlib.metadata as m; print(m.version('navigator-auth'), m.version('navigator-session'))"
```

## 2. Búsqueda

```bash
rg -n "CYPHER_TYPE|PARTNER_KEY|TROCTOKEN_REQUIRE_JTI|libs\.cipher|libs\.cypher|X-Token|gen_token"
rg -n "apikey|x-api-key|APIKeyAuth|api_keys|UserDevices" -i
rg -n "client_secret|redirect_uris|allowed_grant_types|registration_source|enforce_access_gate|auth\.clients"
rg -n "AUTH_TOKEN_SECRET|AUTH_DEVICE_API_KEY|AUTH_SECRET_KEY|SECRET_KEY"
rg -n "jwt\.decode|exclude_list|ROUTES_EXCLUDED|get_session\("
rg -n "api/v1/login|x-auth-method" -i
```

| Si encuentra | Haga |
|---|---|
| `CYPHER_TYPE`, `Cipher(PARTNER_KEY, …)` | Bórrelos también de `settings.py` ([§3](#3-troctoken)) |
| `AUTH_TOKEN_SECRET` con `fallback=PARTNER_KEY` | Quite el fallback ([§4](#4-secretos-y-settingspy)) |
| `/api/v1/login` con una API key | Envíe la key en cada petición ([§5](#5-api-keys)) |
| Un handler propio en `/api/v1/api_keys` | Elimínelo: el paquete ya registra esa ruta ([§5](#5-api-keys)) |
| Columnas OAuth2 en un modelo o SQL sobre `auth.clients` | Sepárelas ([§6](#6-clientes-y-tenants)) |
| `GET /api/v1/login` con usuario y contraseña | Cambie a `POST` con JSON |
| `jwt.decode` propio sobre tokens de sesión | Revíselo ([§7](#7-rutas-excluidas-y-websockets)) |

## 3. TrocToken

### Paso obligatorio: corrija `settings.py`

**Actualizar el paquete no desactiva v1 en su aplicación.** `navigator_auth/conf.py` termina importando todo el
`settings.py` del proyecto. Si ese fichero define `CYPHER_TYPE`, lo vuelve a inyectar en `navigator_auth.conf`: el
import antiguo **sigue funcionando** en 1.0.0 y un `Cipher(PARTNER_KEY, type=CYPHER_TYPE)` propio sigue aceptando
tokens v1, sin caducidad obligatoria ni protección contra repetición. No hay `ImportError` ni aviso.

```python
# settings/settings.py: BORRE estas líneas
PARTNER_KEY = config.get("PARTNER_KEY")
CYPHER_TYPE = "RNC"
AUTH_TOKEN_SECRET = config.get("AUTH_TOKEN_SECRET", fallback=PARTNER_KEY)
```

Haga las dos cosas, en el mismo PR:

1. Borre `CYPHER_TYPE` y `PARTNER_KEY` de **todos** los módulos de settings, incluidos los de cada entorno. Así, un import olvidado de `CYPHER_TYPE` falla al arrancar en vez de aceptar v1.
2. Borre el código que descifra v1. Quitar solo el setting no basta si alguien escribió `type="RNC"` a mano: `Cipher` sigue en el paquete.

Si `PARTNER_KEY` cifra otra cosa en su proyecto, dele a ese uso un secreto propio con otro nombre.

Compruébelo con la configuración real de la aplicación, y deje el test en el repo:

```python
def test_troctoken_v1_is_gone():
    from navigator_auth import conf

    assert not hasattr(conf, "CYPHER_TYPE"), "settings.py vuelve a inyectar CYPHER_TYPE"
```

### Sustituya el código

```python
# ANTES
from navigator_auth.conf import CYPHER_TYPE, PARTNER_KEY
from navigator_auth.libs.cipher import Cipher
data = orjson.loads(Cipher(PARTNER_KEY, type=CYPHER_TYPE).decode(token))

# DESPUÉS: la ruta no está excluida y el middleware ya validó el token
user = request.user
```

Con `navigator_auth.backends.TrocToken` activo, el middleware valida `?auth=<token>` y
`Authorization: TrocToken <token>` en toda ruta no excluida. Si la ruta tiene que estar excluida, valide con el códec:

```python
from navigator_auth.backends.abstract import user_is_active
from navigator_auth.exceptions import InvalidAuth

async def troc_user(request, token):
    backend = request.app["auth"].get_token_backend()
    if backend is None:
        raise InvalidAuth("Invalid Token")
    claims = backend.codec.open(token, purpose="access")    # InvalidAuth si no es válido
    user = await backend.validate_user(userid=int(claims["sub"]))
    if not user_is_active(user):
        raise InvalidAuth("Invalid Token")
    return user
```

Hay dos credenciales distintas y ninguna sirve para lo de la otra:

| Propósito | Quién lo emite | Dónde se usa | Usos |
|---|---|---|---|
| `login` | `POST /api/v2/user/gen_token/{userid}` (superusuario) | Solo en `/api/v1/login` | Uno, máximo 300 s |
| `access` | El partner, con su clave `access` | Rutas protegidas | Reutilizable hasta `exp` (máximo 300 s) |

- Un token v2 tiene cinco segmentos separados por puntos, y el segundo está vacío. No lo confunda con un JWT, que tiene tres.
- No guarde enlaces con un ticket de login: caducan y se gastan. Genérelos al usarlos.
- Un ticket se consume con un `GET`, así que una vista previa del enlace o una precarga del navegador puede gastarlo.

## 4. Secretos y `settings.py`

Lo que `settings.py` define **sustituye** a la variable de entorno. Quite de ahí los secretos y sus fallbacks:

```python
# MAL: comparte valor con otro secreto y TokenAuth no arranca
AUTH_TOKEN_SECRET = config.get("AUTH_TOKEN_SECRET", fallback=PARTNER_KEY)
# MAL: un literal en el código permite firmar tokens a quien lo lea
SECRET_KEY = config.get("AUTH_SECRET_KEY", fallback="un-literal")
```

Borre las dos líneas: navigator-auth ya lee esas variables. Si el proyecto necesita `SECRET_KEY`, haga que falle
cuando no esté definida.

## 5. API keys

```python
from aiohttp import web
from navigator_auth.decorators import AllowAPIKeysMixin, allow_apikeys, apikey_required

@allow_apikeys()                 # sesión, bearer o API key. Póngalo el más externo
async def report(request: web.Request) -> web.Response:
    return web.json_response({"user_id": request["userdata"]["user_id"]})

class ReportView(AllowAPIKeysMixin, web.View): ...

@apikey_required()               # solo API key
async def ingest(request: web.Request) -> web.Response: ...
```

- Una petición con API key **no tiene sesión**. Use `request.user` o `request["userdata"]`, no `get_session()`.
- `allowed_groups` y los demás decoradores que leen la sesión rechazan estas peticiones.
- Abra solo las rutas que lo necesiten. No aplique el mixin a una clase base común.
- Borre su CRUD de `/api/v1/api_keys`. aiohttp usa la primera ruta registrada, así que el suyo taparía al del paquete.
- La credencial es `api_key`. El JWT `token` que se devolvía antes responde `401 device_token_disabled`.
- No borre filas de `auth.api_keys`: revoque con `DELETE`.

## 6. Clientes y tenants

| Tabla | Qué es | Identificador |
|---|---|---|
| `auth.clients` | El tenant | `client_id` entero |
| `auth.oauth_clients` | Una aplicación OAuth2 de un tenant | `client_uid`, el `client_id` que viaja en OAuth2 |

Quite de sus modelos y SQL sobre `auth.clients`: `client_secret`, `client_type`, `redirect_uris`, `default_scopes`,
`allowed_grant_types`, `token_endpoint_auth_method`, `registration_source`, `enforce_access_gate`, `user_id`,
`expiration_date`, `policy_uri` y `client_logo_uri`. Busque también **vistas** que las usen: hacen fallar la migración.

Para gestionar tenants use el manager del paquete:

```python
from navigator_auth.handlers.clients import ClientManager

ClientManager.configure(app, "/api/v1/clients")
```

- El listado `GET` es público y devuelve solo columnas públicas. Filtra únicamente por `subdomain_prefix` y `client_slug`.
- Las escrituras exigen superusuario y la política `clients_admin_access`. `DELETE` responde `405`.
- Quite `/api/v1/clients` de `ROUTES_EXCLUDED`.
- Para otro modelo, defina `AUTH_TENANT_CLIENT_MODEL`.

No inserte clientes OAuth2 por SQL. Plataforma los crea con `navauth oauth2 client create`, que **genera** el
`client_id`: no lo deje fijo en el código.

## 7. Rutas excluidas y WebSockets

- Una ruta excluida no recibe usuario ni comprueba revocaciones. Prefiera no excluir.
- Un `jwt.decode` propio solo comprueba la firma: acepta tokens revocados. Además, dejará de validar los tokens si se
  activa la firma RS256 o ES256.
- El navegador no puede enviar cabeceras al abrir un WebSocket. Si convierte `?auth=<jwt>` en `Authorization: Bearer`,
  hágalo solo con tokens de tres segmentos, antes de los middlewares de navigator-auth, y quite `auth` de la query.
- Para excluir un solo método: `auth.add_exclude_list("/ruta", methods=("GET",))`.

## 8. Permisos

Los handlers administrativos deniegan si no hay un PDP con su política cargada. El paquete trae las políticas pero no
las carga: copie las que use desde `navigator_auth/abac/default_policies/`.

| Fichero | Da acceso a |
|---|---|
| `auth_crud_admin_access.yaml` | Usuarios, grupos, permisos, tenants, políticas |
| `auth_model_admin_access.yaml` | API keys e identidades de otros usuarios, claves de partner |
| `mfa_admin_access.yaml` | Dar de baja el OTP de un usuario (`security_admin`) |

```python
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.storages.yaml_storage import YAMLStorage

pdp = PDP(storage=YAMLStorage(directory="policies/auth"))
pdp.setup(app)
```

No cargue el directorio completo del paquete: incluye ejemplos que cambian permisos reales.

Una petición con sesión de superusuario no basta para dar roles: eso requiere el grupo `security_admin`.

Para sus propias rutas:

```python
from navigator_auth.decorators import first_party_only
from navigator_auth.scopes import requires_scopes

@requires_scopes("read")         # un token OAuth2 necesita ese scope; una sesión propia pasa
async def list_items(request): ...

@first_party_only()              # rechaza todo token de cliente OAuth2
async def change_email(request): ...
```

### Auditoría

La auditoría de accesos, logins y API keys no requiere código. Revise solo esto:

- Si crea su propio `AuditLog`, llame a `aclose()` al parar y pase `tenant=` ([ejemplo](ejemplos.md#auditoría-auditlog-y-opentelemetry)).
- Si usa un backend SQL, la tabla es suya: compruebe que tiene la columna `tenant`.
- Todas las variables de auditoría llevan el prefijo `NAVAUTH_`. navigator-auth ignora las `AUDIT_*` y `OTEL_*` de su proyecto.

## 9. Frontend

- Con cookie de sesión, todo `POST`, `PUT`, `PATCH` y `DELETE` lleva `X-CSRF-Token` con el valor de la cookie
  `csrf_token`. Con `Authorization: Bearer` no hace falta.
- Un `401` con `mfa_required: true` no es un error: pida el segundo factor.
- El refresh token rota. Guarde el nuevo y no lance dos renovaciones a la vez.
- `429` lleva `Retry-After`. Un `503` es temporal: no cierre la sesión del usuario.
- El inicio y el callback de un login externo deben usar el mismo host.

## 10. Terminado cuando

- [ ] La búsqueda del §2 no devuelve usos pendientes.
- [ ] La aplicación arranca con 1.0.0 y secretos distintos entre sí, sin `ConfigError`.
- [ ] Ningún `settings.py` define `CYPHER_TYPE` ni `PARTNER_KEY`, y `navigator_auth.conf` no expone `CYPHER_TYPE`.
- [ ] Un token TrocToken v1 recibe `401` en HTTP y en cada WebSocket.
- [ ] Una API key funciona en las rutas marcadas, recibe `403 apikey_not_allowed` en las demás y no puede hacer login.
- [ ] Ningún modelo, SQL ni vista usa las columnas retiradas de `auth.clients`.
- [ ] Los tests del repo pasan, y el PR lista las variables nuevas que necesita plataforma.
