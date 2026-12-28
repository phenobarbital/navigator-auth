# Desplegar navigator-auth 1.0.0

## 1. Requisitos

| Componente | Versión |
|---|---|
| Python | 3.11 o superior |
| Redis | 6.2 o superior, en un solo nodo lógico. Redis Cluster no sirve para OAuth2 |
| PostgreSQL | Un rol administrador para migrar, distinto del rol de la aplicación |
| navigator-session | 1.2.0 o superior |
| HTTPS | Obligatorio para cookies `Secure` y passkeys |
| `xmlsec1` | Solo con SAML |

## 2. Instalación

```bash
source .venv/bin/activate
uv add "navigator-auth[passkey,otel]>=1.0.0,<2" "navigator-session>=1.2.0"
```

| Extra | Añade |
|---|---|
| ninguno | Todo lo demás, **incluidos OTP/TOTP**, OAuth2, TrocToken y API keys |
| `passkey` | `webauthn` |
| `otel` | Exportador OpenTelemetry |
| `geoip`, `uvloop` | Opcionales |

Si `uv` no resuelve o retrocede por `pyopenssl` (lo limita `pysaml2`), añada en el proyecto que instala, porque los
overrides no se heredan:

```toml
[tool.uv]
override-dependencies = ["pyopenssl>=24.3.0"]
```

Compruebe la imagen construida, no el lock:

```bash
python -c "import importlib.metadata as m, webauthn; print(m.version('navigator-auth'), m.version('navigator-session'))"
navauth --help
```

## 3. Secretos

Genere valores distintos por entorno, en una máquina de confianza, y guárdelos en el gestor de secretos.

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"   # AUTH_SECRET_KEY, AUTH_TOKEN_SECRET, AUTH_OTP_SECRET, AUTH_RECOVERY_SECRET
python -c "import secrets; print(secrets.token_hex(16))"       # AUTH_DEVICE_API_KEY: 32 caracteres ASCII exactos
python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"                      # VAULT_MASTER_KEY_v1
python -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b'=').decode())" # cada "key" del keyring
```

| Variable | Cuándo es obligatoria | Si falta o es incorrecta |
|---|---|---|
| `AUTH_SECRET_KEY` | Siempre | Se genera una al azar en cada arranque: los tokens fallan entre pods y tras reiniciar |
| `AUTH_TOKEN_SECRET` | Con `TokenAuth` | `ConfigError` al arrancar |
| `AUTH_DEVICE_API_KEY` | Con `APIKeyAuth` | `ConfigError` al arrancar |
| `TROCTOKEN_KEYRING` | Con `TrocToken` | `ConfigError` al arrancar |
| `TROCTOKEN_ISSUE_BUDGET` | Para emitir tickets con `gen_token` | `gen_token` responde `503` |
| `AUTH_OTP_SECRET` | Con `AUTH_BASIC_2FA_ENABLED=true` | Todo login con contraseña responde `503` |
| `VAULT_MASTER_KEY_v1` y `VAULT_ACTIVE_KEY_ID` | Con TOTP o el vault de sesión | No se puede dar de alta TOTP (`503`) |
| `PASSKEY_RELYING_PARTIES` | Con `PasskeyAuth` | `ConfigError` al arrancar |

- `AUTH_TOKEN_SECRET` y `AUTH_DEVICE_API_KEY` no pueden coincidir entre sí ni con `AUTH_SECRET_KEY`,
  `AUTH_RECOVERY_SECRET` o `PARTNER_KEY`. Las claves del keyring tampoco.
- Si ya existe una clave `VAULT_MASTER_KEY_v*`, **consérvela**. Sin ella no se pueden leer las semillas TOTP ni los secretos guardados.
- Si conserva `AUTH_SECRET_KEY`, las sesiones actuales siguen siendo válidas. Si la cambia, todos vuelven a entrar.
- Cambiar `AUTH_DEVICE_API_KEY` invalida todas las API keys.
- Lo que el `settings.py` de la aplicación define **sustituye** a la variable de entorno. Si una variable parece no
  hacer efecto, búsquela ahí. `AUTHENTICATION_BACKENDS` suele estar en ese fichero.

### `TROCTOKEN_KEYRING`

```json
{
  "audience": "navigator-api",
  "local_issuer": "navigator-auth",
  "keys": [
    {"kid": "login-2026-12", "issuer": "navigator-auth", "purpose": "login", "state": "active",
     "key": "<32 bytes en base64url sin =>"},
    {"kid": "partner-x-2026-12", "issuer": "partner-x", "purpose": "access", "state": "active",
     "key": "<otra clave distinta>", "subjects": [42, 107]}
  ]
}
```

- Los tres miembros son obligatorios y no se admite ningún otro.
- El emisor local solo puede tener claves `login`. Un partner necesita `subjects`, la lista de usuarios por los que puede actuar.
- Una sola clave `active` por emisor y propósito.
- Entregue al partner su clave por un canal privado, nunca el keyring completo.

`TROCTOKEN_ISSUE_BUDGET` es el número de tickets que puede emitir **cada proceso** en cada arranque. Una clave admite
2³² cifrados en total, así que `presupuesto × procesos × arranques` durante la vida de la clave debe quedar por debajo.
Un valor de `100000` deja margen para unos 42 000 arranques de proceso.

**Rotación planificada.** Marque la clave anterior y añada la nueva como `active`:

```json
{"kid": "login-2026-12", "issuer": "navigator-auth", "purpose": "login", "state": "retiring",
 "key": "<clave anterior>", "issue_cutoff": 1800000000, "accept_until": 1800000330}
```

`accept_until` puede ser como máximo `issue_cutoff` + 330. Reinicie todos los procesos a la vez.

**Clave comprometida.** Quítela del keyring, reinicie todo y revoque las sesiones con
`POST /api/v1/users/sessions/revoke`: retirar una clave no cierra las sesiones ya abiertas.

## 4. Variables

Parta de [env.example](env.example). La lista completa está en [variables.md](variables.md).

Las variables con JSON van en una sola línea. En un `.env`, entre comillas simples; en un Secret de Kubernetes
(`stringData`), sin ellas. `VAULT_*` y `NAVAUTH_OTEL_*` se leen del entorno del proceso.

### Activar cada funcionalidad

| Funcionalidad | Backend en `AUTHENTICATION_BACKENDS` | Variables mínimas | Migraciones |
|---|---|---|---|
| Usuario y contraseña | `navigator_auth.backends.BasicAuth` | `AUTH_SECRET_KEY` | `identity`, `vault` |
| OTP / TOTP | `BasicAuth` | `AUTH_BASIC_2FA_ENABLED=true`, `AUTH_OTP_SECRET`, `VAULT_*` | `mfa` |
| OTP por correo | `BasicAuth` | Las anteriores y `AUTH_OTP_EMAIL_CALLBACK` | `mfa` |
| Passkeys | `navigator_auth.backends.PasskeyAuth` | `PASSKEY_RELYING_PARTIES` y el extra `passkey` | `passkey` |
| API keys | `navigator_auth.backends.APIKeyAuth` | `AUTH_DEVICE_API_KEY` | `identity` |
| TrocToken | `navigator_auth.backends.TrocToken` | `TROCTOKEN_KEYRING`, `TROCTOKEN_ISSUE_BUDGET` | — |
| JWT de partner | `navigator_auth.backends.TokenAuth` | `AUTH_TOKEN_SECRET` | — |
| Proveedor OAuth2 | `navigator_auth.backends.oauth2.Oauth2Provider` | `AUTH_ISSUER_URL`, `OAUTH_DCR_POLICY` | `oauth2` |
| Token exchange | `navigator_auth.backends.TokenExchangeAuth` y el del proveedor | `TOKEN_EXCHANGE_PROVIDERS` | `identity` |
| Auditoría OTEL | — | `NAVAUTH_AUDIT_BACKEND=otel` y el extra `otel` | — |

### Decisiones para producción

- **`OAUTH_DCR_POLICY` vale `open` por defecto**: cualquiera puede registrar un cliente. Ponga `disabled` o `allowlist`.
- **`ALLOWED_IP_TRUSTED_PROXIES`**: las IP o rangos CIDR del balanceador. Sin ello, todos los usuarios comparten IP y
  los límites por IP bloquean a todos. Demasiado amplio, un cliente puede falsificar su IP.
- **`AUTH_ISSUER_URL`**: la URL pública. Sin ella, el emisor se deduce de la cabecera `Host`.
- **`AUTH_TRUSTED_DOMAINS`**: los dominios a los que se puede redirigir tras el login.
- **`NAVAUTH_AUDIT_BACKEND` vale `influx` por defecto.** Si no usa InfluxDB, cámbielo.
- **Logs del proxy**: oculte los parámetros `auth`, `apikey` y `token`.

### Política de MFA

`AUTH_BASIC_2FA_ENABLED` solo habilita la función. Quién debe usarla se define por organización con
`navigator_auth.mfa.policy.apply_tenant_policy(...)`, no con SQL. Empiece por `optional`. Antes de `enforced` ejecute,
desde un checkout de navigator-auth, `python -m scripts.preflight_mfa --org-id N`: detecta a quién dejaría fuera.

Para exigirlo a todos, con o sin organización, use `AUTH_MFA_MINIMUM_MODE=enforced` (revise antes con `--all`).

### Auditoría con OpenTelemetry

```bash
NAVAUTH_ENABLE_AUDIT_LOG=true
NAVAUTH_AUDIT_BACKEND=otel
NAVAUTH_OTEL_SERVICE_NAME=navigator-auth
NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
NAVAUTH_OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
```

```yaml
receivers:
  otlp: {protocols: {http: {endpoint: "0.0.0.0:4318"}}}
processors:
  batch: {}
exporters:
  otlphttp/loki: {endpoint: "http://loki:3100/otlp"}
service:
  pipelines:
    logs: {receivers: [otlp], processors: [batch], exporters: [otlphttp/loki]}
```

| Modo | Variables | Úselo para |
|---|---|---|
| Solo OTEL | `NAVAUTH_AUDIT_BACKEND=otel` | Paneles y alertas |
| SQL y copia a OTEL | `NAVAUTH_AUDIT_BACKEND=pg`, `NAVAUTH_AUDIT_DSN`, `NAVAUTH_AUDIT_OTEL_ENABLED=true` | Conservar los registros, con el detalle de cada API key |
| Grafana Cloud sin collector | `NAVAUTH_AUDIT_OTEL_TARGET=grafana_cloud`, `NAVAUTH_AUDIT_GRAFANA_OTLP_ENDPOINT`, `NAVAUTH_AUDIT_GRAFANA_INSTANCE_ID`, `NAVAUTH_AUDIT_GRAFANA_API_TOKEN` | Despliegues sin collector propio |
| Solo log | `NAVAUTH_AUDIT_BACKEND=log` | Desarrollo |

La entrega por OTEL es de mejor esfuerzo: con la cola llena se pierden registros. Con SQL, cree la tabla **antes** de
desplegar, porque `navauth self upgrade` no la crea:

```sql
CREATE TABLE IF NOT EXISTS audit_log (
    "timestamp" timestamptz NOT NULL,
    environment text, domain text, host text, status text, message text,
    rule text, username text, user_id integer, tenant text
);
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS tenant text;  -- tablas anteriores
CREATE INDEX IF NOT EXISTS idx_audit_log_tenant_ts ON audit_log (tenant, "timestamp" DESC);
```

Para otro nombre use `NAVAUTH_AUDIT_TABLE`. Para comprobar OTEL, provoque un login fallido y busque `auth.login.failed` en Loki.
La IP del cliente no se exporta salvo con `NAVAUTH_AUDIT_OTEL_INCLUDE_CLIENT_IP=true`. Más detalles en
[audit-log-otel.md](../../wiki/abac/audit-log-otel.md) y [audit-log.md](../../documentation/audit-log.md).

### Panel y alerta de Grafana

El repositorio trae ambos listos. No van en el paquete de PyPI, así que descárguelos:

| Fichero | Contenido |
|---|---|
| [audit-log.dashboard.json](../../examples/grafana/audit-log.dashboard.json) | Logins correctos y fallidos, fallos por causa, accesos denegados y últimos fallos |
| [audit-log.alerts.json](../../examples/grafana/audit-log.alerts.json) | Alerta con más de 10 logins fallidos en 5 minutos, por servicio y entorno |

```bash
BASE=https://raw.githubusercontent.com/phenobarbital/navigator-auth/main/examples/grafana
curl -fsSLO "$BASE/audit-log.dashboard.json"
curl -fsSLO "$BASE/audit-log.alerts.json"
```

**Loki.** Necesita ingesta OTLP nativa con metadatos estructurados. Indexe solo `service_name`; no convierta en labels
los usuarios, tenants ni IP.

**Panel.**

1. En Grafana: *Dashboards → New → Import*, y suba `audit-log.dashboard.json`.
2. Elija su origen Loki en *Audit logs*. No cambie el UID `navigator-auth-audit`: la alerta enlaza con él.
3. Ponga en *Service* el valor de `NAVAUTH_OTEL_SERVICE_NAME` y en *Environment* el de `ENVIRONMENT`. Por defecto son
   `navigator-auth` y `production`.

Si varias aplicaciones usan navigator-auth, dé a cada una su propio `NAVAUTH_OTEL_SERVICE_NAME`. Con el mismo nombre, sus
eventos se mezclan en el panel y en la alerta.

**Alerta.** Importar el panel no la crea.

1. En `audit-log.alerts.json`, ajuste `orgId` y sustituya las **dos** apariciones del UID de Loki (`loki`).
2. Cambie `service_name="navigator-auth"` en la consulta si usa otro nombre. Los filtros del panel no afectan a la alerta.
3. Copie el fichero a `provisioning/alerting/` y reinicie Grafana.
4. Dirija `component=authentication` y `severity=warning` a su canal: el fichero no trae destinatarios.

Grafana Cloud no admite ese formato: cree la regla a mano con la consulta del
[README de Grafana](../../examples/grafana/README.md), que incluye también una alerta de accesos denegados.

**Compruébelo** con un login fallido real. Un cero en el panel también puede significar que la exportación está apagada,
que la ingesta falla o que el entorno elegido no es el correcto.

## 5. Migraciones: `navauth self upgrade`

La aplicación ya no migra al arrancar.

### Credenciales

El comando usa la primera opción disponible:

1. `--dsn`
2. `AUTH_ADMIN_DSN`
3. `--user` o `AUTH_ADMIN_USER`, con `AUTH_ADMIN_PWD` (si falta, la pide por terminal)
4. Las credenciales de la aplicación (`DBUSER`…)

Use la 2 o la 3 en un Job; no ponga la contraseña en la línea de comandos. Al terminar, concede permisos sobre las
tablas al rol de la aplicación: `--runtime-role`, por defecto `DBUSER`.

### Antes

- [ ] Backup de la base de datos **probado**.
- [ ] Todos los servicios que usan el esquema `auth` están listos para 1.0.0.
- [ ] Inventario de clientes OAuth2: nombre, tenant, scopes, grants y redirect URIs. Se borran y hay que recrearlos.

```sql
-- Clientes OAuth2 que habrá que recrear
SELECT client_id, client_uid, client_name, client_type, redirect_uris, default_scopes, allowed_grant_types
  FROM auth.clients WHERE client_uid IS NOT NULL;

-- Vistas que dependen de auth.clients: si usan una columna retirada, la migración falla
SELECT DISTINCT v.oid::regclass AS vista
  FROM pg_depend d
  JOIN pg_rewrite r ON r.oid = d.objid
  JOIN pg_class v ON v.oid = r.ev_class
 WHERE d.refobjid = 'auth.clients'::regclass AND v.oid <> 'auth.clients'::regclass;

-- Filas que bloquean oauth2/001
SELECT client_id FROM auth.clients WHERE client IS NULL OR client_name IS NULL;
```

- [ ] `auth.vw_users` tiene la columna `organizations`. Si no, añádala al final de su propia definición: la migración no sustituye una vista existente.

### Ejecución

```bash
navauth self upgrade --check    # no cambia nada; sale con 1 si hay algo pendiente
navauth self upgrade
navauth self upgrade --check    # ahora debe salir con 0
```

| Salida | Significado |
|---|---|
| `0` | Todo aplicado |
| `1` | Con `--check`: hay algo pendiente, modificado o faltan permisos |
| `2` | Falló un fichero, un permiso o el bloqueo; los demás ficheros sí se aplican |
| `3` | Error de configuración o conexión |

Corrija la causa y repita el comando: reintenta solo lo que falló. No use `CASCADE` ni ejecute los SQL a mano.

El conjunto `oauth2` se aplica aunque no use el proveedor OAuth2, y es el destructivo. Para dejarlo para después:

```bash
navauth self upgrade --set vault --set identity --set passkey --set mfa --set invitations
```

Mientras tanto no active `Oauth2Provider`.

```yaml
apiVersion: batch/v1
kind: Job
metadata: {name: navauth-upgrade-1-0-0}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: upgrade
          image: <imagen-con-navigator-auth-1.0.0>
          workingDir: /code
          command: ["uv", "run", "--no-sync", "navauth", "self", "upgrade"]
          envFrom:
            - secretRef: {name: <secretos-de-la-aplicación>}
            - secretRef: {name: <credenciales-admin-de-auth>}
```

Si `--check` lista secretos del vault `unreadable` y conserva la clave antigua, ejecute `navigator-vault migrate`
**antes** de `navauth self upgrade --repair-vault`, que solo los pone en cuarentena.

## 6. Despliegue

1. Backup, y pare la emisión de tokens OAuth2.
2. Despliegue el código 1.0.0 en todos los servicios.
3. Ejecute la migración.
4. Reinicie todos los procesos.
5. Recree los clientes y reparta sus credenciales:

   ```bash
   navauth oauth2 client create --tenant 1 --name etl --scope read --grant-type client_credentials
   ```

   El `client_id` es nuevo: actualice toda variable que lo contenga, como `OAUTH_DEVICE_REFRESH_CLIENT_ID`.
   `OAUTH_DCR_DEFAULT_CLIENT_ID` debe ser un tenant que exista.
6. Pida a los usuarios que creen de nuevo sus API keys, y conceda de nuevo los accesos de los clientes con `--gate`.
7. Añada el primer miembro de `security_admin` por SQL. Nadie puede añadirse a sí mismo.

## 7. Pruebas de humo

```bash
code() { curl -sS -o /dev/null -w '%{http_code}\n' "$@"; }

code "$API/api/v1/user/session"                                            # 401 sin credenciales
code "$API/api/v1/login?username=x&password=y"                             # 400
code "$API/api/v1/login" -H 'X-Auth-Method: APIKeyAuth' -H "X-API-KEY: $API_KEY"   # 403
code "$API/<ruta-con-allow_apikeys>" -H "X-API-KEY: $API_KEY"              # 200
code "$API/<ruta-sin-allow_apikeys>" -H "X-API-KEY: $API_KEY"              # 403
code -X POST "$API/api/v2/user/gen_token/<id>" -H "Authorization: Bearer $SUPERUSER"  # 200
curl -sS "$API/.well-known/oauth-authorization-server"                     # issuer = AUTH_ISSUER_URL
```

Compruebe además: login con contraseña, con TOTP y con passkey; un ticket TrocToken que funciona una vez y falla la
segunda; y un registro `apikey_usage` en la auditoría. Los logs de arranque no deben contener `ConfigError`,
`Vault KeyRing not configured`, `mfa_unavailable` ni `migrations are pending`.

## 8. Rollback

| Momento | Cómo volver |
|---|---|
| Antes de migrar | Vuelva a la imagen anterior |
| Después de `oauth2/002` | Restaure el backup **y** la imagen anterior. Se pierde lo escrito desde el backup |
| Falla solo una funcionalidad | Quite su backend o variable y reinicie |

No vuelva a activar TrocToken v1. Si revierte, haga primero navigator-auth y después navigator-session.
