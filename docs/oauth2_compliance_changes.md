# OAuth2: cambios de seguridad y brechas de cumplimiento

> **Informe histórico del PR #697.** Las marcas de esta matriz describen el código
> de `8c66970`. Para decidir el despliegue, consultar la
> [revisión posterior, correcciones y riesgos pendientes](oauth2_compliance_review.md).

Documento de trabajo para evaluar un refactor del servidor OAuth2 de navigator-auth
contra **RFC 6749**, **RFC 7009** y **OAuth 2.1**.

- Fecha: 2026-12-26
- Rama: `claude/confident-cerf-54nby6` (base: `main` en `d39689d`)
- Commits descritos: `a33c272`, `a41c445`
- Código afectado: `navigator_auth/backends/oauth2/`, `navigator_auth/scopes.py`,
  `navigator_auth/abac/`, `navigator_auth/auth.py`, `navigator_auth/conf.py`

OAuth 2.1 sigue siendo un borrador del IETF (`draft-ietf-oauth-v2-1`). Antes del
refactor hay que fijar contra qué versión del borrador se mide: varios requisitos
(PKCE para clientes confidenciales, `redirect_uri` en la petición de token) han
cambiado de redacción entre versiones. Por eso este documento cita secciones de
RFC 6749 y RFC 7009, y para OAuth 2.1 nombra el requisito sin número de sección.

Cada afirmación sobre el código lleva una de estas marcas:

| Marca | Significado |
|---|---|
| **Corregido** | Cambiado en esta rama y cubierto por tests |
| **Cumple** | Ya cumplía; comprobado leyendo el código |
| **Brecha** | No cumple; comprobado leyendo el código |
| **Sin verificar** | No se comprobó; hay que revisarlo antes de decidir |

---

## 1. Qué se encontró

### 1.1 Token con solo el `client_id`

`POST /oauth2/token` con `grant_type=client_credentials` y solo `client_id` devolvía
un access token con `aud=app` para cualquier cliente sin secreto guardado. Se
reprodujo llamando a `token_request` con almacenamiento de clientes en memoria.

Causas, todas en `_handle_client_credentials`:

1. `_secret_matches` comparaba el secreto guardado (`None` → `""`) con el presentado
   (ausente → `""`). `hmac.compare_digest("", "")` es `True`.
2. No se comprobaba el tipo de cliente: un cliente público podía usar este grant.
3. `allowed_grant_types` no se consultaba en ningún punto del endpoint de token.
4. El scope se copiaba de la petición sin validarlo contra el cliente.

Un cliente confidencial con secreto real no era vulnerable al punto 1, pero sí a los
puntos 3 y 4: con su secreto podía obtener cualquier scope por un grant que no tenía
registrado.

### 1.2 Token autenticado sin límite de scope

El middleware principal (`AuthHandler._auth_middleware`) trataba un access token
OAuth2 como un JWT de login propio: resolvía el usuario completo y marcaba
`request["authenticated"] = True` sin leer el claim `scope`. Un token concedido con
solo `profile` alcanzaba cualquier handler protegido únicamente por `@is_authenticated`.

`scope_required`, `Guardian.has_scope` y las políticas ABAC leían `scopes` del
`userinfo` de la sesión. El middleware principal nunca escribía ahí los scopes del
token, y la sesión es compartida por todos los tokens de la misma identidad.

---

## 2. Cambios realizados

### 2.1 Commit `a33c272`: autenticación de cliente, grants, scopes y `state`

| Área | Antes | Ahora | Referencia |
|---|---|---|---|
| Secreto vacío | Un secreto guardado vacío autenticaba | Nunca autentica, en ningún grant ni en introspección | RFC 6749 §2.3.1, §3.2.1 |
| `client_credentials` y cliente público | Permitido | `unauthorized_client` | RFC 6749 §4.4 |
| Tipo de cliente | `client_type != "public"` literal | Normalizado; lo que no es `public` se trata como confidencial | RFC 6749 §2.1 |
| `allowed_grant_types` | No se aplicaba | Se aplica en `/authorize`, `/token` y `/device_authorization`, con la excepción de refresh descrita en §5.3 | RFC 6749 §5.2 (`unauthorized_client`) |
| Cliente sin grants registrados | Cualquier grant | Solo `authorization_code` y `refresh_token` | Compatibilidad local. RFC 7591 §2 solo incluye `authorization_code` |
| Scope en `client_credentials` | Arbitrario | Subconjunto de los scopes del cliente y de `OAUTH_SCOPES` | RFC 6749 §3.3 |
| Scope con cliente sin scopes | Cualquiera de `OAUTH_SCOPES` | Solo `default` | RFC 6749 §3.3 |
| `state` | Se aceptaba cualquier valor y se devolvía `state=` vacío | ASCII imprimible; obligatorio sin PKCE; se devuelve solo si se envió | RFC 6749 §4.1.1, §4.1.2, §10.12, Apéndice A.5 |
| `invalid_client` con HTTP Basic | 400 | 401 con `WWW-Authenticate` | RFC 6749 §5.2 |
| Registro dinámico | Aceptaba público + `client_credentials` | Lo rechaza | RFC 6749 §4.4 |

Ajuste nuevo: `OAUTH_REQUIRE_STATE` (por defecto `true`).

### 2.2 Commit `a41c445`: scopes en los recursos y clientes públicos

**Módulo nuevo `navigator_auth/scopes.py`:**

| Pieza | Uso |
|---|---|
| `requires_scopes(*scopes, any_of=False, first_party=True)` | Decorador para funciones, métodos de vista y clases de vista |
| `ScopeRequiredMixin` | Vistas de clase: `required_scopes`, `method_scopes`, `scopes_any_of`, `scopes_first_party` |
| `enforce_scopes(request, ...)`, `has_scopes(request, ...)` | Comprobación dentro de un handler |
| `enforce_baseline(request)` | Política base que llama la capa de autenticación |
| `scope_exempt` | Marca un handler que filtra por scope por su cuenta (`/oauth2/userinfo`) |
| `request_token_scopes(request)` | Scopes del token; `None` si la petición no es de un token con scopes |

**Otros cambios:**

- El contexto bearer de la petición (`AUTH_BEARER_CONTEXT_KEY`) lleva `scopes`,
  `client_id` y `client_type` del token.
- `effective_userinfo` sustituye los `scopes` de la sesión por los del token. De ahí
  los toman `scope_required`, `Guardian.has_scope` y las políticas ABAC.
- `AuthHandler._auth_middleware` y `Oauth2Provider.authenticate` llaman a
  `enforce_baseline` antes de entregar la petición al handler.
- Los tokens emitidos llevan el claim `client_type` (`public` o `confidential`).
- Los rechazos por scope devuelven 403 `insufficient_scope` con `WWW-Authenticate`
  (RFC 6750 §3.1).

**Ajustes nuevos:**

| Ajuste | Por defecto | Efecto |
|---|---|---|
| `OAUTH_UNDECLARED_HANDLER_SCOPES` | `default` | Scopes que necesita un token para un handler que no declara ninguno. Vacío restaura el comportamiento anterior |
| `OAUTH_ALLOW_PUBLIC_CLIENTS` | `true` | En `false` se rechazan los clientes públicos en `/authorize`, `/token`, flujo de dispositivo y registro dinámico, y el middleware rechaza tokens con `client_type=public` |

Qué es una petición "de primera parte": sesión por cookie, JWT de login propio y API
key. No llevan scopes y no cambian de comportamiento.

### 2.3 Cambios de comportamiento para quien actualice

1. Un cliente sin `allowed_grant_types` ya no puede usar `client_credentials` ni el
   flujo de dispositivo. Hay que registrarlos en la fila del cliente.
2. Un cliente sin scopes registrados solo obtiene `default`.
3. Una petición a `/authorize` sin `code_challenge` ni `state` se rechaza
   (`OAUTH_REQUIRE_STATE=false` lo desactiva).
4. Un token sin el scope `default` recibe 403 en los handlers que no declaran scopes.
5. `scope_required` sigue rechazando sesiones de primera parte; `requires_scopes` las
   deja pasar salvo `first_party=False`.
6. Los access tokens emitidos antes de `a41c445` no llevan `client_type`, así que
   `OAUTH_ALLOW_PUBLIC_CLIENTS=false` no los detecta hasta que expiran.

### 2.4 Tests

| Archivo | Tests | Cubre |
|---|---|---|
| `tests/test_oauth2_client_auth_policy.py` | 46 | Secretos vacíos, tipo de cliente, grants, scopes, `state`, registro dinámico |
| `tests/test_oauth2_scope_enforcement.py` | 42 | Scopes del token, decorador, mixin, política base, clientes públicos |
| `tests/test_oauth2_unknown_resource_owner.py` | fixture | El cliente de prueba registra ahora el grant de dispositivo |

Límites de la verificación:

- La suite completa no se pudo ejecutar limpia: sin Redis ni Postgres fallan unos 84
  tests y unos 190 dan error, igual con y sin estos cambios.
- La política base se probó con un router aiohttp real y un middleware de prueba, no
  con `AuthHandler` y un token firmado de extremo a extremo.
- No se pasó el revisor externo (`codex`) que pide `CLAUDE.md`.

---

## 3. Matriz de cumplimiento: RFC 6749

### 3.1 Clientes y autenticación de cliente

| Requisito | Sección | Estado | Nota |
|---|---|---|---|
| Distinguir clientes públicos y confidenciales | §2.1 | Corregido | `_is_public_client` |
| No autenticar a un cliente sin credenciales | §2.3, §3.2.1 | Corregido | Secreto vacío nunca coincide |
| Aceptar HTTP Basic para clientes con contraseña | §2.3.1 | Cumple | `_merge_basic_auth` |
| No usar más de un método de autenticación por petición | §2.3 | Brecha | Si llegan Basic y cuerpo, se mezclan en silencio y gana el cuerpo |
| Comparación de secretos en tiempo constante | — | Cumple | `hmac.compare_digest` |
| Secretos no recuperables en el almacén | — | Brecha | `auth.clients.client_secret` en texto plano (buena práctica, no RFC) |

### 3.2 Endpoint de autorización

| Requisito | Sección | Estado | Nota |
|---|---|---|---|
| Solo `response_type=code` | §3.1.1 | Cumple | Sin implícito |
| `redirect_uri` por coincidencia exacta con las registradas | §3.1.2.3 | Cumple | `_validate_client_grant` |
| No redirigir si `redirect_uri` o `client_id` son inválidos | §4.1.2.1 | Cumple | Devuelve error directo |
| Redirigir los demás errores a `redirect_uri` con `error` y `state` | §4.1.2.1 | Brecha | `unsupported_response_type`, `invalid_scope`, `unauthorized_client` y los errores de `state` se devuelven como JSON, sin redirigir |
| `state` en la redirección de `access_denied` | §4.1.2.1 | Brecha | La denegación en `/oauth2/consent` redirige con `error=access_denied` sin `state` |
| Devolver `state` sin modificar | §4.1.2 | Corregido | Solo si el cliente lo envió |
| Rechazar parámetros repetidos | §3.1 | Brecha | `get_payload` construye un dict; gana el último valor |
| Scope dentro de lo registrado | §3.3 | Corregido | `_validate_scopes` |
| Código de vida corta (máximo recomendado 10 min) | §4.1.2 | Cumple | `OAUTH_CODE_TTL=600` |

### 3.3 Endpoint de token

| Requisito | Sección | Estado | Nota |
|---|---|---|---|
| Solo `POST` | §3.2 | Cumple | Ruta registrada solo para POST |
| Cuerpo `application/x-www-form-urlencoded` | §4.1.3 | Cumple | 415 para JSON |
| Código de un solo uso | §4.1.2 | Cumple | `claim_code` y `mark_used` |
| Revocar los tokens ya emitidos si un código se reutiliza | §4.1.2 (SHOULD) | Brecha | Se borra el código, no se revocan los tokens emitidos con él |
| El código pertenece al cliente que lo canjea | §4.1.3 | Cumple | Comparación de `client_id` |
| `redirect_uri` idéntica si se envió en la autorización | §4.1.3 | Brecha | Solo se compara si la petición de token la trae; si se omite, no se comprueba |
| `client_credentials` solo para confidenciales | §4.4 | Corregido | |
| Sin refresh token en `client_credentials` | §4.4.3 | Cumple | No se emite |
| El refresh pertenece al cliente que lo usa | §6 | Cumple | |
| El scope del refresh no puede ampliarse | §6 | Cumple | |
| `Cache-Control: no-store` y `Pragma: no-cache` en la respuesta | §5.1 | Brecha | `JSONResponse` no añade cabeceras; las respuestas de token no las llevan |
| `invalid_client` con 401 si se usó `Authorization` | §5.2 | Corregido | |
| `unauthorized_client` para un grant no permitido | §5.2 | Corregido | No se aplica a `refresh_token` (ver 5.3) |
| `unsupported_grant_type` | §5.2 | Cumple | |

---

## 4. Matriz de cumplimiento: RFC 7009 (revocación)

`POST /oauth2/revoke` está en la lista de rutas excluidas de autenticación y
`Oauth2Provider.revoke` no autentica a quien llama. No se cambió en esta rama.

| Requisito | Sección | Estado | Nota |
|---|---|---|---|
| Autenticar al cliente (confidenciales) o identificarlo | §2.1 | Brecha | No se comprueba `client_id` ni secreto |
| Verificar que el token fue emitido a ese cliente | §2.1 | Brecha | Cualquiera que tenga un token puede revocarlo; no se compara el cliente |
| Aceptar `token` y `token_type_hint` | §2.1 | Cumple | |
| Buscar en ambos tipos si la pista falla | §2.1 | Brecha | Una pista reconocida pero equivocada impedía consultar el otro tipo |
| Al revocar un refresh, invalidar los access tokens del mismo grant | §2.1 (SHOULD) | Brecha | `revoke_chain` solo revoca refresh tokens |
| Al revocar un access token, revocar su refresh | §2.1 (MAY) | Opcional | No se hace |
| 200 también para tokens inválidos o desconocidos | §2.2 | Cumple | |
| Ignorar pistas desconocidas | §2.2 | Cumple | `unsupported_token_type` se refiere al tipo del token presentado (§2.2.1) |
| 503 si el servidor no puede revocar | §2.2.1 | Brecha | Los errores del almacén se capturan y se responde 200: el cliente cree revocado un token que sigue vivo |
| Cuerpo `application/x-www-form-urlencoded` | §2.1 | Brecha | Acepta también JSON |
| `invalid_client` cuando falla la autenticación | §2.2.1 | Brecha | Depende del primer punto |

Capacidades que ya existen y sirven para cerrar estas brechas:

- `_authenticate_client` y `_invalid_client` (nuevos en `a33c272`).
- `_revoke_client_jtis(user_id, client_uid)`: barre los `jti` vivos de un par usuario y
  cliente. Solo funciona con almacenamiento Redis y no cubre tokens sin usuario.
- `cascade_access_revocation`: revoca consentimiento, cadena de refresh y `jti`.

---

## 5. OAuth 2.1 y otras brechas

### 5.1 Requisitos de OAuth 2.1

| Requisito | Estado | Nota |
|---|---|---|
| Sin grant implícito ni de contraseña | Cumple | No están implementados |
| `redirect_uri` por coincidencia exacta | Cumple | |
| PKCE en el flujo de código | Brecha parcial | Obligatorio solo para clientes públicos (`OAUTH_REQUIRE_PKCE_PUBLIC`). Un cliente confidencial puede no usarlo |
| Solo `S256` | Cumple | `pkce.verify` rechaza `plain` |
| Rechazar en `/authorize` la petición sin PKCE cuando es obligatorio | Brecha | Se detecta al canjear el código, no al autorizar |
| Refresh de clientes públicos de un solo uso o ligado al emisor | Brecha parcial | La rotación es global (`OAUTH_REFRESH_ROTATION`, por defecto activa). Desactivada, también deja de rotar para clientes públicos, salvo en el flujo de dispositivo |
| Sin token bearer en la query | Cumple | `IdentityProvider.get_payload` solo lee `Authorization` |
| `redirect_uri` en la petición de token | Sin verificar | Depende de la versión del borrador; ver 3.3 |
| Parámetro `iss` en la respuesta de autorización (RFC 9207) | Brecha (opcional) | Los metadatos declaran `authorization_response_iss_parameter_supported: false` |

### 5.2 Scopes en los recursos

| Punto | Estado | Nota |
|---|---|---|
| Token limitado a sus scopes en handlers declarados | Corregido | `requires_scopes`, `ScopeRequiredMixin`, `scope_required` |
| Token en handlers sin declarar | Corregido | Política base |
| Privilegios del usuario detrás del token | Brecha | Superado el scope, `is_superuser`, `allowed_groups` y afines evalúan al usuario completo. Un token con `default` de un superusuario pasa `is_superuser` |
| Rutas excluidas de autenticación | Sin política | La base no se aplica; son públicas |
| Otros middlewares (`UnifiedAuthMiddleware`, API key, Django, TROC) | Sin verificar | No llaman a `enforce_baseline`; no se comprobó si pueden recibir tokens OAuth2 |
| Tokens `client_credentials` en el middleware principal | Sin verificar | No llevan `user_id`; por lectura del código el middleware no resuelve usuario y responde 401, pero no se ejecutó |

### 5.3 Decisiones tomadas que el refactor debe revisar

1. **`refresh_token` no se valida contra `allowed_grant_types`.** Se dejó así para no
   romper clientes que solo listan `authorization_code` y ya tienen refresh emitidos.
2. **Cliente sin grants registrados → `authorization_code` + `refresh_token`.** Es una
   política local. [RFC 7591 §2](https://www.rfc-editor.org/rfc/rfc7591.html#section-2) solo incluye `authorization_code` cuando se omite `grant_types`.
3. **Cliente sin scopes registrados → solo `default`.**
4. **`state` obligatorio solo cuando no hay PKCE.**
5. **Cliente `public` con secreto guardado** se sigue tratando como público.
6. **Los errores de `/authorize` se devuelven directos**, como ya hacía el código.

### 5.4 Fuera de los RFC, con impacto en seguridad

| Punto | Estado | Nota |
|---|---|---|
| Registro dinámico de `client_credentials` | Brecha | El registro dinámico está habilitado por defecto (`OAUTH_DCR_POLICY=open`; solo `disabled` lo apaga). Un cliente confidencial autorregistrado puede pedir ese grant y scopes elegidos por él, entre ellos `admin`, que está en `OAUTH_SCOPES` |
| Sondeo del flujo de dispositivo | Brecha | `_handle_device_code` no autentica al cliente confidencial hasta la aprobación; antes de eso revela el estado del `device_code` |
| Rotación de secretos de cliente | Brecha | No hay endpoint; un único secreto por cliente impide rotar sin corte |
| Metadatos con clientes públicos apagados | Brecha | Se sigue anunciando el método `none` con `OAUTH_ALLOW_PUBLIC_CLIENTS=false` |
| Documentación de `navigator_auth.scopes` | Pendiente | Solo docstrings |

---

## 6. Modelo de datos: separar OAuth2 de `auth.clients`

`auth.clients` es hoy a la vez la tabla de tenants (marca, subdominio) y el registro
de clientes OAuth2. Consecuencias:

- Un tenant tiene un único `client_uid` y un único secreto.
- El spec FEAT-133 prevé un `GET` anónimo sobre esa tabla, limitado a columnas
  públicas, con el secreto en la misma fila.
- No se puede rotar un secreto sin corte ni tener credenciales con scopes distintos.

Propuesta a evaluar (no implementada):

| Tabla | Contenido |
|---|---|
| `auth.oauth_clients` | N por tenant: `client_uid`, tipo, grants, scopes, `redirect_uris`, método de autenticación, origen del registro, clave foránea a `auth.clients` |
| `auth.oauth_client_secrets` | N por cliente OAuth2: secreto con hash, fecha de creación, expiración y revocación |

En OAuth2 cada par `client_id` y secreto con scopes distintos es un cliente registrado
distinto. "Un cliente con varios `client_id`" se modela como un tenant con varios
clientes OAuth2. Varios secretos válidos a la vez para un mismo `client_id` sirven
para rotar, no para separar scopes.

Requiere migración de datos y cambia `PostgresClientStorage`. FEAT-133 deja el modelo
OAuth2 explícitamente fuera de su alcance.

---

## 7. Orden sugerido para el refactor

1. **RFC 7009 completo en `/oauth2/revoke`**: autenticación de cliente, pertenencia del
   token, cascada refresh → access, tratamiento correcto de pistas y errores de almacenamiento.
2. **Respuestas de token con `Cache-Control: no-store`** y rechazo de parámetros
   repetidos y de doble método de autenticación.
3. **Errores de `/authorize` por redirección** con `state`, incluida la denegación del
   consentimiento.
4. **PKCE para todos los clientes** y rechazo temprano en `/authorize`, según la
   versión de OAuth 2.1 elegida.
5. **Revocación de tokens al reutilizar un código** y decisión sobre `redirect_uri` en
   el canje.
6. **Privilegios del usuario detrás de un token** (`is_superuser` y afines).
7. **Política del registro dinámico** para `client_credentials` y scopes.
8. **Separación de `auth.oauth_clients`** con secretos con hash y rotación.

La cascada del punto 1 requiere también soporte del almacén de tokens. Los puntos 4 y 7 cambian el
contrato con clientes existentes. El punto 8 es una migración de esquema y conviene
tratarlo como un spec propio.
