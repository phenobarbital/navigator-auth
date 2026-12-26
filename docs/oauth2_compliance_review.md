# Revisión de OAuth2 tras el PR #697

**26 de diciembre de 2026 · Dictamen de despliegue condicionado**

Revisé el [informe original](oauth2_compliance_changes.md), los commits `a33c272` y
`a41c445` sobre `d39689d`, el documento de `8c66970` y el resultado del merge
`0104913` en `dev`. Las correcciones descritas aquí están en
`fix/oauth2-compliance-review`. El análisis cubre las incidencias descritas y sus
controles asociados. No hay trazas de producción ni inventario de los clientes
afectados en esta revisión. La atribución del incidente y su alcance siguen abiertos.

**Antes de desplegar** hay que identificar los tokens emitidos durante el incidente,
revisar clientes y permisos administrativos, y preparar la invalidación de los tokens
afectados. Publicar esta versión por sí sola deja vigentes JWT anteriores. No se
certifica conformidad íntegra con OAuth 2.0 ni con OAuth 2.1.

## Qué resolvió la rama de emergencia

| Cambio comprobado | Resultado y límite |
|---|---|
| `a33c272` en `backends/oauth2/backend.py`, `dcr.py` y `conf.py` | El secreto vacío deja de autenticar. Solo los confidenciales con autorización explícita reciben tokens de máquina. Se validan scopes y estado. En aquel commit faltaba la comprobación del grant de refresh. |
| `a41c445` en `scopes.py`, `auth.py`, `abac/{context,decorators,guardian}.py` y el proveedor | El contexto por petición sustituye los scopes de sesión por los del token. Los handlers sin declaración exigen por defecto `default`. Esto no limita por sí mismo los privilegios de un administrador. |
| `tests/test_oauth2_client_auth_policy.py`, `test_oauth2_scope_enforcement.py`, `test_oauth2_unknown_resource_owner.py` | Se mantienen las regresiones de cliente, permisos y titular. Se amplió la prueba del middleware con un JWT firmado y la de revocación con tráfico HTTP local. |

Las rutas de código indicadas a continuación son relativas a `navigator_auth/`.
Los números de línea corresponden a esta revisión.

## Matriz de comprobaciones y cambios

> **Actualización 2026-12-26 (FEAT-137)** — `issue:1136afe39222`: corregido en
> [`7bf463e`](https://github.com/phenobarbital/navigator-auth/commit/7bf463edb64194c88a96c2b256ae5c44e8e30913)
> con evidencia en
> [`70d9da0`](https://github.com/phenobarbital/navigator-auth/commit/70d9da0924eb74e6577533c090caa3d145b6ffc0).
> `issue:8bece5210561`: corregido en
> [`8b2fb70`](https://github.com/phenobarbital/navigator-auth/commit/8b2fb70c303e302fc8c87406e583b75d472dbb59)
> con pruebas de carrera escritas en
> [`870cc19`](https://github.com/phenobarbital/navigator-auth/commit/870cc196335147cc239cbc163cd2078bcce4ded3)
> y ejecutadas el 26 de diciembre de 2026. Pasaron los 51 casos de
> [reutilización de códigos](../tests/test_oauth2_code_reuse.py), incluidos trece con Redis 7.4.7
> y cinco de ellos también con PostgreSQL 16.15. La [guía operativa](../wiki/oauth2/compliance-hardening.md)
> recoge los límites de las pruebas, las rutas de passkeys, bóveda, MFA y políticas ABAC, y la recuperación.
> La designación del responsable de despliegue y las tres aprobaciones del apartado 8 siguen pendientes.
> `issue:be2e72bc3e64`: los grants ya no guardan el cliente
> ([`36386cb`](https://github.com/phenobarbital/navigator-auth/commit/36386cbc68f86f2307c3541407b8058a10242546));
> la rotación de credenciales y la aceptación operacional siguen pendientes.

| Prioridad y control | Resultado tras la revisión | Evidencia |
|---|---|---|
| Alta · Revocación | Formulario, identificación del cliente público permitido, autenticación del confidencial, titularidad, rechazo de token ajeno, 200 idempotente para desconocidos o expirados, 503 en indisponibilidad. Se ignora la pista y se distingue JWT de refresh opaco según los formatos emitidos. | `backends/oauth2/backend.py:3340–3410`, `client_backend.py:124,184` |
| Alta · Cascada | Revocación de los JWT indexados y de la familia de refresh del mismo usuario y cliente bajo el bloqueo de emisión. El consentimiento se conserva. El índice excluye credenciales de login. Los marcadores cubren la expiración firmada y los 30 s de tolerancia del verificador. | `code_backend.py:165–258,371–395`, `backend.py:2806` |
| Alta · Registro dinámico | Se rechazan listas de grants vacías y `client_credentials` en el registro dinámico. También se bloquea ese grant en clientes DCR anteriores. Se limita el scope en el alta y al emitir o renovar. El método `none` desaparece del descubrimiento al desactivar públicos. | `dcr.py:191`, `models.py:166`, `backend.py:1007,1168,1227,1688` |
| Alta · Credenciales y formularios | Se rechazan Basic combinado con secreto en cuerpo, identificadores incompatibles, cabeceras múltiples y parámetros repetidos antes de convertirlos en diccionario. Un `client_id` coincidente sin secreto adicional sirve de identificador. Se conservó la compatibilidad con secretos Basic crudos y codificados. | `backend.py:1084,1803,2032,2476,3463,3637` |
| Alta · Código y callback | Solo se infiere la URI cuando existe una única registrada. Si se indicó, debe repetirse idéntica en el canje. Los códigos antiguos se tratan como explícitos. El flujo de dispositivo conserva su excepción interna. | `backend.py:1934,2005,2582`, `models.py:227` |
| Alta · PKCE y refresh | Se valida S256 antes de emitir el código y se rechaza un verificador sin desafío. La rotación es obligatoria para públicos incluso con la opción global desactivada. Un registro explícito debe permitir refresh para emitirlo y renovarlo. Se mantiene la excepción del dispositivo público estático designado por configuración. | `backend.py:1943,2535,2906`, `pkce.py` |
| Alta · Dispositivo | Se verifica el cliente confidencial en la autorización inicial y antes de consultar o consumir el código durante el sondeo. | `backend.py:3090,3637` |
| Media · Errores y caché | La autorización devuelve errores al callback validado con el estado válido. Una negativa en consentimiento conserva el estado. Se preserva la query registrada. Las respuestas con tokens o secretos de registro incluyen `no-store` y `no-cache`. | `backend.py:546,1756,1803,2032,2476` |
| Media · Recursos | El mixin vuelve a la política base en métodos sin declaración. El decorador ABAC reutiliza el desafío Bearer de `insufficient_scope`. Se conserva `resource` en login, MFA, passkey y refresh nuevos. Validar la audiencia efectiva corresponde al recurso. | `scopes.py:376`, `abac/decorators.py:210`, `assets/templates/oauth/{login,mfa}.html`, `backend.py:_authorize_redirect` |

### Precisiones normativas

- [RFC 7009 §§2.1–2.2.1](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.1)
  permite ignorar la pista y obliga a ampliar la búsqueda si se usa y falla. Una
  pista desconocida se ignora. `unsupported_token_type` describe un tipo de token
  cuya revocación no se admite. La cascada refresh → access es una recomendación.
  La dirección inversa es opcional. Se eligió 503 para que el cliente pueda reintentar
  ante fallos de almacenamiento. TLS y propagación entre réplicas requieren verificación operativa.
- [RFC 7591 §2](https://www.rfc-editor.org/rfc/rfc7591.html#section-2)
  asigna solo `authorization_code` al omitir `grant_types`. Mantener además refresh
  en clientes estáticos sin lista es una excepción local de compatibilidad.
- [RFC 6749 §§2.3 y 4.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1)
  y [§5](https://www.rfc-editor.org/rfc/rfc6749.html#section-5) sustentan el método único,
  el canje, el estado devuelto y la caché. Exigir `state` sin PKCE es política del
  servidor. La aplicación cliente debe generarlo, vincularlo a su sesión y verificarlo.
  Parámetros ambiguos, estado mal formado, cliente desconocido o callback inválido
  se rechazan localmente. El soporte de [RFC 8707 §2](https://www.rfc-editor.org/rfc/rfc8707.html#section-2)
  queda limitado a un solo recurso.
- La referencia de seguridad es [RFC 9700 §2](https://www.rfc-editor.org/rfc/rfc9700.html#section-2)
  junto a [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html#section-4),
  [RFC 8628 §3](https://www.rfc-editor.org/rfc/rfc8628.html#section-3) y
  [RFC 6750 §3](https://www.rfc-editor.org/rfc/rfc6750.html#section-3).
  Se tomó [OAuth 2.1, borrador 18 §10.2](https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-18.html#section-10.2)
  como referencia comparativa. Se eligió el contrato de canje de RFC 6749.
  PKCE sigue siendo configurable para públicos y opcional para confidenciales.
  Desactivar PKCE público se aparta de la práctica actual.

## Hallazgos pendientes

| Prioridad y registro local | Evidencia y riesgo | Corrección y aceptación |
|---|---|---|
| Alta · `issue:1136afe39222` | `auth.py:2095`, `decorators.py:320,344,515`. Un scope genérico no representa permiso administrativo. Los roles del titular siguen en la sesión. | Clasificar rutas administrativas. Combinar el control de rol con `@first_party_only()` cuando no admitan delegación o con `@requires_scopes("admin")` si la admiten. Probar titular administrador con JWT restringido, JWT autorizado y cookie. |
| Alta · `issue:be2e72bc3e64` | `models.py:325,373`, `backends/oauth2/client_backend.py:198` y `code_backend.py:58,165`. Se necesitan secretos recuperables y los objetos de código y refresh serializan el cliente. La colección de tenants de FEAT-133 ya existe en dev y filtra las columnas de credenciales en `handlers/clients.py`. No se ha demostrado una exposición pública del secreto. | Separar clientes y credenciales, persistir solo verificadores para autenticación por secreto, referenciar clientes por ID en los objetos temporales y permitir rotación solapada. Probar migración, revocación individual y ausencia de secretos en respuestas, trazas y Redis. |
| Media · `issue:8bece5210561` | `backend.py:2669`. El código consumido se elimina. El servidor rechaza un segundo canje pero pierde el vínculo con los tokens de esa emisión. | Conservar una referencia temporal de uso vinculada a cliente y emisión. Aplicar [RFC 6749 §4.1.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2) ante reutilización verificada, sin afectar a otras emisiones. Probar dos canjes concurrentes y reintentos tras error transitorio. |

### Límites de aplicación

- En Redis la unidad de concesión actual es el par usuario y cliente. La cascada
  puede cerrar varias sesiones de la misma aplicación. Almacenes personalizados
  necesitan implementar `save_grant_token`, `revoke_grant_tokens` y
  `revoke(jti, ttl=...)` para ofrecer las mismas garantías. El índice no incluye JWT
  anteriores a su instalación. El registro de refresh rotado se conserva 300 s,
  lo que acota la detección de reutilización tardía.
- El middleware principal aplica la base en rutas protegidas. La rama de rutas
  excluidas en `auth.py:1917` puede adjuntar identidad de forma oportunista y
  omite esa base. `middlewares/unified.py:45` delega en su estrategia. La estrategia
  JWT admite también el parámetro `auth` y no comparte la política OAuth de esta
  revisión. No se comprobó que acepte los JWT con audiencia de este proveedor.
  No extrapolar la cobertura a API key, TROC, Django ni a consumidores externos.
- Un token de máquina firmado con audiencia `app` se emite y revoca en las pruebas.
  Carece de titular humano. No se garantiza que un handler orientado a usuarios
  lo acepte ni que todos los despliegues lo rechacen con el mismo código.
- Un cliente sin scopes registrados puede pedir `default`. En el grant de máquina,
  si tampoco lo solicita, la lista emitida queda vacía. La autorización del recurso
  debe seguir verificando sus permisos. `requires_scopes` por sí solo no autentica.

## Despliegue y comprobación

1. Revisar altas DCR existentes, secretos y permisos. Si no se necesitan nuevas altas,
   fijar `OAUTH_DCR_POLICY=disabled`. Esto no desactiva registros existentes.
   `OAUTH_DCR_ALLOWED_SCOPES` es una lista separada por comas. Por defecto hereda
   `OAUTH_DCR_DEFAULT_SCOPES` o usa `default`. Los valores por defecto deben caber
   en la lista autorizada y el registro global. No incluir privilegios administrativos
   en el autorregistro.
2. Inventariar clientes que envían dos métodos, omiten la URI en el canje, carecen
   de `refresh_token` explícito, envían desafíos sin `S256` o usan dispositivo
   confidencial sin autenticación. Actualizarlos antes del cambio. Mantener
   `OAUTH_REQUIRE_PKCE_PUBLIC=true` y una base no vacía para handlers sin declaración.
3. Verificar claves de firma por entorno. La configuración local produjo avisos
   de claves cortas. Para HS256 usar al menos 256 bits según
   [RFC 7518 §3.2](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.2).
   No hay evidencia sobre las claves de producción. Revisar retención de logs y
   limitar el acceso a trazas con datos de autenticación.
4. Actualizar emisores y consumidores que consultan Redis de forma coordinada.
   Invalidar las concesiones y JWT afectados por el incidente con los controles
   administrativos disponibles. En JWT anteriores sin `client_type` no basta
   con desactivar públicos. Confirmar la invalidación en cada recurso y esperar
   el TTL máximo más tolerancia para retirar las medidas de transición.
5. Validar el flujo de consentimiento, rotación y revocación con aplicaciones
   de prueba. Vigilar 400, 401, 403 y 503 por endpoint sin registrar credenciales.
   Ante regresiones, restringir temporalmente el grant afectado y conservar los
   marcadores de revocación. No hay migración SQL en este cambio.

## Verificación y segunda revisión

Se ejecutaron **1.000 pruebas con éxito y 2 quedaron omitidas**. La selección cubrió
OAuth2, dispositivo, revocación de JTI, permisos ABAC, MFA de OAuth2, mecanismos del
middleware, primera parte y gestión de clientes. Se usaron Redis 7 y PostgreSQL 16
efímeros con tablas de prueba, el extra opcional de passkey en un directorio temporal
y una clave aleatoria de proceso. Los casos omitidos requieren Playwright y fakeredis.
No se ejecutó el resto del repositorio. La referencia previa tenía 726 éxitos,
21 fallos, 3 omisiones y 1 error con otra selección y sin esos servicios activos.
Las cifras no son directamente comparables.

- `tests/test_oauth2_3lo_example.py::test_3lo_revoke_refresh_invalidates_both_access_tokens`
  verifica por HTTP que los dos accesos devuelven 200 antes de revocar y 401 después,
  y que el refresh se rechaza. El ejemplo sustituye el bloqueo de generación.
- `tests/test_oauth2_compliance_review.py` comprueba JWT firmados, fallos de almacén,
  aislamiento en Redis, parámetros, dispositivo, registro, rotación y alcance por petición.
  La prueba de Redis necesita `OAUTH_TEST_REDIS_URL` con una instancia de pruebas.
- La revisión independiente de solo lectura confirmó seis observaciones. Se aplicaron
  el cálculo de caducidad desde `exp`, el rechazo de grants DCR vacíos, la política
  de scopes en DCR preexistente, la distinción entre ausencia y error del almacén,
  el transporte de `resource` en formularios y el 401 de Basic en dispositivos.
  Los tres registros pendientes figuran arriba.
- Evidencia local en `artifacts/logs/oauth2_review_final.log` y
  `artifacts/logs/oauth2_review_ruff.log`. Ruff sobre los Python modificados y
  `git diff --check` pasaron. Los registros de prueba se conservan localmente.
