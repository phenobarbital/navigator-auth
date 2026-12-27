# navigator-auth 1.0.0: guía de actualización

Para quien consume navigator-auth desde otro repositorio y para quien lo despliega.

| Documento | Para quién | Contenido |
|---|---|---|
| [guia-agentes.md](guia-agentes.md) | Agentes de Claude y desarrolladores de un repo consumidor | Qué buscar, qué cambiar y cómo comprobarlo |
| [ejemplos.md](ejemplos.md) | Backend y frontend | Peticiones y código por funcionalidad |
| [plataforma.md](plataforma.md) | Plataforma / DevOps | Instalación, secretos, migraciones, despliegue, pruebas y rollback |
| [Panel y alerta de Grafana](plataforma.md#panel-y-alerta-de-grafana) | Plataforma | Auditoría por OTEL: collector, dashboard JSON y alerta |
| [env.example](env.example) | Plataforma | Plantilla de variables por funcionalidad |
| [variables.md](variables.md) | Plataforma | Todas las variables que lee `conf.py`, con su valor por defecto |

## Lo que rompe

1. **TrocToken v1 ya no existe.** Los tokens RNCryptor, `PARTNER_KEY` y `CYPHER_TYPE` se sustituyen por `TROCTOKEN_KEYRING`.
   Si el `settings.py` del consumidor define `CYPHER_TYPE`, v1 puede seguir activo en silencio: [corríjalo](guia-agentes.md#3-troctoken).
2. **Una API key ya no inicia sesión.** Autoriza una sola petición, y solo en rutas que la admiten con `@allow_apikeys()`. Las keys anteriores hay que crearlas de nuevo.
3. **`auth.clients` pierde las columnas OAuth2.** Los registros viven en `auth.oauth_clients`. No se migra ninguna credencial, y se purgan tokens, grants y accesos.
4. **Secretos independientes.** `AUTH_TOKEN_SECRET` y `AUTH_DEVICE_API_KEY` son obligatorios para sus backends y no pueden repetir el valor de otro secreto.
5. **El arranque no migra la base de datos.** Lo hace `navauth self upgrade`.
6. **BasicAuth no acepta la contraseña en la URL.** Use `POST`.
7. **Un token de cliente OAuth2 recibe `403`** en las rutas de identidad y administración.

## Orden

1. Adapte **todos** los servicios que comparten la base de datos `auth` ([guia-agentes.md](guia-agentes.md)).
2. Plataforma crea los secretos ([plataforma.md](plataforma.md)).
3. Backup, despliegue del código 1.0.0, `navauth self upgrade` y reinicio de todos los procesos.
4. Recree los clientes OAuth2 y las API keys.
5. Pruebas de humo.

> La migración `oauth2/002` borra columnas de `auth.clients`. Si un servicio con la versión anterior sigue
> usando esa base de datos, dejará de funcionar. Coordine el corte entre todos.
