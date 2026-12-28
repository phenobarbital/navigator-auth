# Variables que lee `navigator_auth/conf.py` (1.0.0)

Extraídas del código. «—» significa que no tiene valor por defecto. Un nombre sin comillas dentro del valor es otra variable.

| Variable | Tipo | Por defecto |
|---|---|---|
| `ABAC_DEBUG_AUTHORIZATION` | booleano | `False` |
| `ABAC_DEFAULT_EFFECT` | texto | `deny` |
| `ABAC_RELOAD_INTERVAL` | entero | `0` |
| `ABAC_TENANT_HEADER_CLIENT` | texto | `X-Client-Id` |
| `ABAC_TENANT_HEADER_ORG` | texto | `X-Org-Id` |
| `ABAC_TENANT_SQL_FILTERING` | booleano | `False` |
| `ABAC_TENANT_TRUST_HEADERS` | booleano | `False` |
| `ADFS_AUDIENCE` | texto | — |
| `ADFS_CALLBACK_REDIRECT_URL` | texto | — |
| `ADFS_CLAIM_MAPPING` | texto | — |
| `ADFS_CLIENT_ID` | texto | — |
| `ADFS_DEFAULT_RESOURCE` | texto | `urn:microsoft:userinfo` |
| `ADFS_ISSUER` | texto | — |
| `ADFS_LOGIN_REDIRECT_URL` | texto | — |
| `ADFS_RELYING_PARTY_ID` | texto | — |
| `ADFS_RESOURCE` | texto | — |
| `ADFS_SAML_RELAY_RP` | texto | — |
| `ADFS_SCOPES` | texto | `https://graph.microsoft.com/.default` |
| `ADFS_SERVER` | texto | — |
| `ADFS_TENANT_ID` | texto | — |
| `ALLOWED_HOSTS` | texto | `localhost*` |
| `ALLOWED_IPS` | texto | vacío |
| `ALLOWED_IP_TRUSTED_PROXIES` | texto | vacío |
| `ALLOWED_UA` | texto | `*` |
| `API_HOST` | texto | `localhost:5000` |
| `APP_VERSION` | texto | `_PKG_VERSION` |
| `NAVAUTH_AUDIT_BACKEND` | texto | `influx` |
| `NAVAUTH_AUDIT_DSN` | texto | — |
| `NAVAUTH_AUDIT_GRAFANA_API_TOKEN` | texto | — |
| `NAVAUTH_AUDIT_GRAFANA_INSTANCE_ID` | texto | — |
| `NAVAUTH_AUDIT_GRAFANA_OTLP_ENDPOINT` | texto | — |
| `NAVAUTH_AUDIT_OTEL_ENABLED` | booleano | `False` |
| `NAVAUTH_AUDIT_OTEL_INCLUDE_CLIENT_IP` | booleano | `False` |
| `NAVAUTH_AUDIT_OTEL_TARGET` | texto | `otlp` |
| `NAVAUTH_AUDIT_PARAMSTYLE` | texto | `format` |
| `NAVAUTH_AUDIT_TABLE` | texto | `audit_log` |
| `AUTHENTICATION_BACKENDS` | texto | vacío |
| `AUTHORIZATION_BACKENDS` | texto | vacío |
| `AUTHZ_DEBUG` | booleano | `False` |
| `AUTH_ACTIVE_CHECK_TTL` | entero | `30` |
| `AUTH_ADMIN_DSN` | texto | — |
| `AUTH_ADMIN_PWD` | texto | — |
| `AUTH_ADMIN_USER` | texto | — |
| `AUTH_BASIC_2FA_ENABLED` | booleano | `False` |
| `AUTH_BASIC_HANDSHAKE_RATE` | texto | `30/minute` |
| `AUTH_BASIC_SECURITY` | booleano | `False` |
| `AUTH_CLIENT_ID` | texto | `navigator_dev.client_id` |
| `AUTH_CODE_EXPIRATION` | entero | `600` |
| `AUTH_DB_SCHEMA` | texto | `auth` |
| `AUTH_DEFAULT_SCHEME` | texto | `Bearer` |
| `AUTH_DENY_PATHS` | texto | vacío |
| `AUTH_DEVICE_API_KEY` | texto | — |
| `AUTH_EVENT_SUBSCRIBERS` | texto | — |
| `AUTH_FAILED_REDIRECT_URI` | texto | `/login` |
| `AUTH_GROUPS_TABLE` | texto | `groups` |
| `AUTH_GROUP_MODEL` | texto | `navigator_auth.models.Group` |
| `AUTH_INVITATION_TTL` | entero | `259200` |
| `AUTH_ISSUER_URL` | texto | vacío |
| `AUTH_LOGIN_ATTEMPTS_WINDOW` | entero | `900` |
| `AUTH_LOGIN_FAILED_URI` | texto | `/login` |
| `AUTH_LOGIN_LOCKOUT` | booleano | `True` |
| `AUTH_LOGIN_LOCKOUT_TTL` | entero | `300` |
| `AUTH_LOGIN_MAX_ATTEMPTS` | entero | `10` (`20` en 1.0.0) |
| `AUTH_LOGOUT_REDIRECT_URI` | texto | `/oauth2/logout/complete` |
| `AUTH_MAIL_FROM` | texto | — |
| `AUTH_MFA_BACKUP_CODE_COUNT` | entero | `10` |
| `AUTH_MFA_BACKUP_CODE_LENGTH` | entero | `8` |
| `AUTH_MFA_LOCK_TIMEOUT` | texto | `5.0` |
| `AUTH_MFA_MINIMUM_MODE` | texto | `off` |
| `AUTH_MFA_NOTIFY_CALLBACK` | texto | — |
| `AUTH_MFA_RETRY_INTERVAL` | entero | `15` |
| `AUTH_MISSING_ACCOUNT` | texto | `create` |
| `AUTH_OAUTH2_REDIRECT_URL` | texto | — |
| `AUTH_OTP_CHALLENGE_TTL` | entero | `300` |
| `AUTH_OTP_CODE_LENGTH` | entero | `6` |
| `AUTH_OTP_EMAIL_CALLBACK` | texto | — |
| `AUTH_OTP_MAX_ATTEMPTS` | entero | `5` |
| `AUTH_OTP_RATE_IP` | texto | `30/hour` |
| `AUTH_OTP_RATE_USER` | texto | `10/hour` |
| `AUTH_OTP_SECRET` | texto | — |
| `AUTH_PASSWORD_ATTRIBUTE` | texto | `password` |
| `AUTH_PERMISSION_MODEL` | texto | — |
| `AUTH_PROBE_COOLDOWN` | entero | `300` |
| `AUTH_PROBE_IGNORE_IPS` | texto | vacío |
| `AUTH_PROBE_MAX_HOSTS` | entero | `10000` |
| `AUTH_PROBE_THRESHOLD` | entero | `20` |
| `AUTH_PROBE_WINDOW` | entero | `60` |
| `AUTH_PROTECTED_GROUPS` | texto | `superuser,security_admin` |
| `AUTH_PWD_ALGORITHM` | texto | `argon2id` |
| `AUTH_PWD_DIGEST` | texto | `sha256` |
| `AUTH_PWD_LENGTH` | texto | `32` |
| `AUTH_PWD_SALT_LENGTH` | texto | `6` |
| `AUTH_RECOVERY_CALLBACK` | texto | — |
| `AUTH_RECOVERY_CONFIRM_TTL` | entero | `900` |
| `AUTH_RECOVERY_PWD_MIN_LENGTH` | entero | `8` |
| `AUTH_RECOVERY_PWD_REQUIRE_DIGIT` | booleano | `True` |
| `AUTH_RECOVERY_PWD_REQUIRE_LETTER` | booleano | `True` |
| `AUTH_RECOVERY_RATE_EMAIL` | texto | `3/hour` |
| `AUTH_RECOVERY_RATE_IP` | texto | `10/hour` |
| `AUTH_RECOVERY_SECRET` | texto | — |
| `AUTH_RECOVERY_TTL` | entero | `3600` |
| `AUTH_RECOVERY_URL_TEMPLATE` | texto | — |
| `AUTH_REDIRECT_URI` | texto | `/` |
| `AUTH_SECRET_KEY` | texto | — |
| `AUTH_SESSION_OBJECT` | texto | `session` |
| `AUTH_SESSION_REVOKE_MAX_USERS` | entero | `100` |
| `AUTH_TENANT_CLIENT_MODEL` | texto | `navigator_auth.models.TenantClient` |
| `AUTH_TOKEN_ISSUER` | texto | `urn:Navigator` |
| `AUTH_TOKEN_SECRET` | texto | — |
| `AUTH_TOTP_ISSUER` | texto | `Navigator` |
| `AUTH_TRUSTED_DOMAINS` | texto | `f'localhost,{DOMAIN},{DOMAIN_HOST}'` |
| `AUTH_TRUSTED_REDIRECT_SCHEMES` | texto | vacío |
| `AUTH_USERID_ATTRIBUTE` | texto | `user_id` |
| `AUTH_USERNAME_ATTRIBUTE` | texto | `username` |
| `AUTH_USERS_TABLE` | texto | `users` |
| `AUTH_USERS_VIEW` | texto | `vw_users` |
| `AUTH_USER_GROUP_MODEL` | texto | `navigator_auth.models.UserGroup` |
| `AUTH_USER_IDENTITY_MODEL` | texto | — |
| `AUTH_USER_MAPPING` | texto | — |
| `AUTH_USER_MODEL` | texto | `navigator_auth.models.User` |
| `AUTH_USER_VIEW` | texto | `navigator_auth.models.User` |
| `AUTH_WELCOME_MAIL_ENABLED` | booleano | `False` |
| `AUTH_WELCOME_URL_TEMPLATE` | texto | — |
| `AZURE_ADFS_CLIENT_ID` | texto | — |
| `AZURE_ADFS_CLIENT_SECRET` | texto | — |
| `AZURE_ADFS_DOMAIN` | texto | `contoso.onmicrosoft.com` |
| `AZURE_ADFS_SCOPES` | texto | vacío |
| `AZURE_ADFS_SECRET` | texto | — |
| `AZURE_ADFS_TENANT_ID` | texto | `common` |
| `AZURE_AD_SERVER` | texto | `login.microsoftonline.com` |
| `AZURE_FLOW_TTL` | entero | `600` |
| `AZURE_IDENTITY_SCOPES` | texto | `User.Read` |
| `AZURE_LOGIN_PROMPT` | texto | vacío |
| `AZURE_MAPPING` | texto | — |
| `AZURE_SESSION_TIMEOUT` | entero | `120` |
| `AZURE_TRUSTED_APPIDS` | texto | vacío |
| `BUSINESS_DAYS` | texto | `1,2,3,4,5` |
| `BUSINESS_HOURS_END` | texto | `18:00` |
| `BUSINESS_HOURS_START` | texto | `08:00` |
| `CACHE_PREFIX` | texto | `navigator` |
| `CSRF_COOKIE_MAX_AGE` | entero | `SESSION_TIMEOUT` |
| `CSRF_COOKIE_NAME` | texto | `csrf_token` |
| `CSRF_HEADER_NAME` | texto | `X-CSRF-Token` |
| `DAY_SEGMENT_AFTERNOON` | texto | `12:00-18:00` |
| `DAY_SEGMENT_EVENING` | texto | `18:00-22:00` |
| `DAY_SEGMENT_MORNING` | texto | `06:00-12:00` |
| `DBHOST` | texto | `localhost` |
| `DBNAME` | texto | `navigator` |
| `DBPORT` | texto | `5432` |
| `DBPWD` | texto | — |
| `DBUSER` | texto | — |
| `DJANGO_SESSION_DB` | texto | `REDIS_SESSION_DB` |
| `DJANGO_SESSION_PREFIX` | texto | `f'{CACHE_PREFIX}_session'` |
| `DOMAIN` | texto | `dev.local` |
| `NAVAUTH_ENABLE_AUDIT_LOG` | booleano | `True` |
| `ENABLE_CSRF_PROTECTION` | booleano | `True` |
| `ENABLE_SERVER_HEADERS` | booleano | `True` |
| `ENABLE_VERSION_HEADERS` | booleano | `True` |
| `ENABLE_XFRAME_OPTIONS` | booleano | `True` |
| `ENABLE_XSS_PROTECTION` | booleano | `True` |
| `ENVIRONMENT` | texto | `development` |
| `FORGOT_PASSWORD_CALLBACK` | texto | — |
| `GEOIP_CITY_DATABASE` | texto | `/etc/navigator/GeoLite2-City.mmdb` |
| `GEOIP_DATABASE` | texto | `/etc/navigator/GeoLite2-Country.mmdb` |
| `GITHUB_CLIENT_ID` | texto | — |
| `GITHUB_CLIENT_SECRET` | texto | — |
| `GITHUB_IDENTITY_SCOPES` | texto | `read:user,user:email` |
| `GITHUB_SCOPES` | texto | `user:email` |
| `GIT_SHA` | texto | `unknown` |
| `GOOGLE_CLIENT_ID` | texto | — |
| `GOOGLE_CLIENT_SECRET` | texto | — |
| `GOOGLE_IDENTITY_SCOPES` | texto | `openid,email,profile` |
| `GROUP_CLAIM` | texto | — |
| `HOSTS` | texto | `localhost` |
| `HSTS_MAX_AGE` | entero | `31536000` |
| `IDENTITY_CACHE_TTL` | entero | `3600` |
| `IDENTITY_LINK_TTL` | entero | `600` |
| `IDENTITY_REFRESH_LEEWAY` | entero | `120` |
| `IDENTITY_REFRESH_LOCK_TIMEOUT` | entero | `30` |
| `INFLUX_DATABASE` | texto | `navigator_audit` |
| `INFLUX_HOST` | texto | `localhost` |
| `INFLUX_ORG` | texto | `navigator` |
| `INFLUX_PORT` | texto | `8086` |
| `INFLUX_TOKEN` | texto | — |
| `JWT_ALGORITHM` | texto | `HS256` |
| `OAUTH_ACCESS_GATE_ENABLED` | booleano | `False` |
| `OAUTH_ACCESS_GATE_QUEUE` | booleano | `True` |
| `OAUTH_ACCESS_TOKEN_TTL` | entero | `3600` |
| `OAUTH_ALLOW_PUBLIC_CLIENTS` | booleano | `True` |
| `OAUTH_CODE_CLAIM_TTL` | entero | `30` |
| `OAUTH_CODE_TTL` | entero | `600` |
| `OAUTH_DCR_ALLOWED_SCOPES` | texto | `_oauth_dcr_default_scopes_raw or 'default'` |
| `OAUTH_DCR_DEFAULT_CLIENT_ID` | entero | `1` |
| `OAUTH_DCR_DEFAULT_SCOPES` | texto | vacío |
| `OAUTH_DCR_GATE_NEW_CLIENTS` | booleano | `True` |
| `OAUTH_DCR_POLICY` | texto | `open` |
| `OAUTH_DCR_RATE_LIMIT` | texto | `10/hour` |
| `OAUTH_DCR_REDIRECT_ALLOWLIST` | texto | `https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback` |
| `OAUTH_DCR_UNUSED_TTL` | entero | `2592000` |
| `OAUTH_DEFAULT_TOKEN_EXPIRATION_DAYS` | entero | `4` |
| `OAUTH_DEVICE_CODE_TTL` | entero | `600` |
| `OAUTH_DEVICE_LOCKOUT_TTL` | entero | `300` |
| `OAUTH_DEVICE_MAX_USER_CODE_ATTEMPTS` | entero | `5` |
| `OAUTH_DEVICE_POLL_INTERVAL` | entero | `5` |
| `OAUTH_DEVICE_REFRESH_CLIENT_ID` | texto | vacío |
| `OAUTH_DEVICE_SLOW_DOWN_INCREMENT` | entero | `5` |
| `OAUTH_DEVICE_USER_CODE_ALPHABET` | texto | `BCDFGHJKLMNPQRSTVWXZ` |
| `OAUTH_DEVICE_USER_CODE_LENGTH` | entero | `8` |
| `OAUTH_DEVICE_VERIFICATION_URI` | texto | vacío |
| `OAUTH_INTROSPECT_INCLUDE_ABAC_SCOPES` | booleano | `False` |
| `OAUTH_JWT_KEYS` | texto | vacío |
| `OAUTH_JWT_SIGNING_ALG` | texto | `HS256` |
| `OAUTH_REFRESH_ABSOLUTE_TTL` | entero | `7776000` |
| `OAUTH_REFRESH_ROTATION` | booleano | `True` |
| `OAUTH_REFRESH_TOKEN_TTL` | entero | `2592000` |
| `OAUTH_REQUIRE_PKCE_PUBLIC` | booleano | `True` |
| `OAUTH_REQUIRE_STATE` | booleano | `True` |
| `OAUTH_REVOCATION_CACHE_TTL` | entero | `30` |
| `OAUTH_SCOPES` | texto | `default,profile,email,offline_access,read,write,admin` |
| `OAUTH_SCOPE_ACTIONS` | texto | vacío |
| `OAUTH_UNDECLARED_HANDLER_SCOPES` | texto | `default` |
| `OAUTH_UPSTREAM_FLOW_TTL` | entero | `600` |
| `OAUTH_UPSTREAM_IDP_BACKENDS` | texto | vacío |
| `ODOO_AUTHORIZE_PATH` | texto | `/oauth2/auth` |
| `ODOO_CLIENT_ID` | texto | — |
| `ODOO_CLIENT_SECRET` | texto | — |
| `ODOO_DOMAIN` | texto | — |
| `ODOO_IDENTITY_SCOPES` | texto | `','.join(ODOO_SCOPES)` |
| `ODOO_SCOPES` | texto | `profile,email` |
| `ODOO_TOKEN_PATH` | texto | `/oauth2/token` |
| `ODOO_USERINFO_PATH` | texto | `/oauth2/userinfo` |
| `OKTA_APP_NAME` | texto | — |
| `OKTA_AUDIENCE` | texto | `api://default` |
| `OKTA_CLIENT_ID` | texto | — |
| `OKTA_CLIENT_SECRET` | texto | — |
| `OKTA_DOMAIN` | texto | — |
| `OKTA_IDENTITY_SCOPES` | texto | `openid,email,profile,offline_access` |
| `PARTNER_KEY` | texto | — |
| `PASSKEY_CHALLENGE_TTL` | entero | `300` |
| `PASSKEY_DECOY_CREDENTIALS` | entero | `1` |
| `PASSKEY_LOGIN_OPTIONS_RATE` | entero | `0` |
| `PASSKEY_RELYING_PARTIES` | texto | — |
| `PASSKEY_TENANT_ATTRIBUTE` | texto | — |
| `PASSKEY_USER_VERIFICATION` | texto | `required` |
| `POLICY_STORAGE_DIR` | texto | `str(BASE_DIR / 'env' / 'policies') if hasattr(BASE_DIR, '__truediv__') else None` |
| `POWERBI_ALLOWED_IPS` | texto | vacío |
| `POWERBI_SERVICE_TAGS` | texto | `PowerBI,PowerQueryOnline` |
| `PREFERRED_AUTH_SCHEME` | texto | `https` |
| `QS_PBAC_ENABLED` | booleano | `False` |
| `REDIS_AUTH_URL` | texto | `REDIS_URL` |
| `REDIS_DB` | texto | `1` |
| `REDIS_HOST` | texto | `localhost` |
| `REDIS_PORT` | texto | `6379` |
| `ROUTES_EXCLUDED` | texto | vacío |
| `SAML_ALLOW_UNSOLICITED` | booleano | `True` |
| `SAML_BINDING` | texto | `redirect` |
| `SAML_CLOCK_SKEW` | entero | `60` |
| `SAML_EXECUTOR_WORKERS` | entero | `4` |
| `SAML_FLOW_TTL` | entero | `600` |
| `SAML_IDP_CERT_FILE` | texto | — |
| `SAML_IDP_ENTITY_ID` | texto | — |
| `SAML_IDP_KEY_FILE` | texto | — |
| `SAML_IDP_KEY_PASSPHRASE` | texto | — |
| `SAML_IDP_REQUIRE_AUTH_METHODS` | texto | — |
| `SAML_IDP_SERVICE_PROVIDERS` | texto | — |
| `SAML_IDP_SETTINGS` | texto | — |
| `SAML_MAPPING` | texto | — |
| `SAML_METADATA` | texto | — |
| `SAML_METADATA_RELOAD` | entero | `3600` |
| `SAML_PATH` | texto | — |
| `SAML_SETTINGS` | texto | — |
| `SAML_SP_CERT_FILE` | texto | — |
| `SAML_SP_KEY_FILE` | texto | — |
| `SAML_WANT_ASSERTIONS_SIGNED` | booleano | `True` |
| `SAML_WANT_RESPONSE_SIGNED` | booleano | `False` |
| `SAML_XMLSEC_BINARY` | texto | — |
| `SECURITY_CONFIG_HANDLER` | booleano | `False` |
| `SESSION_DB` | texto | `0` |
| `STRICT_INCLUDE_SUBDOMAINS` | booleano | `True` |
| `TOKEN_EXCHANGE_MAX_TTL` | entero | `SESSION_TIMEOUT` |
| `TOKEN_EXCHANGE_PROVIDERS` | texto | `azure,google,github` |
| `TROCTOKEN_ALLOWED_CLAIMS` | texto | `firstName,lastName,timestamp` |
| `TROCTOKEN_ISSUE_BUDGET` | texto | — |
| `TROCTOKEN_KEYRING` | texto | — |
| `TROCTOKEN_MAX_AGE` | entero | `300` |
| `TROCTOKEN_REDIRECT_URI` | texto | `AUTH_REDIRECT_URI` |
| `USERAGENT_ALLOWED_COUNTRIES` | texto | `US,CA` |
| `USERAGENT_SECURITY` | booleano | `False` |
| `USERNAME_CLAIM` | texto | — |
| `XCONTENT_TYPE_OPTIONS` | texto | `nosniff` |
| `XFRAME_OPTIONS` | texto | `DENY` |
| `XREFERER_POLICY` | booleano | `True` |
| `XSS_PROTECTION` | texto | `1; mode=block` |

### Contraseñas

`AUTH_PWD_ALGORITHM` acepta `argon2id` (el valor por defecto) y `pbkdf2_sha256`. El primer
valor escribe Argon2id; el segundo conserva PBKDF2 para instalaciones que lo requieren. En un
despliegue gradual, instale primero la versión 1.1.0 en todos los nodos con
`AUTH_PWD_ALGORITHM=pbkdf2_sha256`, mantenga esa etapa breve y después cambie todos los nodos a
`argon2id`. Volver a una versión anterior a 1.1.0 tras actualizar hashes bloquea a esos usuarios
hasta que restablezcan la contraseña.

## Leídas fuera de `conf.py`

| Variable | Por defecto | Uso |
|---|---|---|
| `OAUTH2_CLIENT_STORAGE` | `postgres` | Almacén de clientes OAuth2: `postgres`, `redis` o `memory` |
| `VAULT_MASTER_KEY_v<N>` | — | Clave maestra N, 32 bytes en base64 |
| `VAULT_ACTIVE_KEY_ID` | — | Número de la clave activa |
| `VAULT_NAMING_KEY_ID` | la menor | Clave para nombrar entradas de caché |
| `VAULT_CIPHER_BACKEND` | `aesgcm` | `aesgcm` o `chacha20` |
| `SESSION_TIMEOUT` | `360000` | Duración de la sesión, en segundos (navigator-session) |
| `SESSION_COOKIE_SECURE` | `true` | Cookie solo por HTTPS (navigator-session) |
| `SESSION_PREFIX`, `APP_TITLE` | `navigator`, `NAVIGATOR` | Prefijo y nombre de la cookie de sesión (navigator-session) |
| `NAVAUTH_OTEL_EXPORTER_OTLP_ENDPOINT` | `http://localhost:4318` | Collector; se le añade `/v1/logs` |
| `NAVAUTH_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` | — | URL completa de logs; tiene prioridad |
| `NAVAUTH_OTEL_EXPORTER_OTLP_PROTOCOL` | `http/protobuf` | Único protocolo admitido |
| `NAVAUTH_OTEL_SERVICE_NAME` | `navigator-auth` | Nombre del servicio en los registros |
| `NAVAUTH_AUDIT_LOGIN_FAILURES`, `NAVAUTH_AUDIT_LOGIN_SUCCESSES` | siguen a OTEL | Auditar logins fallidos y correctos: `true` o `false` |
| `EMAIL_SMTP_HOST`, `EMAIL_SMTP_PORT`, `EMAIL_SMTP_USERNAME`, `EMAIL_SMTP_PASSWORD` | `localhost`, `25`, —, — | Servidor de correo para invitaciones y avisos |
| `NAVAUTH_OTEL_EXPORTER_OTLP_HEADERS` | — | Cabeceras del exportador |
