# Contrato de autenticación (API v1)

Fuente de verdad: `apps/api/src/http/handlers/auth.rs` y las pruebas en
`apps/api/tests/autenticacion.rs`. Todos los cuerpos son JSON (`Content-Type:
application/json`) y se rechazan campos desconocidos (422).

## POST /api/v1/auth/login

Móvil:

```json
{
  "email": "recolector@cliente.co",
  "contrasena": "********",
  "cliente": "movil",
  "dispositivo": {
    "identificador": "uuid-de-instalacion-generado-por-la-app",
    "nombre": "Moto G (opcional, máx. 120)",
    "plataforma": "android"
  }
}
```

- `identificador`: 16 a 128 caracteres `[A-Za-z0-9_-]`, generado una vez por instalación
  (no IMEI ni datos del equipo). Tras un borrado remoto la app debe generar uno nuevo.
- Web: `"cliente": "web"` y sin `dispositivo`; el refresh va en la cookie
  `__Host-mas_refresh` y no en el cuerpo.

Respuesta 200:

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 600,
  "refresh_token": "base64url-43-caracteres",
  "refresh_expires_at": "2027-01-15T20:00:00Z",
  "refresh_expires_in": 2592000
}
```

El access token (JWT EdDSA) incluye `sub`, `tenant_id`, `rol`, `device_id`, `jti`, `kid`.

## POST /api/v1/auth/refresh

```json
{ "refresh_token": "..." }
```

Responde igual que el login con un refresh **nuevo**: el anterior queda inválido. Si se
reenvía uno ya usado, el servidor revoca toda la sesión (posible robo). El dispositivo
se deduce del refresh, no hace falta enviarlo.

## POST /api/v1/auth/logout

```json
{ "refresh_token": "..." }
```

Responde 204 siempre (idempotente).

## Errores (`application/problem+json`)

```json
{ "type": "https://mas-dairy.co/errores/sesion_invalida", "title": "...", "status": 401,
  "code": "sesion_invalida", "request_id": "..." }
```

| HTTP | `code` | Qué debe hacer la app |
|---|---|---|
| 401 | `credenciales_invalidas` | Mostrar "usuario o contraseña incorrectos" (también si está bloqueado) |
| 401 | `sesion_invalida` | Pedir login cuando haya señal |
| 401 | `dispositivo_revocado` | **Borrar base local, archivos y tokens** y volver al login |
| 401 | `no_autenticado` | Access vencido o inválido: renovar con el refresh y reintentar una vez |
| 403 | `prohibido` | El rol no tiene permiso |
| 422 | `validacion`, `json_invalido` | Error de la app (campos) |
| 429 | `demasiadas_peticiones` | Esperar `Retry-After` segundos |
