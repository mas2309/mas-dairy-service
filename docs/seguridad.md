# Decisiones de seguridad (fase 0)

## Aislamiento entre clientes (multi-tenant)

- PostgreSQL 16 con Row-Level Security **habilitado y forzado** en todas las tablas.
- Cada transacción de la API ejecuta `set_config('app.tenant_id', …, true)` mediante
  `TransaccionTenant`. Sin ese valor las políticas no devuelven ni aceptan filas.
- Roles (`db/bootstrap.sql`):
  - `lacteos_migrador`: dueño del esquema; solo corre migraciones.
  - `lacteos_app`: la API. Sin `BYPASSRLS`, sin ser dueño de tablas, sin `DELETE`.
  - `lacteos_auth_lookup`: sin login; dueño de dos funciones `SECURITY DEFINER` que
    resuelven el tenant de un correo o refresh token antes de abrir la transacción.
    Solo devuelven identificadores.
- Pruebas: `apps/api/tests/base_de_datos.rs` (RLS directo) y
  `apps/api/tests/acceso_cruzado.rs` (cada endpoint con tokens de otro cliente). La
  prueba `cada_endpoint_tiene_su_prueba_de_acceso_cruzado` falla si aparece un endpoint
  sin cubrir.

## Autenticación

- Contraseñas: Argon2id, m=19 MiB, t=2, p=1 (mínimo OWASP). Política: 12 a 128
  caracteres.
- Access token: JWT EdDSA (Ed25519), 10 minutos, `iss`, `aud`, `sub`, `tenant_id`,
  `rol`, `device_id`, `jti`, `kid`. Se rechaza cualquier `alg` distinto de EdDSA
  (incluidos `none` y HS256) y cualquier `kid` desconocido.
- Rotación de claves: se agrega `NUEVO.pem` al directorio de públicas, se cambia
  `JWT_KID_ACTIVO` y la privada; los tokens firmados con la clave anterior siguen
  validando hasta que se retire su `.pem`.
- Refresh token: 256 bits aleatorios, guardado como SHA-256. Rota en cada uso. Si llega
  uno ya usado, se revoca toda la familia. 30 días en móvil, 12 horas en web (cookie
  `__Host-mas_refresh`, `HttpOnly; Secure; SameSite=Strict`).
- Bloqueo progresivo: desde el 5.º fallo seguido, 1 min, duplicándose hasta 1 hora.
- Rate limiting (en memoria): login 5/min por correo y 10/min por IP; refresh 30/min por
  IP; general 20 req/s por cliente (ráfaga 100).
- Errores genéricos y tiempo de respuesta similar exista o no el usuario.

## HTTP

- Cuerpo máximo 64 KiB, tiempo máximo 15 s.
- CORS cerrado a `CORS_ORIGENES` (solo `https://` fuera de local).
- CSP `default-src 'none'`, `nosniff`, `no-referrer`, HSTS 2 años, `X-Frame-Options: DENY`,
  `Cache-Control: no-store`.
- DTOs con `deny_unknown_fields` + `validator`.
- Errores `application/problem+json` sin detalles internos, con `request_id`; el detalle
  va al log JSON con el mismo `request_id`.

## Auditoría

Tabla `auditoria` solo de inserción, con hash SHA-256 encadenado por cliente (trigger).
La API no tiene `UPDATE`/`DELETE` y un trigger bloquea cambios incluso al dueño.

## Pendiente para fases siguientes

- Rate limiting distribuido (Redis) si se corre más de una instancia de la API.
- Fijar las GitHub Actions por SHA (Dependabot ya las actualiza semanalmente).
