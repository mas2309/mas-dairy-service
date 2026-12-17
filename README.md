# mas-dairy-service

Backend de la plataforma para recolectores de leche y centros de acopio: API para la app
móvil offline y la web de administración.

Monolito modular en **Rust** (Axum + Tokio + sqlx) con arquitectura **hexagonal**,
**PostgreSQL 16** con Row-Level Security por cliente y prioridad alta en seguridad.

## Estructura

```
apps/
  api/                  Binario HTTP: raíz de composición, router y capas de seguridad
  worker/               Binario de tareas en segundo plano (vacío en la fase 0)
crates/
  kernel/               Identificadores, error de aplicación, puerto de reloj
  plataforma-db/        Pool, migraciones embebidas y TransaccionTenant (RLS)
  identidad/            Usuarios, roles, sesiones, dispositivos
    domain/             Reglas y value objects (sin infraestructura)
    application/        Casos de uso y puertos
    adapters/           PostgreSQL, Argon2id, JWT EdDSA, refresh tokens
  clientes/             Alta de clientes (tenants)  (domain / application / adapters)
  auditoria/            Eventos auditables          (domain / application / adapters)
  test-support/         Base PostgreSQL real y aislada por prueba
  arquitectura-tests/   Reglas de dependencias entre capas (cargo metadata)
migrations/             Migraciones sqlx (las aplica `api migrar`)
db/bootstrap.sql        Roles de PostgreSQL (una vez por servidor)
docs/                   Matriz de permisos y decisiones de seguridad
```

Reglas que el CI hace cumplir:

- Un crate `*-domain` no depende de sqlx, axum, tokio ni de otras capas; `*-application`
  no depende de adaptadores (`crates/arquitectura-tests`).
- `#![forbid(unsafe_code)]` en todos los crates.
- `unwrap`, `expect`, `panic`, `todo`, `dbg!` y `println!` prohibidos fuera de pruebas.
- Cada endpoint tiene su prueba de acceso cruzado entre clientes
  (`apps/api/tests/acceso_cruzado.rs`).

## Requisitos

- Rust 1.97 (se instala solo con `rust-toolchain.toml`).
- PostgreSQL 16 local o en Docker:
  `docker run -d --name pg16 -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:16`

## Compilar y probar

```bash
cargo build
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings   # pedantic ya viene de Cargo.toml
# Las pruebas de integración crean una base nueva por prueba en este servidor:
TEST_DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres cargo test --workspace
```

Herramientas opcionales que también corren en CI: `cargo deny check`, `cargo audit`,
`gitleaks detect` y `semgrep scan --config p/rust`.

Hook de pre-commit recomendado (`.git/hooks/pre-commit`):

```bash
#!/bin/sh
set -e
cargo fmt --all --check
gitleaks protect --staged --redact
```

## Correr en local

```bash
# 1. Roles y base (una sola vez, como superusuario)
psql -h localhost -U postgres -f db/bootstrap.sql
psql -h localhost -U postgres -c "ALTER ROLE lacteos_migrador PASSWORD 'cambia-esto'"
psql -h localhost -U postgres -c "ALTER ROLE lacteos_app PASSWORD 'cambia-esto-tambien'"
psql -h localhost -U postgres -v base=lacteos -f db/crear-base.sql

# 2. Claves de firma de los JWT (quedan en ./claves, ignorado por git)
cargo run -p api -- generar-claves claves 2026-12

# 3. Variables de entorno
cp .env.example .env   # y complete las contraseñas
set -a; . ./.env; set +a

# 4. Migraciones y primer superadmin
cargo run -p api -- migrar
PLATAFORMA_NOMBRE="MAS Solutions" PLATAFORMA_NIT="800197268-4" \
SUPERADMIN_EMAIL=tu@correo.co SUPERADMIN_NOMBRE="Tu nombre" SUPERADMIN_PASSWORD='...' \
cargo run -p api -- crear-superadmin

# 5. API
cargo run -p api
curl localhost:8080/api/v1/health
```

## Endpoints (fase 0)

| Método | Ruta | Acceso |
|---|---|---|
| GET | `/api/v1/health` | público |
| POST | `/api/v1/auth/login` | público (`cliente`: `movil` con `dispositivo`, o `web`) |
| POST | `/api/v1/auth/refresh` | público (refresh en cuerpo o cookie) |
| POST | `/api/v1/auth/logout` | público |
| POST | `/api/v1/clientes` | superadmin |
| GET/POST | `/api/v1/usuarios` | admin_cliente (crear); admin, operador (ver) |
| GET | `/api/v1/usuarios/{id}` | admin_cliente, operador |
| GET | `/api/v1/dispositivos` | admin_cliente |
| POST | `/api/v1/dispositivos/{id}/revocar` | admin_cliente |

Errores en `application/problem+json` con un campo `code` estable. Cuando el refresh
responde `code: "dispositivo_revocado"`, la app debe borrar sus datos locales.

Más detalle: [docs/seguridad.md](docs/seguridad.md) y [docs/permisos.md](docs/permisos.md).
