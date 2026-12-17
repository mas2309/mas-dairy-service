//! Infraestructura de PostgreSQL compartida por los adaptadores de todos los módulos.
#![forbid(unsafe_code)]

use std::time::Duration;

use kernel::{ErrorAplicacion, TenantId};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Postgres, Transaction};

/// Migraciones embebidas en el binario (carpeta `migrations/` en la raíz del repo).
pub static MIGRACIONES: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Esquema donde viven todas las tablas del servicio.
pub const ESQUEMA: &str = "lacteos";

/// Crea el pool de conexiones fijando `search_path` al esquema del servicio.
pub async fn conectar(
    opciones: PgConnectOptions,
    max_conexiones: u32,
) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(max_conexiones)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(con_search_path(opciones))
        .await
}

/// Agrega `search_path=lacteos` y un `statement_timeout` defensivo a las opciones.
#[must_use]
pub fn con_search_path(opciones: PgConnectOptions) -> PgConnectOptions {
    opciones.options([("search_path", ESQUEMA), ("statement_timeout", "15000")])
}

/// Transacción ligada a un tenant: la única forma en que los adaptadores acceden a datos
/// de negocio.
///
/// Al abrirse ejecuta `set_config('app.tenant_id', ..., true)`, que dura solo hasta el
/// final de la transacción. Las políticas RLS filtran por ese valor, así que una consulta
/// que no pase por aquí no ve ninguna fila.
#[derive(Debug)]
pub struct TransaccionTenant {
    tx: Transaction<'static, Postgres>,
    tenant: TenantId,
}

impl TransaccionTenant {
    pub async fn iniciar(pool: &PgPool, tenant: TenantId) -> Result<Self, sqlx::Error> {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant.to_string())
            .execute(&mut *tx)
            .await?;
        Ok(Self { tx, tenant })
    }

    #[must_use]
    pub fn tenant(&self) -> TenantId {
        self.tenant
    }

    /// Conexión de la transacción, para ejecutar consultas.
    pub fn conexion(&mut self) -> &mut sqlx::PgConnection {
        &mut self.tx
    }

    pub async fn confirmar(self) -> Result<(), sqlx::Error> {
        self.tx.commit().await
    }
}

/// Traduce errores de sqlx a errores de aplicación. Las violaciones de unicidad se
/// convierten en conflicto; el resto se registra como error interno.
#[must_use]
pub fn error_db(error: &sqlx::Error) -> ErrorAplicacion {
    if let sqlx::Error::Database(db) = error
        && db.is_unique_violation()
    {
        return ErrorAplicacion::Conflicto("el registro ya existe");
    }
    ErrorAplicacion::infra(error)
}

/// Igual que [`error_db`] pero recibe el error por valor (útil en `map_err`).
#[allow(clippy::needless_pass_by_value)]
#[must_use]
pub fn a_error_app(error: sqlx::Error) -> ErrorAplicacion {
    error_db(&error)
}
