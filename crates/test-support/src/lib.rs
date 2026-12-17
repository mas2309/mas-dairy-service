//! Base de datos de pruebas.
//!
//! Cada prueba recibe una base nueva en un PostgreSQL real (local o el service container
//! de CI), con los mismos roles que producción: las migraciones corren como
//! `lacteos_migrador` y la aplicación se conecta como `lacteos_app` (sin BYPASSRLS).
//!
//! Variable: `TEST_DATABASE_URL` (superusuario), por defecto
//! `postgres://postgres:postgres@localhost:5432/postgres`.
#![forbid(unsafe_code)]
// Crate exclusivo de pruebas: fallar con panic es lo esperado si falta PostgreSQL.
#![allow(clippy::panic)]

use std::str::FromStr;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, Executor, PgConnection, PgPool};
use tokio::sync::OnceCell;

const CONTRASENA_PRUEBAS: &str = "solo-para-pruebas-locales";
const BOOTSTRAP: &str = include_str!("../../../db/bootstrap.sql");

static ROLES: OnceCell<()> = OnceCell::const_new();

/// Base de datos aislada para una prueba.
#[derive(Debug)]
pub struct BaseDePruebas {
    /// Pool con el rol de la aplicación (sujeto a RLS).
    pub app: PgPool,
    /// Conexiones como superusuario sobre la misma base, solo para verificar.
    pub admin: PgPool,
    pub nombre: String,
}

fn url_admin() -> String {
    std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@localhost:5432/postgres".to_owned())
}

fn opciones_admin() -> Result<PgConnectOptions, sqlx::Error> {
    PgConnectOptions::from_str(&url_admin())
}

async fn crear_roles() -> Result<(), sqlx::Error> {
    let mut conexion = PgConnection::connect_with(&opciones_admin()?).await?;
    // Evita carreras entre binarios de prueba que corren en paralelo.
    conexion.execute("SELECT pg_advisory_lock(424242)").await?;
    let resultado = async {
        sqlx::raw_sql(BOOTSTRAP).execute(&mut conexion).await?;
        for rol in ["lacteos_migrador", "lacteos_app"] {
            conexion
                .execute(format!("ALTER ROLE {rol} PASSWORD '{CONTRASENA_PRUEBAS}'").as_str())
                .await?;
        }
        Ok::<_, sqlx::Error>(())
    }
    .await;
    conexion
        .execute("SELECT pg_advisory_unlock(424242)")
        .await?;
    resultado
}

impl BaseDePruebas {
    /// Crea una base nueva, aplica las migraciones y devuelve los pools.
    ///
    /// # Panics
    /// Si no hay un PostgreSQL disponible (las pruebas de integración lo necesitan).
    pub async fn nueva() -> Self {
        match Self::intentar().await {
            Ok(base) => base,
            Err(error) => panic!(
                "no se pudo preparar la base de pruebas ({error}). ¿Está corriendo PostgreSQL 16 en TEST_DATABASE_URL={}?",
                url_admin()
            ),
        }
    }

    async fn intentar() -> Result<Self, sqlx::Error> {
        ROLES.get_or_try_init(crear_roles).await?;
        let nombre = format!("prueba_{}", uuid::Uuid::now_v7().simple());

        let mut admin = PgConnection::connect_with(&opciones_admin()?).await?;
        admin
            .execute(
                format!("CREATE DATABASE {nombre} OWNER lacteos_migrador TEMPLATE template0")
                    .as_str(),
            )
            .await?;
        admin
            .execute(format!("REVOKE ALL ON DATABASE {nombre} FROM PUBLIC").as_str())
            .await?;
        admin
            .execute(format!("GRANT CONNECT ON DATABASE {nombre} TO lacteos_app").as_str())
            .await?;
        admin.close().await?;

        let base = opciones_admin()?.database(&nombre);
        let migrador = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(
                base.clone()
                    .username("lacteos_migrador")
                    .password(CONTRASENA_PRUEBAS),
            )
            .await?;
        plataforma_db::MIGRACIONES.run(&migrador).await?;
        migrador.close().await;

        let app = plataforma_db::conectar(
            base.clone()
                .username("lacteos_app")
                .password(CONTRASENA_PRUEBAS),
            5,
        )
        .await?;
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(plataforma_db::con_search_path(base))
            .await?;
        Ok(Self { app, admin, nombre })
    }
}
