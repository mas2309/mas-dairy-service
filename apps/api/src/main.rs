//! Binario `api`.
//!
//! Uso:
//!
//! ```text
//! api                         Levanta el servidor HTTP.
//! api migrar                  Aplica las migraciones (usa DB_MIGRADOR_USERNAME y
//!                             DB_MIGRADOR_PASSWORD).
//! api crear-superadmin        Crea el cliente plataforma y su superadmin (variables
//!                             SUPERADMIN_* y PLATAFORMA_*; ver README).
//! api generar-claves DIR KID  Genera un par Ed25519: DIR/KID.key (privada) y
//!                             DIR/publicas/KID.pem (pública).
//! ```
#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use api::config::{Config, ConfigDb, EntornoProceso, Fuente};
use api::estado::Piezas;
use api::{Estado, Limites, construir_router, telemetria};
use clientes_application::ComandoCrearCliente;
use identidad_adapters::HasherArgon2id;
use sqlx::postgres::{PgConnectOptions, PgSslMode};

#[tokio::main]
async fn main() -> ExitCode {
    telemetria::iniciar();
    // Solo se leen los subcomandos; nunca se usa argv[0] (la ruta del ejecutable).
    // nosemgrep: rust.lang.security.args.args
    let argumentos: Vec<String> = std::env::args().skip(1).collect();
    let resultado = match argumentos.first().map(String::as_str) {
        None | Some("servir") => servir().await,
        Some("migrar") => migrar().await,
        Some("crear-superadmin") => crear_superadmin().await,
        Some("generar-claves") => generar_claves(argumentos.get(1), argumentos.get(2)),
        Some(otro) => Err(format!("comando desconocido: {otro}")),
    };
    match resultado {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "el proceso terminó con error");
            ExitCode::FAILURE
        }
    }
}

fn opciones_db(db: &ConfigDb, usuario: &str, contrasena: &str) -> Result<PgConnectOptions, String> {
    let ssl: PgSslMode = db
        .ssl_mode
        .parse()
        .map_err(|_| format!("DB_SSLMODE inválido: {}", db.ssl_mode))?;
    Ok(PgConnectOptions::new()
        .host(&db.host)
        .port(db.puerto)
        .database(&db.nombre)
        .username(usuario)
        .password(contrasena)
        .ssl_mode(ssl)
        .application_name("mas-dairy-service"))
}

async fn servir() -> Result<(), String> {
    let config = Config::desde(&EntornoProceso).map_err(|e| e.to_string())?;
    let pool = plataforma_db::conectar(
        opciones_db(&config.db, &config.db.usuario, &config.db.contrasena)?,
        config.db.max_conexiones,
    )
    .await
    .map_err(|e| format!("no se pudo conectar a la base de datos: {e}"))?;
    let estado = Estado::armar(Piezas {
        pool,
        jwt: config.jwt,
        http: config.http.clone(),
        hasher: HasherArgon2id::nuevo().map_err(|e| e.to_string())?,
        limites: Limites::default(),
        cookie_segura: true,
    })
    .map_err(|e| e.to_string())?;
    Limites::iniciar_limpieza(estado.limites.clone());

    let app = construir_router(estado).into_make_service_with_connect_info::<SocketAddr>();
    let direccion = SocketAddr::from(([0, 0, 0, 0], config.http.puerto));
    let escucha = tokio::net::TcpListener::bind(direccion)
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!(%direccion, entorno = ?config.entorno, "API escuchando");
    axum::serve(escucha, app)
        .with_graceful_shutdown(apagado())
        .await
        .map_err(|e| e.to_string())
}

async fn apagado() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminar = async {
        if let Ok(mut senal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            senal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminar = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminar => {},
    }
    tracing::info!("apagando la API");
}

fn obligatoria(nombre: &'static str) -> Result<String, String> {
    EntornoProceso
        .leer(nombre)
        .ok_or_else(|| format!("falta la variable de entorno obligatoria {nombre}"))
}

async fn migrar() -> Result<(), String> {
    let config = Config::desde(&EntornoProceso).map_err(|e| e.to_string())?;
    let usuario = obligatoria("DB_MIGRADOR_USERNAME")?;
    let contrasena = obligatoria("DB_MIGRADOR_PASSWORD")?;
    // Sin search_path: la tabla de control _sqlx_migrations vive en el esquema por
    // defecto del migrador, y el esquema `lacteos` lo crea la primera migración.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(opciones_db(&config.db, &usuario, &contrasena)?)
        .await
        .map_err(|e| e.to_string())?;
    plataforma_db::MIGRACIONES
        .run(&pool)
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!("migraciones aplicadas");
    Ok(())
}

async fn crear_superadmin() -> Result<(), String> {
    let config = Config::desde(&EntornoProceso).map_err(|e| e.to_string())?;
    let pool = plataforma_db::conectar(
        opciones_db(&config.db, &config.db.usuario, &config.db.contrasena)?,
        1,
    )
    .await
    .map_err(|e| e.to_string())?;
    let estado = Estado::armar(Piezas {
        pool,
        jwt: config.jwt,
        http: config.http,
        hasher: HasherArgon2id::nuevo().map_err(|e| e.to_string())?,
        limites: Limites::default(),
        cookie_segura: true,
    })
    .map_err(|e| e.to_string())?;
    let creado = estado
        .clientes
        .crear_plataforma(ComandoCrearCliente {
            nombre: obligatoria("PLATAFORMA_NOMBRE")?,
            nit: obligatoria("PLATAFORMA_NIT")?,
            admin_email: obligatoria("SUPERADMIN_EMAIL")?,
            admin_nombre: obligatoria("SUPERADMIN_NOMBRE")?,
            admin_telefono: None,
            admin_contrasena: obligatoria("SUPERADMIN_PASSWORD")?,
        })
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!(tenant = %creado.cliente.id, usuario = %creado.admin_id, "superadmin creado");
    Ok(())
}

fn generar_claves(dir: Option<&String>, kid: Option<&String>) -> Result<(), String> {
    let (Some(dir), Some(kid)) = (dir, kid) else {
        return Err("uso: api generar-claves DIR KID".into());
    };
    if kid.is_empty()
        || !kid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err("el KID solo admite letras, números, '-' y '_'".into());
    }
    let (privada, publica) =
        identidad_adapters::generar_par_ed25519().map_err(|e| e.to_string())?;
    let dir = PathBuf::from(dir);
    let publicas = dir.join("publicas");
    std::fs::create_dir_all(&publicas).map_err(|e| e.to_string())?;
    escribir_privada(&dir.join(format!("{kid}.key")), &privada)?;
    std::fs::write(publicas.join(format!("{kid}.pem")), publica).map_err(|e| e.to_string())?;
    tracing::info!(kid = %kid, dir = %dir.display(), "claves generadas");
    Ok(())
}

#[cfg(unix)]
fn escribir_privada(ruta: &std::path::Path, contenido: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut archivo = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(ruta)
        .map_err(|e| format!("{}: {e}", ruta.display()))?;
    archivo
        .write_all(contenido.as_bytes())
        .map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn escribir_privada(ruta: &std::path::Path, contenido: &str) -> Result<(), String> {
    std::fs::write(ruta, contenido).map_err(|e| e.to_string())
}
