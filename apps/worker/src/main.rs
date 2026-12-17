//! Worker de tareas en segundo plano. En la fase 0 solo arranca y espera la señal de
//! apagado; en fases siguientes procesará la cola de sincronización, OCR, etc.
#![forbid(unsafe_code)]

use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_env("RUST_LOG").unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    tracing::info!("worker iniciado (sin tareas en la fase 0)");
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("worker detenido");
}
