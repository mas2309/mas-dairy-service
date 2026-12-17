//! Logs estructurados en JSON con `tracing`.
//!
//! Regla: nunca registrar contraseñas, tokens, correos ni otros datos personales. Los
//! value objects del dominio (`Email`, `Telefono`, `Contrasena`) ocultan su contenido en
//! `Debug` para evitar fugas accidentales.

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::FmtSpan;

pub fn iniciar() {
    let filtro =
        EnvFilter::try_from_env("RUST_LOG").unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filtro)
        .with_current_span(true)
        .with_span_list(false)
        .with_span_events(FmtSpan::NONE)
        .with_target(true)
        .flatten_event(true)
        .init();
}
