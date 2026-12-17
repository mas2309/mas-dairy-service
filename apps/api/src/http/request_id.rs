//! `request_id` por petición: se genera siempre en el servidor (se ignora el que mande el
//! cliente para evitar inyección en los logs), se agrega al span de `tracing`, a la
//! respuesta (`x-request-id`) y a los errores problem+json.

use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;
use tracing::Instrument;
use uuid::Uuid;

pub const CABECERA: &str = "x-request-id";

tokio::task_local! {
    static REQUEST_ID: String;
}

/// `request_id` de la petición en curso, si la hay.
#[must_use]
pub fn actual() -> Option<String> {
    REQUEST_ID.try_with(Clone::clone).ok()
}

pub async fn middleware(mut peticion: Request, siguiente: Next) -> Response {
    let id = Uuid::now_v7().to_string();
    if let Ok(valor) = HeaderValue::from_str(&id) {
        peticion.headers_mut().insert(CABECERA, valor);
    }
    // Se registra la ruta plantilla (/usuarios/{id}), no la URL real con identificadores.
    let ruta = peticion
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "sin_ruta".to_owned(), |r| r.as_str().to_owned());
    let metodo = peticion.method().clone();
    let span = tracing::info_span!(
        "http",
        request_id = %id,
        metodo = %metodo,
        ruta = %ruta,
        tenant_id = tracing::field::Empty
    );
    let inicio = Instant::now();

    let mut respuesta = REQUEST_ID
        .scope(id.clone(), siguiente.run(peticion).instrument(span.clone()))
        .await;

    let estado = respuesta.status().as_u16();
    let ms = inicio.elapsed().as_millis();
    span.in_scope(|| {
        if estado >= 500 {
            tracing::error!(estado, ms, "petición terminada");
        } else {
            tracing::info!(estado, ms, "petición terminada");
        }
    });
    if let Ok(valor) = HeaderValue::from_str(&id) {
        respuesta.headers_mut().insert(CABECERA, valor);
    }
    respuesta
}
