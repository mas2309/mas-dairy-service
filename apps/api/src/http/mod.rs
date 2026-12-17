//! Capa HTTP: router y capas transversales de seguridad (Tower).

pub mod errores;
pub mod extractores;
pub mod handlers;
pub mod request_id;
pub mod rutas;
pub mod seguridad;

use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware;
use tower::ServiceBuilder;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

use crate::Estado;

/// Tamaño máximo del cuerpo de una petición (las fotos irán directo a MinIO con URL
/// prefirmada, no por la API).
pub const LIMITE_CUERPO: usize = 64 * 1024;
/// Tiempo máximo por petición.
pub const TIEMPO_MAXIMO: Duration = Duration::from_secs(15);

/// Arma el router completo con todas las capas de seguridad.
pub fn construir_router(estado: Estado) -> Router {
    let registro = rutas::registro();
    let protegidas = registro
        .protegidas
        .route_layer(middleware::from_fn_with_state(
            estado.clone(),
            seguridad::autenticar,
        ));

    let cors = cors(&estado.http.origenes_cors);

    let cabeceras = ServiceBuilder::new()
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("cross-origin-resource-policy"),
            HeaderValue::from_static("same-site"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ));

    Router::new()
        .merge(registro.publicas)
        .merge(protegidas)
        .fallback(|| async { errores::ErrorHttp::no_encontrado() })
        .with_state(estado)
        .layer(DefaultBodyLimit::max(LIMITE_CUERPO))
        .layer(RequestBodyLimitLayer::new(LIMITE_CUERPO))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            TIEMPO_MAXIMO,
        ))
        .layer(cors)
        .layer(cabeceras)
        .layer(middleware::from_fn(request_id::middleware))
}

fn cors(origenes: &[String]) -> CorsLayer {
    let permitidos: Vec<HeaderValue> = origenes
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(permitidos))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
        .expose_headers([HeaderName::from_static(request_id::CABECERA)])
        .allow_credentials(true)
        .max_age(Duration::from_secs(600))
}
