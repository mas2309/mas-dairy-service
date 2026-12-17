//! MES-21: capas transversales de seguridad HTTP.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod comun;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use comun::{App, ORIGEN_WEB};
use serde_json::json;

#[tokio::test]
async fn cabeceras_de_seguridad_y_request_id() {
    let app = App::nueva().await;
    let r = app
        .pedir(Request::get("/api/v1/health").body(Body::empty()).unwrap())
        .await;
    assert_eq!(r.estado, StatusCode::OK);
    let h = &r.cabeceras;
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
    assert!(
        h[header::STRICT_TRANSPORT_SECURITY]
            .to_str()
            .unwrap()
            .starts_with("max-age=")
    );
    assert!(
        h[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("default-src 'none'")
    );
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    assert_eq!(h["x-request-id"].len(), 36);
    assert!(h.get(header::SERVER).is_none());
}

#[tokio::test]
async fn el_request_id_del_cliente_se_ignora_y_aparece_en_los_errores() {
    let app = App::nueva().await;
    let r = app
        .pedir(
            Request::get("/no-existe")
                .header("x-request-id", "inyectado-por-cliente")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.estado, StatusCode::NOT_FOUND);
    assert_eq!(
        r.cabeceras[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let id = r.cabeceras["x-request-id"].to_str().unwrap();
    assert_ne!(id, "inyectado-por-cliente");
    assert_eq!(r.cuerpo["request_id"], id);
    assert_eq!(r.cuerpo["status"], 404);
}

#[tokio::test]
async fn rechaza_campos_desconocidos() {
    let app = App::nueva().await;
    let r = app
        .post(
            "/api/v1/auth/login",
            None,
            json!({"email": "a@b.co", "contrasena": "x", "cliente": "web", "es_admin": true}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(r.codigo(), "json_invalido");
    assert!(r.cuerpo["detail"].as_str().unwrap().contains("es_admin"));
}

#[tokio::test]
async fn valida_los_dto() {
    let app = App::nueva().await;
    let r = app
        .post(
            "/api/v1/auth/login",
            None,
            json!({"email": "a", "contrasena": "", "cliente": "web"}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(r.codigo(), "validacion");
}

#[tokio::test]
async fn rechaza_cuerpo_demasiado_grande() {
    let app = App::nueva().await;
    let enorme = "x".repeat(70 * 1024);
    let r = app
        .pedir(
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(r#"{{"email":"{enorme}"}}"#)))
                .unwrap(),
        )
        .await;
    assert_eq!(r.estado, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn json_mal_formado_y_tipo_de_contenido() {
    let app = App::nueva().await;
    let r = app
        .pedir(
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{"))
                .unwrap(),
        )
        .await;
    assert_eq!(r.estado, StatusCode::BAD_REQUEST);
    let r = app
        .pedir(
            Request::post("/api/v1/auth/login")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
    assert_eq!(r.estado, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn cors_solo_para_el_origen_de_la_web() {
    let app = App::nueva().await;
    let preflight = |origen: &str| {
        Request::options("/api/v1/auth/login")
            .header(header::ORIGIN, origen)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .body(Body::empty())
            .unwrap()
    };
    let r = app.pedir(preflight(ORIGEN_WEB)).await;
    assert_eq!(r.cabeceras[header::ACCESS_CONTROL_ALLOW_ORIGIN], ORIGEN_WEB);
    assert_eq!(
        r.cabeceras[header::ACCESS_CONTROL_ALLOW_CREDENTIALS],
        "true"
    );
    let r = app.pedir(preflight("https://malicioso.example")).await;
    assert!(
        r.cabeceras
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );
}

#[tokio::test]
async fn los_errores_internos_no_filtran_detalles() {
    let app = App::nueva().await;
    // Cerrar el pool provoca un error de infraestructura en el login.
    app.base.app.close().await;
    let r = app
        .post(
            "/api/v1/auth/login",
            None,
            json!({"email": "a@b.co", "contrasena": "contrasena-123456", "cliente": "web"}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(r.codigo(), "error_interno");
    assert!(r.cuerpo.get("detail").is_none());
    assert!(!r.cuerpo.to_string().to_lowercase().contains("pool"));
}
