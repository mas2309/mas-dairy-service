//! MES-19 y MES-20: login, refresh rotativo, bloqueo, rate limiting y dispositivos.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod comun;

use std::num::NonZeroU32;

use api::Limites;
use axum::http::{StatusCode, header};
use comun::{App, CONTRASENA, NIT_A, crear_inquilino, cuerpo_login_movil};
use governor::Quota;
use serde_json::json;

#[tokio::test]
async fn login_movil_entrega_tokens_y_el_access_funciona() {
    let app = App::nueva().await;
    let sa = app.superadmin().await;
    let a = crear_inquilino(&app, &sa, "a", NIT_A).await;
    let r = app
        .post(
            "/api/v1/auth/login",
            None,
            cuerpo_login_movil("RECOLECTOR@a.co", CONTRASENA, "instalacion-nueva-00001"),
        )
        .await;
    assert_eq!(r.estado, StatusCode::OK);
    assert_eq!(r.cuerpo["token_type"], "Bearer");
    assert_eq!(r.cuerpo["expires_in"], 600);
    assert!(r.cuerpo["refresh_token"].as_str().unwrap().len() >= 43);
    // El access token de un recolector no sirve para listar usuarios (403), pero sí autentica.
    let r = app.get("/api/v1/usuarios", &a.recolector).await;
    assert_eq!(r.estado, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn login_web_deja_el_refresh_en_cookie_segura_y_no_en_el_cuerpo() {
    let app = App::nueva().await;
    let _sa = app.superadmin().await;
    let r = app
        .post(
            "/api/v1/auth/login",
            None,
            json!({"email": "super@mas-dairy.co", "contrasena": CONTRASENA, "cliente": "web"}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::OK);
    assert!(r.cuerpo.get("refresh_token").is_none());
    let cookie = r
        .cabeceras
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cookie.starts_with("__Host-mas_refresh="));
    for atributo in [
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/",
        "Max-Age=43200",
    ] {
        assert!(cookie.contains(atributo), "falta {atributo} en {cookie}");
    }

    // La web renueva usando la cookie.
    let valor = cookie.split(';').next().unwrap();
    let peticion = axum::http::Request::post("/api/v1/auth/refresh")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, valor)
        .body(axum::body::Body::from("{}"))
        .unwrap();
    let r = app.pedir(peticion).await;
    assert_eq!(r.estado, StatusCode::OK, "{:?}", r.cuerpo);
}

#[tokio::test]
async fn errores_de_login_son_genericos() {
    let app = App::nueva().await;
    let _sa = app.superadmin().await;
    let mala = app
        .post("/api/v1/auth/login", None, json!({"email": "super@mas-dairy.co", "contrasena": "equivocada-123456", "cliente": "web"}))
        .await;
    let inexistente = app
        .post("/api/v1/auth/login", None, json!({"email": "nadie@mas-dairy.co", "contrasena": "equivocada-123456", "cliente": "web"}))
        .await;
    assert_eq!(mala.estado, StatusCode::UNAUTHORIZED);
    assert_eq!(inexistente.estado, StatusCode::UNAUTHORIZED);
    assert_eq!(mala.codigo(), "credenciales_invalidas");
    assert_eq!(mala.cuerpo["title"], inexistente.cuerpo["title"]);
    assert_eq!(mala.codigo(), inexistente.codigo());
}

#[tokio::test]
async fn bloqueo_progresivo_tras_cinco_fallos() {
    let app = App::nueva().await;
    let _sa = app.superadmin().await;
    for _ in 0..5 {
        let r = app
            .post("/api/v1/auth/login", None, json!({"email": "super@mas-dairy.co", "contrasena": "equivocada-123456", "cliente": "web"}))
            .await;
        assert_eq!(r.estado, StatusCode::UNAUTHORIZED);
    }
    // Con la contraseña correcta también se rechaza mientras dure el bloqueo.
    let r = app
        .post(
            "/api/v1/auth/login",
            None,
            json!({"email": "super@mas-dairy.co", "contrasena": CONTRASENA, "cliente": "web"}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::UNAUTHORIZED);
    assert_eq!(r.codigo(), "credenciales_invalidas");
}

#[tokio::test]
async fn refresh_rota_y_reutilizar_uno_usado_revoca_toda_la_familia() {
    let app = App::nueva().await;
    let sa = app.superadmin().await;
    let a = crear_inquilino(&app, &sa, "a", NIT_A).await;

    let r1 = app
        .post(
            "/api/v1/auth/refresh",
            None,
            json!({"refresh_token": a.refresh_recolector}),
        )
        .await;
    assert_eq!(r1.estado, StatusCode::OK);
    let nuevo = r1.cuerpo["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(nuevo, a.refresh_recolector);

    // Alguien reutiliza el token viejo (robado): se rechaza…
    let robado = app
        .post(
            "/api/v1/auth/refresh",
            None,
            json!({"refresh_token": a.refresh_recolector}),
        )
        .await;
    assert_eq!(robado.estado, StatusCode::UNAUTHORIZED);
    assert_eq!(robado.codigo(), "sesion_invalida");
    // …y el token nuevo, de la misma familia, también queda revocado.
    let legitimo = app
        .post(
            "/api/v1/auth/refresh",
            None,
            json!({"refresh_token": nuevo}),
        )
        .await;
    assert_eq!(legitimo.estado, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_revoca_la_sesion() {
    let app = App::nueva().await;
    let sa = app.superadmin().await;
    let a = crear_inquilino(&app, &sa, "a", NIT_A).await;
    let r = app
        .post(
            "/api/v1/auth/logout",
            None,
            json!({"refresh_token": a.refresh_recolector}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::NO_CONTENT);
    let r = app
        .post(
            "/api/v1/auth/refresh",
            None,
            json!({"refresh_token": a.refresh_recolector}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::UNAUTHORIZED);
    // Idempotente con un token desconocido.
    let r = app
        .post(
            "/api/v1/auth/logout",
            None,
            json!({"refresh_token": "desconocido"}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn el_login_movil_exige_dispositivo_y_el_web_lo_rechaza() {
    let app = App::nueva().await;
    let _sa = app.superadmin().await;
    let r = app
        .post(
            "/api/v1/auth/login",
            None,
            json!({"email": "super@mas-dairy.co", "contrasena": CONTRASENA, "cliente": "movil"}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::UNPROCESSABLE_ENTITY);
    let mut cuerpo = cuerpo_login_movil("super@mas-dairy.co", CONTRASENA, "instalacion-0000000001");
    cuerpo["cliente"] = json!("web");
    let r = app.post("/api/v1/auth/login", None, cuerpo).await;
    assert_eq!(r.estado, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn el_mismo_dispositivo_se_reconoce_y_se_incluye_en_el_token() {
    let app = App::nueva().await;
    let sa = app.superadmin().await;
    let a = crear_inquilino(&app, &sa, "a", NIT_A).await;
    let (access, _) = app
        .login_movil("recolector@a.co", "instalacion-a-0001")
        .await;
    let lista = app.get("/api/v1/dispositivos", &a.admin).await;
    assert_eq!(
        lista.cuerpo.as_array().unwrap().len(),
        1,
        "no debe duplicar el dispositivo"
    );
    let ctx = app.estado.tokens.validar(&access).unwrap();
    assert_eq!(ctx.dispositivo_id.unwrap().como_uuid(), a.dispositivo_id);
}

#[tokio::test]
async fn revocar_un_dispositivo_ordena_borrar_datos_y_bloquea_el_login() {
    let app = App::nueva().await;
    let sa = app.superadmin().await;
    let a = crear_inquilino(&app, &sa, "a", NIT_A).await;

    let r = app
        .post(
            &format!("/api/v1/dispositivos/{}/revocar", a.dispositivo_id),
            Some(&a.admin),
            json!({}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::NO_CONTENT);

    let r = app
        .post(
            "/api/v1/auth/refresh",
            None,
            json!({"refresh_token": a.refresh_recolector}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::UNAUTHORIZED);
    assert_eq!(r.codigo(), "dispositivo_revocado");

    let r = app
        .post(
            "/api/v1/auth/login",
            None,
            cuerpo_login_movil("recolector@a.co", CONTRASENA, "instalacion-a-0001"),
        )
        .await;
    assert_eq!(r.codigo(), "dispositivo_revocado");

    let lista = app.get("/api/v1/dispositivos", &a.admin).await;
    assert!(lista.cuerpo[0]["revocado_en"].is_string());
    // Tras borrar los datos, la app genera una instalación nueva y puede volver a entrar.
    app.login_movil("recolector@a.co", "instalacion-a-0002")
        .await;
}

#[tokio::test]
async fn rate_limit_de_login_por_correo() {
    let cinco = Quota::per_minute(NonZeroU32::new(5).unwrap());
    let mucho = Quota::per_second(NonZeroU32::new(10_000).unwrap());
    let app = App::con_limites(Limites::con_cuotas(mucho, cinco, mucho, mucho)).await;
    for _ in 0..5 {
        let r = app
            .post(
                "/api/v1/auth/login",
                None,
                json!({"email": "x@y.co", "contrasena": "equivocada-123456", "cliente": "web"}),
            )
            .await;
        assert_eq!(r.estado, StatusCode::UNAUTHORIZED);
    }
    let r = app
        .post(
            "/api/v1/auth/login",
            None,
            json!({"email": "X@y.co", "contrasena": "equivocada-123456", "cliente": "web"}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.cabeceras.get(header::RETRY_AFTER).is_some());
}

#[tokio::test]
async fn rate_limit_de_login_por_ip() {
    let dos = Quota::per_minute(NonZeroU32::new(2).unwrap());
    let mucho = Quota::per_second(NonZeroU32::new(10_000).unwrap());
    let app = App::con_limites(Limites::con_cuotas(dos, mucho, mucho, mucho)).await;
    for i in 0..2 {
        let r = app
            .post("/api/v1/auth/login", None, json!({"email": format!("u{i}@y.co"), "contrasena": "equivocada-123456", "cliente": "web"}))
            .await;
        assert_eq!(r.estado, StatusCode::UNAUTHORIZED);
    }
    let r = app
        .post(
            "/api/v1/auth/login",
            None,
            json!({"email": "otro@y.co", "contrasena": "equivocada-123456", "cliente": "web"}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::TOO_MANY_REQUESTS);
}
