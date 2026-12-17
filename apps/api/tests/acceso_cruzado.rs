//! MES-22 (puerta de salida de la fase 0): batería de acceso cruzado entre tenants.
//!
//! Para cada endpoint registrado hay un caso que intenta leer o escribir recursos del
//! cliente A con tokens del cliente B (todos los roles). Si se agrega un endpoint sin su
//! caso, `cada_endpoint_tiene_su_prueba_de_acceso_cruzado` falla y bloquea el merge.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod comun;

use std::collections::HashSet;

use api::{Acceso, rutas_registradas};
use axum::http::{Method, StatusCode};
use comun::{App, CONTRASENA, Inquilino, NIT_A, NIT_B, crear_inquilino, cuerpo_login_movil};
use serde_json::json;
use uuid::Uuid;

/// Endpoints cubiertos por esta batería (método y ruta plantilla).
const CUBIERTOS: &[(&str, &str)] = &[
    ("GET", "/api/v1/health"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/refresh"),
    ("POST", "/api/v1/auth/logout"),
    ("POST", "/api/v1/clientes"),
    ("GET", "/api/v1/usuarios"),
    ("POST", "/api/v1/usuarios"),
    ("GET", "/api/v1/usuarios/{id}"),
    ("GET", "/api/v1/dispositivos"),
    ("POST", "/api/v1/dispositivos/{id}/revocar"),
];

#[test]
fn cada_endpoint_tiene_su_prueba_de_acceso_cruzado() {
    let cubiertos: HashSet<(String, String)> = CUBIERTOS
        .iter()
        .map(|(m, r)| ((*m).to_owned(), (*r).to_owned()))
        .collect();
    let faltantes: Vec<String> = rutas_registradas()
        .into_iter()
        .filter(|r| !cubiertos.contains(&(r.metodo.to_string(), r.ruta.to_owned())))
        .map(|r| format!("{} {}", r.metodo, r.ruta))
        .collect();
    assert!(
        faltantes.is_empty(),
        "endpoints sin prueba de acceso cruzado (agréguela en tests/acceso_cruzado.rs): {faltantes:?}"
    );
}

#[test]
fn los_endpoints_publicos_son_solo_los_esperados() {
    let publicas: HashSet<String> = rutas_registradas()
        .into_iter()
        .filter(|r| r.acceso == Acceso::Publica)
        .map(|r| format!("{} {}", r.metodo, r.ruta))
        .collect();
    let esperadas: HashSet<String> = [
        "GET /api/v1/health",
        "POST /api/v1/auth/login",
        "POST /api/v1/auth/refresh",
        "POST /api/v1/auth/logout",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(
        publicas, esperadas,
        "cambió la lista de endpoints públicos: revísela con seguridad"
    );
}

async fn escenario() -> (App, Inquilino, Inquilino) {
    let app = App::nueva().await;
    let sa = app.superadmin().await;
    let a = crear_inquilino(&app, &sa, "a", NIT_A).await;
    let b = crear_inquilino(&app, &sa, "b", NIT_B).await;
    (app, a, b)
}

fn tokens_de(b: &Inquilino) -> [(&'static str, &str); 3] {
    [
        ("admin_cliente", &b.admin),
        ("operador", &b.operador),
        ("recolector", &b.recolector),
    ]
}

#[tokio::test]
async fn usuarios_de_a_son_invisibles_para_b() {
    let (app, a, b) = escenario().await;
    for (rol, token) in tokens_de(&b) {
        for id in [a.admin_id, a.operador_id, a.recolector_id] {
            let r = app.get(&format!("/api/v1/usuarios/{id}"), token).await;
            // 404 (no 403) para no revelar que el recurso existe. El recolector no tiene
            // permiso de ver usuarios: recibe 403 incluso para los de su propio cliente.
            let esperado = if rol == "recolector" {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(r.estado, esperado, "{rol} de B leyó usuario {id} de A");
        }
        let lista = app.get("/api/v1/usuarios", token).await;
        if lista.estado == StatusCode::OK {
            let ids: Vec<&str> = lista
                .cuerpo
                .as_array()
                .unwrap()
                .iter()
                .map(|u| u["id"].as_str().unwrap())
                .collect();
            for id in [a.admin_id, a.operador_id, a.recolector_id] {
                assert!(
                    !ids.contains(&id.to_string().as_str()),
                    "{rol} de B listó usuario de A"
                );
            }
            assert_eq!(ids.len(), 3, "B debe ver solo sus 3 usuarios");
        }
    }
    // Control: A sí ve su propio usuario.
    assert_eq!(
        app.get(&format!("/api/v1/usuarios/{}", a.operador_id), &a.admin)
            .await
            .estado,
        StatusCode::OK
    );
}

#[tokio::test]
async fn crear_usuario_siempre_cae_en_el_tenant_del_token() {
    let (app, a, b) = escenario().await;
    // Un intento de colar el tenant de A en el cuerpo se rechaza (campos desconocidos).
    let r = app
        .post(
            "/api/v1/usuarios",
            Some(&b.admin),
            json!({"email": "intruso@x.co", "nombre": "x", "rol": "operador", "contrasena": CONTRASENA, "tenant_id": a.tenant_id}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::UNPROCESSABLE_ENTITY);

    let r = app
        .post("/api/v1/usuarios", Some(&b.admin), json!({"email": "nuevo@b.co", "nombre": "x", "rol": "operador", "contrasena": CONTRASENA}))
        .await;
    assert_eq!(r.estado, StatusCode::CREATED);
    let nuevo = r.cuerpo["id"].as_str().unwrap();
    assert_eq!(
        app.get(&format!("/api/v1/usuarios/{nuevo}"), &a.admin)
            .await
            .estado,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.get(&format!("/api/v1/usuarios/{nuevo}"), &b.admin)
            .await
            .estado,
        StatusCode::OK
    );

    for (rol, token) in [("operador", &b.operador), ("recolector", &b.recolector)] {
        let r = app
            .post("/api/v1/usuarios", Some(token), json!({"email": format!("x-{rol}@b.co"), "nombre": "x", "rol": "operador", "contrasena": CONTRASENA}))
            .await;
        assert_eq!(
            r.estado,
            StatusCode::FORBIDDEN,
            "{rol} no debe crear usuarios"
        );
    }
    // Un admin_cliente no puede crear otro admin ni un superadmin.
    for rol in ["admin_cliente", "superadmin"] {
        let r = app
            .post("/api/v1/usuarios", Some(&b.admin), json!({"email": format!("{rol}@b.co"), "nombre": "x", "rol": rol, "contrasena": CONTRASENA}))
            .await;
        assert_eq!(r.estado, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn dispositivos_de_a_no_se_ven_ni_se_revocan_desde_b() {
    let (app, a, b) = escenario().await;
    let lista = app.get("/api/v1/dispositivos", &b.admin).await;
    assert_eq!(lista.estado, StatusCode::OK);
    let ids: Vec<&str> = lista
        .cuerpo
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![b.dispositivo_id.to_string().as_str()]);

    let r = app
        .post(
            &format!("/api/v1/dispositivos/{}/revocar", a.dispositivo_id),
            Some(&b.admin),
            json!({}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::NOT_FOUND);
    for (rol, token) in [("operador", &b.operador), ("recolector", &b.recolector)] {
        assert_eq!(
            app.get("/api/v1/dispositivos", token).await.estado,
            StatusCode::FORBIDDEN,
            "{rol}"
        );
        let r = app
            .post(
                &format!("/api/v1/dispositivos/{}/revocar", a.dispositivo_id),
                Some(token),
                json!({}),
            )
            .await;
        assert_eq!(r.estado, StatusCode::FORBIDDEN, "{rol}");
    }
    // El recolector de A sigue funcionando: su dispositivo no fue revocado.
    let r = app
        .post(
            "/api/v1/auth/refresh",
            None,
            json!({"refresh_token": a.refresh_recolector}),
        )
        .await;
    assert_eq!(r.estado, StatusCode::OK);
}

#[tokio::test]
async fn solo_el_superadmin_crea_clientes() {
    let (app, _a, b) = escenario().await;
    for (rol, token) in tokens_de(&b) {
        let r = app
            .post(
                "/api/v1/clientes",
                Some(token),
                json!({"nombre": "Otro", "nit": "900123456-8", "admin": {"email": "o@o.co", "nombre": "o", "contrasena": CONTRASENA}}),
            )
            .await;
        assert_eq!(r.estado, StatusCode::FORBIDDEN, "{rol} creó un cliente");
    }
}

#[tokio::test]
async fn el_refresh_y_logout_de_a_no_se_afectan_con_datos_de_b() {
    let (app, a, b) = escenario().await;
    // Hacer logout con el refresh de B no toca la sesión de A, y el refresh de A sigue siendo de A.
    let r = app
        .post(
            "/api/v1/auth/logout",
            None,
            json!({"refresh_token": b.refresh_recolector}),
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
    assert_eq!(r.estado, StatusCode::OK);
    let token = r.cuerpo["access_token"].as_str().unwrap();
    let ctx = app.estado.tokens.validar(token).unwrap();
    assert_eq!(ctx.tenant_id.como_uuid(), a.tenant_id);

    // El login de un usuario de A con un identificador de instalación usado en B crea un
    // dispositivo propio en A, sin mezclarse con el de B.
    let r = app
        .post(
            "/api/v1/auth/login",
            None,
            cuerpo_login_movil("recolector@a.co", CONTRASENA, "instalacion-b-0001"),
        )
        .await;
    assert_eq!(r.estado, StatusCode::OK);
    let lista_b = app.get("/api/v1/dispositivos", &b.admin).await;
    assert_eq!(lista_b.cuerpo.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn health_no_expone_datos() {
    let (app, _a, b) = escenario().await;
    let r = app.get("/api/v1/health", &b.admin).await;
    assert_eq!(r.estado, StatusCode::OK);
    assert_eq!(r.cuerpo, json!({"estado": "ok"}));
}

#[tokio::test]
async fn ids_mal_formados_o_inexistentes_responden_404() {
    let (app, _a, b) = escenario().await;
    for ruta in [
        "/api/v1/usuarios/no-es-uuid",
        &format!("/api/v1/usuarios/{}", Uuid::now_v7()),
    ] {
        assert_eq!(
            app.get(ruta, &b.admin).await.estado,
            StatusCode::NOT_FOUND,
            "{ruta}"
        );
    }
    let r = app
        .enviar(
            Method::POST,
            &format!("/api/v1/dispositivos/{}/revocar", Uuid::now_v7()),
            Some(&b.admin),
            Some(json!({})),
        )
        .await;
    assert_eq!(r.estado, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn endpoints_protegidos_rechazan_peticiones_sin_token_o_con_token_falso() {
    let app = App::nueva().await;
    for ruta in rutas_registradas()
        .into_iter()
        .filter(|r| r.acceso == Acceso::Autenticada)
    {
        let url = ruta.ruta.replace("{id}", &Uuid::now_v7().to_string());
        for token in [None, Some("abc.def.ghi")] {
            let r = app
                .enviar(ruta.metodo.clone(), &url, token, Some(json!({})))
                .await;
            assert_eq!(
                r.estado,
                StatusCode::UNAUTHORIZED,
                "{} {url} con {token:?}",
                ruta.metodo
            );
        }
    }
}
