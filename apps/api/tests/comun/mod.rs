//! Fixture compartido de las pruebas de integración de la API.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::num::NonZeroU32;

use api::config::ConfigHttp;
use api::estado::Piezas;
use api::{Estado, Limites, construir_router};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use clientes_application::ComandoCrearCliente;
use governor::Quota;
use http_body_util::BodyExt;
use identidad_adapters::{ClavesJwt, ConfigJwt, HasherArgon2id, generar_par_ed25519};
use serde_json::{Value, json};
use test_support::BaseDePruebas;
use uuid::Uuid;

pub const ORIGEN_WEB: &str = "https://admin.mas-dairy.co";
pub const CONTRASENA: &str = "contrasena-de-prueba-123";

/// Respuesta simplificada.
#[derive(Debug)]
pub struct Resp {
    pub estado: StatusCode,
    pub cabeceras: axum::http::HeaderMap,
    pub cuerpo: Value,
}

impl Resp {
    pub fn codigo(&self) -> &str {
        self.cuerpo["code"].as_str().unwrap_or_default()
    }
}

pub struct App {
    pub base: BaseDePruebas,
    pub router: Router,
    pub estado: Estado,
}

pub fn limites_altos() -> Limites {
    let mucho = Quota::per_second(NonZeroU32::new(10_000).unwrap());
    Limites::con_cuotas(mucho, mucho, mucho, mucho)
}

impl App {
    pub async fn nueva() -> Self {
        Self::con_limites(limites_altos()).await
    }

    pub async fn con_limites(limites: Limites) -> Self {
        let base = BaseDePruebas::nueva().await;
        let (privada, publica) = generar_par_ed25519().unwrap();
        let estado = Estado::armar(Piezas {
            pool: base.app.clone(),
            jwt: ConfigJwt {
                emisor: "mas-dairy-service".into(),
                audiencia: "mas-dairy-api".into(),
                claves: ClavesJwt {
                    kid_activo: "pruebas".into(),
                    privada_pem: privada,
                    publicas_pem: HashMap::from([("pruebas".into(), publica)]),
                },
            },
            http: ConfigHttp {
                puerto: 0,
                origenes_cors: vec![ORIGEN_WEB.into()],
                confiar_proxy: true,
            },
            // Parámetros livianos solo para que las pruebas sean rápidas.
            hasher: HasherArgon2id::con_parametros(1024, 1, 1).unwrap(),
            limites,
            cookie_segura: true,
        })
        .unwrap();
        let router = construir_router(estado.clone());
        Self {
            base,
            router,
            estado,
        }
    }

    pub async fn pedir(&self, peticion: Request<Body>) -> Resp {
        use tower::ServiceExt;
        let respuesta = self.router.clone().oneshot(peticion).await.unwrap();
        let estado = respuesta.status();
        let cabeceras = respuesta.headers().clone();
        let bytes = respuesta.into_body().collect().await.unwrap().to_bytes();
        let cuerpo = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        Resp {
            estado,
            cabeceras,
            cuerpo,
        }
    }

    pub async fn enviar(
        &self,
        metodo: Method,
        ruta: &str,
        token: Option<&str>,
        cuerpo: Option<Value>,
    ) -> Resp {
        let mut p = Request::builder()
            .method(metodo)
            .uri(ruta)
            .header("x-forwarded-for", "10.0.0.1");
        if let Some(t) = token {
            p = p.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let body = match cuerpo {
            Some(c) => {
                p = p.header(header::CONTENT_TYPE, "application/json");
                Body::from(c.to_string())
            }
            None => Body::empty(),
        };
        self.pedir(p.body(body).unwrap()).await
    }

    pub async fn get(&self, ruta: &str, token: &str) -> Resp {
        self.enviar(Method::GET, ruta, Some(token), None).await
    }

    pub async fn post(&self, ruta: &str, token: Option<&str>, cuerpo: Value) -> Resp {
        self.enviar(Method::POST, ruta, token, Some(cuerpo)).await
    }

    /// Crea el cliente plataforma con su superadmin y devuelve el token del superadmin.
    pub async fn superadmin(&self) -> String {
        self.estado
            .clientes
            .crear_plataforma(ComandoCrearCliente {
                nombre: "Plataforma MAS".into(),
                nit: "800197268-4".into(),
                admin_email: "super@mas-dairy.co".into(),
                admin_nombre: "Superadmin".into(),
                admin_telefono: None,
                admin_contrasena: CONTRASENA.into(),
            })
            .await
            .unwrap();
        self.login_web("super@mas-dairy.co").await
    }

    pub async fn login_web(&self, email: &str) -> String {
        let r = self
            .post(
                "/api/v1/auth/login",
                None,
                json!({"email": email, "contrasena": CONTRASENA, "cliente": "web"}),
            )
            .await;
        assert_eq!(
            r.estado,
            StatusCode::OK,
            "login web de {email}: {:?}",
            r.cuerpo
        );
        r.cuerpo["access_token"].as_str().unwrap().to_owned()
    }

    /// Login móvil: devuelve (access, refresh).
    pub async fn login_movil(&self, email: &str, instalacion: &str) -> (String, String) {
        let r = self
            .post(
                "/api/v1/auth/login",
                None,
                cuerpo_login_movil(email, CONTRASENA, instalacion),
            )
            .await;
        assert_eq!(
            r.estado,
            StatusCode::OK,
            "login móvil de {email}: {:?}",
            r.cuerpo
        );
        (
            r.cuerpo["access_token"].as_str().unwrap().to_owned(),
            r.cuerpo["refresh_token"].as_str().unwrap().to_owned(),
        )
    }
}

pub fn cuerpo_login_movil(email: &str, contrasena: &str, instalacion: &str) -> Value {
    json!({
        "email": email,
        "contrasena": contrasena,
        "cliente": "movil",
        "dispositivo": {"identificador": instalacion, "nombre": "Moto G", "plataforma": "android"}
    })
}

/// Un cliente (tenant) con usuarios de todos los roles y sus tokens.
#[derive(Debug, Clone)]
pub struct Inquilino {
    pub tenant_id: Uuid,
    pub admin: String,
    pub admin_id: Uuid,
    pub operador: String,
    pub operador_id: Uuid,
    pub recolector: String,
    pub recolector_id: Uuid,
    /// Dispositivo registrado por el recolector.
    pub dispositivo_id: Uuid,
    pub refresh_recolector: String,
}

/// Crea un cliente por HTTP (como superadmin) con admin, operador y recolector.
pub async fn crear_inquilino(app: &App, superadmin: &str, prefijo: &str, nit: &str) -> Inquilino {
    let r = app
        .post(
            "/api/v1/clientes",
            Some(superadmin),
            json!({
                "nombre": format!("Lácteos {prefijo}"),
                "nit": nit,
                "admin": {"email": format!("admin@{prefijo}.co"), "nombre": "Admin", "contrasena": CONTRASENA}
            }),
        )
        .await;
    assert_eq!(
        r.estado,
        StatusCode::CREATED,
        "crear cliente: {:?}",
        r.cuerpo
    );
    let tenant_id = Uuid::parse_str(r.cuerpo["id"].as_str().unwrap()).unwrap();
    let admin_id = Uuid::parse_str(r.cuerpo["admin_id"].as_str().unwrap()).unwrap();
    let admin = app.login_web(&format!("admin@{prefijo}.co")).await;

    let mut ids = Vec::new();
    for rol in ["operador", "recolector"] {
        let r = app
            .post(
                "/api/v1/usuarios",
                Some(&admin),
                json!({"email": format!("{rol}@{prefijo}.co"), "nombre": rol, "rol": rol, "contrasena": CONTRASENA, "telefono": "3101234567"}),
            )
            .await;
        assert_eq!(r.estado, StatusCode::CREATED, "crear {rol}: {:?}", r.cuerpo);
        ids.push(Uuid::parse_str(r.cuerpo["id"].as_str().unwrap()).unwrap());
    }
    let operador = app.login_web(&format!("operador@{prefijo}.co")).await;
    let (recolector, refresh_recolector) = app
        .login_movil(
            &format!("recolector@{prefijo}.co"),
            &format!("instalacion-{prefijo}-0001"),
        )
        .await;
    let lista = app.get("/api/v1/dispositivos", &admin).await;
    let dispositivo_id = Uuid::parse_str(lista.cuerpo[0]["id"].as_str().unwrap()).unwrap();

    Inquilino {
        tenant_id,
        admin,
        admin_id,
        operador,
        operador_id: ids[0],
        recolector,
        recolector_id: ids[1],
        dispositivo_id,
        refresh_recolector,
    }
}

/// NITs válidos (DV correcto) para crear clientes en las pruebas.
pub const NIT_A: &str = "860034313-7";
pub const NIT_B: &str = "890903938-8";
