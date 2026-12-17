//! Registro de rutas. Toda ruta se declara aquí con su tipo de acceso; la lista sirve
//! para armar el router y para que las pruebas de acceso cruzado entre tenants fallen si
//! aparece un endpoint sin su prueba (ver `tests/acceso_cruzado.rs`).

use axum::Router;
use axum::handler::Handler;
use axum::http::Method;
use axum::routing::{MethodFilter, on};

use super::handlers::{auth, clientes, dispositivos, salud, usuarios};
use crate::Estado;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Acceso {
    /// Sin token (salud y autenticación).
    Publica,
    /// Requiere token de acceso válido.
    Autenticada,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RutaRegistrada {
    pub metodo: Method,
    pub ruta: &'static str,
    pub acceso: Acceso,
}

#[derive(Debug)]
pub struct Registro {
    pub publicas: Router<Estado>,
    pub protegidas: Router<Estado>,
    pub rutas: Vec<RutaRegistrada>,
}

impl Registro {
    fn nuevo() -> Self {
        Self {
            publicas: Router::new(),
            protegidas: Router::new(),
            rutas: Vec::new(),
        }
    }

    fn ruta<H, T>(mut self, metodo: Method, ruta: &'static str, acceso: Acceso, handler: H) -> Self
    where
        H: Handler<T, Estado>,
        T: 'static,
    {
        let filtro = if metodo == Method::GET {
            MethodFilter::GET
        } else if metodo == Method::POST {
            MethodFilter::POST
        } else if metodo == Method::PUT {
            MethodFilter::PUT
        } else if metodo == Method::PATCH {
            MethodFilter::PATCH
        } else {
            MethodFilter::DELETE
        };
        let enrutado = on(filtro, handler);
        match acceso {
            Acceso::Publica => self.publicas = self.publicas.route(ruta, enrutado),
            Acceso::Autenticada => self.protegidas = self.protegidas.route(ruta, enrutado),
        }
        self.rutas.push(RutaRegistrada {
            metodo,
            ruta,
            acceso,
        });
        self
    }
}

pub fn registro() -> Registro {
    use Acceso::{Autenticada, Publica};
    Registro::nuevo()
        .ruta(Method::GET, "/api/v1/health", Publica, salud::salud)
        .ruta(Method::POST, "/api/v1/auth/login", Publica, auth::login)
        .ruta(Method::POST, "/api/v1/auth/refresh", Publica, auth::renovar)
        .ruta(Method::POST, "/api/v1/auth/logout", Publica, auth::cerrar)
        .ruta(
            Method::POST,
            "/api/v1/clientes",
            Autenticada,
            clientes::crear,
        )
        .ruta(
            Method::GET,
            "/api/v1/usuarios",
            Autenticada,
            usuarios::listar,
        )
        .ruta(
            Method::POST,
            "/api/v1/usuarios",
            Autenticada,
            usuarios::crear,
        )
        .ruta(
            Method::GET,
            "/api/v1/usuarios/{id}",
            Autenticada,
            usuarios::obtener,
        )
        .ruta(
            Method::GET,
            "/api/v1/dispositivos",
            Autenticada,
            dispositivos::listar,
        )
        .ruta(
            Method::POST,
            "/api/v1/dispositivos/{id}/revocar",
            Autenticada,
            dispositivos::revocar,
        )
}

/// Rutas declaradas, para las pruebas de arquitectura y de acceso cruzado.
#[must_use]
pub fn rutas_registradas() -> Vec<RutaRegistrada> {
    registro().rutas
}
