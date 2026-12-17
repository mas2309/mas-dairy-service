//! API HTTP de mas-dairy-service: arma los módulos (inyección de dependencias) y expone
//! el router de Axum con sus capas de seguridad.
#![forbid(unsafe_code)]

pub mod config;
pub mod estado;
pub mod http;
pub mod telemetria;

pub use estado::{Estado, Limites};
pub use http::{
    construir_router,
    rutas::{Acceso, RutaRegistrada, rutas_registradas},
};
