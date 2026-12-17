//! Dominio del módulo de identidad. Sin dependencias de infraestructura.
#![forbid(unsafe_code)]

mod contexto;
mod dispositivo;
mod rol;
mod sesion;
mod usuario;
mod valores;

pub use contexto::ContextoAuth;
pub use dispositivo::{DatosDispositivo, Dispositivo, IdentificadorInstalacion, Plataforma};
pub use rol::{Permiso, Rol};
pub use sesion::{Sesion, TipoCliente};
pub use usuario::{PoliticaBloqueo, Usuario};
pub use valores::{Contrasena, Email, ErrorValor, NombrePersona, Telefono};
