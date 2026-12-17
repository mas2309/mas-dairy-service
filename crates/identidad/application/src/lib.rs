//! Casos de uso del módulo de identidad y los puertos que necesitan.
#![forbid(unsafe_code)]

mod autenticacion;
mod dispositivos;
mod puertos;
mod usuarios;

pub use autenticacion::{ComandoLogin, ServicioAutenticacion, TokensEmitidos};
pub use dispositivos::ServicioDispositivos;
pub use puertos::{
    BusquedaPreTenant, EmisorTokens, FabricaUowIdentidad, GeneradorRefresh, HasherContrasenas,
    TokenAcceso, UowIdentidad,
};
pub use usuarios::{ComandoCrearUsuario, ServicioUsuarios};
