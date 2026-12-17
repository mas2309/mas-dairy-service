//! Núcleo compartido entre módulos.
//!
//! Solo contiene tipos de dominio puros: identificadores, el error de aplicación común y
//! el puerto de reloj. No puede depender de sqlx, axum ni tokio (lo verifica
//! `arquitectura-tests`).
#![forbid(unsafe_code)]

mod error;
mod ids;
mod reloj;

pub use error::{ErrorAplicacion, ResultadoApp};
pub use ids::{DispositivoId, EventoId, FamiliaSesionId, SesionId, TenantId, UsuarioId};
pub use reloj::{Reloj, RelojSistema};
