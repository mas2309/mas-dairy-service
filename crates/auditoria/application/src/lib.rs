//! Puertos de aplicación del módulo de auditoría.
#![forbid(unsafe_code)]

pub use auditoria_domain::{AccionAuditoria, EventoAuditoria};
use kernel::ResultadoApp;

/// Puerto para registrar eventos dentro de la misma transacción del caso de uso: si la
/// operación se deshace, su evento de auditoría también.
#[async_trait::async_trait]
pub trait RegistroAuditoria: Send {
    async fn registrar(&mut self, evento: EventoAuditoria) -> ResultadoApp<()>;
}
