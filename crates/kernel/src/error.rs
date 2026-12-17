/// Errores que un caso de uso puede devolver. La capa HTTP los traduce a respuestas
/// `application/problem+json` sin exponer detalles internos.
#[derive(Debug, thiserror::Error)]
pub enum ErrorAplicacion {
    /// Usuario o contraseña incorrectos, usuario inactivo o bloqueado. Es genérico a
    /// propósito: no revela si el usuario existe.
    #[error("credenciales inválidas")]
    CredencialesInvalidas,
    /// Token de acceso o de renovación inválido, vencido o reutilizado.
    #[error("sesión inválida")]
    SesionInvalida,
    /// El dispositivo fue revocado: la app debe borrar sus datos locales.
    #[error("dispositivo revocado")]
    DispositivoRevocado,
    /// El rol del usuario no tiene el permiso necesario.
    #[error("operación no permitida")]
    Prohibido,
    /// El recurso no existe o pertenece a otro cliente (no se distingue).
    #[error("recurso no encontrado")]
    NoEncontrado,
    /// Conflicto con el estado actual (por ejemplo, un correo ya registrado).
    #[error("conflicto: {0}")]
    Conflicto(&'static str),
    /// Datos de entrada que no cumplen las reglas del dominio.
    #[error("datos inválidos: {0}")]
    Validacion(String),
    /// Falla de infraestructura. El detalle solo va al log.
    #[error("error interno: {0}")]
    Infraestructura(String),
}

impl ErrorAplicacion {
    /// Envuelve cualquier error de infraestructura conservando su mensaje para el log.
    pub fn infra(error: impl std::fmt::Display) -> Self {
        Self::Infraestructura(error.to_string())
    }
}

pub type ResultadoApp<T> = Result<T, ErrorAplicacion>;
