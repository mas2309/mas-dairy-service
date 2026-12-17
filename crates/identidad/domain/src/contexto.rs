use kernel::{DispositivoId, ErrorAplicacion, ResultadoApp, TenantId, UsuarioId};

use crate::{Permiso, Rol};

/// Quién hace la petición. Se construye SOLO a partir de un token de acceso válido: los
/// casos de uso nunca reciben el tenant desde el cuerpo o la URL de la petición.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextoAuth {
    pub usuario_id: UsuarioId,
    pub tenant_id: TenantId,
    pub rol: Rol,
    pub dispositivo_id: Option<DispositivoId>,
}

impl ContextoAuth {
    /// Falla con [`ErrorAplicacion::Prohibido`] si el rol no tiene el permiso.
    pub fn exigir(&self, permiso: Permiso) -> ResultadoApp<()> {
        if self.rol.tiene(permiso) {
            Ok(())
        } else {
            Err(ErrorAplicacion::Prohibido)
        }
    }
}
