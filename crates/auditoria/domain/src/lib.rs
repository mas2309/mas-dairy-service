//! Dominio de auditoría: qué se registra y con qué datos.
#![forbid(unsafe_code)]

use kernel::{EventoId, TenantId, UsuarioId};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

/// Acciones auditables. El texto (`as_str`) es lo que se guarda en la base de datos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccionAuditoria {
    LoginExitoso,
    LoginFallido,
    UsuarioBloqueado,
    SesionCerrada,
    RefreshReutilizado,
    ClienteCreado,
    UsuarioCreado,
    DispositivoRegistrado,
    DispositivoRevocado,
}

impl AccionAuditoria {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoginExitoso => "login_exitoso",
            Self::LoginFallido => "login_fallido",
            Self::UsuarioBloqueado => "usuario_bloqueado",
            Self::SesionCerrada => "sesion_cerrada",
            Self::RefreshReutilizado => "refresh_reutilizado",
            Self::ClienteCreado => "cliente_creado",
            Self::UsuarioCreado => "usuario_creado",
            Self::DispositivoRegistrado => "dispositivo_registrado",
            Self::DispositivoRevocado => "dispositivo_revocado",
        }
    }
}

/// Evento a registrar. Nunca debe contener contraseñas, tokens ni datos personales
/// innecesarios en `detalle`.
#[derive(Debug, Clone)]
pub struct EventoAuditoria {
    pub id: EventoId,
    pub tenant_id: TenantId,
    pub ocurrido_en: OffsetDateTime,
    pub actor_id: Option<UsuarioId>,
    pub accion: AccionAuditoria,
    pub entidad: &'static str,
    pub entidad_id: Option<Uuid>,
    pub detalle: Value,
}

impl EventoAuditoria {
    #[must_use]
    pub fn nuevo(
        tenant_id: TenantId,
        ocurrido_en: OffsetDateTime,
        actor_id: Option<UsuarioId>,
        accion: AccionAuditoria,
        entidad: &'static str,
        entidad_id: Option<Uuid>,
    ) -> Self {
        Self {
            id: EventoId::nuevo(),
            tenant_id,
            ocurrido_en,
            actor_id,
            accion,
            entidad,
            entidad_id,
            detalle: Value::Object(serde_json::Map::new()),
        }
    }

    #[must_use]
    pub fn con_detalle(mut self, detalle: Value) -> Self {
        self.detalle = detalle;
        self
    }
}
