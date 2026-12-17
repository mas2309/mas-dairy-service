use kernel::{DispositivoId, FamiliaSesionId, SesionId, TenantId, UsuarioId};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

/// Tipo de cliente que inicia la sesión. Define la vida del refresh token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoCliente {
    /// App del recolector: 30 días, para poder trabajar sin señal.
    Movil,
    /// Web de administración: 12 horas, refresh en cookie HttpOnly.
    Web,
}

impl TipoCliente {
    #[must_use]
    pub const fn vida_refresh(self) -> Duration {
        match self {
            Self::Movil => Duration::days(30),
            Self::Web => Duration::hours(12),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Movil => "movil",
            Self::Web => "web",
        }
    }

    #[must_use]
    pub fn parse(valor: &str) -> Option<Self> {
        match valor {
            "movil" => Some(Self::Movil),
            "web" => Some(Self::Web),
            _ => None,
        }
    }
}

/// Un refresh token emitido. Se guarda solo el hash.
#[derive(Debug, Clone)]
pub struct Sesion {
    pub id: SesionId,
    pub tenant_id: TenantId,
    pub usuario_id: UsuarioId,
    pub dispositivo_id: Option<DispositivoId>,
    pub familia_id: FamiliaSesionId,
    pub tipo_cliente: TipoCliente,
    pub token_hash: Vec<u8>,
    pub expira_en: OffsetDateTime,
    pub usado_en: Option<OffsetDateTime>,
    pub revocado_en: Option<OffsetDateTime>,
}

impl Sesion {
    /// Un token ya usado o revocado que vuelve a llegar indica robo: hay que revocar la
    /// familia completa.
    #[must_use]
    pub fn es_reutilizacion(&self) -> bool {
        self.usado_en.is_some() || self.revocado_en.is_some()
    }

    #[must_use]
    pub fn vencida(&self, ahora: OffsetDateTime) -> bool {
        self.expira_en <= ahora
    }
}
