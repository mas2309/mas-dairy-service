use kernel::{DispositivoId, TenantId, UsuarioId};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::ErrorValor;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plataforma {
    Android,
}

impl Plataforma {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
        }
    }

    pub fn parse(valor: &str) -> Result<Self, ErrorValor> {
        match valor {
            "android" => Ok(Self::Android),
            _ => Err(ErrorValor::Dispositivo),
        }
    }
}

/// Identificador de instalación generado por la app (16 a 128 caracteres seguros).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentificadorInstalacion(String);

impl IdentificadorInstalacion {
    pub fn parse(valor: &str) -> Result<Self, ErrorValor> {
        let valido = (16..=128).contains(&valor.len())
            && valor
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
        if valido {
            Ok(Self(valor.to_owned()))
        } else {
            Err(ErrorValor::Dispositivo)
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Datos que envía la app móvil al iniciar sesión.
#[derive(Debug, Clone)]
pub struct DatosDispositivo {
    pub identificador: IdentificadorInstalacion,
    pub nombre: Option<String>,
    pub plataforma: Plataforma,
}

#[derive(Debug, Clone)]
pub struct Dispositivo {
    pub id: DispositivoId,
    pub tenant_id: TenantId,
    pub usuario_id: UsuarioId,
    pub identificador: IdentificadorInstalacion,
    pub nombre: Option<String>,
    pub plataforma: Plataforma,
    pub registrado_en: OffsetDateTime,
    pub ultimo_uso_en: OffsetDateTime,
    pub revocado_en: Option<OffsetDateTime>,
}

impl Dispositivo {
    #[must_use]
    pub fn esta_revocado(&self) -> bool {
        self.revocado_en.is_some()
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn identificador_de_instalacion() {
        assert!(IdentificadorInstalacion::parse("0190f3c2-7d1e-7a4b-9c3e-2f1a").is_ok());
        assert!(IdentificadorInstalacion::parse("corto").is_err());
        assert!(IdentificadorInstalacion::parse("con espacios y mas de dieciseis").is_err());
        assert!(IdentificadorInstalacion::parse(&"a".repeat(129)).is_err());
    }
}
