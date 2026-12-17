use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! identificador {
    ($(#[$meta:meta])* $nombre:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $nombre(Uuid);

        impl $nombre {
            /// Genera un identificador nuevo (UUIDv7, ordenable por tiempo).
            #[must_use]
            pub fn nuevo() -> Self {
                Self(Uuid::now_v7())
            }

            #[must_use]
            pub const fn desde_uuid(valor: Uuid) -> Self {
                Self(valor)
            }

            #[must_use]
            pub const fn como_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $nombre {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl From<Uuid> for $nombre {
            fn from(valor: Uuid) -> Self {
                Self(valor)
            }
        }
    };
}

identificador!(
    /// Cliente de la plataforma (centro de acopio o recolector independiente).
    TenantId
);
identificador!(UsuarioId);
identificador!(DispositivoId);
identificador!(SesionId);
identificador!(
    /// Familia de sesiones: todas las renovaciones que vienen del mismo inicio de sesión.
    FamiliaSesionId
);
identificador!(EventoId);

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn los_ids_nuevos_son_v7_y_distintos() {
        let a = TenantId::nuevo();
        let b = TenantId::nuevo();
        assert_ne!(a, b);
        assert_eq!(a.como_uuid().get_version_num(), 7);
    }
}
