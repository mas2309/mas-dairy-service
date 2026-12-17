use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::ErrorValor;

/// Roles del sistema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rol {
    /// Administra la plataforma (crea clientes). Pertenece al tenant de la plataforma.
    Superadmin,
    /// Administrador de un cliente (centro de acopio o recolector independiente).
    AdminCliente,
    /// Personal de oficina del cliente.
    Operador,
    /// Recolector de leche que usa la app móvil.
    Recolector,
}

/// Permisos que verifican los casos de uso. La matriz está en `docs/permisos.md` y en
/// [`Rol::tiene`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permiso {
    CrearCliente,
    CrearUsuario,
    VerUsuarios,
    GestionarDispositivos,
}

impl Permiso {
    pub const TODOS: [Self; 4] = [
        Self::CrearCliente,
        Self::CrearUsuario,
        Self::VerUsuarios,
        Self::GestionarDispositivos,
    ];
}

impl Rol {
    pub const TODOS: [Self; 4] = [
        Self::Superadmin,
        Self::AdminCliente,
        Self::Operador,
        Self::Recolector,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Superadmin => "superadmin",
            Self::AdminCliente => "admin_cliente",
            Self::Operador => "operador",
            Self::Recolector => "recolector",
        }
    }

    /// Matriz de permisos. Por defecto se niega.
    #[must_use]
    pub const fn tiene(self, permiso: Permiso) -> bool {
        matches!(
            (self, permiso),
            (
                Self::Superadmin,
                Permiso::CrearCliente | Permiso::VerUsuarios
            ) | (
                Self::AdminCliente,
                Permiso::CrearUsuario | Permiso::VerUsuarios | Permiso::GestionarDispositivos
            ) | (Self::Operador, Permiso::VerUsuarios)
        )
    }

    /// Roles que este rol puede asignar al crear usuarios dentro de su propio cliente.
    #[must_use]
    pub const fn puede_asignar(self, otro: Self) -> bool {
        matches!(
            (self, otro),
            (Self::AdminCliente, Self::Operador | Self::Recolector)
        )
    }
}

impl FromStr for Rol {
    type Err = ErrorValor;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::TODOS
            .into_iter()
            .find(|r| r.as_str() == s)
            .ok_or(ErrorValor::Rol)
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    /// Matriz esperada (debe coincidir con docs/permisos.md).
    const MATRIZ: [(Rol, [bool; 4]); 4] = [
        //                     CrearCliente CrearUsuario VerUsuarios GestionarDispositivos
        (Rol::Superadmin, [true, false, true, false]),
        (Rol::AdminCliente, [false, true, true, true]),
        (Rol::Operador, [false, false, true, false]),
        (Rol::Recolector, [false, false, false, false]),
    ];

    #[test]
    fn matriz_de_permisos() {
        for (rol, esperados) in MATRIZ {
            for (permiso, esperado) in Permiso::TODOS.into_iter().zip(esperados) {
                assert_eq!(rol.tiene(permiso), esperado, "{rol:?} / {permiso:?}");
            }
        }
    }

    #[test]
    fn solo_admin_cliente_asigna_operador_o_recolector() {
        for asignador in Rol::TODOS {
            for asignado in Rol::TODOS {
                let esperado = asignador == Rol::AdminCliente
                    && matches!(asignado, Rol::Operador | Rol::Recolector);
                assert_eq!(asignador.puede_asignar(asignado), esperado);
            }
        }
    }

    #[test]
    fn rol_ida_y_vuelta() {
        for rol in Rol::TODOS {
            assert_eq!(rol.as_str().parse::<Rol>().unwrap(), rol);
        }
        assert!("root".parse::<Rol>().is_err());
    }
}
