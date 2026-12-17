use kernel::{TenantId, UsuarioId};
use time::{Duration, OffsetDateTime};

use crate::{Email, NombrePersona, Rol, Telefono};

/// Usuario de un cliente.
#[derive(Debug, Clone)]
pub struct Usuario {
    pub id: UsuarioId,
    pub tenant_id: TenantId,
    pub email: Email,
    pub nombre: NombrePersona,
    pub telefono: Option<Telefono>,
    pub rol: Rol,
    /// Hash PHC de Argon2id. Nunca la contraseña.
    pub hash_contrasena: String,
    pub activo: bool,
    pub intentos_fallidos: u32,
    pub bloqueado_hasta: Option<OffsetDateTime>,
}

/// Bloqueo progresivo: a partir de `umbral` intentos fallidos seguidos, la cuenta se
/// bloquea `base` minutos, y el tiempo se duplica con cada fallo extra hasta `maximo`.
#[derive(Debug, Clone, Copy)]
pub struct PoliticaBloqueo {
    pub umbral: u32,
    pub base: Duration,
    pub maximo: Duration,
}

impl Default for PoliticaBloqueo {
    fn default() -> Self {
        Self {
            umbral: 5,
            base: Duration::minutes(1),
            maximo: Duration::hours(1),
        }
    }
}

impl PoliticaBloqueo {
    #[must_use]
    pub fn duracion_para(&self, intentos: u32) -> Option<Duration> {
        if intentos < self.umbral {
            return None;
        }
        let exponente = (intentos - self.umbral).min(16);
        let factor = i32::try_from(1_u32 << exponente).unwrap_or(i32::MAX);
        Some(self.base.saturating_mul(factor).min(self.maximo))
    }
}

impl Usuario {
    #[must_use]
    pub fn esta_bloqueado(&self, ahora: OffsetDateTime) -> bool {
        self.bloqueado_hasta.is_some_and(|hasta| hasta > ahora)
    }

    /// Registra un intento fallido. Devuelve `true` si con este intento quedó bloqueado.
    pub fn registrar_fallo(&mut self, ahora: OffsetDateTime, politica: &PoliticaBloqueo) -> bool {
        self.intentos_fallidos = self.intentos_fallidos.saturating_add(1);
        match politica.duracion_para(self.intentos_fallidos) {
            Some(duracion) => {
                self.bloqueado_hasta = Some(ahora + duracion);
                true
            }
            None => false,
        }
    }

    pub fn registrar_exito(&mut self) {
        self.intentos_fallidos = 0;
        self.bloqueado_hasta = None;
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    fn usuario() -> Usuario {
        Usuario {
            id: UsuarioId::nuevo(),
            tenant_id: TenantId::nuevo(),
            email: Email::parse("a@b.co").unwrap(),
            nombre: NombrePersona::parse("Ana").unwrap(),
            telefono: None,
            rol: Rol::Recolector,
            hash_contrasena: String::new(),
            activo: true,
            intentos_fallidos: 0,
            bloqueado_hasta: None,
        }
    }

    #[test]
    fn bloqueo_progresivo() {
        let p = PoliticaBloqueo::default();
        assert_eq!(p.duracion_para(4), None);
        assert_eq!(p.duracion_para(5), Some(Duration::minutes(1)));
        assert_eq!(p.duracion_para(6), Some(Duration::minutes(2)));
        assert_eq!(p.duracion_para(8), Some(Duration::minutes(8)));
        assert_eq!(p.duracion_para(50), Some(Duration::hours(1)));
    }

    #[test]
    fn cinco_fallos_bloquean_y_el_exito_desbloquea() {
        let ahora = OffsetDateTime::UNIX_EPOCH;
        let p = PoliticaBloqueo::default();
        let mut u = usuario();
        for _ in 0..4 {
            assert!(!u.registrar_fallo(ahora, &p));
        }
        assert!(u.registrar_fallo(ahora, &p));
        assert!(u.esta_bloqueado(ahora));
        assert!(!u.esta_bloqueado(ahora + Duration::minutes(2)));
        u.registrar_exito();
        assert_eq!(u.intentos_fallidos, 0);
        assert!(!u.esta_bloqueado(ahora));
    }
}
