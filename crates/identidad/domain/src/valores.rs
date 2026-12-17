//! Value objects: si existen, son válidos.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErrorValor {
    #[error("correo electrónico inválido")]
    Email,
    #[error("teléfono inválido")]
    Telefono,
    #[error("nombre inválido")]
    Nombre,
    #[error("la contraseña debe tener entre 12 y 128 caracteres")]
    Contrasena,
    #[error("identificador de dispositivo inválido")]
    Dispositivo,
    #[error("rol desconocido")]
    Rol,
}

/// Correo electrónico normalizado en minúsculas.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Email(String);

impl Email {
    pub fn parse(valor: &str) -> Result<Self, ErrorValor> {
        let valor = valor.trim().to_lowercase();
        if valor.len() > 254 || valor.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ErrorValor::Email);
        }
        let (local, dominio) = valor.split_once('@').ok_or(ErrorValor::Email)?;
        let dominio_valido = !dominio.is_empty()
            && dominio.contains('.')
            && !dominio.starts_with('.')
            && !dominio.ends_with('.')
            && dominio.split('.').all(|etiqueta| {
                !etiqueta.is_empty() && !etiqueta.starts_with('-') && !etiqueta.ends_with('-')
            })
            && dominio
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
        if local.is_empty() || local.len() > 64 || local.contains('@') || !dominio_valido {
            return Err(ErrorValor::Email);
        }
        Ok(Self(valor))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Email {
    /// No imprime el correo completo para que no termine en los logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Email(***)")
    }
}

/// Teléfono en formato E.164 sin espacios. Acepta celulares colombianos de 10 dígitos
/// (se les antepone +57) o números internacionales con `+`.
#[derive(Clone, PartialEq, Eq)]
pub struct Telefono(String);

impl Telefono {
    pub fn parse(valor: &str) -> Result<Self, ErrorValor> {
        let limpio: String = valor
            .chars()
            .filter(|c| !matches!(c, ' ' | '-' | '(' | ')'))
            .collect();
        let normalizado = if let Some(resto) = limpio.strip_prefix('+') {
            if !(8..=15).contains(&resto.len()) || !resto.chars().all(|c| c.is_ascii_digit()) {
                return Err(ErrorValor::Telefono);
            }
            limpio
        } else if limpio.len() == 10
            && limpio.starts_with('3')
            && limpio.chars().all(|c| c.is_ascii_digit())
        {
            format!("+57{limpio}")
        } else {
            return Err(ErrorValor::Telefono);
        };
        Ok(Self(normalizado))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Telefono {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Telefono(***)")
    }
}

/// Nombre de una persona: 1 a 120 caracteres visibles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NombrePersona(String);

impl NombrePersona {
    pub fn parse(valor: &str) -> Result<Self, ErrorValor> {
        let valor = valor.trim();
        let largo = valor.chars().count();
        if largo == 0 || largo > 120 || valor.chars().any(char::is_control) {
            return Err(ErrorValor::Nombre);
        }
        Ok(Self(valor.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Contraseña en claro, solo en memoria y solo durante el caso de uso.
/// `Debug` nunca muestra su contenido.
#[derive(Clone)]
pub struct Contrasena(String);

impl Contrasena {
    /// Valida la política para contraseñas nuevas (largo 12 a 128, según OWASP ASVS).
    pub fn nueva(valor: String) -> Result<Self, ErrorValor> {
        let largo = valor.chars().count();
        if !(12..=128).contains(&largo) {
            return Err(ErrorValor::Contrasena);
        }
        Ok(Self(valor))
    }

    /// Contraseña recibida en un login: no se valida la política, solo se limita el largo
    /// para no gastar CPU en entradas enormes.
    #[must_use]
    pub fn para_verificar(valor: String) -> Option<Self> {
        (valor.len() <= 1024).then_some(Self(valor))
    }

    #[must_use]
    pub fn expone(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Contrasena {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Contrasena(***)")
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn email_valido_se_normaliza() {
        let e = Email::parse("  Ana.Perez@Lacteos.CO ").unwrap();
        assert_eq!(e.as_str(), "ana.perez@lacteos.co");
    }

    #[test]
    fn emails_mal_formados_se_rechazan() {
        for malo in [
            "",
            "sin-arroba",
            "@dominio.co",
            "a@",
            "a@dominio",
            "a b@x.co",
            "a@x..co",
            "a@@x.co",
            "a@-x.co\n",
        ] {
            assert!(Email::parse(malo).is_err(), "debió rechazar {malo:?}");
        }
    }

    #[test]
    fn email_no_se_imprime_en_debug() {
        let e = Email::parse("ana@x.co").unwrap();
        assert!(!format!("{e:?}").contains("ana"));
    }

    #[test]
    fn telefono_colombiano_se_normaliza() {
        assert_eq!(
            Telefono::parse("310 123 4567").unwrap().as_str(),
            "+573101234567"
        );
        assert_eq!(
            Telefono::parse("+57 310-123-4567").unwrap().as_str(),
            "+573101234567"
        );
    }

    #[test]
    fn telefonos_invalidos_se_rechazan() {
        for malo in ["", "123", "2101234567", "+57abc", "31012345678", "+1234567"] {
            assert!(Telefono::parse(malo).is_err(), "debió rechazar {malo:?}");
        }
    }

    #[test]
    fn contrasena_corta_se_rechaza_y_no_se_imprime() {
        assert!(Contrasena::nueva("corta".into()).is_err());
        let c = Contrasena::nueva("una-contrasena-larga".into()).unwrap();
        assert_eq!(format!("{c:?}"), "Contrasena(***)");
    }

    #[test]
    fn nombre_vacio_se_rechaza() {
        assert!(NombrePersona::parse("   ").is_err());
        assert!(NombrePersona::parse(&"x".repeat(121)).is_err());
        assert_eq!(NombrePersona::parse(" Ana ").unwrap().as_str(), "Ana");
    }
}
