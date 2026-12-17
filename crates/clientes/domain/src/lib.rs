//! Dominio de clientes (tenants): cada centro de acopio o recolector independiente que
//! contrata la plataforma.
#![forbid(unsafe_code)]

use kernel::TenantId;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErrorCliente {
    #[error("NIT inválido")]
    Nit,
    #[error("el nombre del cliente debe tener entre 1 y 150 caracteres")]
    Nombre,
}

/// NIT colombiano con dígito de verificación (algoritmo de la DIAN, módulo 11).
/// Se guarda como `900123456-7`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nit {
    numero: String,
    dv: u8,
}

const PESOS_DIAN: [u32; 15] = [3, 7, 13, 17, 19, 23, 29, 37, 41, 43, 47, 53, 59, 67, 71];

impl Nit {
    /// Calcula el dígito de verificación de un número de NIT.
    #[must_use]
    pub fn digito_verificacion(numero: &str) -> Option<u8> {
        if numero.is_empty() || numero.len() > PESOS_DIAN.len() {
            return None;
        }
        let mut suma = 0_u32;
        for (digito, peso) in numero.chars().rev().zip(PESOS_DIAN) {
            suma += digito.to_digit(10)? * peso;
        }
        let residuo = suma % 11;
        let dv = if residuo > 1 { 11 - residuo } else { residuo };
        u8::try_from(dv).ok()
    }

    /// Acepta `900123456-7`, `900.123.456-7` o `9001234567` (último dígito = DV).
    pub fn parse(valor: &str) -> Result<Self, ErrorCliente> {
        let limpio: String = valor.chars().filter(|c| !matches!(c, '.' | ' ')).collect();
        let (numero, dv) = match limpio.split_once('-') {
            Some((n, d)) => (n.to_owned(), d.to_owned()),
            None if limpio.len() >= 2 => {
                let (n, d) = limpio.split_at(limpio.len() - 1);
                (n.to_owned(), d.to_owned())
            }
            None => return Err(ErrorCliente::Nit),
        };
        if !(6..=15).contains(&numero.len()) || numero.starts_with('0') || dv.len() != 1 {
            return Err(ErrorCliente::Nit);
        }
        let dv: u8 = dv.parse().map_err(|_| ErrorCliente::Nit)?;
        if Self::digito_verificacion(&numero) != Some(dv) {
            return Err(ErrorCliente::Nit);
        }
        Ok(Self { numero, dv })
    }

    #[must_use]
    pub fn como_texto(&self) -> String {
        format!("{}-{}", self.numero, self.dv)
    }
}

/// Nombre o razón social del cliente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NombreCliente(String);

impl NombreCliente {
    pub fn parse(valor: &str) -> Result<Self, ErrorCliente> {
        let valor = valor.trim();
        let largo = valor.chars().count();
        if largo == 0 || largo > 150 || valor.chars().any(char::is_control) {
            return Err(ErrorCliente::Nombre);
        }
        Ok(Self(valor.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone)]
pub struct Cliente {
    pub id: TenantId,
    pub nombre: NombreCliente,
    pub nit: Nit,
    pub activo: bool,
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn nits_validos() {
        // DV calculados con el algoritmo oficial de la DIAN.
        assert_eq!(Nit::digito_verificacion("800197268"), Some(4)); // DIAN
        assert_eq!(Nit::digito_verificacion("860034313"), Some(7)); // Davivienda
        assert_eq!(
            Nit::parse("800.197.268-4").unwrap().como_texto(),
            "800197268-4"
        );
        assert_eq!(
            Nit::parse("8001972684").unwrap().como_texto(),
            "800197268-4"
        );
    }

    #[test]
    fn nits_invalidos() {
        for malo in [
            "",
            "1",
            "800197268-5",
            "80019726A-4",
            "012345678-9",
            "800197268-44",
            "12345-6",
        ] {
            assert!(Nit::parse(malo).is_err(), "debió rechazar {malo:?}");
        }
    }

    #[test]
    fn nombre_cliente() {
        assert!(NombreCliente::parse(" ").is_err());
        assert!(NombreCliente::parse(&"x".repeat(151)).is_err());
        assert_eq!(
            NombreCliente::parse(" Lácteos La Vega ").unwrap().as_str(),
            "Lácteos La Vega"
        );
    }
}
