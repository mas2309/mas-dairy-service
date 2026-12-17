use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use identidad_application::GeneradorRefresh;
use kernel::{ErrorAplicacion, ResultadoApp};
use sha2::{Digest, Sha256};

/// Refresh token opaco de 256 bits aleatorios del sistema operativo, codificado en
/// base64url. En la base de datos solo se guarda su SHA-256.
#[derive(Debug, Clone, Copy, Default)]
pub struct RefreshOpaco;

impl GeneradorRefresh for RefreshOpaco {
    fn generar(&self) -> ResultadoApp<String> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(ErrorAplicacion::infra)?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    fn hash(&self, token: &str) -> Vec<u8> {
        Sha256::digest(token.as_bytes()).to_vec()
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn tokens_de_256_bits_y_distintos() {
        let g = RefreshOpaco;
        let a = g.generar().unwrap();
        let b = g.generar().unwrap();
        assert_ne!(a, b);
        assert_eq!(URL_SAFE_NO_PAD.decode(&a).unwrap().len(), 32);
        assert_eq!(g.hash(&a).len(), 32);
        assert_eq!(g.hash(&a), g.hash(&a));
    }
}
