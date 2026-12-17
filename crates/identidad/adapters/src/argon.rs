use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use identidad_application::HasherContrasenas;
use identidad_domain::Contrasena;
use kernel::{ErrorAplicacion, ResultadoApp};

/// Argon2id con los parámetros mínimos recomendados por OWASP (m=19 MiB, t=2, p=1).
/// El cálculo corre en `spawn_blocking` para no frenar el runtime.
#[derive(Debug, Clone)]
pub struct HasherArgon2id {
    params: Params,
    /// Hash de una contraseña aleatoria, para las verificaciones simuladas.
    hash_senuelo: String,
}

impl HasherArgon2id {
    pub fn nuevo() -> ResultadoApp<Self> {
        Self::con_parametros(19 * 1024, 2, 1)
    }

    /// Permite parámetros más livianos en pruebas.
    pub fn con_parametros(
        memoria_kib: u32,
        iteraciones: u32,
        paralelismo: u32,
    ) -> ResultadoApp<Self> {
        let params = Params::new(memoria_kib, iteraciones, paralelismo, None)
            .map_err(ErrorAplicacion::infra)?;
        let salt = SaltString::generate(&mut OsRng);
        let hash_senuelo = argon(&params)
            .hash_password(salt.as_str().as_bytes(), &salt)
            .map_err(ErrorAplicacion::infra)?
            .to_string();
        Ok(Self {
            params,
            hash_senuelo,
        })
    }
}

fn argon(params: &Params) -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone())
}

fn verificar_sync(params: &Params, contrasena: &str, hash: &str) -> ResultadoApp<bool> {
    let hash = PasswordHash::new(hash).map_err(ErrorAplicacion::infra)?;
    Ok(argon(params)
        .verify_password(contrasena.as_bytes(), &hash)
        .is_ok())
}

#[async_trait::async_trait]
impl HasherContrasenas for HasherArgon2id {
    async fn hash(&self, contrasena: &Contrasena) -> ResultadoApp<String> {
        let params = self.params.clone();
        let plano = contrasena.expone().to_owned();
        tokio::task::spawn_blocking(move || {
            let salt = SaltString::generate(&mut OsRng);
            argon(&params)
                .hash_password(plano.as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(ErrorAplicacion::infra)
        })
        .await
        .map_err(ErrorAplicacion::infra)?
    }

    async fn verificar(&self, contrasena: &Contrasena, hash: &str) -> ResultadoApp<bool> {
        let params = self.params.clone();
        let plano = contrasena.expone().to_owned();
        let hash = hash.to_owned();
        tokio::task::spawn_blocking(move || verificar_sync(&params, &plano, &hash))
            .await
            .map_err(ErrorAplicacion::infra)?
    }

    async fn verificacion_simulada(&self, contrasena: &Contrasena) {
        let _ = self.verificar(contrasena, &self.hash_senuelo.clone()).await;
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[tokio::test]
    async fn hash_y_verificacion() {
        let h = HasherArgon2id::con_parametros(1024, 1, 1).unwrap();
        let c = Contrasena::nueva("contrasena-segura-1".into()).unwrap();
        let hash = h.hash(&c).await.unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(h.verificar(&c, &hash).await.unwrap());
        let otra = Contrasena::nueva("contrasena-segura-2".into()).unwrap();
        assert!(!h.verificar(&otra, &hash).await.unwrap());
    }

    #[test]
    fn parametros_por_defecto_owasp() {
        let h = HasherArgon2id::nuevo().unwrap();
        assert_eq!(h.params.m_cost(), 19 * 1024);
        assert_eq!(h.params.t_cost(), 2);
        assert_eq!(h.params.p_cost(), 1);
    }
}
