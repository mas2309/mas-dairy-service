use std::collections::HashMap;

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use identidad_application::{EmisorTokens, TokenAcceso};
use identidad_domain::{ContextoAuth, Rol};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use kernel::{DispositivoId, ErrorAplicacion, ResultadoApp, TenantId, UsuarioId};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// Vida del token de acceso.
pub const VIDA_ACCESO: Duration = Duration::minutes(10);

/// Claves Ed25519 en PEM. La activa firma; todas las públicas verifican, así se puede
/// rotar la clave sin cerrar las sesiones abiertas.
#[derive(Clone)]
pub struct ClavesJwt {
    pub kid_activo: String,
    pub privada_pem: String,
    /// `kid` → clave pública PEM. Debe incluir la del `kid_activo`.
    pub publicas_pem: HashMap<String, String>,
}

impl std::fmt::Debug for ClavesJwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClavesJwt")
            .field("kid_activo", &self.kid_activo)
            .field("publicas", &self.publicas_pem.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct ConfigJwt {
    pub emisor: String,
    pub audiencia: String,
    pub claves: ClavesJwt,
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    sub: Uuid,
    tenant_id: Uuid,
    rol: Rol,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<Uuid>,
    jti: Uuid,
    iat: i64,
    nbf: i64,
    exp: i64,
}

/// Emite y valida JWT firmados con EdDSA (Ed25519). Solo acepta `alg: EdDSA` con un
/// `kid` conocido y exige `iss`, `aud`, `exp` y `sub`.
pub struct EmisorJwt {
    emisor: String,
    audiencia: String,
    kid_activo: String,
    firma: EncodingKey,
    verificacion: HashMap<String, DecodingKey>,
    validacion: Validation,
}

impl std::fmt::Debug for EmisorJwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmisorJwt")
            .field("emisor", &self.emisor)
            .field("kid_activo", &self.kid_activo)
            .finish_non_exhaustive()
    }
}

impl EmisorJwt {
    pub fn nuevo(config: ConfigJwt) -> ResultadoApp<Self> {
        let ConfigJwt {
            emisor,
            audiencia,
            claves,
        } = config;
        if !claves.publicas_pem.contains_key(&claves.kid_activo) {
            return Err(ErrorAplicacion::infra(
                "falta la clave pública del kid activo",
            ));
        }
        let firma = EncodingKey::from_ed_pem(claves.privada_pem.as_bytes())
            .map_err(ErrorAplicacion::infra)?;
        let mut verificacion = HashMap::new();
        for (kid, pem) in &claves.publicas_pem {
            let clave = DecodingKey::from_ed_pem(pem.as_bytes()).map_err(ErrorAplicacion::infra)?;
            verificacion.insert(kid.clone(), clave);
        }
        let mut validacion = Validation::new(Algorithm::EdDSA);
        validacion.algorithms = vec![Algorithm::EdDSA];
        validacion.set_issuer(&[emisor.as_str()]);
        validacion.set_audience(&[audiencia.as_str()]);
        validacion.set_required_spec_claims(&["exp", "iss", "aud", "sub", "nbf"]);
        validacion.validate_nbf = true;
        validacion.leeway = 30;
        Ok(Self {
            emisor,
            audiencia,
            kid_activo: claves.kid_activo,
            firma,
            verificacion,
            validacion,
        })
    }
}

impl EmisorTokens for EmisorJwt {
    fn emitir(&self, contexto: &ContextoAuth, ahora: OffsetDateTime) -> ResultadoApp<TokenAcceso> {
        let iat = ahora.unix_timestamp();
        let claims = Claims {
            iss: self.emisor.clone(),
            aud: self.audiencia.clone(),
            sub: contexto.usuario_id.como_uuid(),
            tenant_id: contexto.tenant_id.como_uuid(),
            rol: contexto.rol,
            device_id: contexto.dispositivo_id.map(|d| d.como_uuid()),
            jti: Uuid::now_v7(),
            iat,
            nbf: iat,
            exp: iat + VIDA_ACCESO.whole_seconds(),
        };
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.kid_activo.clone());
        let token = encode(&header, &claims, &self.firma).map_err(ErrorAplicacion::infra)?;
        Ok(TokenAcceso {
            token,
            expira_en_segundos: VIDA_ACCESO.whole_seconds(),
        })
    }

    fn validar(&self, token: &str) -> ResultadoApp<ContextoAuth> {
        let header = decode_header(token).map_err(|_| ErrorAplicacion::SesionInvalida)?;
        if header.alg != Algorithm::EdDSA {
            return Err(ErrorAplicacion::SesionInvalida);
        }
        let clave = header
            .kid
            .as_deref()
            .and_then(|kid| self.verificacion.get(kid))
            .ok_or(ErrorAplicacion::SesionInvalida)?;
        let datos = decode::<Claims>(token, clave, &self.validacion)
            .map_err(|_| ErrorAplicacion::SesionInvalida)?;
        let c = datos.claims;
        Ok(ContextoAuth {
            usuario_id: UsuarioId::desde_uuid(c.sub),
            tenant_id: TenantId::desde_uuid(c.tenant_id),
            rol: c.rol,
            dispositivo_id: c.device_id.map(DispositivoId::desde_uuid),
        })
    }
}

/// Genera un par de claves Ed25519 en PEM (privada PKCS#8, pública SPKI).
pub fn generar_par_ed25519() -> ResultadoApp<(String, String)> {
    let mut semilla = [0_u8; 32];
    getrandom::fill(&mut semilla).map_err(ErrorAplicacion::infra)?;
    let clave = SigningKey::from_bytes(&semilla);
    let privada = clave
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(ErrorAplicacion::infra)?
        .to_string();
    let publica = clave
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(ErrorAplicacion::infra)?;
    Ok((privada, publica))
}

#[cfg(test)]
mod pruebas {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    fn emisor_con_kid(kid: &str) -> (EmisorJwt, ClavesJwt) {
        let (privada, publica) = generar_par_ed25519().unwrap();
        let claves = ClavesJwt {
            kid_activo: kid.into(),
            privada_pem: privada,
            publicas_pem: HashMap::from([(kid.to_owned(), publica)]),
        };
        let emisor = EmisorJwt::nuevo(ConfigJwt {
            emisor: "mas-dairy".into(),
            audiencia: "mas-dairy-api".into(),
            claves: claves.clone(),
        })
        .unwrap();
        (emisor, claves)
    }

    fn contexto() -> ContextoAuth {
        ContextoAuth {
            usuario_id: UsuarioId::nuevo(),
            tenant_id: TenantId::nuevo(),
            rol: Rol::Recolector,
            dispositivo_id: Some(DispositivoId::nuevo()),
        }
    }

    fn b64(valor: &serde_json::Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(valor).unwrap())
    }

    fn payload_valido(ctx: &ContextoAuth) -> serde_json::Value {
        let ahora = OffsetDateTime::now_utc().unix_timestamp();
        serde_json::json!({
            "iss": "mas-dairy", "aud": "mas-dairy-api", "sub": ctx.usuario_id, "tenant_id": ctx.tenant_id,
            "rol": "admin_cliente", "jti": Uuid::now_v7(), "iat": ahora, "nbf": ahora, "exp": ahora + 600
        })
    }

    #[test]
    fn ida_y_vuelta() {
        let (e, _) = emisor_con_kid("k1");
        let ctx = contexto();
        let t = e.emitir(&ctx, OffsetDateTime::now_utc()).unwrap();
        assert_eq!(t.expira_en_segundos, 600);
        assert_eq!(e.validar(&t.token).unwrap(), ctx);
    }

    #[test]
    fn rechaza_alg_none() {
        let (e, _) = emisor_con_kid("k1");
        let ctx = contexto();
        let token = format!(
            "{}.{}.",
            b64(&serde_json::json!({"alg": "none", "typ": "JWT", "kid": "k1"})),
            b64(&payload_valido(&ctx))
        );
        assert!(matches!(
            e.validar(&token),
            Err(ErrorAplicacion::SesionInvalida)
        ));
    }

    #[test]
    fn rechaza_hs256_aunque_use_la_clave_publica_como_secreto() {
        let (e, claves) = emisor_con_kid("k1");
        let ctx = contexto();
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("k1".into());
        let publica = claves.publicas_pem.get("k1").unwrap();
        let token = encode(
            &header,
            &payload_valido(&ctx),
            &EncodingKey::from_secret(publica.as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            e.validar(&token),
            Err(ErrorAplicacion::SesionInvalida)
        ));
    }

    #[test]
    fn rechaza_token_vencido_o_de_otra_audiencia_o_emisor() {
        let (e, _) = emisor_con_kid("k1");
        let ctx = contexto();
        let viejo = e
            .emitir(&ctx, OffsetDateTime::now_utc() - Duration::hours(1))
            .unwrap();
        assert!(e.validar(&viejo.token).is_err());

        let (privada, publica) = generar_par_ed25519().unwrap();
        let otra = EmisorJwt::nuevo(ConfigJwt {
            emisor: "otro".into(),
            audiencia: "otra".into(),
            claves: ClavesJwt {
                kid_activo: "k1".into(),
                privada_pem: privada,
                publicas_pem: HashMap::from([("k1".into(), publica)]),
            },
        })
        .unwrap();
        let ajeno = otra.emitir(&ctx, OffsetDateTime::now_utc()).unwrap();
        assert!(e.validar(&ajeno.token).is_err());
    }

    #[test]
    fn rechaza_kid_desconocido_y_firma_alterada() {
        let (e, _) = emisor_con_kid("k1");
        let (e2, _) = emisor_con_kid("k2");
        let t = e2.emitir(&contexto(), OffsetDateTime::now_utc()).unwrap();
        assert!(e.validar(&t.token).is_err());

        let t = e.emitir(&contexto(), OffsetDateTime::now_utc()).unwrap();
        let mut partes: Vec<&str> = t.token.split('.').collect();
        let falso = b64(&payload_valido(&contexto()));
        partes[1] = &falso;
        assert!(e.validar(&partes.join(".")).is_err());
    }

    #[test]
    fn rotacion_de_claves() {
        let (viejo, claves_viejas) = emisor_con_kid("2026-01");
        let ctx = contexto();
        let token_viejo = viejo.emitir(&ctx, OffsetDateTime::now_utc()).unwrap();

        let (privada, publica) = generar_par_ed25519().unwrap();
        let mut publicas = claves_viejas.publicas_pem.clone();
        publicas.insert("2026-02".into(), publica);
        let nuevo = EmisorJwt::nuevo(ConfigJwt {
            emisor: "mas-dairy".into(),
            audiencia: "mas-dairy-api".into(),
            claves: ClavesJwt {
                kid_activo: "2026-02".into(),
                privada_pem: privada,
                publicas_pem: publicas,
            },
        })
        .unwrap();
        // Los tokens emitidos con la clave anterior siguen siendo válidos.
        assert_eq!(nuevo.validar(&token_viejo.token).unwrap(), ctx);
    }
}
