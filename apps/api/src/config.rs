//! Configuración desde variables de entorno. Ningún secreto vive en el repositorio.
//!
//! Para secretos se admite la convención de Docker secrets: si existe `NOMBRE_FILE`, el
//! valor se lee de ese archivo.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use identidad_adapters::{ClavesJwt, ConfigJwt};

#[derive(Debug, thiserror::Error)]
pub enum ErrorConfig {
    #[error("falta la variable de entorno obligatoria {0}")]
    Falta(&'static str),
    #[error("la variable {0} tiene un valor inválido: {1}")]
    Invalida(&'static str, String),
    #[error("no se pudo leer {0}: {1}")]
    Archivo(String, std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entorno {
    Local,
    Stage,
    Prod,
}

#[derive(Clone)]
pub struct ConfigDb {
    pub host: String,
    pub puerto: u16,
    pub nombre: String,
    pub usuario: String,
    pub contrasena: String,
    pub max_conexiones: u32,
    /// `disable`, `prefer` o `require`/`verify-full`.
    pub ssl_mode: String,
}

impl std::fmt::Debug for ConfigDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigDb")
            .field("host", &self.host)
            .field("puerto", &self.puerto)
            .field("nombre", &self.nombre)
            .field("usuario", &self.usuario)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct ConfigHttp {
    pub puerto: u16,
    /// Orígenes permitidos por CORS (la web de administración).
    pub origenes_cors: Vec<String>,
    /// Si la API está detrás de Caddy, la IP del cliente se toma del último valor de
    /// `X-Forwarded-For`. Nunca activar si la API queda expuesta directamente.
    pub confiar_proxy: bool,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub entorno: Entorno,
    pub http: ConfigHttp,
    pub db: ConfigDb,
    pub jwt: ConfigJwt,
}

/// Fuente de variables. En producción es el entorno del proceso; en pruebas, un mapa.
pub trait Fuente {
    fn leer(&self, nombre: &str) -> Option<String>;
}

#[derive(Debug, Clone, Copy)]
pub struct EntornoProceso;

impl Fuente for EntornoProceso {
    fn leer(&self, nombre: &str) -> Option<String> {
        std::env::var(nombre).ok().filter(|v| !v.is_empty())
    }
}

impl<S: std::hash::BuildHasher> Fuente for HashMap<&str, &str, S> {
    fn leer(&self, nombre: &str) -> Option<String> {
        self.get(nombre).map(|v| (*v).to_owned())
    }
}

fn opcional(f: &impl Fuente, nombre: &'static str) -> Option<String> {
    f.leer(nombre)
}

fn obligatoria(f: &impl Fuente, nombre: &'static str) -> Result<String, ErrorConfig> {
    f.leer(nombre).ok_or(ErrorConfig::Falta(nombre))
}

/// Lee un secreto de `NOMBRE` o del archivo indicado en `NOMBRE_FILE`.
fn secreto(
    f: &impl Fuente,
    nombre: &'static str,
    nombre_archivo: &'static str,
) -> Result<String, ErrorConfig> {
    if let Some(ruta) = f.leer(nombre_archivo) {
        return leer_archivo(Path::new(&ruta)).map(|s| s.trim_end().to_owned());
    }
    obligatoria(f, nombre)
}

fn leer_archivo(ruta: &Path) -> Result<String, ErrorConfig> {
    std::fs::read_to_string(ruta).map_err(|e| ErrorConfig::Archivo(ruta.display().to_string(), e))
}

fn numero<T: std::str::FromStr>(
    f: &impl Fuente,
    nombre: &'static str,
    defecto: T,
) -> Result<T, ErrorConfig> {
    match f.leer(nombre) {
        Some(v) => v.parse().map_err(|_| ErrorConfig::Invalida(nombre, v)),
        None => Ok(defecto),
    }
}

fn booleano(f: &impl Fuente, nombre: &'static str, defecto: bool) -> Result<bool, ErrorConfig> {
    match f.leer(nombre).as_deref() {
        None => Ok(defecto),
        Some("true" | "1") => Ok(true),
        Some("false" | "0") => Ok(false),
        Some(otro) => Err(ErrorConfig::Invalida(nombre, otro.to_owned())),
    }
}

impl Config {
    pub fn desde(f: &impl Fuente) -> Result<Self, ErrorConfig> {
        let entorno = match opcional(f, "APP_ENTORNO").as_deref() {
            None | Some("local") => Entorno::Local,
            Some("stage") => Entorno::Stage,
            Some("prod") => Entorno::Prod,
            Some(otro) => return Err(ErrorConfig::Invalida("APP_ENTORNO", otro.to_owned())),
        };

        let origenes_cors: Vec<String> = opcional(f, "CORS_ORIGENES")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if entorno != Entorno::Local && origenes_cors.iter().any(|o| !o.starts_with("https://")) {
            return Err(ErrorConfig::Invalida(
                "CORS_ORIGENES",
                "fuera de local solo se admiten orígenes https://".into(),
            ));
        }

        let db = ConfigDb {
            host: obligatoria(f, "DB_HOST")?,
            puerto: numero(f, "DB_PORT", 5432)?,
            nombre: obligatoria(f, "DB_NAME")?,
            usuario: obligatoria(f, "DB_USERNAME")?,
            contrasena: secreto(f, "DB_PASSWORD", "DB_PASSWORD_FILE")?,
            max_conexiones: numero(f, "DB_MAX_CONEXIONES", 10)?,
            ssl_mode: opcional(f, "DB_SSLMODE").unwrap_or_else(|| "prefer".into()),
        };

        let kid_activo = obligatoria(f, "JWT_KID_ACTIVO")?;
        let privada_pem = secreto(f, "JWT_CLAVE_PRIVADA", "JWT_CLAVE_PRIVADA_FILE")?;
        let dir = PathBuf::from(obligatoria(f, "JWT_CLAVES_PUBLICAS_DIR")?);
        let publicas_pem = leer_claves_publicas(&dir)?;
        if !publicas_pem.contains_key(&kid_activo) {
            return Err(ErrorConfig::Invalida(
                "JWT_CLAVES_PUBLICAS_DIR",
                format!("no contiene {kid_activo}.pem (clave pública del kid activo)"),
            ));
        }

        Ok(Self {
            entorno,
            http: ConfigHttp {
                puerto: numero(f, "HTTP_PUERTO", 8080)?,
                origenes_cors,
                confiar_proxy: booleano(f, "CONFIAR_PROXY", false)?,
            },
            db,
            jwt: ConfigJwt {
                emisor: opcional(f, "JWT_ISSUER").unwrap_or_else(|| "mas-dairy-service".into()),
                audiencia: opcional(f, "JWT_AUDIENCE").unwrap_or_else(|| "mas-dairy-api".into()),
                claves: ClavesJwt {
                    kid_activo,
                    privada_pem,
                    publicas_pem,
                },
            },
        })
    }
}

/// Lee `<kid>.pem` de un directorio de claves públicas.
fn leer_claves_publicas(dir: &Path) -> Result<HashMap<String, String>, ErrorConfig> {
    let entradas =
        std::fs::read_dir(dir).map_err(|e| ErrorConfig::Archivo(dir.display().to_string(), e))?;
    let mut claves = HashMap::new();
    for entrada in entradas {
        let ruta = entrada
            .map_err(|e| ErrorConfig::Archivo(dir.display().to_string(), e))?
            .path();
        if ruta.extension().is_some_and(|e| e == "pem")
            && let Some(kid) = ruta.file_stem().and_then(|s| s.to_str())
        {
            claves.insert(kid.to_owned(), leer_archivo(&ruta)?);
        }
    }
    Ok(claves)
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn falla_claro_si_falta_una_variable_obligatoria() {
        let f: HashMap<&str, &str> = HashMap::from([("DB_HOST", "localhost")]);
        let error = Config::desde(&f).unwrap_err();
        assert_eq!(
            error.to_string(),
            "falta la variable de entorno obligatoria DB_NAME"
        );
    }

    #[test]
    fn en_prod_cors_solo_https() {
        let f: HashMap<&str, &str> =
            HashMap::from([("APP_ENTORNO", "prod"), ("CORS_ORIGENES", "http://x.co")]);
        assert!(matches!(
            Config::desde(&f),
            Err(ErrorConfig::Invalida("CORS_ORIGENES", _))
        ));
    }

    #[test]
    fn la_contrasena_no_aparece_en_debug() {
        let db = ConfigDb {
            host: "h".into(),
            puerto: 1,
            nombre: "n".into(),
            usuario: "u".into(),
            contrasena: "super-secreta".into(),
            max_conexiones: 1,
            ssl_mode: "prefer".into(),
        };
        assert!(!format!("{db:?}").contains("super-secreta"));
    }
}
