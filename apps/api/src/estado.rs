use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use clientes_application::ServicioClientes;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use identidad_application::{
    EmisorTokens, ServicioAutenticacion, ServicioDispositivos, ServicioUsuarios,
};

use crate::config::ConfigHttp;

/// Estado compartido por los handlers: casos de uso ya armados con sus adaptadores.
#[derive(Debug, Clone)]
pub struct Estado {
    pub autenticacion: ServicioAutenticacion,
    pub usuarios: ServicioUsuarios,
    pub dispositivos: ServicioDispositivos,
    pub clientes: ServicioClientes,
    pub tokens: Arc<dyn EmisorTokens>,
    pub http: ConfigHttp,
    pub limites: Arc<Limites>,
    /// `Secure` en la cookie del refresh web (solo se desactiva en pruebas).
    pub cookie_segura: bool,
}

/// Limitadores de tasa en memoria (una sola instancia de la API en la fase 0).
#[derive(Debug)]
pub struct Limites {
    pub login_por_ip: DefaultKeyedRateLimiter<String>,
    pub login_por_email: DefaultKeyedRateLimiter<String>,
    pub refresh_por_ip: DefaultKeyedRateLimiter<String>,
    pub por_tenant: DefaultKeyedRateLimiter<String>,
}

fn por_minuto(n: u32) -> Quota {
    Quota::per_minute(NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN))
}

/// Cuotas por defecto.
///
/// - Login: 5 por minuto por correo y 10 por minuto por IP. La cuota por IP es algo
///   mayor porque varios recolectores pueden salir por la misma IP del operador móvil
///   (CGNAT).
/// - Refresh: 30 por minuto por IP (cada app renueva cada ~10 minutos).
/// - General: 20 peticiones por segundo por cliente, con ráfagas de hasta 100.
impl Default for Limites {
    fn default() -> Self {
        let por_tenant = Quota::per_second(NonZeroU32::new(20).unwrap_or(NonZeroU32::MIN))
            .allow_burst(NonZeroU32::new(100).unwrap_or(NonZeroU32::MIN));
        Self::con_cuotas(por_minuto(10), por_minuto(5), por_minuto(30), por_tenant)
    }
}

impl Limites {
    #[must_use]
    pub fn con_cuotas(
        login_ip: Quota,
        login_email: Quota,
        refresh_ip: Quota,
        tenant: Quota,
    ) -> Self {
        Self {
            login_por_ip: RateLimiter::keyed(login_ip),
            login_por_email: RateLimiter::keyed(login_email),
            refresh_por_ip: RateLimiter::keyed(refresh_ip),
            por_tenant: RateLimiter::keyed(tenant),
        }
    }

    /// Libera las claves inactivas para que la memoria no crezca sin límite.
    pub fn limpiar(&self) {
        self.login_por_ip.retain_recent();
        self.login_por_email.retain_recent();
        self.refresh_por_ip.retain_recent();
        self.por_tenant.retain_recent();
    }

    /// Lanza una tarea que limpia los limitadores cada minuto.
    pub fn iniciar_limpieza(limites: Arc<Self>) {
        tokio::spawn(async move {
            let mut intervalo = tokio::time::interval(Duration::from_secs(60));
            loop {
                intervalo.tick().await;
                limites.limpiar();
            }
        });
    }
}

/// Raíz de composición: conecta los casos de uso con sus adaptadores.
#[derive(Debug)]
pub struct Piezas {
    pub pool: sqlx::PgPool,
    pub jwt: identidad_adapters::ConfigJwt,
    pub http: ConfigHttp,
    pub hasher: identidad_adapters::HasherArgon2id,
    pub limites: Limites,
    pub cookie_segura: bool,
}

impl Estado {
    pub fn armar(piezas: Piezas) -> kernel::ResultadoApp<Self> {
        use identidad_adapters::{BusquedaPg, EmisorJwt, FabricaUowPg, RefreshOpaco};
        use identidad_domain::PoliticaBloqueo;
        use kernel::{Reloj, RelojSistema};

        let Piezas {
            pool,
            jwt,
            http,
            hasher,
            limites,
            cookie_segura,
        } = piezas;
        let reloj: Arc<dyn Reloj> = Arc::new(RelojSistema);
        let hasher = Arc::new(hasher);
        let tokens: Arc<dyn EmisorTokens> = Arc::new(EmisorJwt::nuevo(jwt)?);
        let fabrica = Arc::new(FabricaUowPg::nueva(pool.clone()));
        Ok(Self {
            autenticacion: ServicioAutenticacion {
                fabrica: fabrica.clone(),
                busqueda: Arc::new(BusquedaPg::nueva(pool.clone())),
                hasher: hasher.clone(),
                tokens: tokens.clone(),
                refresh: Arc::new(RefreshOpaco),
                reloj: reloj.clone(),
                politica: PoliticaBloqueo::default(),
            },
            usuarios: ServicioUsuarios {
                fabrica: fabrica.clone(),
                hasher: hasher.clone(),
                reloj: reloj.clone(),
            },
            dispositivos: ServicioDispositivos {
                fabrica,
                reloj: reloj.clone(),
            },
            clientes: ServicioClientes {
                fabrica: Arc::new(clientes_adapters::FabricaClientesPg::nueva(pool)),
                hasher,
                reloj,
            },
            tokens,
            http,
            limites: Arc::new(limites),
            cookie_segura,
        })
    }
}
