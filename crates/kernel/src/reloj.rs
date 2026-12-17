use time::OffsetDateTime;

/// Puerto de reloj, para poder controlar el tiempo en las pruebas.
pub trait Reloj: Send + Sync + std::fmt::Debug {
    fn ahora(&self) -> OffsetDateTime;
}

/// Reloj real del sistema, en UTC.
#[derive(Debug, Clone, Copy, Default)]
pub struct RelojSistema;

impl Reloj for RelojSistema {
    fn ahora(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}
