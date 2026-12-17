//! Adaptador PostgreSQL del módulo de clientes.
#![forbid(unsafe_code)]

use auditoria_application::{EventoAuditoria, RegistroAuditoria};
use clientes_application::{FabricaUowClientes, UowClientes};
use clientes_domain::Cliente;
use identidad_domain::Usuario;
use kernel::{ResultadoApp, TenantId};
use plataforma_db::{TransaccionTenant, a_error_app};
use sqlx::PgPool;

#[derive(Debug, Clone)]
pub struct FabricaClientesPg {
    pool: PgPool,
}

impl FabricaClientesPg {
    #[must_use]
    pub fn nueva(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait::async_trait]
impl FabricaUowClientes for FabricaClientesPg {
    async fn iniciar(&self, tenant: TenantId) -> ResultadoApp<Box<dyn UowClientes>> {
        let tx = TransaccionTenant::iniciar(&self.pool, tenant)
            .await
            .map_err(a_error_app)?;
        Ok(Box::new(UowClientesPg { tx }))
    }
}

#[derive(Debug)]
struct UowClientesPg {
    tx: TransaccionTenant,
}

#[async_trait::async_trait]
impl RegistroAuditoria for UowClientesPg {
    async fn registrar(&mut self, evento: EventoAuditoria) -> ResultadoApp<()> {
        auditoria_adapters::insertar(self.tx.conexion(), &evento)
            .await
            .map_err(a_error_app)
    }
}

#[async_trait::async_trait]
impl UowClientes for UowClientesPg {
    async fn insertar_cliente(&mut self, c: &Cliente) -> ResultadoApp<()> {
        sqlx::query("INSERT INTO tenant (id, nombre, nit, activo) VALUES ($1, $2, $3, $4)")
            .bind(c.id.como_uuid())
            .bind(c.nombre.as_str())
            .bind(c.nit.como_texto())
            .bind(c.activo)
            .execute(self.tx.conexion())
            .await
            .map_err(a_error_app)?;
        Ok(())
    }

    async fn insertar_usuario(&mut self, usuario: &Usuario) -> ResultadoApp<()> {
        identidad_adapters::insertar_usuario(self.tx.conexion(), usuario).await
    }

    async fn confirmar(self: Box<Self>) -> ResultadoApp<()> {
        self.tx.confirmar().await.map_err(a_error_app)
    }
}
