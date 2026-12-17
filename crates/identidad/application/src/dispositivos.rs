use std::sync::Arc;

use auditoria_application::{AccionAuditoria, EventoAuditoria};
use identidad_domain::{ContextoAuth, Dispositivo, Permiso};
use kernel::{DispositivoId, ErrorAplicacion, Reloj, ResultadoApp};

use crate::FabricaUowIdentidad;

/// Listado y revocación de dispositivos del cliente.
#[derive(Debug, Clone)]
pub struct ServicioDispositivos {
    pub fabrica: Arc<dyn FabricaUowIdentidad>,
    pub reloj: Arc<dyn Reloj>,
}

impl ServicioDispositivos {
    pub async fn listar(&self, ctx: &ContextoAuth) -> ResultadoApp<Vec<Dispositivo>> {
        ctx.exigir(Permiso::GestionarDispositivos)?;
        let mut uow = self.fabrica.iniciar(ctx.tenant_id).await?;
        uow.listar_dispositivos().await
    }

    /// Revoca el dispositivo y todas sus sesiones. En la siguiente renovación la app
    /// recibe `dispositivo_revocado` y borra sus datos locales. Es idempotente.
    pub async fn revocar(&self, ctx: &ContextoAuth, id: DispositivoId) -> ResultadoApp<()> {
        ctx.exigir(Permiso::GestionarDispositivos)?;
        let ahora = self.reloj.ahora();
        let mut uow = self.fabrica.iniciar(ctx.tenant_id).await?;
        let dispositivo = uow
            .dispositivo(id)
            .await?
            .ok_or(ErrorAplicacion::NoEncontrado)?;
        if dispositivo.esta_revocado() {
            return Ok(());
        }
        uow.revocar_dispositivo(id, ctx.usuario_id, ahora).await?;
        uow.revocar_sesiones_dispositivo(id, ahora).await?;
        uow.registrar(EventoAuditoria::nuevo(
            ctx.tenant_id,
            ahora,
            Some(ctx.usuario_id),
            AccionAuditoria::DispositivoRevocado,
            "dispositivo",
            Some(id.como_uuid()),
        ))
        .await?;
        uow.confirmar().await
    }
}
