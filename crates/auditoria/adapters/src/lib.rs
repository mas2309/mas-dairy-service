//! Adaptador PostgreSQL de auditoría. Lo usan los adaptadores de los demás módulos para
//! insertar eventos en su propia transacción.
#![forbid(unsafe_code)]

use auditoria_domain::EventoAuditoria;
use sqlx::PgConnection;

/// Inserta un evento. El trigger `auditoria_encadenar` calcula `hash_anterior` y `hash`.
pub async fn insertar(
    conexion: &mut PgConnection,
    evento: &EventoAuditoria,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auditoria (id, tenant_id, ocurrido_en, actor_id, accion, entidad, entidad_id, detalle, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, ''::bytea)",
    )
    .bind(evento.id.como_uuid())
    .bind(evento.tenant_id.como_uuid())
    .bind(evento.ocurrido_en)
    .bind(evento.actor_id.map(|a| a.como_uuid()))
    .bind(evento.accion.as_str())
    .bind(evento.entidad)
    .bind(evento.entidad_id)
    .bind(&evento.detalle)
    .execute(conexion)
    .await?;
    Ok(())
}
