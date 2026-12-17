use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use identidad_domain::{Dispositivo, Plataforma};
use kernel::DispositivoId;
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Estado;
use crate::http::errores::ResultadoHttp;
use crate::http::extractores::{Auth, IdRuta};

#[derive(Debug, Serialize)]
pub struct DispositivoDto {
    pub id: Uuid,
    pub usuario_id: Uuid,
    pub nombre: Option<String>,
    pub plataforma: Plataforma,
    #[serde(with = "time::serde::rfc3339")]
    pub registrado_en: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub ultimo_uso_en: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revocado_en: Option<OffsetDateTime>,
}

impl From<Dispositivo> for DispositivoDto {
    fn from(d: Dispositivo) -> Self {
        Self {
            id: d.id.como_uuid(),
            usuario_id: d.usuario_id.como_uuid(),
            nombre: d.nombre,
            plataforma: d.plataforma,
            registrado_en: d.registrado_en,
            ultimo_uso_en: d.ultimo_uso_en,
            revocado_en: d.revocado_en,
        }
    }
}

pub async fn listar(
    State(estado): State<Estado>,
    Auth(ctx): Auth,
) -> ResultadoHttp<Json<Vec<DispositivoDto>>> {
    let dispositivos = estado.dispositivos.listar(&ctx).await?;
    Ok(Json(dispositivos.into_iter().map(Into::into).collect()))
}

pub async fn revocar(
    State(estado): State<Estado>,
    Auth(ctx): Auth,
    IdRuta(id): IdRuta,
) -> ResultadoHttp<StatusCode> {
    estado
        .dispositivos
        .revocar(&ctx, DispositivoId::desde_uuid(id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
