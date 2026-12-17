use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use clientes_application::ComandoCrearCliente;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use crate::Estado;
use crate::http::errores::ResultadoHttp;
use crate::http::extractores::{Auth, JsonValidado};

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct AdminDto {
    #[validate(length(min = 3, max = 254))]
    pub email: String,
    #[validate(length(min = 1, max = 120))]
    pub nombre: String,
    #[validate(length(min = 7, max = 20))]
    pub telefono: Option<String>,
    #[validate(length(min = 12, max = 128))]
    pub contrasena: String,
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct CrearClienteDto {
    #[validate(length(min = 1, max = 150))]
    pub nombre: String,
    #[validate(length(min = 6, max = 20))]
    pub nit: String,
    #[validate(nested)]
    pub admin: AdminDto,
}

#[derive(Debug, Serialize)]
pub struct ClienteDto {
    pub id: Uuid,
    pub nombre: String,
    pub nit: String,
    pub admin_id: Uuid,
}

/// Solo superadmin.
pub async fn crear(
    State(estado): State<Estado>,
    Auth(ctx): Auth,
    JsonValidado(dto): JsonValidado<CrearClienteDto>,
) -> ResultadoHttp<(StatusCode, Json<ClienteDto>)> {
    let creado = estado
        .clientes
        .crear(
            &ctx,
            ComandoCrearCliente {
                nombre: dto.nombre,
                nit: dto.nit,
                admin_email: dto.admin.email,
                admin_nombre: dto.admin.nombre,
                admin_telefono: dto.admin.telefono,
                admin_contrasena: dto.admin.contrasena,
            },
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(ClienteDto {
            id: creado.cliente.id.como_uuid(),
            nombre: creado.cliente.nombre.as_str().to_owned(),
            nit: creado.cliente.nit.como_texto(),
            admin_id: creado.admin_id.como_uuid(),
        }),
    ))
}
