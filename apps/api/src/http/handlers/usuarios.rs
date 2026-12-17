use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use identidad_application::ComandoCrearUsuario;
use identidad_domain::{Rol, Usuario};
use kernel::UsuarioId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use crate::Estado;
use crate::http::errores::ResultadoHttp;
use crate::http::extractores::{Auth, IdRuta, JsonValidado};

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct CrearUsuarioDto {
    #[validate(length(min = 3, max = 254))]
    pub email: String,
    #[validate(length(min = 1, max = 120))]
    pub nombre: String,
    #[validate(length(min = 7, max = 20))]
    pub telefono: Option<String>,
    pub rol: Rol,
    #[validate(length(min = 12, max = 128))]
    pub contrasena: String,
}

#[derive(Debug, Serialize)]
pub struct UsuarioDto {
    pub id: Uuid,
    pub email: String,
    pub nombre: String,
    pub telefono: Option<String>,
    pub rol: Rol,
    pub activo: bool,
}

impl From<Usuario> for UsuarioDto {
    fn from(u: Usuario) -> Self {
        Self {
            id: u.id.como_uuid(),
            email: u.email.as_str().to_owned(),
            nombre: u.nombre.as_str().to_owned(),
            telefono: u.telefono.map(|t| t.as_str().to_owned()),
            rol: u.rol,
            activo: u.activo,
        }
    }
}

pub async fn crear(
    State(estado): State<Estado>,
    Auth(ctx): Auth,
    JsonValidado(dto): JsonValidado<CrearUsuarioDto>,
) -> ResultadoHttp<(StatusCode, Json<UsuarioDto>)> {
    let usuario = estado
        .usuarios
        .crear(
            &ctx,
            ComandoCrearUsuario {
                email: dto.email,
                nombre: dto.nombre,
                telefono: dto.telefono,
                rol: dto.rol,
                contrasena: dto.contrasena,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(usuario.into())))
}

pub async fn listar(
    State(estado): State<Estado>,
    Auth(ctx): Auth,
) -> ResultadoHttp<Json<Vec<UsuarioDto>>> {
    let usuarios = estado.usuarios.listar(&ctx).await?;
    Ok(Json(usuarios.into_iter().map(Into::into).collect()))
}

pub async fn obtener(
    State(estado): State<Estado>,
    Auth(ctx): Auth,
    IdRuta(id): IdRuta,
) -> ResultadoHttp<Json<UsuarioDto>> {
    let usuario = estado
        .usuarios
        .obtener(&ctx, UsuarioId::desde_uuid(id))
        .await?;
    Ok(Json(usuario.into()))
}
