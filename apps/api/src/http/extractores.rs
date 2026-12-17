//! Extractores propios: JSON estricto y validado, contexto de autenticación y ruta con
//! identificador.

use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{FromRequest, FromRequestParts, Path, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use identidad_domain::ContextoAuth;
use serde::de::DeserializeOwned;
use uuid::Uuid;
use validator::Validate;

use super::errores::ErrorHttp;

/// Cuerpo JSON que se deserializa con `deny_unknown_fields` (definido en cada DTO) y se
/// valida con `validator` antes de llegar al handler.
#[derive(Debug)]
pub struct JsonValidado<T>(pub T);

impl<S, T> FromRequest<S> for JsonValidado<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Validate,
{
    type Rejection = ErrorHttp;

    async fn from_request(peticion: Request, estado: &S) -> Result<Self, Self::Rejection> {
        let axum::Json(valor) = axum::Json::<T>::from_request(peticion, estado)
            .await
            .map_err(rechazo_json)?;
        valor.validate().map_err(|errores| {
            let campos: Vec<String> = errores
                .field_errors()
                .keys()
                .map(ToString::to_string)
                .collect();
            ErrorHttp::nuevo(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validacion",
                "Datos inválidos",
            )
            .con_detalle(format!("campos inválidos: {}", campos.join(", ")))
        })?;
        Ok(Self(valor))
    }
}

fn rechazo_json(rechazo: JsonRejection) -> ErrorHttp {
    match rechazo {
        JsonRejection::JsonDataError(e) => ErrorHttp::nuevo(
            StatusCode::UNPROCESSABLE_ENTITY,
            "json_invalido",
            "El cuerpo no tiene la forma esperada",
        )
        .con_detalle(e.body_text()),
        JsonRejection::JsonSyntaxError(_) => ErrorHttp::nuevo(
            StatusCode::BAD_REQUEST,
            "json_mal_formado",
            "El cuerpo no es JSON válido",
        ),
        JsonRejection::MissingJsonContentType(_) => ErrorHttp::nuevo(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "tipo_no_soportado",
            "Se espera Content-Type: application/json",
        ),
        JsonRejection::BytesRejection(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            ErrorHttp::nuevo(
                StatusCode::PAYLOAD_TOO_LARGE,
                "cuerpo_demasiado_grande",
                "El cuerpo es demasiado grande",
            )
        }
        otro => ErrorHttp::nuevo(
            StatusCode::BAD_REQUEST,
            "peticion_invalida",
            "Petición inválida",
        )
        .con_detalle(otro.body_text()),
    }
}

/// Contexto de quien hace la petición, puesto por el middleware de autenticación a partir
/// del token. Es la ÚNICA fuente del tenant para los casos de uso.
#[derive(Debug, Clone, Copy)]
pub struct Auth(pub ContextoAuth);

impl<S: Send + Sync> FromRequestParts<S> for Auth {
    type Rejection = ErrorHttp;

    async fn from_request_parts(partes: &mut Parts, _estado: &S) -> Result<Self, Self::Rejection> {
        partes
            .extensions
            .get::<ContextoAuth>()
            .copied()
            .map(Self)
            .ok_or_else(ErrorHttp::no_autenticado)
    }
}

/// Identificador en la ruta. Un valor mal formado responde 404, igual que uno que no
/// existe o que es de otro cliente.
#[derive(Debug, Clone, Copy)]
pub struct IdRuta(pub Uuid);

impl<S: Send + Sync> FromRequestParts<S> for IdRuta {
    type Rejection = ErrorHttp;

    async fn from_request_parts(partes: &mut Parts, estado: &S) -> Result<Self, Self::Rejection> {
        Path::<Uuid>::from_request_parts(partes, estado)
            .await
            .map(|Path(id)| Self(id))
            .map_err(|_: PathRejection| ErrorHttp::no_encontrado())
    }
}
