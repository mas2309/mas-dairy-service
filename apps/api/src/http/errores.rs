//! Respuestas de error uniformes en formato `application/problem+json` (RFC 9457).
//! Al cliente nunca le llegan detalles internos; el detalle queda en el log con el mismo
//! `request_id`.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use kernel::ErrorAplicacion;
use serde::Serialize;

use super::request_id;

#[derive(Debug, Serialize)]
struct Problema<'a> {
    #[serde(rename = "type")]
    tipo: String,
    title: &'a str,
    status: u16,
    /// Código estable que la app y la web usan para decidir qué hacer.
    code: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
}

/// Error HTTP. Se construye desde un error de aplicación o desde rechazos de la capa web.
#[derive(Debug)]
pub struct ErrorHttp {
    pub estado: StatusCode,
    pub codigo: &'static str,
    pub titulo: &'static str,
    pub detalle: Option<String>,
    pub retry_after: Option<u64>,
}

impl ErrorHttp {
    #[must_use]
    pub fn nuevo(estado: StatusCode, codigo: &'static str, titulo: &'static str) -> Self {
        Self {
            estado,
            codigo,
            titulo,
            detalle: None,
            retry_after: None,
        }
    }

    #[must_use]
    pub fn con_detalle(mut self, detalle: impl Into<String>) -> Self {
        self.detalle = Some(detalle.into());
        self
    }

    #[must_use]
    pub fn no_autenticado() -> Self {
        Self::nuevo(
            StatusCode::UNAUTHORIZED,
            "no_autenticado",
            "Se requiere autenticación",
        )
    }

    #[must_use]
    pub fn no_encontrado() -> Self {
        Self::nuevo(
            StatusCode::NOT_FOUND,
            "no_encontrado",
            "Recurso no encontrado",
        )
    }

    #[must_use]
    pub fn demasiadas_peticiones(espera_segundos: u64) -> Self {
        let mut e = Self::nuevo(
            StatusCode::TOO_MANY_REQUESTS,
            "demasiadas_peticiones",
            "Demasiadas peticiones",
        );
        e.retry_after = Some(espera_segundos.max(1));
        e
    }
}

impl From<ErrorAplicacion> for ErrorHttp {
    fn from(error: ErrorAplicacion) -> Self {
        match error {
            ErrorAplicacion::CredencialesInvalidas => Self::nuevo(
                StatusCode::UNAUTHORIZED,
                "credenciales_invalidas",
                "Usuario o contraseña incorrectos",
            ),
            ErrorAplicacion::SesionInvalida => Self::nuevo(
                StatusCode::UNAUTHORIZED,
                "sesion_invalida",
                "La sesión no es válida",
            ),
            ErrorAplicacion::DispositivoRevocado => Self::nuevo(
                StatusCode::UNAUTHORIZED,
                "dispositivo_revocado",
                "Dispositivo revocado: borre los datos locales",
            ),
            ErrorAplicacion::Prohibido => {
                Self::nuevo(StatusCode::FORBIDDEN, "prohibido", "Operación no permitida")
            }
            ErrorAplicacion::NoEncontrado => Self::no_encontrado(),
            ErrorAplicacion::Conflicto(motivo) => Self::nuevo(
                StatusCode::CONFLICT,
                "conflicto",
                "Conflicto con el estado actual",
            )
            .con_detalle(motivo),
            ErrorAplicacion::Validacion(detalle) => Self::nuevo(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validacion",
                "Datos inválidos",
            )
            .con_detalle(detalle),
            ErrorAplicacion::Infraestructura(detalle) => {
                tracing::error!(error = %detalle, "error interno");
                Self::nuevo(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "error_interno",
                    "Error interno",
                )
            }
        }
    }
}

impl IntoResponse for ErrorHttp {
    fn into_response(self) -> Response {
        let cuerpo = Problema {
            tipo: format!("https://mas-dairy.co/errores/{}", self.codigo),
            title: self.titulo,
            status: self.estado.as_u16(),
            code: self.codigo,
            detail: self.detalle,
            request_id: request_id::actual(),
        };
        let mut respuesta = (self.estado, axum::Json(cuerpo)).into_response();
        let cabeceras = respuesta.headers_mut();
        cabeceras.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if self.estado == StatusCode::UNAUTHORIZED {
            cabeceras.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if let Some(segundos) = self.retry_after
            && let Ok(valor) = HeaderValue::from_str(&segundos.to_string())
        {
            cabeceras.insert(header::RETRY_AFTER, valor);
        }
        respuesta
    }
}

pub type ResultadoHttp<T> = Result<T, ErrorHttp>;
