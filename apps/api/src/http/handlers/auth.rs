//! POST /auth/login, /auth/refresh y /auth/logout.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use identidad_application::{ComandoLogin, TokensEmitidos};
use identidad_domain::{DatosDispositivo, IdentificadorInstalacion, Plataforma, TipoCliente};
use kernel::ErrorAplicacion;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use validator::Validate;

use crate::Estado;
use crate::http::errores::{ErrorHttp, ResultadoHttp};
use crate::http::extractores::JsonValidado;
use crate::http::seguridad::{IpCliente, limitar};

/// Cookie del refresh token de la web. El prefijo `__Host-` obliga a `Secure`,
/// `Path=/` y sin `Domain`.
pub const COOKIE_REFRESH: &str = "__Host-mas_refresh";

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct DispositivoDto {
    #[validate(length(min = 16, max = 128))]
    pub identificador: String,
    #[validate(length(max = 120))]
    pub nombre: Option<String>,
    pub plataforma: Plataforma,
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct LoginDto {
    #[validate(length(min = 3, max = 254))]
    pub email: String,
    #[validate(length(min = 1, max = 1024))]
    pub contrasena: String,
    pub cliente: TipoCliente,
    #[validate(nested)]
    pub dispositivo: Option<DispositivoDto>,
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct RefreshDto {
    /// En móvil viaja en el cuerpo; en web se toma de la cookie.
    #[validate(length(min = 1, max = 256))]
    pub refresh_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokensDto {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub refresh_expires_at: String,
    /// Segundos hasta que vence el refresh token.
    pub refresh_expires_in: i64,
}

pub async fn login(
    State(estado): State<Estado>,
    IpCliente(ip): IpCliente,
    JsonValidado(dto): JsonValidado<LoginDto>,
) -> ResultadoHttp<Response> {
    limitar(&estado.limites.login_por_ip, &ip)?;
    limitar(
        &estado.limites.login_por_email,
        &dto.email.trim().to_lowercase(),
    )?;

    let dispositivo = dto
        .dispositivo
        .map(|d| {
            Ok::<_, ErrorAplicacion>(DatosDispositivo {
                identificador: IdentificadorInstalacion::parse(&d.identificador)
                    .map_err(|e| ErrorAplicacion::Validacion(e.to_string()))?,
                nombre: d.nombre,
                plataforma: d.plataforma,
            })
        })
        .transpose()?;
    let tokens = estado
        .autenticacion
        .login(ComandoLogin {
            email: dto.email,
            contrasena: dto.contrasena,
            tipo_cliente: dto.cliente,
            dispositivo,
        })
        .await?;
    Ok(respuesta_tokens(&estado, tokens))
}

pub async fn renovar(
    State(estado): State<Estado>,
    IpCliente(ip): IpCliente,
    cabeceras: HeaderMap,
    JsonValidado(dto): JsonValidado<RefreshDto>,
) -> ResultadoHttp<Response> {
    limitar(&estado.limites.refresh_por_ip, &ip)?;
    let token = dto
        .refresh_token
        .or_else(|| cookie(&cabeceras, COOKIE_REFRESH))
        .ok_or(ErrorHttp::from(ErrorAplicacion::SesionInvalida))?;
    match estado.autenticacion.renovar(&token).await {
        Ok(tokens) => Ok(respuesta_tokens(&estado, tokens)),
        Err(error) => {
            let mut respuesta = ErrorHttp::from(error).into_response();
            borrar_cookie(&estado, &mut respuesta);
            Ok(respuesta)
        }
    }
}

pub async fn cerrar(
    State(estado): State<Estado>,
    cabeceras: HeaderMap,
    JsonValidado(dto): JsonValidado<RefreshDto>,
) -> ResultadoHttp<Response> {
    if let Some(token) = dto
        .refresh_token
        .or_else(|| cookie(&cabeceras, COOKIE_REFRESH))
    {
        estado.autenticacion.cerrar(&token).await?;
    }
    let mut respuesta = StatusCode::NO_CONTENT.into_response();
    borrar_cookie(&estado, &mut respuesta);
    Ok(respuesta)
}

fn respuesta_tokens(estado: &Estado, tokens: TokensEmitidos) -> Response {
    let expira = tokens
        .refresh_expira_en
        .format(&Rfc3339)
        .unwrap_or_default();
    let es_web = tokens.tipo_cliente == TipoCliente::Web;
    let cuerpo = TokensDto {
        access_token: tokens.acceso.token,
        token_type: "Bearer",
        expires_in: tokens.acceso.expira_en_segundos,
        refresh_token: (!es_web).then(|| tokens.refresh.clone()),
        refresh_expires_at: expira,
        refresh_expires_in: tokens.tipo_cliente.vida_refresh().whole_seconds(),
    };
    let mut respuesta = (StatusCode::OK, Json(cuerpo)).into_response();
    if es_web {
        let max_age = TipoCliente::Web.vida_refresh().whole_seconds();
        let valor = format!(
            "{COOKIE_REFRESH}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
            tokens.refresh,
            if estado.cookie_segura { "; Secure" } else { "" }
        );
        if let Ok(valor) = HeaderValue::from_str(&valor) {
            respuesta.headers_mut().append(header::SET_COOKIE, valor);
        }
    }
    respuesta
}

fn borrar_cookie(estado: &Estado, respuesta: &mut Response) {
    let valor = format!(
        "{COOKIE_REFRESH}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
        if estado.cookie_segura { "; Secure" } else { "" }
    );
    if let Ok(valor) = HeaderValue::from_str(&valor) {
        respuesta.headers_mut().append(header::SET_COOKIE, valor);
    }
}

fn cookie(cabeceras: &HeaderMap, nombre: &str) -> Option<String> {
    cabeceras
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|par| par.trim().split_once('='))
        .find(|(k, _)| *k == nombre)
        .map(|(_, v)| v.to_owned())
        .filter(|v| !v.is_empty())
}
