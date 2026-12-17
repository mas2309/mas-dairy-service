//! Autenticación por token y limitación de tasa.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use governor::DefaultKeyedRateLimiter;
use governor::clock::{Clock, DefaultClock};

use super::errores::ErrorHttp;
use crate::Estado;

/// Valida el `Authorization: Bearer` y deja el [`identidad_domain::ContextoAuth`] en las
/// extensiones de la petición. Aplica además el límite general por cliente (tenant).
pub async fn autenticar(
    State(estado): State<Estado>,
    mut peticion: Request,
    siguiente: Next,
) -> Response {
    let token = peticion
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let Some(token) = token else {
        return ErrorHttp::no_autenticado().into_response();
    };
    let Ok(contexto) = estado.tokens.validar(token) else {
        return ErrorHttp::no_autenticado().into_response();
    };
    if let Err(error) = limitar(&estado.limites.por_tenant, &contexto.tenant_id.to_string()) {
        return error.into_response();
    }
    tracing::Span::current().record("tenant_id", tracing::field::display(contexto.tenant_id));
    peticion.extensions_mut().insert(contexto);
    siguiente.run(peticion).await
}

/// Consume una unidad de la cuota de `clave` o devuelve 429 con `Retry-After`.
pub fn limitar(limitador: &DefaultKeyedRateLimiter<String>, clave: &str) -> Result<(), ErrorHttp> {
    limitador.check_key(&clave.to_owned()).map_err(|no| {
        let espera = no.wait_time_from(DefaultClock::default().now());
        ErrorHttp::demasiadas_peticiones(espera.as_secs() + 1)
    })
}

/// IP del cliente. Detrás de Caddy (`CONFIAR_PROXY=true`) se usa el último valor de
/// `X-Forwarded-For`, que es el que agrega el proxy; los anteriores los controla el
/// cliente y se ignoran.
#[must_use]
pub fn ip_cliente(
    cabeceras: &HeaderMap,
    conexion: Option<&ConnectInfo<SocketAddr>>,
    confiar_proxy: bool,
) -> String {
    if confiar_proxy
        && let Some(ip) = cabeceras
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .rfind(|v| !v.is_empty())
    {
        return ip.to_owned();
    }
    conexion.map_or_else(
        || "desconocida".to_owned(),
        |ConnectInfo(addr)| addr.ip().to_string(),
    )
}

/// IP del cliente como extractor (ver [`ip_cliente`]).
#[derive(Debug, Clone)]
pub struct IpCliente(pub String);

impl FromRequestParts<Estado> for IpCliente {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        partes: &mut Parts,
        estado: &Estado,
    ) -> Result<Self, Self::Rejection> {
        let conexion = partes.extensions.get::<ConnectInfo<SocketAddr>>();
        Ok(Self(ip_cliente(
            &partes.headers,
            conexion,
            estado.http.confiar_proxy,
        )))
    }
}

#[cfg(test)]
mod pruebas {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn ip_desde_proxy_usa_el_ultimo_valor() {
        let mut h = HeaderMap::new();
        h.append(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 2.2.2.2"),
        );
        h.append("x-forwarded-for", HeaderValue::from_static("3.3.3.3"));
        assert_eq!(ip_cliente(&h, None, true), "3.3.3.3");
        // Sin confiar en el proxy, la cabecera se ignora.
        let addr = ConnectInfo(SocketAddr::from(([9, 9, 9, 9], 1)));
        assert_eq!(ip_cliente(&h, Some(&addr), false), "9.9.9.9");
    }
}
