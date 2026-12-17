use std::sync::Arc;

use auditoria_application::{AccionAuditoria, EventoAuditoria};
use identidad_domain::{
    ContextoAuth, Contrasena, DatosDispositivo, Dispositivo, Email, PoliticaBloqueo, Sesion,
    TipoCliente, Usuario,
};
use kernel::{DispositivoId, ErrorAplicacion, FamiliaSesionId, Reloj, ResultadoApp, SesionId};
use serde_json::json;
use time::OffsetDateTime;

use crate::{
    BusquedaPreTenant, EmisorTokens, FabricaUowIdentidad, GeneradorRefresh, HasherContrasenas,
    TokenAcceso, UowIdentidad,
};

/// Datos de un intento de inicio de sesión.
#[derive(Debug)]
pub struct ComandoLogin {
    pub email: String,
    pub contrasena: String,
    pub tipo_cliente: TipoCliente,
    /// Obligatorio en móvil, prohibido en web.
    pub dispositivo: Option<DatosDispositivo>,
}

/// Resultado de un login o refresh exitoso.
#[derive(Debug)]
pub struct TokensEmitidos {
    pub acceso: TokenAcceso,
    pub refresh: String,
    pub refresh_expira_en: OffsetDateTime,
    pub tipo_cliente: TipoCliente,
    pub contexto: ContextoAuth,
}

/// Inicio de sesión, renovación (refresh rotativo) y cierre de sesión.
#[derive(Debug, Clone)]
pub struct ServicioAutenticacion {
    pub fabrica: Arc<dyn FabricaUowIdentidad>,
    pub busqueda: Arc<dyn BusquedaPreTenant>,
    pub hasher: Arc<dyn HasherContrasenas>,
    pub tokens: Arc<dyn EmisorTokens>,
    pub refresh: Arc<dyn GeneradorRefresh>,
    pub reloj: Arc<dyn Reloj>,
    pub politica: PoliticaBloqueo,
}

impl ServicioAutenticacion {
    /// Inicia sesión. Cualquier falla de credenciales devuelve el mismo error genérico.
    pub async fn login(&self, comando: ComandoLogin) -> ResultadoApp<TokensEmitidos> {
        match (comando.tipo_cliente, &comando.dispositivo) {
            (TipoCliente::Movil, None) => {
                return Err(ErrorAplicacion::Validacion(
                    "el login móvil requiere el dispositivo".into(),
                ));
            }
            (TipoCliente::Web, Some(_)) => {
                return Err(ErrorAplicacion::Validacion(
                    "el login web no admite dispositivo".into(),
                ));
            }
            _ => {}
        }
        let Some(contrasena) = Contrasena::para_verificar(comando.contrasena) else {
            return Err(ErrorAplicacion::CredencialesInvalidas);
        };
        let Ok(email) = Email::parse(&comando.email) else {
            self.hasher.verificacion_simulada(&contrasena).await;
            return Err(ErrorAplicacion::CredencialesInvalidas);
        };
        let Some((tenant, usuario_id)) = self.busqueda.usuario_por_email(&email).await? else {
            self.hasher.verificacion_simulada(&contrasena).await;
            return Err(ErrorAplicacion::CredencialesInvalidas);
        };

        let ahora = self.reloj.ahora();
        let mut uow = self.fabrica.iniciar(tenant).await?;
        let mut usuario = match self
            .verificar_credenciales(uow.as_mut(), usuario_id, &contrasena, ahora)
            .await?
        {
            Ok(usuario) => usuario,
            Err(error) => {
                uow.confirmar().await?;
                return Err(error);
            }
        };

        if usuario.intentos_fallidos > 0 || usuario.bloqueado_hasta.is_some() {
            usuario.registrar_exito();
            uow.guardar_estado_login(&usuario).await?;
        }

        let dispositivo_id = match comando.dispositivo {
            Some(datos) => match self
                .dispositivo_para_login(uow.as_mut(), &usuario, datos, ahora)
                .await?
            {
                Ok(id) => Some(id),
                Err(error) => {
                    uow.confirmar().await?;
                    return Err(error);
                }
            },
            None => None,
        };

        let contexto = ContextoAuth {
            usuario_id: usuario.id,
            tenant_id: tenant,
            rol: usuario.rol,
            dispositivo_id,
        };
        let (refresh, sesion) = self.nueva_sesion(
            &contexto,
            FamiliaSesionId::nuevo(),
            comando.tipo_cliente,
            ahora,
        )?;
        uow.insertar_sesion(&sesion).await?;
        uow.registrar(
            EventoAuditoria::nuevo(
                tenant,
                ahora,
                Some(usuario.id),
                AccionAuditoria::LoginExitoso,
                "usuario",
                Some(usuario.id.como_uuid()),
            )
            .con_detalle(json!({
                "cliente": comando.tipo_cliente.as_str(),
                "dispositivo_id": dispositivo_id.map(|d| d.to_string()),
            })),
        )
        .await?;
        uow.confirmar().await?;

        let acceso = self.tokens.emitir(&contexto, ahora)?;
        Ok(TokensEmitidos {
            acceso,
            refresh,
            refresh_expira_en: sesion.expira_en,
            tipo_cliente: comando.tipo_cliente,
            contexto,
        })
    }

    /// Verifica la contraseña y el estado del usuario. El error interno (no `?`) indica
    /// que el login se rechaza pero la transacción (bloqueo y auditoría) sí se confirma.
    async fn verificar_credenciales(
        &self,
        uow: &mut dyn UowIdentidad,
        usuario_id: kernel::UsuarioId,
        contrasena: &Contrasena,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<Result<Usuario, ErrorAplicacion>> {
        let Some(mut usuario) = uow.usuario_para_actualizar(usuario_id).await? else {
            self.hasher.verificacion_simulada(contrasena).await;
            return Ok(Err(ErrorAplicacion::CredencialesInvalidas));
        };

        if !usuario.activo || usuario.esta_bloqueado(ahora) {
            self.hasher.verificacion_simulada(contrasena).await;
            let motivo = if usuario.activo {
                "bloqueado"
            } else {
                "inactivo"
            };
            uow.registrar(
                EventoAuditoria::nuevo(
                    usuario.tenant_id,
                    ahora,
                    Some(usuario.id),
                    AccionAuditoria::LoginFallido,
                    "usuario",
                    Some(usuario.id.como_uuid()),
                )
                .con_detalle(json!({ "motivo": motivo })),
            )
            .await?;
            return Ok(Err(ErrorAplicacion::CredencialesInvalidas));
        }

        if !self
            .hasher
            .verificar(contrasena, &usuario.hash_contrasena)
            .await?
        {
            let quedo_bloqueado = usuario.registrar_fallo(ahora, &self.politica);
            uow.guardar_estado_login(&usuario).await?;
            uow.registrar(
                EventoAuditoria::nuevo(
                    usuario.tenant_id,
                    ahora,
                    Some(usuario.id),
                    AccionAuditoria::LoginFallido,
                    "usuario",
                    Some(usuario.id.como_uuid()),
                )
                .con_detalle(
                    json!({ "motivo": "contrasena", "intentos": usuario.intentos_fallidos }),
                ),
            )
            .await?;
            if quedo_bloqueado {
                uow.registrar(
                    EventoAuditoria::nuevo(
                        usuario.tenant_id,
                        ahora,
                        Some(usuario.id),
                        AccionAuditoria::UsuarioBloqueado,
                        "usuario",
                        Some(usuario.id.como_uuid()),
                    )
                    .con_detalle(
                        json!({ "hasta": usuario.bloqueado_hasta.map(OffsetDateTime::unix_timestamp) }),
                    ),
                )
                .await?;
            }
            return Ok(Err(ErrorAplicacion::CredencialesInvalidas));
        }

        Ok(Ok(usuario))
    }

    /// Registra o reconoce el dispositivo. El error interno (no `?`) indica que el login
    /// debe rechazarse pero la transacción (auditoría) sí debe confirmarse.
    async fn dispositivo_para_login(
        &self,
        uow: &mut dyn UowIdentidad,
        usuario: &Usuario,
        datos: DatosDispositivo,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<Result<DispositivoId, ErrorAplicacion>> {
        if let Some(existente) = uow
            .dispositivo_por_identificador(usuario.id, &datos.identificador)
            .await?
        {
            if existente.esta_revocado() {
                uow.registrar(
                    EventoAuditoria::nuevo(
                        usuario.tenant_id,
                        ahora,
                        Some(usuario.id),
                        AccionAuditoria::LoginFallido,
                        "dispositivo",
                        Some(existente.id.como_uuid()),
                    )
                    .con_detalle(json!({ "motivo": "dispositivo_revocado" })),
                )
                .await?;
                return Ok(Err(ErrorAplicacion::DispositivoRevocado));
            }
            uow.marcar_uso_dispositivo(existente.id, ahora).await?;
            return Ok(Ok(existente.id));
        }
        let dispositivo = Dispositivo {
            id: DispositivoId::nuevo(),
            tenant_id: usuario.tenant_id,
            usuario_id: usuario.id,
            identificador: datos.identificador,
            nombre: datos.nombre,
            plataforma: datos.plataforma,
            registrado_en: ahora,
            ultimo_uso_en: ahora,
            revocado_en: None,
        };
        uow.insertar_dispositivo(&dispositivo).await?;
        uow.registrar(
            EventoAuditoria::nuevo(
                usuario.tenant_id,
                ahora,
                Some(usuario.id),
                AccionAuditoria::DispositivoRegistrado,
                "dispositivo",
                Some(dispositivo.id.como_uuid()),
            )
            .con_detalle(json!({ "plataforma": dispositivo.plataforma.as_str() })),
        )
        .await?;
        Ok(Ok(dispositivo.id))
    }

    fn nueva_sesion(
        &self,
        contexto: &ContextoAuth,
        familia: FamiliaSesionId,
        tipo: TipoCliente,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<(String, Sesion)> {
        let token = self.refresh.generar()?;
        let sesion = Sesion {
            id: SesionId::nuevo(),
            tenant_id: contexto.tenant_id,
            usuario_id: contexto.usuario_id,
            dispositivo_id: contexto.dispositivo_id,
            familia_id: familia,
            tipo_cliente: tipo,
            token_hash: self.refresh.hash(&token),
            expira_en: ahora + tipo.vida_refresh(),
            usado_en: None,
            revocado_en: None,
        };
        Ok((token, sesion))
    }

    /// Renueva la sesión. El refresh token usado queda inválido; si alguien vuelve a
    /// presentarlo se revoca toda la familia (posible robo del token).
    pub async fn renovar(&self, refresh: &str) -> ResultadoApp<TokensEmitidos> {
        let hash = self.refresh.hash(refresh);
        let Some(tenant) = self.busqueda.tenant_por_refresh(&hash).await? else {
            return Err(ErrorAplicacion::SesionInvalida);
        };
        let ahora = self.reloj.ahora();
        let mut uow = self.fabrica.iniciar(tenant).await?;
        let Some(sesion) = uow.sesion_por_hash_para_actualizar(&hash).await? else {
            return Err(ErrorAplicacion::SesionInvalida);
        };

        // Primero el dispositivo: si fue revocado, la app debe enterarse para borrar sus
        // datos, aunque sus sesiones ya estén revocadas.
        if let Some(dispositivo_id) = sesion.dispositivo_id {
            let revocado = uow
                .dispositivo(dispositivo_id)
                .await?
                .is_none_or(|d| d.esta_revocado());
            if revocado {
                uow.revocar_familia(sesion.familia_id, ahora).await?;
                uow.confirmar().await?;
                return Err(ErrorAplicacion::DispositivoRevocado);
            }
        }

        if sesion.es_reutilizacion() {
            uow.revocar_familia(sesion.familia_id, ahora).await?;
            uow.registrar(EventoAuditoria::nuevo(
                tenant,
                ahora,
                Some(sesion.usuario_id),
                AccionAuditoria::RefreshReutilizado,
                "sesion",
                Some(sesion.familia_id.como_uuid()),
            ))
            .await?;
            uow.confirmar().await?;
            tracing::warn!(familia = %sesion.familia_id, "refresh token reutilizado: familia revocada");
            return Err(ErrorAplicacion::SesionInvalida);
        }
        if sesion.vencida(ahora) {
            return Err(ErrorAplicacion::SesionInvalida);
        }

        let usuario = uow.usuario(sesion.usuario_id).await?;
        let Some(usuario) = usuario.filter(|u| u.activo) else {
            uow.revocar_familia(sesion.familia_id, ahora).await?;
            uow.confirmar().await?;
            return Err(ErrorAplicacion::SesionInvalida);
        };

        if let Some(dispositivo_id) = sesion.dispositivo_id {
            uow.marcar_uso_dispositivo(dispositivo_id, ahora).await?;
        }

        uow.marcar_sesion_usada(sesion.id, ahora).await?;
        let contexto = ContextoAuth {
            usuario_id: usuario.id,
            tenant_id: tenant,
            rol: usuario.rol,
            dispositivo_id: sesion.dispositivo_id,
        };
        let (token_nuevo, sesion_nueva) =
            self.nueva_sesion(&contexto, sesion.familia_id, sesion.tipo_cliente, ahora)?;
        uow.insertar_sesion(&sesion_nueva).await?;
        uow.confirmar().await?;

        let acceso = self.tokens.emitir(&contexto, ahora)?;
        Ok(TokensEmitidos {
            acceso,
            refresh: token_nuevo,
            refresh_expira_en: sesion_nueva.expira_en,
            tipo_cliente: sesion.tipo_cliente,
            contexto,
        })
    }

    /// Cierra la sesión revocando toda la familia del refresh token. Es idempotente: un
    /// token desconocido no produce error.
    pub async fn cerrar(&self, refresh: &str) -> ResultadoApp<()> {
        let hash = self.refresh.hash(refresh);
        let Some(tenant) = self.busqueda.tenant_por_refresh(&hash).await? else {
            return Ok(());
        };
        let ahora = self.reloj.ahora();
        let mut uow = self.fabrica.iniciar(tenant).await?;
        let Some(sesion) = uow.sesion_por_hash_para_actualizar(&hash).await? else {
            return Ok(());
        };
        uow.revocar_familia(sesion.familia_id, ahora).await?;
        uow.registrar(EventoAuditoria::nuevo(
            tenant,
            ahora,
            Some(sesion.usuario_id),
            AccionAuditoria::SesionCerrada,
            "sesion",
            Some(sesion.familia_id.como_uuid()),
        ))
        .await?;
        uow.confirmar().await
    }
}
