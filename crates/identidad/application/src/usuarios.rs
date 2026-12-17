use std::sync::Arc;

use auditoria_application::{AccionAuditoria, EventoAuditoria};
use identidad_domain::{
    ContextoAuth, Contrasena, Email, NombrePersona, Permiso, Rol, Telefono, Usuario,
};
use kernel::{ErrorAplicacion, Reloj, ResultadoApp, UsuarioId};
use serde_json::json;

use crate::{FabricaUowIdentidad, HasherContrasenas};

#[derive(Debug)]
pub struct ComandoCrearUsuario {
    pub email: String,
    pub nombre: String,
    pub telefono: Option<String>,
    pub rol: Rol,
    pub contrasena: String,
}

impl ComandoCrearUsuario {
    /// Valida los datos y arma el usuario (sin hash todavía).
    pub fn validar(
        self,
    ) -> ResultadoApp<(Email, NombrePersona, Option<Telefono>, Rol, Contrasena)> {
        let v = |e: identidad_domain::ErrorValor| ErrorAplicacion::Validacion(e.to_string());
        let email = Email::parse(&self.email).map_err(v)?;
        let nombre = NombrePersona::parse(&self.nombre).map_err(v)?;
        let telefono = self
            .telefono
            .as_deref()
            .map(Telefono::parse)
            .transpose()
            .map_err(v)?;
        let contrasena = Contrasena::nueva(self.contrasena).map_err(v)?;
        Ok((email, nombre, telefono, self.rol, contrasena))
    }
}

/// Gestión de usuarios dentro del cliente de quien hace la petición.
#[derive(Debug, Clone)]
pub struct ServicioUsuarios {
    pub fabrica: Arc<dyn FabricaUowIdentidad>,
    pub hasher: Arc<dyn HasherContrasenas>,
    pub reloj: Arc<dyn Reloj>,
}

impl ServicioUsuarios {
    /// Un admin_cliente crea operadores o recolectores en SU cliente (el del token).
    pub async fn crear(
        &self,
        ctx: &ContextoAuth,
        comando: ComandoCrearUsuario,
    ) -> ResultadoApp<Usuario> {
        ctx.exigir(Permiso::CrearUsuario)?;
        if !ctx.rol.puede_asignar(comando.rol) {
            return Err(ErrorAplicacion::Prohibido);
        }
        let (email, nombre, telefono, rol, contrasena) = comando.validar()?;
        let hash = self.hasher.hash(&contrasena).await?;
        let usuario = Usuario {
            id: UsuarioId::nuevo(),
            tenant_id: ctx.tenant_id,
            email,
            nombre,
            telefono,
            rol,
            hash_contrasena: hash,
            activo: true,
            intentos_fallidos: 0,
            bloqueado_hasta: None,
        };
        let mut uow = self.fabrica.iniciar(ctx.tenant_id).await?;
        uow.insertar_usuario(&usuario).await?;
        uow.registrar(
            EventoAuditoria::nuevo(
                ctx.tenant_id,
                self.reloj.ahora(),
                Some(ctx.usuario_id),
                AccionAuditoria::UsuarioCreado,
                "usuario",
                Some(usuario.id.como_uuid()),
            )
            .con_detalle(json!({ "rol": usuario.rol.as_str() })),
        )
        .await?;
        uow.confirmar().await?;
        Ok(usuario)
    }

    pub async fn listar(&self, ctx: &ContextoAuth) -> ResultadoApp<Vec<Usuario>> {
        ctx.exigir(Permiso::VerUsuarios)?;
        let mut uow = self.fabrica.iniciar(ctx.tenant_id).await?;
        uow.listar_usuarios().await
    }

    /// Devuelve `NoEncontrado` tanto si no existe como si es de otro cliente.
    pub async fn obtener(&self, ctx: &ContextoAuth, id: UsuarioId) -> ResultadoApp<Usuario> {
        ctx.exigir(Permiso::VerUsuarios)?;
        let mut uow = self.fabrica.iniciar(ctx.tenant_id).await?;
        uow.usuario(id).await?.ok_or(ErrorAplicacion::NoEncontrado)
    }
}
