//! Casos de uso del módulo de clientes.
#![forbid(unsafe_code)]

use std::fmt::Debug;
use std::sync::Arc;

use auditoria_application::{AccionAuditoria, EventoAuditoria, RegistroAuditoria};
use clientes_domain::{Cliente, Nit, NombreCliente};
use identidad_application::{ComandoCrearUsuario, HasherContrasenas};
use identidad_domain::{ContextoAuth, Permiso, Rol, Usuario};
use kernel::{ErrorAplicacion, Reloj, ResultadoApp, TenantId, UsuarioId};
use serde_json::json;

#[async_trait::async_trait]
pub trait FabricaUowClientes: Send + Sync + Debug {
    async fn iniciar(&self, tenant: TenantId) -> ResultadoApp<Box<dyn UowClientes>>;
}

#[async_trait::async_trait]
pub trait UowClientes: RegistroAuditoria {
    async fn insertar_cliente(&mut self, cliente: &Cliente) -> ResultadoApp<()>;
    async fn insertar_usuario(&mut self, usuario: &Usuario) -> ResultadoApp<()>;
    async fn confirmar(self: Box<Self>) -> ResultadoApp<()>;
}

/// Datos para crear un cliente con su primer administrador.
#[derive(Debug)]
pub struct ComandoCrearCliente {
    pub nombre: String,
    pub nit: String,
    pub admin_email: String,
    pub admin_nombre: String,
    pub admin_telefono: Option<String>,
    pub admin_contrasena: String,
}

#[derive(Debug, Clone)]
pub struct ClienteCreado {
    pub cliente: Cliente,
    pub admin_id: UsuarioId,
}

#[derive(Debug, Clone)]
pub struct ServicioClientes {
    pub fabrica: Arc<dyn FabricaUowClientes>,
    pub hasher: Arc<dyn HasherContrasenas>,
    pub reloj: Arc<dyn Reloj>,
}

impl ServicioClientes {
    /// Solo el superadmin crea clientes. El cliente nace con un `admin_cliente`.
    pub async fn crear(
        &self,
        ctx: &ContextoAuth,
        comando: ComandoCrearCliente,
    ) -> ResultadoApp<ClienteCreado> {
        ctx.exigir(Permiso::CrearCliente)?;
        self.crear_con_rol(Some(ctx.usuario_id), comando, Rol::AdminCliente)
            .await
    }

    /// Crea el cliente de la plataforma con el primer superadmin. Solo lo invoca el
    /// comando de consola `api crear-superadmin`, nunca un endpoint HTTP.
    pub async fn crear_plataforma(
        &self,
        comando: ComandoCrearCliente,
    ) -> ResultadoApp<ClienteCreado> {
        self.crear_con_rol(None, comando, Rol::Superadmin).await
    }

    async fn crear_con_rol(
        &self,
        actor: Option<UsuarioId>,
        comando: ComandoCrearCliente,
        rol_admin: Rol,
    ) -> ResultadoApp<ClienteCreado> {
        let v = |e: clientes_domain::ErrorCliente| ErrorAplicacion::Validacion(e.to_string());
        let cliente = Cliente {
            id: TenantId::nuevo(),
            nombre: NombreCliente::parse(&comando.nombre).map_err(v)?,
            nit: Nit::parse(&comando.nit).map_err(v)?,
            activo: true,
        };
        let (email, nombre, telefono, rol, contrasena) = ComandoCrearUsuario {
            email: comando.admin_email,
            nombre: comando.admin_nombre,
            telefono: comando.admin_telefono,
            rol: rol_admin,
            contrasena: comando.admin_contrasena,
        }
        .validar()?;
        let admin = Usuario {
            id: UsuarioId::nuevo(),
            tenant_id: cliente.id,
            email,
            nombre,
            telefono,
            rol,
            hash_contrasena: self.hasher.hash(&contrasena).await?,
            activo: true,
            intentos_fallidos: 0,
            bloqueado_hasta: None,
        };

        // La transacción se abre con el tenant NUEVO: RLS solo deja insertar sus filas.
        let ahora = self.reloj.ahora();
        let mut uow = self.fabrica.iniciar(cliente.id).await?;
        uow.insertar_cliente(&cliente).await?;
        uow.insertar_usuario(&admin).await?;
        uow.registrar(
            EventoAuditoria::nuevo(
                cliente.id,
                ahora,
                actor,
                AccionAuditoria::ClienteCreado,
                "tenant",
                Some(cliente.id.como_uuid()),
            )
            .con_detalle(json!({ "nit": cliente.nit.como_texto() })),
        )
        .await?;
        uow.registrar(
            EventoAuditoria::nuevo(
                cliente.id,
                ahora,
                actor,
                AccionAuditoria::UsuarioCreado,
                "usuario",
                Some(admin.id.como_uuid()),
            )
            .con_detalle(json!({ "rol": admin.rol.as_str() })),
        )
        .await?;
        uow.confirmar().await?;
        Ok(ClienteCreado {
            cliente,
            admin_id: admin.id,
        })
    }
}
