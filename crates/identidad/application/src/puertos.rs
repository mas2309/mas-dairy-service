use std::fmt::Debug;

use auditoria_application::RegistroAuditoria;
use identidad_domain::{
    ContextoAuth, Contrasena, Dispositivo, Email, IdentificadorInstalacion, Sesion, Usuario,
};
use kernel::{DispositivoId, FamiliaSesionId, ResultadoApp, SesionId, TenantId, UsuarioId};
use time::OffsetDateTime;

/// Hash de contraseñas (Argon2id en el adaptador).
#[async_trait::async_trait]
pub trait HasherContrasenas: Send + Sync + Debug {
    async fn hash(&self, contrasena: &Contrasena) -> ResultadoApp<String>;
    async fn verificar(&self, contrasena: &Contrasena, hash: &str) -> ResultadoApp<bool>;
    /// Hace el mismo trabajo que una verificación real, para que la respuesta tarde lo
    /// mismo exista o no el usuario.
    async fn verificacion_simulada(&self, contrasena: &Contrasena);
}

/// Token de acceso firmado.
#[derive(Debug, Clone)]
pub struct TokenAcceso {
    pub token: String,
    pub expira_en_segundos: i64,
}

/// Emisión y validación de tokens de acceso (JWT EdDSA en el adaptador).
pub trait EmisorTokens: Send + Sync + Debug {
    fn emitir(&self, contexto: &ContextoAuth, ahora: OffsetDateTime) -> ResultadoApp<TokenAcceso>;
    fn validar(&self, token: &str) -> ResultadoApp<ContextoAuth>;
}

/// Refresh tokens opacos: se entregan en claro una sola vez y se guardan como hash.
pub trait GeneradorRefresh: Send + Sync + Debug {
    fn generar(&self) -> ResultadoApp<String>;
    fn hash(&self, token: &str) -> Vec<u8>;
}

/// Búsquedas que ocurren antes de conocer el tenant (login y refresh).
#[async_trait::async_trait]
pub trait BusquedaPreTenant: Send + Sync + Debug {
    async fn usuario_por_email(&self, email: &Email)
    -> ResultadoApp<Option<(TenantId, UsuarioId)>>;
    async fn tenant_por_refresh(&self, hash: &[u8]) -> ResultadoApp<Option<TenantId>>;
}

/// Abre una unidad de trabajo (transacción) ligada a un tenant.
#[async_trait::async_trait]
pub trait FabricaUowIdentidad: Send + Sync + Debug {
    async fn iniciar(&self, tenant: TenantId) -> ResultadoApp<Box<dyn UowIdentidad>>;
}

/// Operaciones de persistencia del módulo dentro de una transacción. Todo lo que no se
/// confirme con [`UowIdentidad::confirmar`] se deshace.
#[async_trait::async_trait]
pub trait UowIdentidad: RegistroAuditoria {
    async fn usuario(&mut self, id: UsuarioId) -> ResultadoApp<Option<Usuario>>;
    /// Igual que `usuario` pero bloquea la fila (`FOR UPDATE`).
    async fn usuario_para_actualizar(&mut self, id: UsuarioId) -> ResultadoApp<Option<Usuario>>;
    async fn listar_usuarios(&mut self) -> ResultadoApp<Vec<Usuario>>;
    async fn insertar_usuario(&mut self, usuario: &Usuario) -> ResultadoApp<()>;
    async fn guardar_estado_login(&mut self, usuario: &Usuario) -> ResultadoApp<()>;

    async fn dispositivo(&mut self, id: DispositivoId) -> ResultadoApp<Option<Dispositivo>>;
    async fn dispositivo_por_identificador(
        &mut self,
        usuario: UsuarioId,
        identificador: &IdentificadorInstalacion,
    ) -> ResultadoApp<Option<Dispositivo>>;
    async fn listar_dispositivos(&mut self) -> ResultadoApp<Vec<Dispositivo>>;
    async fn insertar_dispositivo(&mut self, dispositivo: &Dispositivo) -> ResultadoApp<()>;
    async fn marcar_uso_dispositivo(
        &mut self,
        id: DispositivoId,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<()>;
    async fn revocar_dispositivo(
        &mut self,
        id: DispositivoId,
        por: UsuarioId,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<()>;
    async fn revocar_sesiones_dispositivo(
        &mut self,
        id: DispositivoId,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<()>;

    async fn insertar_sesion(&mut self, sesion: &Sesion) -> ResultadoApp<()>;
    async fn sesion_por_hash_para_actualizar(
        &mut self,
        hash: &[u8],
    ) -> ResultadoApp<Option<Sesion>>;
    async fn marcar_sesion_usada(
        &mut self,
        id: SesionId,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<()>;
    async fn revocar_familia(
        &mut self,
        familia: FamiliaSesionId,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<()>;

    async fn confirmar(self: Box<Self>) -> ResultadoApp<()>;
}
