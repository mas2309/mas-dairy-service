//! Persistencia del módulo de identidad en PostgreSQL. Todas las consultas van dentro de
//! una [`TransaccionTenant`], así que RLS filtra por el tenant aunque una consulta olvide
//! hacerlo.

use auditoria_application::{EventoAuditoria, RegistroAuditoria};
use identidad_application::{BusquedaPreTenant, FabricaUowIdentidad, UowIdentidad};
use identidad_domain::{
    Dispositivo, Email, IdentificadorInstalacion, NombrePersona, Plataforma, Rol, Sesion, Telefono,
    TipoCliente, Usuario,
};
use kernel::{
    DispositivoId, ErrorAplicacion, FamiliaSesionId, ResultadoApp, SesionId, TenantId, UsuarioId,
};
use plataforma_db::{TransaccionTenant, a_error_app};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct FabricaUowPg {
    pool: PgPool,
}

impl FabricaUowPg {
    #[must_use]
    pub fn nueva(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait::async_trait]
impl FabricaUowIdentidad for FabricaUowPg {
    async fn iniciar(&self, tenant: TenantId) -> ResultadoApp<Box<dyn UowIdentidad>> {
        let tx = TransaccionTenant::iniciar(&self.pool, tenant)
            .await
            .map_err(a_error_app)?;
        Ok(Box::new(UowPg { tx }))
    }
}

#[derive(Debug)]
struct UowPg {
    tx: TransaccionTenant,
}

const COLUMNAS_USUARIO: &str = "id, tenant_id, email, nombre, telefono, rol, hash_contrasena, activo, intentos_fallidos, bloqueado_hasta";
const COLUMNAS_DISPOSITIVO: &str = "id, tenant_id, usuario_id, identificador, nombre, plataforma, registrado_en, ultimo_uso_en, revocado_en";
const COLUMNAS_SESION: &str = "id, tenant_id, usuario_id, dispositivo_id, familia_id, tipo_cliente, token_hash, expira_en, usado_en, revocado_en";

fn corrupto(campo: &str) -> ErrorAplicacion {
    ErrorAplicacion::infra(format!("dato inválido en la base de datos: {campo}"))
}

fn fila_usuario(f: &PgRow) -> ResultadoApp<Usuario> {
    let g = |e: sqlx::Error| ErrorAplicacion::infra(e);
    let telefono: Option<String> = f.try_get("telefono").map_err(g)?;
    let rol: String = f.try_get("rol").map_err(g)?;
    let intentos: i32 = f.try_get("intentos_fallidos").map_err(g)?;
    Ok(Usuario {
        id: UsuarioId::desde_uuid(f.try_get("id").map_err(g)?),
        tenant_id: TenantId::desde_uuid(f.try_get("tenant_id").map_err(g)?),
        email: Email::parse(f.try_get("email").map_err(g)?).map_err(|_| corrupto("email"))?,
        nombre: NombrePersona::parse(f.try_get("nombre").map_err(g)?)
            .map_err(|_| corrupto("nombre"))?,
        telefono: telefono
            .as_deref()
            .map(Telefono::parse)
            .transpose()
            .map_err(|_| corrupto("telefono"))?,
        rol: rol.parse::<Rol>().map_err(|_| corrupto("rol"))?,
        hash_contrasena: f.try_get("hash_contrasena").map_err(g)?,
        activo: f.try_get("activo").map_err(g)?,
        intentos_fallidos: u32::try_from(intentos).map_err(|_| corrupto("intentos_fallidos"))?,
        bloqueado_hasta: f.try_get("bloqueado_hasta").map_err(g)?,
    })
}

fn fila_dispositivo(f: &PgRow) -> ResultadoApp<Dispositivo> {
    let g = |e: sqlx::Error| ErrorAplicacion::infra(e);
    let plataforma: String = f.try_get("plataforma").map_err(g)?;
    let identificador: String = f.try_get("identificador").map_err(g)?;
    Ok(Dispositivo {
        id: DispositivoId::desde_uuid(f.try_get("id").map_err(g)?),
        tenant_id: TenantId::desde_uuid(f.try_get("tenant_id").map_err(g)?),
        usuario_id: UsuarioId::desde_uuid(f.try_get("usuario_id").map_err(g)?),
        identificador: IdentificadorInstalacion::parse(&identificador)
            .map_err(|_| corrupto("identificador"))?,
        nombre: f.try_get("nombre").map_err(g)?,
        plataforma: Plataforma::parse(&plataforma).map_err(|_| corrupto("plataforma"))?,
        registrado_en: f.try_get("registrado_en").map_err(g)?,
        ultimo_uso_en: f.try_get("ultimo_uso_en").map_err(g)?,
        revocado_en: f.try_get("revocado_en").map_err(g)?,
    })
}

fn fila_sesion(f: &PgRow) -> ResultadoApp<Sesion> {
    let g = |e: sqlx::Error| ErrorAplicacion::infra(e);
    let tipo: String = f.try_get("tipo_cliente").map_err(g)?;
    let dispositivo: Option<Uuid> = f.try_get("dispositivo_id").map_err(g)?;
    Ok(Sesion {
        id: SesionId::desde_uuid(f.try_get("id").map_err(g)?),
        tenant_id: TenantId::desde_uuid(f.try_get("tenant_id").map_err(g)?),
        usuario_id: UsuarioId::desde_uuid(f.try_get("usuario_id").map_err(g)?),
        dispositivo_id: dispositivo.map(DispositivoId::desde_uuid),
        familia_id: FamiliaSesionId::desde_uuid(f.try_get("familia_id").map_err(g)?),
        tipo_cliente: TipoCliente::parse(&tipo).ok_or_else(|| corrupto("tipo_cliente"))?,
        token_hash: f.try_get("token_hash").map_err(g)?,
        expira_en: f.try_get("expira_en").map_err(g)?,
        usado_en: f.try_get("usado_en").map_err(g)?,
        revocado_en: f.try_get("revocado_en").map_err(g)?,
    })
}

/// Inserta un usuario. Es público para que otros módulos (clientes) lo reutilicen dentro
/// de su propia transacción.
pub async fn insertar_usuario(conexion: &mut PgConnection, u: &Usuario) -> ResultadoApp<()> {
    sqlx::query(
        "INSERT INTO usuario (id, tenant_id, email, nombre, telefono, rol, hash_contrasena, activo)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(u.id.como_uuid())
    .bind(u.tenant_id.como_uuid())
    .bind(u.email.as_str())
    .bind(u.nombre.as_str())
    .bind(u.telefono.as_ref().map(Telefono::as_str))
    .bind(u.rol.as_str())
    .bind(&u.hash_contrasena)
    .bind(u.activo)
    .execute(conexion)
    .await
    .map_err(a_error_app)?;
    Ok(())
}

#[async_trait::async_trait]
impl RegistroAuditoria for UowPg {
    async fn registrar(&mut self, evento: EventoAuditoria) -> ResultadoApp<()> {
        auditoria_adapters::insertar(self.tx.conexion(), &evento)
            .await
            .map_err(a_error_app)
    }
}

#[async_trait::async_trait]
impl UowIdentidad for UowPg {
    async fn usuario(&mut self, id: UsuarioId) -> ResultadoApp<Option<Usuario>> {
        let sql = format!("SELECT {COLUMNAS_USUARIO} FROM usuario WHERE id = $1");
        let fila = sqlx::query(&sql)
            .bind(id.como_uuid())
            .fetch_optional(self.tx.conexion())
            .await
            .map_err(a_error_app)?;
        fila.as_ref().map(fila_usuario).transpose()
    }

    async fn usuario_para_actualizar(&mut self, id: UsuarioId) -> ResultadoApp<Option<Usuario>> {
        let sql = format!("SELECT {COLUMNAS_USUARIO} FROM usuario WHERE id = $1 FOR UPDATE");
        let fila = sqlx::query(&sql)
            .bind(id.como_uuid())
            .fetch_optional(self.tx.conexion())
            .await
            .map_err(a_error_app)?;
        fila.as_ref().map(fila_usuario).transpose()
    }

    async fn listar_usuarios(&mut self) -> ResultadoApp<Vec<Usuario>> {
        let sql = format!("SELECT {COLUMNAS_USUARIO} FROM usuario ORDER BY nombre, id LIMIT 1000");
        let filas = sqlx::query(&sql)
            .fetch_all(self.tx.conexion())
            .await
            .map_err(a_error_app)?;
        filas.iter().map(fila_usuario).collect()
    }

    async fn insertar_usuario(&mut self, usuario: &Usuario) -> ResultadoApp<()> {
        insertar_usuario(self.tx.conexion(), usuario).await
    }

    async fn guardar_estado_login(&mut self, u: &Usuario) -> ResultadoApp<()> {
        sqlx::query(
            "UPDATE usuario SET intentos_fallidos = $2, bloqueado_hasta = $3 WHERE id = $1",
        )
        .bind(u.id.como_uuid())
        .bind(i32::try_from(u.intentos_fallidos).unwrap_or(i32::MAX))
        .bind(u.bloqueado_hasta)
        .execute(self.tx.conexion())
        .await
        .map_err(a_error_app)?;
        Ok(())
    }

    async fn dispositivo(&mut self, id: DispositivoId) -> ResultadoApp<Option<Dispositivo>> {
        let sql = format!("SELECT {COLUMNAS_DISPOSITIVO} FROM dispositivo WHERE id = $1");
        let fila = sqlx::query(&sql)
            .bind(id.como_uuid())
            .fetch_optional(self.tx.conexion())
            .await
            .map_err(a_error_app)?;
        fila.as_ref().map(fila_dispositivo).transpose()
    }

    async fn dispositivo_por_identificador(
        &mut self,
        usuario: UsuarioId,
        identificador: &IdentificadorInstalacion,
    ) -> ResultadoApp<Option<Dispositivo>> {
        let sql = format!(
            "SELECT {COLUMNAS_DISPOSITIVO} FROM dispositivo WHERE usuario_id = $1 AND identificador = $2"
        );
        let fila = sqlx::query(&sql)
            .bind(usuario.como_uuid())
            .bind(identificador.as_str())
            .fetch_optional(self.tx.conexion())
            .await
            .map_err(a_error_app)?;
        fila.as_ref().map(fila_dispositivo).transpose()
    }

    async fn listar_dispositivos(&mut self) -> ResultadoApp<Vec<Dispositivo>> {
        let sql = format!(
            "SELECT {COLUMNAS_DISPOSITIVO} FROM dispositivo ORDER BY registrado_en DESC LIMIT 1000"
        );
        let filas = sqlx::query(&sql)
            .fetch_all(self.tx.conexion())
            .await
            .map_err(a_error_app)?;
        filas.iter().map(fila_dispositivo).collect()
    }

    async fn insertar_dispositivo(&mut self, d: &Dispositivo) -> ResultadoApp<()> {
        sqlx::query(
            "INSERT INTO dispositivo (id, tenant_id, usuario_id, identificador, nombre, plataforma, registrado_en, ultimo_uso_en)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(d.id.como_uuid())
        .bind(d.tenant_id.como_uuid())
        .bind(d.usuario_id.como_uuid())
        .bind(d.identificador.as_str())
        .bind(d.nombre.as_deref())
        .bind(d.plataforma.as_str())
        .bind(d.registrado_en)
        .bind(d.ultimo_uso_en)
        .execute(self.tx.conexion())
        .await
        .map_err(a_error_app)?;
        Ok(())
    }

    async fn marcar_uso_dispositivo(
        &mut self,
        id: DispositivoId,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<()> {
        sqlx::query("UPDATE dispositivo SET ultimo_uso_en = $2 WHERE id = $1")
            .bind(id.como_uuid())
            .bind(ahora)
            .execute(self.tx.conexion())
            .await
            .map_err(a_error_app)?;
        Ok(())
    }

    async fn revocar_dispositivo(
        &mut self,
        id: DispositivoId,
        por: UsuarioId,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<()> {
        sqlx::query("UPDATE dispositivo SET revocado_en = $2, revocado_por = $3 WHERE id = $1 AND revocado_en IS NULL")
            .bind(id.como_uuid())
            .bind(ahora)
            .bind(por.como_uuid())
            .execute(self.tx.conexion())
            .await
            .map_err(a_error_app)?;
        Ok(())
    }

    async fn revocar_sesiones_dispositivo(
        &mut self,
        id: DispositivoId,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<()> {
        sqlx::query(
            "UPDATE sesion SET revocado_en = $2 WHERE dispositivo_id = $1 AND revocado_en IS NULL",
        )
        .bind(id.como_uuid())
        .bind(ahora)
        .execute(self.tx.conexion())
        .await
        .map_err(a_error_app)?;
        Ok(())
    }

    async fn insertar_sesion(&mut self, s: &Sesion) -> ResultadoApp<()> {
        sqlx::query(
            "INSERT INTO sesion (id, tenant_id, usuario_id, dispositivo_id, familia_id, tipo_cliente, token_hash, expira_en)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(s.id.como_uuid())
        .bind(s.tenant_id.como_uuid())
        .bind(s.usuario_id.como_uuid())
        .bind(s.dispositivo_id.map(|d| d.como_uuid()))
        .bind(s.familia_id.como_uuid())
        .bind(s.tipo_cliente.as_str())
        .bind(&s.token_hash)
        .bind(s.expira_en)
        .execute(self.tx.conexion())
        .await
        .map_err(a_error_app)?;
        Ok(())
    }

    async fn sesion_por_hash_para_actualizar(
        &mut self,
        hash: &[u8],
    ) -> ResultadoApp<Option<Sesion>> {
        let sql = format!("SELECT {COLUMNAS_SESION} FROM sesion WHERE token_hash = $1 FOR UPDATE");
        let fila = sqlx::query(&sql)
            .bind(hash)
            .fetch_optional(self.tx.conexion())
            .await
            .map_err(a_error_app)?;
        fila.as_ref().map(fila_sesion).transpose()
    }

    async fn marcar_sesion_usada(
        &mut self,
        id: SesionId,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<()> {
        sqlx::query("UPDATE sesion SET usado_en = $2 WHERE id = $1")
            .bind(id.como_uuid())
            .bind(ahora)
            .execute(self.tx.conexion())
            .await
            .map_err(a_error_app)?;
        Ok(())
    }

    async fn revocar_familia(
        &mut self,
        familia: FamiliaSesionId,
        ahora: OffsetDateTime,
    ) -> ResultadoApp<()> {
        sqlx::query(
            "UPDATE sesion SET revocado_en = $2 WHERE familia_id = $1 AND revocado_en IS NULL",
        )
        .bind(familia.como_uuid())
        .bind(ahora)
        .execute(self.tx.conexion())
        .await
        .map_err(a_error_app)?;
        Ok(())
    }

    async fn confirmar(self: Box<Self>) -> ResultadoApp<()> {
        self.tx.confirmar().await.map_err(a_error_app)
    }
}

/// Búsquedas previas al tenant mediante las funciones `SECURITY DEFINER` de la base de
/// datos, que solo devuelven identificadores.
#[derive(Debug, Clone)]
pub struct BusquedaPg {
    pool: PgPool,
}

impl BusquedaPg {
    #[must_use]
    pub fn nueva(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait::async_trait]
impl BusquedaPreTenant for BusquedaPg {
    async fn usuario_por_email(
        &self,
        email: &Email,
    ) -> ResultadoApp<Option<(TenantId, UsuarioId)>> {
        let fila: Option<(Uuid, Uuid)> =
            sqlx::query_as("SELECT tenant_id, usuario_id FROM lacteos.auth_usuario_por_email($1)")
                .bind(email.as_str())
                .fetch_optional(&self.pool)
                .await
                .map_err(a_error_app)?;
        Ok(fila.map(|(t, u)| (TenantId::desde_uuid(t), UsuarioId::desde_uuid(u))))
    }

    async fn tenant_por_refresh(&self, hash: &[u8]) -> ResultadoApp<Option<TenantId>> {
        let tenant: Option<Uuid> = sqlx::query_scalar("SELECT lacteos.auth_tenant_por_refresh($1)")
            .bind(hash)
            .fetch_one(&self.pool)
            .await
            .map_err(a_error_app)?;
        Ok(tenant.map(TenantId::desde_uuid))
    }
}
