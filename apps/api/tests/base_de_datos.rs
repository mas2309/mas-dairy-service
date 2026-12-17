//! MES-17: Row-Level Security, roles y auditoría, probados directamente contra
//! PostgreSQL con el rol de la aplicación.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod comun;

use comun::{App, NIT_A, NIT_B, crear_inquilino};
use kernel::TenantId;
use plataforma_db::TransaccionTenant;
use sqlx::Row;
use uuid::Uuid;

#[tokio::test]
async fn el_rol_de_la_app_no_tiene_bypassrls_ni_es_dueno_de_las_tablas() {
    let app = App::nueva().await;
    let fila =
        sqlx::query("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&app.base.app)
            .await
            .unwrap();
    assert!(!fila.get::<bool, _>("rolsuper"));
    assert!(!fila.get::<bool, _>("rolbypassrls"));

    let propias: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_tables WHERE schemaname = 'lacteos' AND tableowner = current_user",
    )
    .fetch_one(&app.base.app)
    .await
    .unwrap();
    assert_eq!(propias, 0);
}

#[tokio::test]
async fn rls_esta_habilitado_y_forzado_en_todas_las_tablas_con_tenant() {
    let app = App::nueva().await;
    let sin_rls: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'lacteos' AND c.relkind = 'r'
            AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity)",
    )
    .fetch_all(&app.base.admin)
    .await
    .unwrap();
    assert!(sin_rls.is_empty(), "tablas sin RLS forzado: {sin_rls:?}");
}

#[tokio::test]
async fn sin_tenant_fijado_no_se_ve_ninguna_fila() {
    let app = App::nueva().await;
    let sa = app.superadmin().await;
    crear_inquilino(&app, &sa, "a", NIT_A).await;
    for tabla in ["tenant", "usuario", "dispositivo", "sesion", "auditoria"] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {tabla}"))
            .fetch_one(&app.base.app)
            .await
            .unwrap();
        assert_eq!(n, 0, "{tabla} devolvió filas sin app.tenant_id");
    }
}

#[tokio::test]
async fn con_el_tenant_b_no_se_leen_ni_modifican_filas_de_a() {
    let app = App::nueva().await;
    let sa = app.superadmin().await;
    let a = crear_inquilino(&app, &sa, "a", NIT_A).await;
    let b = crear_inquilino(&app, &sa, "b", NIT_B).await;

    let mut tx = TransaccionTenant::iniciar(&app.base.app, TenantId::desde_uuid(b.tenant_id))
        .await
        .unwrap();
    // Consulta "olvidando" filtrar por tenant: RLS igual oculta las filas de A.
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT tenant_id FROM usuario")
        .fetch_all(tx.conexion())
        .await
        .unwrap();
    assert!(!ids.is_empty());
    assert!(ids.iter().all(|t| *t == b.tenant_id));

    let leidos: i64 = sqlx::query_scalar("SELECT count(*) FROM usuario WHERE id = $1")
        .bind(a.admin_id)
        .fetch_one(tx.conexion())
        .await
        .unwrap();
    assert_eq!(leidos, 0);

    let actualizados = sqlx::query("UPDATE usuario SET nombre = 'hackeado' WHERE id = $1")
        .bind(a.admin_id)
        .execute(tx.conexion())
        .await
        .unwrap()
        .rows_affected();
    assert_eq!(actualizados, 0);

    let revocados = sqlx::query("UPDATE dispositivo SET revocado_en = now() WHERE id = $1")
        .bind(a.dispositivo_id)
        .execute(tx.conexion())
        .await
        .unwrap()
        .rows_affected();
    assert_eq!(revocados, 0);

    // Insertar una fila a nombre de A desde B viola la política WITH CHECK.
    let insercion = sqlx::query(
        "INSERT INTO usuario (id, tenant_id, email, nombre, rol, hash_contrasena) VALUES ($1, $2, 'x@x.co', 'x', 'operador', 'x')",
    )
    .bind(Uuid::now_v7())
    .bind(a.tenant_id)
    .execute(tx.conexion())
    .await;
    assert!(
        insercion.is_err(),
        "RLS debió impedir insertar en otro tenant"
    );
}

#[tokio::test]
async fn la_app_no_puede_borrar_ni_modificar_la_auditoria() {
    let app = App::nueva().await;
    let sa = app.superadmin().await;
    let a = crear_inquilino(&app, &sa, "a", NIT_A).await;
    let tenant = TenantId::desde_uuid(a.tenant_id);

    for sql in [
        "UPDATE auditoria SET accion = 'x'",
        "DELETE FROM auditoria",
        "DELETE FROM usuario",
        "TRUNCATE auditoria",
    ] {
        let mut tx = TransaccionTenant::iniciar(&app.base.app, tenant)
            .await
            .unwrap();
        let r = sqlx::query(sql).execute(tx.conexion()).await;
        assert!(r.is_err(), "debió fallar: {sql}");
    }
    // Ni siquiera el superusuario puede modificar eventos (trigger de inmutabilidad).
    let r = sqlx::query("UPDATE auditoria SET accion = 'x'")
        .execute(&app.base.admin)
        .await;
    assert!(r.is_err());
}

#[tokio::test]
async fn la_auditoria_queda_encadenada_por_hash() {
    let app = App::nueva().await;
    let sa = app.superadmin().await;
    let a = crear_inquilino(&app, &sa, "a", NIT_A).await;

    let mut tx = TransaccionTenant::iniciar(&app.base.app, TenantId::desde_uuid(a.tenant_id))
        .await
        .unwrap();
    let filas = sqlx::query("SELECT accion, hash_anterior, hash FROM auditoria ORDER BY secuencia")
        .fetch_all(tx.conexion())
        .await
        .unwrap();
    let acciones: Vec<String> = filas.iter().map(|f| f.get("accion")).collect();
    for esperada in [
        "cliente_creado",
        "usuario_creado",
        "login_exitoso",
        "dispositivo_registrado",
    ] {
        assert!(
            acciones.iter().any(|a| a == esperada),
            "falta {esperada} en {acciones:?}"
        );
    }
    assert!(
        filas[0]
            .get::<Option<Vec<u8>>, _>("hash_anterior")
            .is_none()
    );
    for par in filas.windows(2) {
        let anterior: Vec<u8> = par[0].get("hash");
        let enlace: Option<Vec<u8>> = par[1].get("hash_anterior");
        assert_eq!(enlace.as_ref(), Some(&anterior));
        assert_eq!(anterior.len(), 32);
    }
}

#[tokio::test]
async fn las_busquedas_previas_al_tenant_solo_devuelven_identificadores() {
    let app = App::nueva().await;
    let sa = app.superadmin().await;
    let a = crear_inquilino(&app, &sa, "a", NIT_A).await;
    let fila = sqlx::query("SELECT * FROM lacteos.auth_usuario_por_email('admin@a.co')")
        .fetch_one(&app.base.app)
        .await
        .unwrap();
    assert_eq!(fila.columns().len(), 2);
    assert_eq!(fila.get::<Uuid, _>("tenant_id"), a.tenant_id);
    // La app no puede leer la tabla sin tenant, aunque sí usar la función.
    let directo: i64 =
        sqlx::query_scalar("SELECT count(*) FROM usuario WHERE email = 'admin@a.co'")
            .fetch_one(&app.base.app)
            .await
            .unwrap();
    assert_eq!(directo, 0);
}
