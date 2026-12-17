//! Reglas de la arquitectura hexagonal, verificadas sobre el grafo real de dependencias
//! (incluidas las transitivas) con `cargo metadata`:
//!
//! 1. Un crate `*-domain` (y `kernel`) no puede depender de infraestructura: sqlx, axum,
//!    tokio, hyper, tower, reqwest... ni de crates de aplicación o adaptadores.
//! 2. Un crate `*-application` no puede depender de infraestructura ni de adaptadores.
//! 3. Todos los crates del workspace declaran `#![forbid(unsafe_code)]`.

#![allow(clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use cargo_metadata::{CargoOpt, DependencyKind, Metadata, MetadataCommand, Node, PackageId};

const INFRAESTRUCTURA: &[&str] = &[
    "sqlx",
    "sqlx-core",
    "sqlx-postgres",
    "axum",
    "axum-core",
    "tokio",
    "hyper",
    "tower",
    "tower-http",
    "reqwest",
    "jsonwebtoken",
    "argon2",
    "tracing-subscriber",
];

fn metadata() -> Metadata {
    let raiz = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    MetadataCommand::new()
        .manifest_path(raiz)
        .features(CargoOpt::AllFeatures)
        .exec()
        .expect("cargo metadata")
}

/// Dependencias normales (no dev ni build), transitivas, de un paquete.
fn dependencias_transitivas(meta: &Metadata, raiz: &PackageId) -> BTreeSet<String> {
    let resolve = meta.resolve.as_ref().expect("resolve");
    let nodos: HashMap<&PackageId, &Node> = resolve.nodes.iter().map(|n| (&n.id, n)).collect();
    let nombres: HashMap<&PackageId, &str> = meta
        .packages
        .iter()
        .map(|p| (&p.id, p.name.as_str()))
        .collect();
    let mut vistos = HashSet::new();
    let mut pendientes = vec![raiz];
    let mut resultado = BTreeSet::new();
    while let Some(id) = pendientes.pop() {
        if !vistos.insert(id) {
            continue;
        }
        for dep in &nodos[id].deps {
            let normal = dep
                .dep_kinds
                .iter()
                .any(|k| k.kind == DependencyKind::Normal);
            if normal {
                resultado.insert(nombres[&dep.pkg].to_owned());
                pendientes.push(&dep.pkg);
            }
        }
    }
    resultado
}

fn miembros(meta: &Metadata) -> Vec<(&str, &PackageId)> {
    meta.workspace_members
        .iter()
        .map(|id| {
            let p = meta.packages.iter().find(|p| &p.id == id).expect("paquete");
            (p.name.as_str(), id)
        })
        .collect()
}

#[test]
fn el_dominio_no_depende_de_infraestructura_ni_de_otras_capas() {
    let meta = metadata();
    let mut violaciones = Vec::new();
    for (nombre, id) in miembros(&meta) {
        if !(nombre.ends_with("-domain") || nombre == "kernel") {
            continue;
        }
        for dep in dependencias_transitivas(&meta, id) {
            if INFRAESTRUCTURA.contains(&dep.as_str())
                || dep.ends_with("-application")
                || dep.ends_with("-adapters")
                || dep == "plataforma-db"
            {
                violaciones.push(format!("{nombre} → {dep}"));
            }
        }
    }
    assert!(
        violaciones.is_empty(),
        "dependencias prohibidas en el dominio: {violaciones:#?}"
    );
}

#[test]
fn la_aplicacion_no_depende_de_infraestructura_ni_de_adaptadores() {
    let meta = metadata();
    let mut violaciones = Vec::new();
    for (nombre, id) in miembros(&meta) {
        if !nombre.ends_with("-application") {
            continue;
        }
        for dep in dependencias_transitivas(&meta, id) {
            if INFRAESTRUCTURA.contains(&dep.as_str())
                || dep.ends_with("-adapters")
                || dep == "plataforma-db"
            {
                violaciones.push(format!("{nombre} → {dep}"));
            }
        }
    }
    assert!(
        violaciones.is_empty(),
        "dependencias prohibidas en aplicación: {violaciones:#?}"
    );
}

#[test]
fn todos_los_crates_prohiben_unsafe() {
    let meta = metadata();
    let mut faltantes = Vec::new();
    for paquete in meta
        .packages
        .iter()
        .filter(|p| meta.workspace_members.contains(&p.id))
    {
        for objetivo in &paquete.targets {
            let es_raiz = objetivo.kind.iter().any(|k| {
                matches!(
                    k,
                    cargo_metadata::TargetKind::Lib | cargo_metadata::TargetKind::Bin
                )
            });
            if !es_raiz {
                continue;
            }
            let codigo = std::fs::read_to_string(&objetivo.src_path).expect("leer fuente");
            if !codigo.contains("#![forbid(unsafe_code)]") {
                faltantes.push(objetivo.src_path.to_string());
            }
        }
    }
    assert!(
        faltantes.is_empty(),
        "sin #![forbid(unsafe_code)]: {faltantes:#?}"
    );
}
