use axum::Json;
use serde_json::{Value, json};

/// Salud del proceso. No expone versión, dependencias ni detalles internos.
pub async fn salud() -> Json<Value> {
    Json(json!({ "estado": "ok" }))
}
