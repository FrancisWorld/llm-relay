//! Operational endpoints: models, health, metrics, audit, usage and reload.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use http::{HeaderMap, StatusCode, header};
use serde::Deserialize;
use serde_json::{Value, json};

use super::auth::{authenticate, require_admin};
use crate::audit::AuditQuery;
use crate::error::ApiError;
use crate::gateway::{App, ReloadResult};

/// `GET /v1/models`: the models the calling tenant may use.
pub async fn models(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let snap = app.snapshot();
    let tenant = authenticate(&snap, &headers)?;
    let mut names: Vec<&str> = snap
        .models
        .keys()
        .map(String::as_str)
        .filter(|m| {
            tenant.allowed_models.is_empty() || tenant.allowed_models.iter().any(|a| a == m)
        })
        .collect();
    names.sort_unstable();
    let data: Vec<Value> = names
        .into_iter()
        .map(|id| json!({ "id": id, "object": "model", "owned_by": "llm-relay" }))
        .collect();
    Ok(Json(json!({ "object": "list", "data": data })))
}

pub async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

/// Ready once at least one model is routable.
pub async fn readyz(State(app): State<Arc<App>>) -> impl IntoResponse {
    let models = app.snapshot().models.len();
    if models == 0 {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "no models configured" })),
        )
    } else {
        (
            StatusCode::OK,
            Json(json!({ "status": "ready", "models": models })),
        )
    }
}

pub async fn metrics(State(app): State<Arc<App>>) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        app.metrics.render(),
    )
}

#[derive(Debug, Deserialize)]
pub struct AuditParams {
    tenant: Option<String>,
    limit: Option<usize>,
}

/// `GET /admin/audit?tenant=&limit=`: recent audit records, newest first.
pub async fn audit(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(params): Query<AuditParams>,
) -> Result<Json<Value>, ApiError> {
    require_admin(&app.snapshot(), &headers)?;
    app.audit.flush().await;
    let limit = params.limit.unwrap_or(50).clamp(1, 1_000);
    let rows = app
        .audit
        .query(AuditQuery {
            tenant: params.tenant,
            limit,
        })
        .await
        .map_err(|e| ApiError::internal(format!("audit query failed: {e}")))?;
    Ok(Json(json!({ "data": rows })))
}

/// `GET /admin/usage`: budget consumption per tenant in the current window.
pub async fn usage(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let snap = app.snapshot();
    require_admin(&snap, &headers)?;
    let mut out: HashMap<&str, Value> = HashMap::new();
    for t in &snap.config.tenants {
        let budget = snap
            .limits
            .get(&t.id)
            .and_then(|l| l.budget.clone())
            .map(|b| {
                let s = b.snapshot();
                json!({
                    "limit_tokens": s.limit,
                    "used_tokens": s.used,
                    "remaining_tokens": s.limit.saturating_sub(s.used),
                    "window_secs": s.window_secs,
                    "window_ends_at": s.window_ends_at,
                })
            });
        out.insert(&t.id, budget.unwrap_or(Value::Null));
    }
    Ok(Json(json!({ "tenants": out })))
}

/// `POST /admin/reload`: re-read the config now instead of waiting for the poller.
pub async fn reload(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_admin(&app.snapshot(), &headers)?;
    match app.reload().await {
        Ok(ReloadResult::Applied) => Ok(Json(json!({ "status": "applied" }))),
        Ok(ReloadResult::Unchanged) => Ok(Json(json!({ "status": "unchanged" }))),
        Err(e) => Err(ApiError::invalid(format!(
            "configuration rejected, previous one still active: {e}"
        ))),
    }
}
