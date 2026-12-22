use crate::AppState;
use axum::{Json, Router, extract::State, routing::get};
use serde_json::{Value, json};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/status", get(status))
        .route("/api/system/status", get(status))
        .route("/api/settings/public", get(public_settings))
}

async fn status(State(s): State<AppState>) -> Json<Value> {
    Json(json!({ "Version": VERSION, "InstanceID": *s.instance_id }))
}

async fn public_settings(State(s): State<AppState>) -> super::ApiResult<Json<Value>> {
    let st = super::settings::load(&s.db.lock().unwrap_or_else(|e| e.into_inner()))?;
    let checkin = st["EdgeAgentCheckinInterval"]
        .as_i64()
        .filter(|&i| i > 0)
        .unwrap_or(5);
    Ok(Json(json!({
        "LogoURL": st["LogoURL"],
        "AuthenticationMethod": st["AuthenticationMethod"],
        "RequiredPasswordLength": st["InternalAuthSettings"]["RequiredPasswordLength"],
        "GlobalDeploymentOptions": st["GlobalDeploymentOptions"],
        "EnableEdgeComputeFeatures": st["EnableEdgeComputeFeatures"],
        "Features": { "hsts": false },
        // Set only with OAuth on: the UI shows its OAuth login button then.
        "OAuthLoginURI": if st["AuthenticationMethod"] == 3 { "/api/auth/oauth/login" } else { "" },
        "OAuthLogoutURI": st["OAuthSettings"]["LogoutURI"].as_str().unwrap_or(""),
        "KubeconfigExpiry": st["KubeconfigExpiry"].as_str().unwrap_or("0"),
        "TeamSync": false,
        "Edge": { "PingInterval": 0, "SnapshotInterval": 0, "CommandInterval": 0, "CheckinInterval": checkin },
        "IsDockerDesktopExtension": false,
        "RequiresSetupToken": s.setup_token.is_some(),
    })))
}
