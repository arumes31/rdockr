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
    let st = super::settings::load(&s.db.lock().unwrap())?;
    Ok(Json(json!({
        "LogoURL": st["LogoURL"],
        "AuthenticationMethod": st["AuthenticationMethod"],
        "RequiredPasswordLength": st["InternalAuthSettings"]["RequiredPasswordLength"],
        "GlobalDeploymentOptions": { "hideStacksFunctionality": false },
        "EnableEdgeComputeFeatures": false,
        "Features": { "hsts": false },
        // Set only with OAuth on: the UI shows its OAuth login button then.
        "OAuthLoginURI": if st["AuthenticationMethod"] == 3 { "/api/auth/oauth/login" } else { "" },
        "OAuthLogoutURI": "",
        "KubeconfigExpiry": "0",
        "TeamSync": false,
        "Edge": { "PingInterval": 0, "SnapshotInterval": 0, "CommandInterval": 0, "CheckinInterval": 5 },
        "IsDockerDesktopExtension": false,
        // Always true: setup-token mode is on by default.
        "RequiresSetupToken": true,
    })))
}
