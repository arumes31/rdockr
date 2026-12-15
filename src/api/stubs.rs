//! Read-only answers the frontend needs at startup, for areas not built
//! yet. shortcut: fixed values; replace each route with the real module when its phase lands
//! (remove it here then, or the duplicate route panics at startup).
use super::{ApiResult, endpoints, system::VERSION};
use crate::{AppState, db};
use axum::{Json, Router, extract::State, routing::get};
use serde_json::{Value, json};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/motd", get(motd))
        .route("/api/system/version", get(version))
        .route("/api/system/info", get(info))
        .route("/api/system/nodes", get(nodes))
        .route("/api/endpoints/summary", get(summary))
        .route("/api/endpoints/{id}/registries", get(empty))
}

async fn empty() -> Json<Value> {
    Json(json!([]))
}

async fn motd() -> Json<Value> {
    Json(json!({ "Title": "", "Message": "", "Hash": "", "ContentLayout": null, "Style": "" }))
}

async fn version() -> Json<Value> {
    Json(json!({
        "UpdateAvailable": false, "LatestVersion": "", "ServerVersion": VERSION,
        "VersionSupport": "LTS", "ServerEdition": "CE", "DatabaseVersion": VERSION,
        "Build": { "BuildNumber": "", "ImageTag": "", "NodejsVersion": "", "PnpmVersion": "",
                   "WebpackVersion": "", "GoVersion": "", "GitCommit": "" },
        "Dependencies": { "DockerVersion": "", "HelmVersion": "", "KubectlVersion": "", "ComposeVersion": "" },
        "Runtime": { "Env": [] }
    }))
}

async fn info() -> Json<Value> {
    Json(json!({ "platform": "Docker Standalone", "edgeAgents": 0, "agents": 0 }))
}

async fn nodes() -> Json<Value> {
    Json(json!({ "nodes": 1 }))
}

async fn summary(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    let eps = db::list(&s.db.lock().unwrap(), endpoints::BUCKET)?;
    let n = eps.len();
    // Status 1 = up, 2 = down (set by the snapshot loop); anything else counts as neither.
    let up = eps.iter().filter(|e| e["Status"] == 1).count();
    let down = eps.iter().filter(|e| e["Status"] == 2).count();
    Ok(Json(json!({
        "total": n, "up": up, "down": down, "outdated": 0, "unassigned": n,
        "byGroup": [{ "groupID": 1, "groupName": "Unassigned", "count": n }],
        "byPlatformType": { "docker": n, "kubernetes": 0, "azure": 0, "podman": 0 },
        "byHealth": { "down": down, "outdated": 0, "up": up, "heartbeat": 0 }
    })))
}

#[cfg(test)]
mod tests {
    use crate::api::testutil::*;
    use axum::http::StatusCode;
    use serde_json::json;

    #[tokio::test]
    async fn startup_routes_answer() {
        let (app, jwt) = app_with_admin().await;
        for p in [
            "/api/motd",
            "/api/system/version",
            "/api/settings",
            "/api/endpoint_groups",
            "/api/endpoints/summary",
            "/api/users/1/memberships",
        ] {
            assert_eq!(
                call(&app, "GET", p, Some(&jwt), json!({})).await.0,
                StatusCode::OK,
                "{p}"
            );
        }
        let (_, s) = call(&app, "GET", "/api/endpoints/summary", Some(&jwt), json!({})).await;
        assert_eq!(s["total"], 1);
        assert_eq!((s["up"].as_i64(), s["down"].as_i64()), (Some(1), Some(0)));
    }
}
