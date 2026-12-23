//! What rdockr adds on top of the proxied Swarm API: swarm stacks (Type 1, deployed with
//! `docker stack deploy`) and environment snapshots with Swarm detection.
use super::{ApiResult, Claims, bad_request, endpoints, err, now_secs, require_admin};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{Multipart, Path, Query, State},
    http::{Request, StatusCode},
    routing::post,
};
use serde::Deserialize;
use serde_json::{Value, json};

pub const STACKS: &str = "stacks";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/stacks/create/swarm/string", post(create_string))
        .route("/api/stacks/create/swarm/file", post(create_file))
        .route("/api/endpoints/{id}/snapshot", post(snapshot_one))
        .route("/api/endpoints/snapshot", post(snapshot_all))
}

#[derive(Deserialize)]
struct EndpointQuery {
    #[serde(rename = "endpointId")]
    endpoint_id: Option<i64>,
}

/// Normalisation: shared with compose stacks.
pub fn normalize_name(name: &str) -> Option<String> {
    super::stacks::normalize_name(name).ok()
}

/// Env var names go to the docker CLI as process env, so reject anything that would steer the
/// docker CLI process itself (proxies, config dirs, plugins, dynamic loader, TLS overrides).
fn valid_env_name(n: &str) -> bool {
    let up = n.to_ascii_uppercase();
    env_name_chars(n)
        && !matches!(
            up.as_str(),
            "PATH"
                | "HOME"
                | "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "ALL_PROXY"
                | "NO_PROXY"
                | "TMPDIR"
                | "GODEBUG"
                | "ENV"
                | "BASH_ENV"
        )
        && !["DOCKER_", "COMPOSE_", "LD_", "DYLD_", "XDG_", "SSL_CERT_"]
            .iter()
            .any(|p| up.starts_with(p))
}

/// `[A-Za-z_][A-Za-z0-9_]*`.
pub(super) fn env_name_chars(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with(|c: char| c.is_ascii_digit())
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The stack `Env` as process env pairs for `docker stack deploy`.
pub(super) fn env_pairs(env: &Value) -> ApiResult<Vec<(String, String)>> {
    match env {
        Value::Null => Ok(vec![]),
        Value::Array(a) => a
            .iter()
            .map(|e| {
                let n = e["name"].as_str().unwrap_or("");
                valid_env_name(n)
                    .then(|| (n.to_string(), e["value"].as_str().unwrap_or("").to_string()))
                    .ok_or_else(|| bad_request("Invalid environment variable name"))
            })
            .collect(),
        _ => Err(bad_request("Invalid Env")),
    }
}

struct Payload {
    name: String,
    swarm_id: String,
    content: String,
    env: Value,
}

async fn create_string(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Query(q): Query<EndpointQuery>,
    Json(b): Json<Value>,
) -> ApiResult<Json<Value>> {
    let str_of = |k: &str| b[k].as_str().unwrap_or("").to_string();
    let p = Payload {
        name: str_of("Name"),
        swarm_id: str_of("SwarmID"),
        content: str_of("StackFileContent"),
        env: b["Env"].clone(),
    };
    create(s, c, q, p).await
}

async fn create_file(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Query(q): Query<EndpointQuery>,
    mut form: Multipart,
) -> ApiResult<Json<Value>> {
    let mut p = Payload {
        name: String::new(),
        swarm_id: String::new(),
        content: String::new(),
        env: Value::Null,
    };
    while let Some(f) = form
        .next_field()
        .await
        .map_err(|e| bad_request(&e.to_string()))?
    {
        let field = f.name().unwrap_or("").to_string();
        let v = f.text().await.map_err(|e| bad_request(&e.to_string()))?;
        match field.as_str() {
            "Name" => p.name = v,
            "SwarmID" => p.swarm_id = v,
            "file" => p.content = v,
            "Env" => p.env = serde_json::from_str(&v).map_err(|_| bad_request("Invalid Env"))?,
            _ => {}
        }
    }
    create(s, c, q, p).await
}

async fn create(s: AppState, c: Claims, q: EndpointQuery, p: Payload) -> ApiResult<Json<Value>> {
    // shortcut: admins only until per-environment RBAC lands (Phase 3).
    require_admin(&c)?;
    let eid = q
        .endpoint_id
        .ok_or_else(|| bad_request("Invalid query parameter: endpointId"))?;
    let name = normalize_name(&p.name).ok_or_else(|| bad_request("Invalid stack name"))?;
    if p.swarm_id.is_empty() {
        return Err(bad_request("Invalid Swarm ID"));
    }
    if p.content.trim().is_empty() {
        return Err(bad_request("Invalid stack file content"));
    }
    let env = env_pairs(&p.env)?;
    let endpoint = endpoints::load(&s, eid)?;
    if endpoint["Type"] != 1 {
        return Err(err(
            StatusCode::NOT_IMPLEMENTED,
            "Unsupported environment",
            "Swarm stacks require a unix:// or tcp:// Docker API environment",
        ));
    }
    let mut stack = json!({
        "Name": name, "Type": 1, "EndpointId": eid, "SwarmId": p.swarm_id,
        "EntryPoint": "docker-compose.yml", "Env": p.env, "ResourceControl": null, "Status": 1,
        "DeploymentStartStatus": 0, "ProjectPath": "", "CreationDate": now_secs(),
        "CreatedBy": c.username, "UpdateDate": 0, "UpdatedBy": "", "AdditionalFiles": null,
        "AutoUpdate": null, "Option": null, "GitConfig": null, "FromAppTemplate": false,
        "Namespace": "",
    });
    let id = {
        let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
        if db::list(&conn, STACKS)?
            .iter()
            .any(|x| x["Name"] == name.as_str() && x["EndpointId"] == eid)
        {
            return Err(err(
                StatusCode::CONFLICT,
                &format!("A stack with the normalized name '{name}' already exists"),
                "A stack with this name already exists",
            ));
        }
        db::insert(&conn, STACKS, &mut stack)?
    };
    tokio::spawn(async move {
        let lock = super::gitops::stack_lock(id);
        let _guard = lock.lock().await;
        let dir = super::data_dir().join("compose").join(id.to_string());
        stack["ProjectPath"] = dir.to_string_lossy().into();
        let file = dir.join("docker-compose.yml");
        let deployed = async {
            tokio::fs::create_dir_all(&dir)
                .await
                .map_err(|e| e.to_string())?;
            tokio::fs::write(&file, &p.content)
                .await
                .map_err(|e| e.to_string())?;
            stack_deploy(&endpoint, &file.to_string_lossy(), &name, &env, false).await
        }
        .await;
        let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = deployed {
            db::delete(&conn, STACKS, id)?;
            let _ = std::fs::remove_dir_all(&dir);
            return Err(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to deploy a stack",
                &e,
            ));
        }
        db::put(&conn, STACKS, id, &stack)?;
        Ok(Json(stack))
    })
    .await
    .map_err(super::internal)?
}

/// `docker stack deploy`, args only (no shell); works on both unix:// and remote tcp:// managers.
pub(super) async fn stack_deploy(
    endpoint: &Value,
    file: &str,
    name: &str,
    env: &[(String, String)],
    prune: bool,
) -> Result<(), String> {
    let limit = super::gitops::DEPLOY_TIMEOUT;
    let mut cmd = tokio::process::Command::new("docker");
    super::gitops::target(&mut cmd, endpoint).map_err(|e| e.details)?;
    cmd.args(["stack", "deploy"])
        .args(prune.then_some("--prune"))
        .args(["--with-registry-auth", "--compose-file", file, name])
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .kill_on_drop(true);
    super::gitops::run(cmd, "Failed to deploy a stack", limit)
        .await
        .map(drop)
        .map_err(|e| e.details)
}

async fn docker_get(e: &Value, path: &str) -> Option<Value> {
    let req = Request::new(Body::empty());
    let url = e["URL"].as_str()?;
    let res = match url.strip_prefix("unix://") {
        Some(sock) => crate::docker::forward(sock, path, req).await,
        None => crate::docker::forward_tcp(url, &e["TLSConfig"], path, req).await,
    };
    if !res.status().is_success() {
        return None;
    }
    let b = axum::body::to_bytes(res.into_body(), 64 << 20).await.ok()?;
    serde_json::from_slice(&b).ok()
}

fn count(v: &Option<Value>) -> usize {
    v.as_ref().and_then(Value::as_array).map_or(0, Vec::len)
}

/// Builds a Docker snapshot in the stored endpoint shape, or None if the engine is unreachable.
pub async fn take_snapshot(socket: &Value) -> Option<Value> {
    let info = docker_get(socket, "/info").await?;
    // Together, not one after another: a slow engine then costs its slowest answer, not the sum.
    let (version, containers, images, volumes) = tokio::join!(
        docker_get(socket, "/version"),
        docker_get(socket, "/containers/json?all=1"),
        docker_get(socket, "/images/json"),
        docker_get(socket, "/volumes"),
    );
    let version = version.unwrap_or(Value::Null);
    let swarm = info["Swarm"]["ControlAvailable"].as_bool().unwrap_or(false);
    let (services, nodes) = if swarm {
        (
            docker_get(socket, "/services").await,
            docker_get(socket, "/nodes").await,
        )
    } else {
        (None, None)
    };
    let cs = containers
        .as_ref()
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let status_has = |w: &str| {
        cs.iter()
            .filter(|c| c["Status"].as_str().is_some_and(|s| s.contains(w)))
            .count()
    };
    let running = cs.iter().filter(|c| c["State"] == "running").count();
    let label = |o: &Value, k: &str| o["Labels"][k].as_str().map(str::to_string);
    let mut stacks: Vec<String> = cs
        .iter()
        .filter_map(|c| label(c, "com.docker.compose.project"))
        .chain(
            services
                .iter()
                .flat_map(|s| s.as_array().into_iter().flatten())
                .filter_map(|s| label(&s["Spec"], "com.docker.stack.namespace")),
        )
        .collect();
    stacks.sort();
    stacks.dedup();
    Some(json!({
        "Time": now_secs(),
        "DockerVersion": info["ServerVersion"],
        "Swarm": swarm,
        "TotalCPU": info["NCPU"],
        "TotalMemory": info["MemTotal"],
        "ContainerCount": cs.len(),
        "RunningContainerCount": running,
        "StoppedContainerCount": cs.len() - running,
        "HealthyContainerCount": status_has("(healthy)"),
        "UnhealthyContainerCount": status_has("(unhealthy)"),
        "VolumeCount": volumes.as_ref().map_or(0, |v| v["Volumes"].as_array().map_or(0, Vec::len)),
        "ImageCount": count(&images),
        "ServiceCount": count(&services),
        "StackCount": stacks.len(),
        "DockerSnapshotRaw": { "Info": info, "Version": version },
        "NodeCount": if swarm { count(&nodes) } else { 1 },
        "GpuUseAll": false,
        "IsPodman": false,
    }))
}

/// Snapshots one environment and stores the result (Status 1 = up, 2 = down).
pub async fn snapshot_endpoint(s: &AppState, id: i64) -> ApiResult<()> {
    let e = endpoints::load(s, id)?;
    // Docker API environments only: a local socket or a remote tcp:// engine.
    let url = e["URL"].as_str().unwrap_or_default();
    if e["Type"] != 1 || !(url.starts_with("unix://") || url.starts_with("tcp://")) {
        return Ok(());
    }
    // A remote engine that accepts but never answers must not stall every later snapshot.
    // Three minutes: an engine under heavy load can take over a minute and is still up.
    let snap = tokio::time::timeout(std::time::Duration::from_secs(180), take_snapshot(&e))
        .await
        .ok()
        .flatten();
    let conn = s.db.lock().unwrap();
    // Reload under the lock so a concurrent edit of the environment is not overwritten.
    let Some(mut e) = db::get(&conn, endpoints::BUCKET, id)? else {
        return Ok(());
    };
    match snap {
        Some(snap) => {
            e["Status"] = 1.into();
            e["Snapshots"] = json!([snap]);
        }
        None => e["Status"] = 2.into(),
    }
    db::put(&conn, endpoints::BUCKET, id, &e)?;
    Ok(())
}

pub async fn snapshot_every_endpoint(s: &AppState) -> ApiResult<()> {
    use futures_util::StreamExt;
    let ids: Vec<i64> = db::list(
        &s.db.lock().unwrap_or_else(|e| e.into_inner()),
        endpoints::BUCKET,
    )?
    .iter()
    .filter_map(|e| e["Id"].as_i64())
    .collect();
    futures_util::stream::iter(ids)
        .for_each_concurrent(8, |id| async move {
            if let Err(e) = snapshot_endpoint(s, id).await
                && e.status != StatusCode::NOT_FOUND
            {
                eprintln!("snapshot failed for endpoint {id}: {}", e.details);
            }
        })
        .await;
    Ok(())
}

async fn snapshot_one(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_admin(&c)?;
    snapshot_endpoint(&s, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn snapshot_all(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
) -> ApiResult<StatusCode> {
    require_admin(&c)?;
    snapshot_every_endpoint(&s).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;

    #[test]
    fn names() {
        assert_eq!(normalize_name("My Stack!").as_deref(), Some("mystack"));
        assert_eq!(normalize_name("x_y-1").as_deref(), Some("x_y-1"));
        assert_eq!(normalize_name("../etc"), Some("etc".into()));
        assert_eq!(normalize_name("-x"), None);
        assert_eq!(normalize_name("  "), None);
        assert!(valid_env_name("A_1") && !valid_env_name("1A") && !valid_env_name("A=B"));
        for n in [
            "PATH",
            "HOME",
            "HTTP_PROXY",
            "http_proxy",
            "XDG_CONFIG_HOME",
            "SSL_CERT_FILE",
            "LD_PRELOAD",
            "DOCKER_HOST",
            "DOCKER_CONFIG",
            "COMPOSE_FILE",
        ] {
            assert!(!valid_env_name(n), "{n}");
        }
    }

    #[tokio::test]
    async fn create_validation() {
        let (app, jwt) = app_with_admin().await;
        let u = "/api/stacks/create/swarm/string?endpointId=1";
        let ok = json!({"Name":"web","SwarmID":"s1","StackFileContent":"services: {}"});
        for (body, want) in [
            (
                json!({"Name":"--","SwarmID":"s1","StackFileContent":"x"}),
                "Invalid stack name",
            ),
            (
                json!({"Name":"web","StackFileContent":"x"}),
                "Invalid Swarm ID",
            ),
            (
                json!({"Name":"web","SwarmID":"s1"}),
                "Invalid stack file content",
            ),
            (
                json!({"Name":"web","SwarmID":"s1","StackFileContent":"x","Env":[{"name":"A=B","value":""}]}),
                "Invalid environment variable name",
            ),
        ] {
            let (st, b) = call(&app, "POST", u, Some(&jwt), body).await;
            assert_eq!(
                (st, b["details"].as_str()),
                (StatusCode::BAD_REQUEST, Some(want))
            );
        }
        let (st, _) = call(
            &app,
            "POST",
            "/api/stacks/create/swarm/string",
            Some(&jwt),
            ok.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "endpointId required");
        let (st, _) = call(
            &app,
            "POST",
            "/api/stacks/create/swarm/string?endpointId=9",
            Some(&jwt),
            ok,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
}
