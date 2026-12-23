use super::{ApiResult, Claims, bad_request, err, require_admin};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::{Multipart, Path, State},
    http::StatusCode,
    routing::get,
};
use serde_json::{Value, json};

pub const BUCKET: &str = "endpoints";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/endpoints", get(list).post(create))
        .route(
            "/api/endpoints/{id}",
            get(get_one).put(update).delete(remove),
        )
}

pub fn endpoint_not_found(id: i64) -> super::ApiError {
    err(
        StatusCode::NOT_FOUND,
        "Unable to find an environment with this identifier",
        &format!("Object not found inside the database (bucket=endpoints, key={id})"),
    )
}

pub fn load(s: &AppState, id: i64) -> ApiResult<Value> {
    db::get(&s.db.lock().unwrap(), BUCKET, id)?.ok_or_else(|| endpoint_not_found(id))
}

/// A new environment in its full shape; the frontend reads most of these fields.
/// `Snapshots` is left out until the first snapshot.
pub fn new_endpoint(name: &str, kind: i64, url: &str) -> Value {
    json!({
        "Name": name, "Type": kind, "ContainerEngine": "", "URL": url, "GroupId": 1, "PublicURL": "",
        "TLSConfig": { "TLS": false, "TLSSkipVerify": false },
        "AzureCredentials": { "ApplicationID": "", "TenantID": "", "AuthenticationKey": "" },
        "Status": 1,
        "EdgeKey": "", "EdgeCheckinInterval": 0,
        "Kubernetes": {
            "Configuration": {
                "UseLoadBalancer": false, "UseServerMetrics": false, "EnableResourceOverCommit": true,
                "ResourceOverCommitPercentage": 0, "RestrictDefaultNamespace": false,
                "IngressAvailabilityPerNamespace": false, "AllowNoneIngressClass": false
            },
            "Flags": { "IsServerMetricsDetected": false, "IsServerIngressClassDetected": false, "IsServerStorageDetected": false }
        },
        "ComposeSyntaxMaxVersion": "3.9",
        "SecuritySettings": {
            "allowBindMountsForRegularUsers": false, "allowPrivilegedModeForRegularUsers": false,
            "allowVolumeBrowserForRegularUsers": false, "allowHostNamespaceForRegularUsers": false,
            "allowDeviceMappingForRegularUsers": false, "allowStackManagementForRegularUsers": true,
            "allowContainerCapabilitiesForRegularUsers": false, "allowSysctlSettingForRegularUsers": false,
            "allowSecurityOptForRegularUsers": false, "enableHostManagementFeatures": false
        },
        "LastCheckInDate": 0, "Heartbeat": false,
        "PostInitMigrations": { "MigrateIngresses": false, "MigrateGPUs": false, "MigrateRegistrySASecrets": false },
        "Edge": { "AsyncMode": false, "PingInterval": 0, "SnapshotInterval": 0, "CommandInterval": 0 },
        "Agent": {}
    })
}

/// Strips Edge secrets, Azure keys, and server-side TLS file paths from non-admin responses.
pub fn public(mut e: Value, is_admin: bool) -> Value {
    if !is_admin {
        if let Some(o) = e.as_object_mut() {
            o.remove("EdgeID");
            o.remove("EdgeKey");
            o.remove("AgentFingerprint");
        }
        if let Some(az) = e["AzureCredentials"].as_object_mut() {
            az.remove("AuthenticationKey");
        }
        if let Some(tls) = e["TLSConfig"].as_object_mut() {
            for k in ["TLSCACert", "TLSCert", "TLSKey"] {
                tls.remove(k);
            }
        }
    }
    e
}

/// Lists the environments the caller may use. shortcut: no paging, so the frontend's start/limit are
/// ignored and the totals are the list size.
async fn list(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
) -> ApiResult<impl axum::response::IntoResponse> {
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let default_checkin = super::settings::load(&conn)?["EdgeAgentCheckinInterval"]
        .as_i64()
        .filter(|&i| i > 0)
        .unwrap_or(5);
    let mut out = vec![];
    for mut e in db::list(&conn, BUCKET)? {
        if super::access::can_use_endpoint(&conn, &c, &e)? {
            // The list fills an unset check-in interval with the global default; GET does not.
            if e["EdgeCheckinInterval"] == 0 {
                e["EdgeCheckinInterval"] = default_checkin.into();
            }
            out.push(public(e, c.is_admin()));
        }
    }
    let n = out.len().to_string();
    Ok((
        [("X-Total-Count", n.clone()), ("X-Total-Available", n)],
        Json(out),
    ))
}

/// The environment, if the caller may use it (403 otherwise).
pub fn load_for(s: &AppState, c: &Claims, id: i64) -> ApiResult<Value> {
    let e = load(s, id)?;
    if super::access::can_use_endpoint(&s.db.lock().unwrap_or_else(|e| e.into_inner()), c, &e)? {
        Ok(e)
    } else {
        Err(err(
            StatusCode::FORBIDDEN,
            "Permission denied to access environment",
            "Access denied to environment",
        ))
    }
}

async fn get_one(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    load_for(&s, &c, id).map(|e| Json(public(e, c.is_admin())))
}

/// Takes multipart form data. EndpointCreationType 1 = Docker API: a local
/// `unix://` socket or a remote `tcp://` engine, optionally with TLS files.
async fn create(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    form: Multipart,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let f = super::read_form(form).await?;
    let text =
        |k: &str| String::from_utf8_lossy(f.get(k).map(Vec::as_slice).unwrap_or(b"")).to_string();
    let flag = |k: &str| text(k) == "true";
    let name = text("Name");
    let name = name.trim();
    if name.is_empty() {
        return Err(bad_request("Invalid environment name"));
    }
    let kind = text("EndpointCreationType");
    if !["1", "2", "4", "5"].contains(&kind.as_str()) {
        return Err(err(
            StatusCode::NOT_IMPLEMENTED,
            "Unsupported environment type",
            "Only Docker API, Edge agent and local Kubernetes environments are supported",
        ));
    }
    let mut url = text("URL");
    let mut agent_version = String::new();
    let mut agent_fp = String::new();
    if kind == "2" {
        (url, agent_version, agent_fp) = super::kubernetes::agent_ping(&url).await?;
    }
    let mut tls = false;
    let mut files = vec![];
    if kind == "1" {
        if url.is_empty() {
            url = "unix:///var/run/docker.sock".into();
        }
        if !url.contains("://") {
            url = format!("tcp://{url}");
        }
        if !url.starts_with("unix://") && !url.starts_with("tcp://") {
            return Err(bad_request("The environment URL must be unix:// or tcp://"));
        }
        tls = flag("TLS") && url.starts_with("tcp://");
        // The PEM files required for the chosen verification modes.
        if tls && !flag("TLSSkipVerify") {
            files.push(("TLSCACertFile", "TLSCACert", "ca.pem"));
        }
        if tls && !flag("TLSSkipClientVerify") {
            files.push(("TLSCertFile", "TLSCert", "cert.pem"));
            files.push(("TLSKeyFile", "TLSKey", "key.pem"));
        }
        for (field, _, _) in &files {
            if f.get(*field).is_none_or(|b| b.is_empty()) {
                return Err(bad_request(&format!("Invalid {field}")));
            }
        }
    }
    let conn = s.db.lock().unwrap();
    if db::list(&conn, BUCKET)?.iter().any(|e| e["Name"] == name) {
        return Err(err(
            StatusCode::CONFLICT,
            "Name is not unique",
            "Name is not unique",
        ));
    }
    match kind.as_str() {
        "4" => {
            let checkin = text("EdgeCheckinInterval").trim().parse().unwrap_or(0);
            return super::edge::create(&conn, name, &url, &text("ContainerEngine"), checkin)
                .map(Json);
        }
        "5" => {
            if url.is_empty() {
                url = super::kubernetes::IN_CLUSTER_URL.into();
            }
            let mut e = new_endpoint(name, 5, &url);
            db::insert(&conn, BUCKET, &mut e)?;
            return Ok(Json(e));
        }
        "2" => {
            let skip = flag("TLSSkipVerify");
            let mut e = new_endpoint(name, super::kubernetes::AGENT_KUBE, &url);
            e["TLSConfig"] = json!({"TLS": true, "TLSSkipVerify": skip});
            e["Agent"] = json!({ "Version": agent_version });
            if !agent_fp.is_empty() {
                e["AgentFingerprint"] = agent_fp.into();
            }
            db::insert(&conn, BUCKET, &mut e)?;
            return Ok(Json(e));
        }
        _ => {}
    }
    let mut e = new_endpoint(name, 1, &url);
    e["PublicURL"] = text("PublicURL").into();
    if let Ok(g) = text("GroupID").parse::<i64>() {
        e["GroupId"] = g.into();
    }
    if let Ok(t) = serde_json::from_str::<Vec<i64>>(&text("TagIds")) {
        e["TagIds"] = t.into();
    }
    e["TLSConfig"] = json!({"TLS": tls, "TLSSkipVerify": tls && flag("TLSSkipVerify")});
    let id = db::insert(&conn, BUCKET, &mut e)?;
    drop(conn);
    if !files.is_empty() {
        let dir = tls_dir(id);
        let write_res: std::io::Result<()> = (|| {
            std::fs::create_dir_all(&dir)?;
            for (field, key, file) in files {
                let path = dir.join(file);
                let data = &f[field];
                if file == "key.pem" {
                    let s = String::from_utf8_lossy(data);
                    crate::tunnel::write_private(&path, &s)?;
                } else {
                    std::fs::write(&path, data)?;
                }
                e["TLSConfig"][key] = path.to_string_lossy().into();
            }
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = std::fs::remove_dir_all(&dir);
            let _ = db::delete(&s.db.lock().unwrap_or_else(|e| e.into_inner()), BUCKET, id);
            return Err(super::internal(err));
        }
        db::put(
            &s.db.lock().unwrap_or_else(|e| e.into_inner()),
            BUCKET,
            id,
            &e,
        )?;
    }
    // Answer without `Snapshots`, then take the first snapshot.
    tokio::spawn(async move {
        let _ = super::swarm::snapshot_endpoint(&s, id).await;
    });
    Ok(Json(e))
}

/// Where an environment's TLS files live (`ca.pem`, `cert.pem`, `key.pem`, as Docker expects).
pub fn tls_dir(id: i64) -> std::path::PathBuf {
    super::data_dir().join("tls").join(id.to_string())
}

/// Updates the fields the caller sends; only known, client-editable fields are taken.
async fn update(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(u): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut e = db::get(&conn, BUCKET, id)?.ok_or_else(|| endpoint_not_found(id))?;
    if let Some(v) = u.get("Name") {
        let name = v
            .as_str()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .ok_or_else(|| bad_request("Invalid environment name"))?;
        if db::list(&conn, BUCKET)?
            .iter()
            .any(|o| o["Name"] == name && o["Id"] != id)
        {
            return Err(err(
                StatusCode::CONFLICT,
                "Name is not unique",
                "Name is not unique",
            ));
        }
        e["Name"] = name.into();
    }
    if let Some(v) = u.get("PublicURL") {
        if !v.is_string() {
            return Err(bad_request("Invalid PublicURL"));
        }
        e["PublicURL"] = v.clone();
    }
    if let Some(v) = u.get("GroupID") {
        if !v.is_i64() {
            return Err(bad_request("Invalid GroupID"));
        }
        e["GroupId"] = v.clone();
    }
    if let Some(v) = u.get("TagIDs") {
        if !v.as_array().is_some_and(|a| a.iter().all(Value::is_i64)) {
            return Err(bad_request("Invalid TagIDs"));
        }
        e["TagIds"] = v.clone();
    }
    for k in ["UserAccessPolicies", "TeamAccessPolicies"] {
        if let Some(v) = u.get(k) {
            if !v.is_object() {
                return Err(bad_request(&format!("Invalid {k}")));
            }
            e[k] = v.clone();
        }
    }
    if let Some(v) = u.get("UserTrusted") {
        if !v.is_boolean() {
            return Err(bad_request("Invalid UserTrusted"));
        }
        let edge = [super::edge::EDGE_DOCKER, super::edge::EDGE_KUBE]
            .contains(&e["Type"].as_i64().unwrap_or(0));
        // Trust confirms a known device, so one must have checked in first.
        if edge && *v == true && e["EdgeID"].as_str().unwrap_or("").is_empty() {
            return Err(bad_request("No Edge agent has checked in yet"));
        }
        e["UserTrusted"] = v.clone();
    }
    db::put(&conn, BUCKET, id, &e)?;
    drop(conn);
    if u.get("UserTrusted").is_some_and(|v| v != true) {
        crate::tunnel::close(id);
    }
    // reconcileK8sServiceAccounts: lost access must not wait for the user's next request.
    if u.get("UserAccessPolicies").is_some() || u.get("TeamAccessPolicies").is_some() {
        super::kube_access::reconcile(&s, None, Some(id));
    }
    Ok(Json(e))
}

async fn remove(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_admin(&c)?;
    let removed = {
        let mut conn = s.db.lock().unwrap();
        let tx = conn.transaction()?;
        let removed = db::delete(&tx, BUCKET, id)?;
        if removed {
            db::delete(&tx, super::edge::CREDENTIALS, id)?;
        }
        tx.commit()?;
        removed
    };
    if removed {
        let _ = std::fs::remove_dir_all(tls_dir(id));
        crate::tunnel::close(id);
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(endpoint_not_found(id))
    }
}

#[cfg(test)]
mod tests {
    use crate::api::testutil::*;
    use axum::http::StatusCode;
    use serde_json::json;

    #[tokio::test]
    async fn update_and_delete() {
        let (app, jwt) = app_with_admin().await;
        let (st, list) = call(&app, "GET", "/api/endpoints", Some(&jwt), json!({})).await;
        assert_eq!(
            (st, list.as_array().unwrap().len()),
            (StatusCode::OK, 1),
            "test app seeds one local environment"
        );
        assert_eq!(
            list[0]["EdgeCheckinInterval"], 5,
            "list fills the default interval"
        );
        let (st, e) = call(
            &app,
            "PUT",
            "/api/endpoints/1",
            Some(&jwt),
            json!({"Name":"renamed","URL":"tcp://evil"}),
        )
        .await;
        assert_eq!(
            (st, e["Name"].as_str(), e["URL"].as_str()),
            (
                StatusCode::OK,
                Some("renamed"),
                Some("unix:///var/run/docker.sock")
            )
        );
        assert_eq!(
            call(&app, "DELETE", "/api/endpoints/1", Some(&jwt), json!({}))
                .await
                .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(&app, "GET", "/api/endpoints/1", Some(&jwt), json!({}))
                .await
                .0,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn create_remote_tls_stores_files() {
        let (app, jwt) = app_with_admin().await;
        let part = |n: &str, v: &str| {
            format!(
                "--B\r\nContent-Disposition: form-data; name=\"{n}\"; filename=\"f\"\r\n\r\n{v}\r\n"
            )
        };
        let body = [
            part("Name", "remote"),
            part("EndpointCreationType", "1"),
            part("URL", "tcp://10.0.0.1:2376"),
            part("TLS", "true"),
            part("TLSSkipVerify", "true"),
            part("TLSCertFile", "CERT"),
            part("TLSKeyFile", "KEY"),
        ]
        .concat()
            + "--B--\r\n";
        let req = axum::http::Request::post("/api/endpoints")
            .header("authorization", format!("Bearer {jwt}"))
            .header("content-type", "multipart/form-data; boundary=B")
            .body(axum::body::Body::from(body))
            .unwrap();
        let res = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let e: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(e["URL"], "tcp://10.0.0.1:2376");
        assert_eq!(e["TLSConfig"]["TLSSkipVerify"], true);
        let key = e["TLSConfig"]["TLSKey"].as_str().unwrap();
        assert_eq!(std::fs::read_to_string(key).unwrap(), "KEY");
        assert!(e["TLSConfig"].get("TLSCACert").is_none());
    }
}
