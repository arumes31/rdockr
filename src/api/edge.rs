//! Edge environments: creation with an Edge key, and the agent's status poll
//! `GET /api/endpoints/{id}/edge/status` uses a dedicated per-environment credential.
//! The poll answers `REQUIRED` while a reverse tunnel is wanted (see `crate::tunnel`).
use super::{ApiResult, Claims, bad_request, endpoints, err, now_secs, require_admin};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use serde_json::{Value, json};

pub const EDGE_DOCKER: i64 = 4;
pub const EDGE_KUBE: i64 = 7;
/// Default chisel tunnel server port, advertised in the Edge key.
const TUNNEL_PORT: u16 = crate::tunnel::PORT;
/// Default `EdgeAgentCheckinInterval` setting, in seconds.
const DEFAULT_CHECKIN: i64 = 5;
pub(super) const CREDENTIALS: &str = "edge_credentials";
const CREDENTIAL_BYTES: usize = 64; // two simple UUID v4 strings

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/endpoints/{id}/edge/status", get(status))
}

/// Issuance is authenticated independently of the agent's polling route.
pub fn credential_routes() -> Router<AppState> {
    Router::new().route(
        "/api/endpoints/{id}/edge/credential",
        post(rotate_credential),
    )
}

fn credential_hash(token: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn matches_credential(conn: &db::Db, id: i64, token: &str) -> ApiResult<bool> {
    if token.len() != CREDENTIAL_BYTES || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let Some(value) = db::get(conn, CREDENTIALS, id)? else {
        return Ok(false);
    };
    let Some(digest) = value.as_str() else {
        return Ok(false);
    };
    Ok(super::auth::constant_time_eq(
        digest.as_bytes(),
        credential_hash(token).as_bytes(),
    ))
}

async fn rotate_credential(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    require_admin(&c)?;
    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple(),
    );
    {
        let mut conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let mut e = db::get(&tx, endpoints::BUCKET, id)?
            .filter(|e| e["Type"] == EDGE_DOCKER || e["Type"] == EDGE_KUBE)
            .ok_or_else(|| endpoints::endpoint_not_found(id))?;
        // A rotation revokes both the previous credential and the existing device binding.
        e["EdgeID"] = "".into();
        e["UserTrusted"] = false.into();
        e["Heartbeat"] = false.into();
        e["LastCheckInDate"] = 0.into();
        e["Agent"] = json!({});
        db::put(&tx, endpoints::BUCKET, id, &e)?;
        db::put(&tx, CREDENTIALS, id, &json!(credential_hash(&token)))?;
        tx.commit()?;
    }
    crate::tunnel::close(id);
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"Credential": token})),
    )
        .into_response())
}

/// The host of the rdockr URL, without port.
fn edge_host(rdockr_url: &str) -> ApiResult<String> {
    let uri: axum::http::Uri = rdockr_url
        .trim()
        .parse()
        .map_err(|_| bad_request("Unable to parse host"))?;
    if uri.scheme_str() != Some("https") {
        return Err(bad_request("Edge agents require an HTTPS server URL"));
    }
    let host = uri.host().unwrap_or("").trim_matches(['[', ']']);
    match host {
        "" => Err(bad_request("hostname cannot be empty")),
        "localhost" => Err(bad_request("cannot use localhost as environment URL")),
        h => Ok(h.to_string()),
    }
}

/// base64 (unpadded) of `rdockrURL|tunnelAddr|tunnelFingerprint|endpointID`.
fn edge_key(rdockr_url: &str, host: &str, id: i64) -> String {
    let fp = crate::tunnel::fingerprint();
    let tunnel_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let raw = format!("{rdockr_url}|{tunnel_host}:{TUNNEL_PORT}|{fp}|{id}");
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw)
}

/// Creates an Edge environment (EndpointCreationType 4). An empty container engine means a
/// Kubernetes Edge agent.
pub fn create(
    conn: &db::Db,
    name: &str,
    rdockr_url: &str,
    engine: &str,
    checkin: i64,
) -> ApiResult<Value> {
    if rdockr_url.trim().is_empty() {
        return Err(bad_request("URL cannot be empty"));
    }
    let host = edge_host(rdockr_url)?;
    let kind = if engine.is_empty() {
        EDGE_KUBE
    } else {
        EDGE_DOCKER
    };
    let mut e = endpoints::new_endpoint(name, kind, &host);
    e["ContainerEngine"] = engine.into();
    e["EdgeCheckinInterval"] = checkin.into();
    e["EdgeID"] = "".into();
    // An admin must provision a credential, then explicitly trust the bound device.
    e["UserTrusted"] = false.into();
    let id = db::insert(conn, endpoints::BUCKET, &mut e)?;
    e["EdgeKey"] = edge_key(rdockr_url, &host, id).into();
    db::put(conn, endpoints::BUCKET, id, &e)?;
    Ok(e)
}

fn untrusted() -> super::ApiError {
    err(
        StatusCode::FORBIDDEN,
        "Permission denied to access environment. The device has not been trusted yet",
        "Permission denied to access environment. The device has not been trusted yet",
    )
}

/// FNV-1a 32-bit, the ETag for status answers.
fn fnv32a(b: &[u8]) -> u32 {
    b.iter().fold(0x811c9dc5u32, |h, &c| {
        (h ^ c as u32).wrapping_mul(0x01000193)
    })
}

async fn status(
    State(s): State<AppState>,
    Path(id): Path<i64>,
    h: HeaderMap,
) -> ApiResult<Response> {
    let hv = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    let edge_id = hv("X-RdockrAgent-EdgeID");
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut e = db::get(&conn, endpoints::BUCKET, id)?.ok_or_else(untrusted)?;
    let orig_type = e["Type"].as_i64().unwrap_or(0);
    if orig_type != EDGE_DOCKER && orig_type != EDGE_KUBE {
        return Err(untrusted());
    }
    let token = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if edge_id.is_empty() || !matches_credential(&conn, id, token)? {
        return Err(untrusted());
    }
    let mut dirty = false;
    match e["EdgeID"].as_str().unwrap_or("") {
        // Only the first authenticated poll binds the environment to this agent.
        "" => {
            if edge_id.contains(['/', '\\'])
                || edge_id == "."
                || edge_id == ".."
                || edge_id.len() > 128
            {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "Invalid Edge ID",
                    "the Edge ID must be a single path segment",
                ));
            }
            e["EdgeID"] = edge_id.into();
            dirty = true;
        }
        bound if bound != edge_id => return Err(untrusted()),
        _ => {}
    }
    let plat_type = match hv("Rdockr-Agent-Platform") {
        "1" => EDGE_DOCKER,
        "2" => EDGE_KUBE,
        _ => {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "agent platform header is not valid",
                "agent platform header is missing or unknown",
            ));
        }
    };
    if plat_type != orig_type {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "agent platform header is not valid",
            "agent platform header must match the configured environment",
        ));
    }
    let raw_ver = hv("Rdockr-Agent");
    let ver: String = raw_ver.chars().take(64).collect();
    if e["Agent"]["Version"].as_str() != Some(ver.as_str()) {
        e["Agent"]["Version"] = ver.into();
        dirty = true;
    }
    let now = now_secs() as i64;
    let last_in = e["LastCheckInDate"].as_i64().unwrap_or(0);
    if dirty || e["Heartbeat"] != true || now.saturating_sub(last_in) >= 60 {
        e["LastCheckInDate"] = now.into();
        e["Heartbeat"] = true.into();
        db::put(&conn, endpoints::BUCKET, id, &e)?;
    }
    let default_checkin = super::settings::load(&conn)?["EdgeAgentCheckinInterval"]
        .as_i64()
        .filter(|&i| i > 0)
        .unwrap_or(DEFAULT_CHECKIN);
    let checkin = e["EdgeCheckinInterval"]
        .as_i64()
        .filter(|&i| i > 0)
        .unwrap_or(default_checkin);
    let trusted = e["UserTrusted"] == true;
    drop(conn);
    let (status, port, credentials) = if trusted {
        crate::tunnel::status(id)
    } else {
        ("IDLE", 0, String::new())
    };
    let body = json!({
        "status": status, "port": port, "schedules": [], "checkin": checkin,
        "credentials": credentials, "stacks": [],
    })
    .to_string();
    let etag = format!("{:x}", fnv32a(body.as_bytes()));
    if hv("If-None-Match").split(',').any(|t| t.trim() == etag) {
        return Ok((
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag),
                (header::CACHE_CONTROL, "no-store".into()),
            ],
        )
            .into_response());
    }
    Ok((
        [
            (header::ETAG, etag),
            (header::CONTENT_TYPE, "application/json".into()),
            (header::CACHE_CONTROL, "no-store".into()),
        ],
        body,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;

    #[test]
    fn key_and_host() {
        assert_eq!(edge_host("https://10.0.0.5:9443").unwrap(), "10.0.0.5");
        assert!(edge_host("http://localhost:9000").is_err());
        let k = edge_key("https://p.example:9443", "p.example", 3);
        let raw = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(&k)
            .unwrap();
        let fp = crate::tunnel::fingerprint();
        assert_eq!(
            raw,
            format!("https://p.example:9443|p.example:8000|{fp}|3").as_bytes()
        );
        assert!(!k.ends_with('='));
        assert_eq!(fnv32a(b"a"), 0xe40c292c);
    }

    #[tokio::test]
    async fn create_and_poll() {
        let (app, jwt, st) = app_with_admin_state(state(None)).await;
        let e = create(
            &st.db.lock().unwrap(),
            "edge",
            "https://rdockr:9000",
            "docker",
            0,
        )
        .unwrap();
        assert_eq!((e["Id"].as_i64(), &e["Type"]), (Some(2), &json!(4)));
        assert_eq!(e["URL"], "rdockr");
        assert_eq!(e["UserTrusted"], false);
        let (denied, _) = call_h(
            &app,
            "GET",
            "/api/endpoints/2/edge/status",
            &[
                ("X-RdockrAgent-EdgeID", "not-enrolled"),
                ("Rdockr-Agent-Platform", "1"),
            ],
            json!(null),
        )
        .await;
        assert_eq!(denied, StatusCode::FORBIDDEN);
        // Nothing is bound yet, so there is no device to trust.
        let (code, _) = call(
            &app,
            "PUT",
            "/api/endpoints/2",
            Some(&jwt),
            json!({"UserTrusted": true}),
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let (code, issued) = call(
            &app,
            "POST",
            "/api/endpoints/2/edge/credential",
            Some(&jwt),
            json!(null),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        let credential = issued["Credential"].as_str().unwrap().to_string();
        let poll = |id: &'static str, plat: &'static str| {
            let app = app.clone();
            let auth = format!("Bearer {credential}");
            async move {
                call_h(
                    &app,
                    "GET",
                    "/api/endpoints/2/edge/status",
                    &[
                        ("X-RdockrAgent-EdgeID", id),
                        ("authorization", auth.as_str()),
                        ("Rdockr-Agent-Platform", plat),
                        ("Rdockr-Agent", "1.0.0"),
                    ],
                    json!(null),
                )
                .await
            }
        };
        assert_eq!(poll("", "1").await.0, StatusCode::FORBIDDEN);
        assert_eq!(poll("a1", "9").await.0, StatusCode::BAD_REQUEST);
        assert_eq!(poll("a1", "2").await.0, StatusCode::BAD_REQUEST);
        let (code, v) = poll("a1", "1").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(
            v,
            json!({"status":"IDLE","port":0,"schedules":[],"checkin":5,"credentials":"","stacks":[]})
        );
        assert_eq!(
            poll("other", "1").await.0,
            StatusCode::FORBIDDEN,
            "bound to a1"
        );
        // Local Docker environment 1 is not an Edge environment.
        let (code, _) = call_h(
            &app,
            "GET",
            "/api/endpoints/1/edge/status",
            &[
                ("X-RdockrAgent-EdgeID", "a1"),
                ("Rdockr-Agent-Platform", "1"),
            ],
            json!(null),
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        // Untrusted: no tunnel, so no credentials for the (possibly hijacking) agent.
        let get = || {
            db::get(&st.db.lock().unwrap(), endpoints::BUCKET, 2)
                .unwrap()
                .unwrap()
        };
        assert!(crate::tunnel::addr(&st, &get()).await.is_err());
        assert_eq!(poll("a1", "1").await.1["credentials"], "");
        // An admin trusts it through PUT; then the poll hands out credentials.
        let (code, _) = call(
            &app,
            "PUT",
            "/api/endpoints/2",
            Some(&jwt),
            json!({"UserTrusted": true}),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(get()["UserTrusted"], true);
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            crate::tunnel::addr(&st, &get()),
        )
        .await;
        assert_ne!(poll("a1", "1").await.1["credentials"], "");
        // Rotating invalidates the previously enrolled credential and closes the tunnel.
        let (code, newer) = call(
            &app,
            "POST",
            "/api/endpoints/2/edge/credential",
            Some(&jwt),
            json!(null),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert!(newer["Credential"].as_str().unwrap() != credential);
        assert_eq!(poll("a1", "1").await.0, StatusCode::FORBIDDEN);
        assert_eq!(get()["UserTrusted"], false);
        assert_eq!(crate::tunnel::status(2).0, "IDLE");
        // Deleting the environment drops its tunnel.
        let (code, _) = call(&app, "DELETE", "/api/endpoints/2", Some(&jwt), json!(null)).await;
        assert_eq!(code, StatusCode::NO_CONTENT);
        assert_eq!(crate::tunnel::status(2).0, "IDLE");
    }
}
