//! Kubernetes environments: local (in-cluster) type 5, the raw API proxy at
//! `/api/endpoints/{id}/kubernetes/*` and the summaries the cluster dashboard reads.
use super::kube_access::{self, cluster_for};
use super::{ApiResult, Claims, bad_request, endpoints, err, internal, not_found};
use crate::{AppState, kube};
use axum::{
    Extension, Json, Router,
    body::Body,
    extract::ws::{Message, WebSocket, WebSocketUpgrade, rejection::WebSocketUpgradeRejection},
    extract::{Path, Request, State},
    http::StatusCode,
    response::Response,
    routing::{any, get},
};
use serde_json::{Value, json};

/// EndpointTypes for a local Kubernetes environment and a Kubernetes agent.
pub const LOCAL_KUBE: i64 = 5;
pub const AGENT_KUBE: i64 = 6;
pub const IN_CLUSTER_URL: &str = "https://kubernetes.default.svc";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/endpoints/{id}/kubernetes/{*path}", any(proxy))
        .route(
            "/api/kubernetes/{id}/namespaces",
            get(namespaces)
                .post(super::kubernetes_resources::create_namespace)
                .put(super::kubernetes_resources::update_namespace_deprecated)
                .delete(super::kubernetes_resources::delete_namespaces),
        )
        .route(
            "/api/kubernetes/{id}/namespaces/count",
            get(namespaces_count),
        )
        .route("/api/kubernetes/{id}/{kind}/count", get(count))
        .route(
            "/api/kubernetes/{id}/namespaces/{ns}",
            get(namespace_one).put(super::kubernetes_resources::update_namespace),
        )
        .route("/api/kubernetes/{id}/version", get(version))
        .route(
            "/api/kubernetes/{id}/max_resource_limits",
            get(max_resource_limits),
        )
        .route("/api/kubernetes/{id}/applications", get(get_applications))
        .route("/api/kubernetes/{id}/services", get(get_services))
        .route(
            "/api/kubernetes/{id}/namespaces/{ns}/services",
            get(get_services_ns)
                .post(super::kubernetes_write::create_service)
                .put(super::kubernetes_write::update_service),
        )
        .route("/api/kubernetes/{id}/ingresses", get(get_ingresses))
        .route(
            "/api/kubernetes/{id}/namespaces/{ns}/ingresses",
            get(get_ingresses_ns)
                .post(super::kubernetes_write::create_ingress)
                .put(super::kubernetes_write::update_ingress),
        )
        .route("/api/kubernetes/{id}/configmaps", get(get_configmaps))
        .route("/api/kubernetes/{id}/secrets", get(get_secrets))
        .route(
            "/api/kubernetes/{id}/persistent_volume_claims",
            get(get_pvcs),
        )
        .route(
            "/api/kubernetes/{id}/namespaces/{ns}/persistent_volume_claims",
            get(get_pvcs_ns).post(super::kubernetes_write::create_pvc),
        )
        .route("/api/kubernetes/{id}/nodes", get(get_nodes))
        .route("/api/kubernetes/{id}/events", get(get_events))
        .route(
            "/api/kubernetes/{id}/namespaces/{ns}/events",
            get(get_events_ns),
        )
        .route("/api/kubernetes/{id}/metrics/{*path}", get(get_metrics))
        .route("/api/users/{id}/helm/repositories", get(helm_repositories))
}

/// How to reach the cluster of a Kubernetes environment. An Edge environment (type 7) is
/// reached like an agent, over plain HTTP through its reverse tunnel.
pub async fn cluster_of(s: &AppState, id: i64) -> ApiResult<kube::Target> {
    let e = endpoints::load(s, id)?;
    let url = e["URL"].as_str().unwrap_or("");
    match e["Type"].as_i64() {
        Some(LOCAL_KUBE) => {
            kube::local(if url.is_empty() { IN_CLUSTER_URL } else { url }).map_err(internal)
        }
        Some(AGENT_KUBE) => Ok(kube::agent(
            url,
            e["AgentFingerprint"].as_str().map(String::from),
            e["TLSConfig"]["TLSSkipVerify"] == true,
        )),
        Some(super::edge::EDGE_KUBE) => {
            let addr = crate::tunnel::addr(s, &e).await.map_err(|d| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to activate the chisel reverse tunnel. check if the tunnel port is open at the rdockr instance",
                    &d,
                )
            })?;
            Ok(kube::Target::Agent {
                base: format!("http://{addr}"),
                user_token: None,
                fingerprint: None,
                insecure: true,
            })
        }
        _ => Err(err(
            StatusCode::NOT_IMPLEMENTED,
            "Unsupported environment",
            "Only local, agent and Edge Kubernetes environments are supported",
        )),
    }
}

/// Pings `https://{url}/ping` capturing the agent's leaf TLS certificate SHA-256 fingerprint
/// (TOFU) and returns `(host, version, fingerprint)`. Only Kubernetes agents (platform 2) are
/// supported; a Docker agent answers 501.
pub async fn agent_ping(url: &str) -> ApiResult<(String, String, String)> {
    use hyper_util::rt::TokioIo;
    use sha2::{Digest, Sha256};
    let host = url
        .trim_start_matches("tcp://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let uri: hyper::Uri = format!("https://{host}").parse().map_err(|e| {
        err(
            StatusCode::BAD_REQUEST,
            "Unable to get environment type",
            &format!("{e}"),
        )
    })?;
    let h = uri
        .host()
        .ok_or_else(|| bad_request("Invalid agent URL"))?
        .to_string();
    let bare = h.trim_matches(['[', ']']).to_string();
    let port = uri.port_u16().unwrap_or(443);
    let authority = format!("{h}:{port}");
    let fail = |e: String| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to get environment type",
            &e,
        )
    };
    let (status, headers, fp) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let tcp = tokio::net::TcpStream::connect((bare.as_str(), port))
            .await
            .map_err(|e| fail(e.to_string()))?;
        // With an operator CA the probe is verified too; otherwise the leaf is pinned on first use.
        let creds = kube::agent_ca(kube::agent_ca_file())
            .map_err(|e| fail(e.to_string()))?
            .unwrap_or(kube::Creds {
                insecure: true,
                ..Default::default()
            });
        let conn = kube::tls_connector(&creds).map_err(|e| fail(e.to_string()))?;
        let sni = rustls::pki_types::ServerName::try_from(bare).map_err(|e| fail(e.to_string()))?;
        let tls = conn
            .connect(sni, tcp)
            .await
            .map_err(|e| fail(e.to_string()))?;
        let fp = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|cs| cs.first())
            .map(|c| crate::agentsign::hex(&Sha256::digest(c.as_ref())))
            .unwrap_or_default();
        let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| fail(e.to_string()))?;
        tokio::spawn(driver);
        let req = Request::get("/ping")
            .header("host", authority)
            .body(Body::empty())
            .map_err(|e| fail(e.to_string()))?;
        let res = sender
            .send_request(req)
            .await
            .map_err(|e| fail(e.to_string()))?;
        Ok::<_, super::ApiError>((res.status(), res.headers().clone(), fp))
    })
    .await
    .map_err(|_| fail("timed out contacting agent".into()))??;
    let header = |k: &str| {
        headers
            .get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let (version, platform) = (header("Rdockr-Agent"), header("Rdockr-Agent-Platform"));
    if status != StatusCode::NO_CONTENT || version.is_empty() {
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to get environment type",
            &format!("Failed request with status {}", status.as_u16()),
        ));
    }
    // Agent platform 2 = Kubernetes.
    if platform != "2" {
        return Err(err(
            StatusCode::NOT_IMPLEMENTED,
            "Unsupported environment type",
            "Only Kubernetes agents are supported",
        ));
    }
    Ok((host.to_string(), version, fp))
}

/// Rejects traversal (`..`, `%2e%2e`) or backslashes in a raw Kubernetes proxy path.
fn validate_kube_proxy_path(raw_path: &str, decoded_path: &str) -> ApiResult<()> {
    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%2e%2e")
        || lower.contains("%5c")
        || decoded_path.contains('\\')
        || decoded_path.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(bad_request("Invalid Kubernetes API path"));
    }
    Ok(())
}

async fn proxy(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, path)): Path<(i64, String)>,
    req: Request<Body>,
) -> ApiResult<Response> {
    validate_kube_proxy_path(req.uri().path(), &path)?;
    // Non-admins act as their own service account, so Kubernetes RBAC decides.
    let cl = cluster_for(&s, &c, id).await?;
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let norm_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let norm = norm_segs.join("/");
    let config_ns = kube_access::RDOCKR_NS;
    let config_cm = kube_access::CONFIG_MAP;
    // Match exact normalized path for rdockr-config writes (PUT/POST/PATCH/DELETE).
    let config_write = (matches!(req.method().as_str(), "PUT" | "PATCH" | "DELETE")
        && norm_segs.as_slice()
            == [
                "api",
                "v1",
                "namespaces",
                config_ns,
                "configmaps",
                config_cm,
            ])
        || (req.method() == "POST"
            && norm_segs.as_slice() == ["api", "v1", "namespaces", config_ns, "configmaps"]);
    let deleted_ns = (req.method() == "DELETE")
        .then(|| {
            if let ["api", "v1", "namespaces", n] = norm_segs.as_slice() {
                Some((*n).to_string())
            } else {
                None
            }
        })
        .flatten();
    let mut req = req;
    let mut deleted_ns = deleted_ns;
    if deleted_ns.is_some() {
        // A dry-run delete (query or DeleteOptions body) keeps rdockr's records.
        let (parts, body) = req.into_parts();
        let body = axum::body::to_bytes(body, 1 << 20).await.map_err(|e| {
            err(
                StatusCode::BAD_REQUEST,
                "Invalid request body",
                &e.to_string(),
            )
        })?;
        if is_dry_run(parts.uri.query(), &body) {
            deleted_ns = None;
        }
        req = Request::from_parts(parts, Body::from(body));
    }
    let res = kube::forward(&cl.caller, &format!("/{norm}{query}"), req).await;
    if res.status().is_success() {
        // Keep rdockr's records in step with config and namespace changes.
        let r = match (&deleted_ns, config_write) {
            (Some(n), _) => kube_access::namespace_deleted(&s, id, n).await,
            (None, true) => kube_access::refresh(&s, id).await,
            _ => Ok(()),
        };
        if let Err(e) = r {
            eprintln!("kubernetes: refreshing user service accounts: {e}");
        }
    }
    Ok(res)
}

/// A `dryRun` query parameter, or a DeleteOptions body with a non-empty `dryRun`.
fn is_dry_run(query: Option<&str>, body: &[u8]) -> bool {
    // Parsed (percent-decoded) so `dryRun=%41ll` counts like `dryRun=All`.
    let in_query = reqwest::Url::parse(&format!("http://x/?{}", query.unwrap_or("")))
        .is_ok_and(|u| u.query_pairs().any(|(k, v)| k == "dryRun" && v == "All"));
    let in_body = serde_json::from_slice::<Value>(body).is_ok_and(|v| {
        v["dryRun"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == "All"))
    });
    in_query || in_body
}

/// Lists a cluster API collection; a non-admin only gets what its namespaces allow.
pub async fn list(s: &AppState, c: &Claims, id: i64, path: &str) -> ApiResult<Vec<Value>> {
    let cl = cluster_for(s, c, id).await?;
    let v = kube::get_json(&cl.admin, path).await.map_err(internal)?;
    let mut items = v["items"].as_array().cloned().unwrap_or_default();
    if let Some(ns) = &cl.namespaces {
        items.retain(|i| kube_access::visible(path, i, ns));
    }
    Ok(items)
}

const SYSTEM_LABEL: &str = "io.rdockr.kubernetes.namespace.system";
const OWNER_LABEL: &str = "io.rdockr.kubernetes.resourcepool.owner";

/// Converts Kubernetes Namespace objects to namespace summaries, sorted by name.
pub fn namespace_infos(items: &[Value]) -> Vec<Value> {
    let mut out: Vec<Value> = items
        .iter()
        .map(|n| {
            let m = &n["metadata"];
            let name = m["name"].as_str().unwrap_or("");
            let is_system = match m["labels"][SYSTEM_LABEL].as_str() {
                Some(v) => v == "true",
                None => matches!(
                    name,
                    "kube-system" | "kube-public" | "kube-node-lease" | "rdockr"
                ),
            };
            json!({
                "Id": m["uid"], "Name": name, "Status": n["status"],
                "Annotations": m["annotations"],
                "CreationDate": m["creationTimestamp"],
                "UnhealthyEventCount": 0,
                "NamespaceOwner": m["labels"][OWNER_LABEL].as_str().unwrap_or(""),
                "IsSystem": is_system, "IsDefault": name == "default",
                "ResourceQuota": null,
            })
        })
        .collect();
    out.sort_by(|a, b| a["Name"].as_str().cmp(&b["Name"].as_str()));
    out
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct NamespaceQuery {
    #[serde(rename = "withResourceQuota")]
    quota: bool,
    #[serde(rename = "withUnhealthyEvents")]
    events: bool,
}

/// Validates a single Kubernetes path segment (rejects empty, `.`, `..`, slashes, `?`, `#`,
/// and control characters).
pub fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b'?' | b'#') || b.is_ascii_control())
}

/// Validates and percent-encodes a single Kubernetes path segment.
pub fn encode_seg(s: &str) -> ApiResult<String> {
    if !valid_segment(s) {
        return Err(bad_request("Invalid Kubernetes resource name or namespace"));
    }
    Ok(encode(s))
}

/// Unified Kubernetes API error status mapper.
pub fn kube_err(st: StatusCode, v: &Value, fallback: &str) -> super::ApiError {
    let d = v["message"].as_str().unwrap_or("").to_string();
    let code = match st.as_u16() {
        400 | 422 => StatusCode::BAD_REQUEST,
        401 | 403 => StatusCode::FORBIDDEN,
        404 => StatusCode::NOT_FOUND,
        409 => StatusCode::CONFLICT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err(code, fallback, &d)
}

pub fn encode(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Adds the Warning events per namespace and the `rdockr-rq-{name}` quota.
async fn enrich(
    s: &AppState,
    c: &Claims,
    id: i64,
    infos: &mut [Value],
    q: &NamespaceQuery,
) -> ApiResult<()> {
    let quota_path = if infos.len() == 1 {
        let ns = infos[0]["Name"].as_str().unwrap_or("");
        if valid_segment(ns) {
            format!("/api/v1/namespaces/{}/resourcequotas", encode(ns))
        } else {
            "/api/v1/resourcequotas".to_string()
        }
    } else {
        "/api/v1/resourcequotas".to_string()
    };
    let (events, quotas) = tokio::try_join!(
        async {
            if q.events {
                list(s, c, id, "/api/v1/events").await
            } else {
                Ok(vec![])
            }
        },
        async {
            if q.quota {
                list(s, c, id, &quota_path).await
            } else {
                Ok(vec![])
            }
        }
    )?;
    if q.events {
        for i in infos.iter_mut() {
            let n = events
                .iter()
                .filter(|e| e["type"] == "Warning" && e["metadata"]["namespace"] == i["Name"])
                .count();
            i["UnhealthyEventCount"] = n.into();
        }
    }
    if q.quota {
        for i in infos.iter_mut() {
            let name = format!("rdockr-rq-{}", i["Name"].as_str().unwrap_or(""));
            if let Some(rq) = quotas.iter().find(|r| {
                r["metadata"]["name"] == name.as_str() && r["metadata"]["namespace"] == i["Name"]
            }) {
                i["ResourceQuota"] = rq.clone();
            }
        }
    }
    Ok(())
}

async fn namespaces(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    axum::extract::Query(q): axum::extract::Query<NamespaceQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    let items = list(&s, &c, id, "/api/v1/namespaces").await?;
    let mut infos = namespace_infos(&items);
    enrich(&s, &c, id, &mut infos, &q).await?;
    Ok(Json(infos))
}

async fn namespace_one(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    axum::extract::Query(q): axum::extract::Query<NamespaceQuery>,
) -> ApiResult<Json<Value>> {
    let enc = encode_seg(&ns)?;
    let cl = cluster_for(&s, &c, id).await?;
    if cl.namespaces.as_ref().is_some_and(|n| !n.contains(&ns)) {
        return Err(err(
            StatusCode::FORBIDDEN,
            &format!("namespace read failed, unauthorized to access the namespace: {ns}. Error: "),
            "unauthorized",
        ));
    }
    let (st, v) = kube::send(
        &cl.admin,
        "GET",
        &format!("/api/v1/namespaces/{enc}"),
        None,
        "rdockr",
    )
    .await
    .map_err(internal)?;
    if !st.is_success() {
        return Err(kube_err(st, &v, "Unable to find the namespace"));
    }
    let mut infos = namespace_infos(&[v]);
    let q = NamespaceQuery { events: false, ..q };
    enrich(&s, &c, id, &mut infos, &q).await?;
    Ok(Json(infos.remove(0)))
}

/// The cluster's `/version` plus `supportsPodRestart` (the RestartAllContainersOnContainerExits
/// feature gate in the API server's `/metrics`; false when that cannot be read).
async fn version(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let admin = cluster_for(&s, &c, id).await?.admin;
    let mut v = kube::get_json(&admin, "/version").await.map_err(internal)?;
    let restart = match kube::get_raw(&admin, "/metrics").await {
        Ok((st, body)) if st.is_success() => {
            super::kubernetes_write::pod_restart_gate(&String::from_utf8_lossy(&body))
        }
        _ => false,
    };
    v["supportsPodRestart"] = restart.into();
    Ok(Json(v))
}

async fn namespaces_count(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<usize>> {
    Ok(Json(list(&s, &c, id, "/api/v1/namespaces").await?.len()))
}

/// The cluster-wide counts behind the dashboard tiles.
async fn count(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, kind)): Path<(i64, String)>,
) -> ApiResult<Json<usize>> {
    let path = match kind.as_str() {
        "services" => "/api/v1/services",
        "configmaps" => "/api/v1/configmaps",
        "secrets" => "/api/v1/secrets",
        "volumes" => "/api/v1/persistentvolumeclaims",
        "ingresses" => "/apis/networking.k8s.io/v1/ingresses",
        "applications" => {
            // shortcut: an application is a deployment, statefulset, daemonset or bare pod;
            // shortcut: no Helm releases and no per-node filtering, add them if the UI needs them.
            let mut n = 0;
            for p in [
                "/apis/apps/v1/deployments",
                "/apis/apps/v1/statefulsets",
                "/apis/apps/v1/daemonsets",
            ] {
                n += list(&s, &c, id, p).await?.len();
            }
            n += list(&s, &c, id, "/api/v1/pods")
                .await?
                .iter()
                .filter(|p| {
                    p["metadata"]["ownerReferences"]
                        .as_array()
                        .is_none_or(|o| o.is_empty())
                })
                .count();
            return Ok(Json(n));
        }
        _ => return Err(not_found("Unknown Kubernetes resource")),
    };
    Ok(Json(list(&s, &c, id, path).await?.len()))
}

/// Open routes: the browser cannot set an Authorization header on a websocket, so the
/// handler checks the cookie or `token` query parameter itself.
pub fn open_routes() -> Router<AppState> {
    Router::new()
        .route("/api/websocket/pod", get(pod_exec))
        .route(
            "/api/websocket/kubernetes-shell",
            get(super::kubernetes_resources::kubectl_shell),
        )
}

#[derive(serde::Deserialize)]
struct PodExec {
    #[serde(rename = "endpointId")]
    endpoint_id: i64,
    namespace: String,
    #[serde(rename = "podName")]
    pod_name: String,
    #[serde(rename = "containerName")]
    container_name: String,
    command: String,
    token: Option<String>,
}

/// Splits on spaces, a single-quoted segment stays one argument.
pub fn split_command(cmd: &str) -> Vec<String> {
    let (mut args, mut cur, mut quoted, mut started) = (vec![], String::new(), false, false);
    for ch in cmd.chars() {
        match ch {
            '\'' => (quoted, started) = (!quoted, true),
            ' ' if !quoted => {
                if started {
                    args.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            _ => (cur.push(ch), started = true).1,
        }
    }
    if started {
        args.push(cur);
    }
    args
}

/// `/api/websocket/pod`: the pod console. Local clusters get a `v4.channel.k8s.io` exec stream;
/// agents get the browser's websocket relayed to their own `/websocket/pod`.
async fn pod_exec(
    State(s): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::extract::Query(p): axum::extract::Query<PodExec>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> ApiResult<Response> {
    let c = super::auth::ws_claims(&s, &headers, p.token.as_deref())?;
    let t = cluster_for(&s, &c, p.endpoint_id).await?.caller;
    let ns = encode_seg(&p.namespace)?;
    let pod = encode_seg(&p.pod_name)?;
    let ws = ws.map_err(|e| super::bad_request(&e.body_text()))?;
    let stop = kube_access::register_shell(p.endpoint_id, c.id).ok_or_else(|| {
        err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many open shells",
            &format!("at most {} shells per user", kube_access::MAX_SHELLS),
        )
    })?;
    super::activity::record(&s, &c.username, "pod exec", "/api/websocket/pod", 101);
    let path = match &t {
        kube::Target::Local { .. } => {
            let mut q = format!(
                "container={}&stdin=true&stdout=true&stderr=true&tty=true",
                encode(&p.container_name)
            );
            for a in split_command(&p.command) {
                q += &format!("&command={}", encode(&a));
            }
            format!("/api/v1/namespaces/{ns}/pods/{pod}/exec?{q}")
        }
        kube::Target::Agent { .. } => {
            // Rebuilt without `token`, so the caller's JWT never reaches the agent.
            format!(
                "/websocket/pod?endpointId={}&namespace={ns}&podName={pod}&containerName={}&command={}",
                p.endpoint_id,
                encode(&p.container_name),
                encode(&p.command)
            )
        }
    };
    Ok(ws.on_upgrade(move |w| async move {
        tokio::select! {
            _ = stop.notified() => {}
            r = relay(w, t, path, "admin") => if let Err(e) = r {
                eprintln!("pod console: {e}");
            }
        }
    }))
}

pub async fn relay(
    mut browser: WebSocket,
    t: kube::Target,
    path: String,
    reason: &str,
) -> Result<(), kube::BoxError> {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message as TM, client::IntoClientRequest};
    let (io, authority, _) = match kube::connect(&t).await {
        Ok(v) => v,
        Err(e) => {
            let _ = browser.send(Message::Text(format!("{e}\r\n").into())).await;
            return Err(e);
        }
    };
    let local = matches!(t, kube::Target::Local { .. });
    let mut req = format!("ws://{authority}{path}").into_client_request()?;
    let h = req.headers_mut();
    if local {
        h.insert("sec-websocket-protocol", "v4.channel.k8s.io".parse()?);
    }
    kube::authorize(&t, h, "GET", &path, b"", reason)?;
    let (mut upstream, _) = match tokio_tungstenite::client_async(req, io).await {
        Ok(v) => v,
        Err(e) => {
            let _ = browser.send(Message::Text(format!("{e}\r\n").into())).await;
            return Err(e.into());
        }
    };
    let mut pending: Vec<u8> = Vec::new();
    let mut ping = tokio::time::interval(std::time::Duration::from_secs(30));
    ping.tick().await;
    loop {
        tokio::select! {
            _ = ping.tick() => {
                if browser.send(Message::Ping(Default::default())).await.is_err() {
                    break;
                }
            }
            m = upstream.next() => match m {
                Some(Ok(TM::Binary(b))) if local => {
                    // Channel byte: 1 stdout, 2 stderr, 3 exec status (end).
                    match b.first() {
                        Some(1 | 2) => {
                            pending.extend_from_slice(&b[1..]);
                            let text = super::websocket::take_utf8(&mut pending);
                            if !text.is_empty() && browser.send(Message::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                        Some(3) => break,
                        _ => {}
                    }
                }
                Some(Ok(TM::Binary(b))) => { if browser.send(Message::Binary(b.to_vec().into())).await.is_err() { break; } }
                Some(Ok(TM::Text(t))) => { if browser.send(Message::Text(t.as_str().into())).await.is_err() { break; } }
                Some(Ok(TM::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
            m = browser.recv() => {
                let (data, text): (Vec<u8>, bool) = match m {
                    Some(Ok(Message::Text(t))) => (t.as_bytes().to_vec(), true),
                    Some(Ok(Message::Binary(b))) => (b.to_vec(), false),
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => continue,
                };
                // Agents get the browser's frames as they are.
                let out = if !local && text {
                    TM::Text(String::from_utf8_lossy(&data).into_owned().into())
                } else if !local {
                    TM::Binary(data.into())
                } else if let Some(r) = resize_of(&data) {
                    TM::Binary([&[4u8][..], r.as_bytes()].concat().into())
                } else {
                    TM::Binary([&[0u8][..], &data].concat().into())
                };
                if upstream.send(out).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = upstream.close(None).await;
    let _ = browser.send(Message::Close(None)).await;
    Ok(())
}

/// The UI's `{"type":"resize","data":{"width","height"}}` as the kube resize payload.
fn resize_of(data: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(data).ok()?;
    (v["type"] == "resize")
        .then(|| json!({"Width": v["data"]["width"], "Height": v["data"]["height"]}).to_string())
}

// ---- summaries behind the cluster screens ----

pub(super) fn ns_path(group: &str, ns: &str, kind: &str) -> String {
    if ns.is_empty() {
        format!("{group}/{kind}")
    } else {
        format!("{group}/namespaces/{}/{kind}", encode(ns))
    }
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct ListQuery {
    namespace: String,
    #[serde(rename = "nodeName")]
    node_name: String,
    node: String,
    #[serde(rename = "resourceId")]
    resource_id: String,
    #[serde(rename = "withApplications")]
    with_applications: Option<bool>,
    #[serde(rename = "withServices")]
    with_services: Option<bool>,
    #[serde(rename = "isUsed")]
    is_used: Option<bool>,
}

/// The workloads behind applications.
struct Workloads {
    pods: Vec<Value>,
    replica_sets: Vec<Value>,
    deployments: Vec<Value>,
    stateful_sets: Vec<Value>,
    daemon_sets: Vec<Value>,
    services: Vec<Value>,
}

async fn workloads(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    node: &str,
) -> ApiResult<Workloads> {
    let mut pods_p = ns_path("/api/v1", ns, "pods");
    if !node.is_empty() {
        pods_p += &format!("?fieldSelector=spec.nodeName%3D{}", encode(node));
    }
    let rs_p = ns_path("/apis/apps/v1", ns, "replicasets");
    let dep_p = ns_path("/apis/apps/v1", ns, "deployments");
    let ss_p = ns_path("/apis/apps/v1", ns, "statefulsets");
    let ds_p = ns_path("/apis/apps/v1", ns, "daemonsets");
    let svc_p = ns_path("/api/v1", ns, "services");
    let (pods, replica_sets, deployments, stateful_sets, daemon_sets, services) = tokio::try_join!(
        list(s, c, id, &pods_p),
        list(s, c, id, &rs_p),
        list(s, c, id, &dep_p),
        list(s, c, id, &ss_p),
        list(s, c, id, &ds_p),
        list(s, c, id, &svc_p),
    )?;
    Ok(Workloads {
        pods,
        replica_sets,
        deployments,
        stateful_sets,
        daemon_sets,
        services,
    })
}

/// The (kind, name) of the workload owning a pod, a ReplicaSet resolved to its Deployment.
fn owner_of(pod: &Value, rs: &[Value]) -> (String, String) {
    let o = &pod["metadata"]["ownerReferences"][0];
    let (mut kind, mut name) = match o["kind"].as_str() {
        Some(k) => (k.to_string(), o["name"].as_str().unwrap_or("").to_string()),
        None => (
            "Pod".into(),
            pod["metadata"]["name"].as_str().unwrap_or("").to_string(),
        ),
    };
    if kind == "ReplicaSet"
        && let Some(r) = rs.iter().find(|r| {
            r["metadata"]["name"] == name.as_str()
                && r["metadata"]["namespace"] == pod["metadata"]["namespace"]
        })
    {
        let ro = &r["metadata"]["ownerReferences"][0];
        if ro["kind"] == "Deployment" {
            kind = "Deployment".into();
            name = ro["name"].as_str().unwrap_or("").to_string();
        }
    }
    (kind, name)
}

const APP_LABEL: &str = "io.rdockr.kubernetes.application.";

/// An application summary from a Deployment, StatefulSet, DaemonSet or Pod.
fn application_of(kind: &str, o: &Value) -> Value {
    let m = &o["metadata"];
    let label = |k: &str| m["labels"][format!("{APP_LABEL}{k}")].clone();
    let (total, running, deployment_type, template) = match kind {
        "DaemonSet" => (
            o["status"]["desiredNumberScheduled"].clone(),
            o["status"]["numberReady"].clone(),
            json!("Global"),
            &o["spec"]["template"]["spec"],
        ),
        "Pod" => (
            json!(1),
            json!(i64::from(o["status"]["phase"] == "Running")),
            o["status"]["phase"].clone(),
            &o["spec"],
        ),
        _ => (
            if o["spec"]["replicas"].is_null() {
                json!(1)
            } else {
                o["spec"]["replicas"].clone()
            },
            o["status"]["readyReplicas"].clone(),
            json!("Replicated"),
            &o["spec"]["template"]["spec"],
        ),
    };
    let match_labels = if kind == "Pod" {
        m["labels"].clone()
    } else {
        o["spec"]["selector"]["matchLabels"].clone()
    };
    let mut app = json!({
        "Id": m["uid"], "Name": m["name"], "Image": template["containers"][0]["image"].as_str().unwrap_or(""),
        "Services": [], "CreationDate": m["creationTimestamp"],
        "ApplicationOwner": label("owner"), "StackName": label("stack"), "StackId": label("stackid"),
        "StackKind": label("stackKind"), "ResourcePool": m["namespace"], "ApplicationType": kind,
        "Kind": kind, "Metadata": {"labels": m["labels"], "annotations": m["annotations"]},
        "Status": "", "TotalPodsCount": if total.is_null() { json!(0) } else { total },
        "RunningPodsCount": if running.is_null() { json!(0) } else { running },
        "DeploymentType": deployment_type, "MatchLabels": match_labels, "Labels": m["labels"],
    });
    // omitempty fields
    let obj = app.as_object_mut().unwrap();
    obj.retain(|_, v| !(v.is_null() || v == ""));
    app
}

fn selector_matches(selector: &Value, labels: &Value) -> bool {
    selector
        .as_object()
        .is_some_and(|s| !s.is_empty() && s.iter().all(|(k, v)| &labels[k] == v))
}

/// Applications with the pods that belong to them (plus unhealthy ones).
fn applications(w: &Workloads, with_unhealthy: bool) -> Vec<(Value, Vec<Value>)> {
    let mut out: Vec<(Value, Vec<Value>)> = vec![];
    let find = |kind: &str, ns: &Value, name: &str| -> Option<&Value> {
        let items = match kind {
            "Deployment" => &w.deployments,
            "StatefulSet" => &w.stateful_sets,
            "DaemonSet" => &w.daemon_sets,
            _ => return None,
        };
        items
            .iter()
            .find(|o| o["metadata"]["name"] == name && &o["metadata"]["namespace"] == ns)
    };
    let mut pods: Vec<&Value> = w.pods.iter().collect();
    // Finished pods last.
    pods.sort_by_key(|p| matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed")));
    for pod in pods {
        let (kind, name) = owner_of(pod, &w.replica_sets);
        let obj = if kind == "Pod" {
            Some(pod)
        } else {
            find(&kind, &pod["metadata"]["namespace"], &name)
        };
        let Some(obj) = obj else { continue };
        let id = &obj["metadata"]["uid"];
        if let Some((_, ps)) = out.iter_mut().find(|(a, _)| &a["Id"] == id) {
            ps.push(pod.clone());
            continue;
        }
        out.push((application_of(&kind, obj), vec![pod.clone()]));
    }
    if with_unhealthy {
        for (kind, items) in [
            ("Deployment", &w.deployments),
            ("StatefulSet", &w.stateful_sets),
            ("DaemonSet", &w.daemon_sets),
        ] {
            for o in items {
                let st = &o["status"];
                let none = if kind == "DaemonSet" {
                    st["currentNumberScheduled"].as_i64().unwrap_or(0) == 0
                } else {
                    st["replicas"].as_i64().unwrap_or(0) == 0
                };
                if none && !out.iter().any(|(a, _)| a["Id"] == o["metadata"]["uid"]) {
                    out.push((application_of(kind, o), vec![]));
                }
            }
        }
    }
    for (app, pods) in &mut out {
        for svc in &w.services {
            if svc["metadata"]["namespace"] == app["ResourcePool"]
                && selector_matches(&svc["spec"]["selector"], &app["MatchLabels"])
            {
                app["ServiceType"] = svc["spec"]["type"].clone();
                app["Services"].as_array_mut().unwrap().push(svc.clone());
            }
        }
        // Resource usage of one pod times the requested pod count.
        if let Some(pod) = pods.first() {
            let n = app["TotalPodsCount"].as_f64().unwrap_or(0.0);
            let (mut cr, mut cl, mut mr, mut ml) = (0.0, 0.0, 0.0, 0.0);
            for c in pod["spec"]["containers"].as_array().into_iter().flatten() {
                let r = &c["resources"];
                cr += quantity(&r["requests"]["cpu"]);
                cl += quantity(&r["limits"]["cpu"]);
                mr += quantity(&r["requests"]["memory"]);
                ml += quantity(&r["limits"]["memory"]);
            }
            let mut res = serde_json::Map::new();
            for (k, v) in [("CpuRequest", cr * n), ("CpuLimit", cl * n)] {
                if v != 0.0 {
                    res.insert(k.into(), json!(v));
                }
            }
            for (k, v) in [("MemoryRequest", mr * n), ("MemoryLimit", ml * n)] {
                if v != 0.0 {
                    res.insert(k.into(), json!(v as i64));
                }
            }
            if !res.is_empty() {
                app["Resource"] = res.into();
            }
        }
    }
    out
}

/// A Kubernetes resource quantity ("250m", "500n", "1Gi", "1e3") as a number of base units.
pub fn quantity(v: &Value) -> f64 {
    let s = match v {
        Value::String(s) => s.trim(),
        Value::Number(n) => return n.as_f64().unwrap_or(0.0),
        _ => return 0.0,
    };
    const SUFFIXES: &[(&str, f64)] = &[
        ("Ki", 1024.0),
        ("Mi", 1024.0 * 1024.0),
        ("Gi", 1024.0 * 1024.0 * 1024.0),
        ("Ti", 1024.0 * 1024.0 * 1024.0 * 1024.0),
        ("Pi", 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0),
        ("Ei", 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0),
        ("n", 1e-9),
        ("u", 1e-6),
        ("m", 1e-3),
        ("k", 1e3),
        ("K", 1e3),
        ("M", 1e6),
        ("G", 1e9),
        ("T", 1e12),
        ("P", 1e15),
        ("E", 1e18),
    ];
    for (suf, mult) in SUFFIXES {
        if let Some(num) = s.strip_suffix(suf)
            && !num.is_empty()
            && let Ok(val) = num.parse::<f64>()
        {
            return val * mult;
        }
    }
    s.parse::<f64>().unwrap_or(0.0)
}

async fn get_applications(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    axum::extract::Query(q): axum::extract::Query<ListQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    let w = workloads(&s, &c, id, &q.namespace, &q.node_name).await?;
    Ok(Json(
        applications(&w, q.node_name.is_empty())
            .into_iter()
            .map(|(a, _)| a)
            .collect(),
    ))
}

/// Timestamp format: "2006-01-02 15:04:05 +0000 UTC".
pub fn go_time_string(v: &Value) -> String {
    v.as_str()
        .map(|t| {
            format!(
                "{} +0000 UTC",
                t.trim_end_matches('Z').replacen('T', " ", 1)
            )
        })
        .unwrap_or_else(|| "0001-01-01 00:00:00 +0000 UTC".into())
}

fn service_info(svc: &Value) -> Value {
    let m = &svc["metadata"];
    let sp = &svc["spec"];
    let ports: Vec<Value> = sp["ports"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            json!({
                "Name": p["name"].as_str().unwrap_or(""), "NodePort": p["nodePort"].as_i64().unwrap_or(0),
                "Port": p["port"].as_i64().unwrap_or(0), "Protocol": p["protocol"].as_str().unwrap_or(""),
                "TargetPort": match &p["targetPort"] { Value::Number(n) => n.to_string(), v => v.as_str().unwrap_or("").to_string() },
            })
        })
        .collect();
    let ingress: Vec<Value> = svc["status"]["loadBalancer"]["ingress"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|i| json!({"IP": i["ip"].as_str().unwrap_or(""), "Hostname": i["hostname"].as_str().unwrap_or("")}))
        .collect();
    let mut v = json!({
        "Name": m["name"], "UID": m["uid"], "Type": sp["type"], "Namespace": m["namespace"],
        "Annotations": m["annotations"], "CreationDate": go_time_string(&m["creationTimestamp"]),
        "Labels": m["labels"], "AllocateLoadBalancerNodePorts": sp["allocateLoadBalancerNodePorts"],
        "Ports": ports, "Selector": sp["selector"], "IngressStatus": ingress,
        "ClusterIPs": sp["clusterIPs"], "ExternalName": sp["externalName"], "ExternalIPs": sp["externalIPs"],
    });
    // omitempty on every K8sServiceInfo field
    v.as_object_mut().unwrap().retain(|_, x| {
        !(x.is_null()
            || x == ""
            || x.as_array().is_some_and(|a| a.is_empty())
            || x.as_object().is_some_and(|o| o.is_empty()))
    });
    v
}

async fn get_services(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    axum::extract::Query(q): axum::extract::Query<ListQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    services_in(
        &s,
        &c,
        id,
        &q.namespace,
        q.with_applications.unwrap_or(false),
    )
    .await
}

async fn get_services_ns(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    axum::extract::Query(q): axum::extract::Query<ListQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    services_in(&s, &c, id, &ns, q.with_applications.unwrap_or(false)).await
}

async fn services_in(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    with_apps: bool,
) -> ApiResult<Json<Vec<Value>>> {
    let svcs = list(s, c, id, &ns_path("/api/v1", ns, "services")).await?;
    let apps = if with_apps
        && svcs.iter().any(|x| {
            x["spec"]["selector"]
                .as_object()
                .is_some_and(|o| !o.is_empty())
        }) {
        applications(&workloads(s, c, id, ns, "").await?, false)
    } else {
        vec![]
    };
    Ok(Json(
        svcs.iter()
            .map(|svc| {
                let mut v = service_info(svc);
                // The first application whose pods match.
                if let Some((a, _)) = apps.iter().find(|(a, pods)| {
                    a["ResourcePool"] == svc["metadata"]["namespace"]
                        && pods.iter().any(|p| {
                            selector_matches(&svc["spec"]["selector"], &p["metadata"]["labels"])
                        })
                }) {
                    let mut a = a.clone();
                    a.as_object_mut().unwrap().remove("Services");
                    v["Applications"] = json!([a]);
                }
                v
            })
            .collect(),
    ))
}

pub(super) fn ingress_info(i: &Value, services: Option<&[Value]>) -> Value {
    let m = &i["metadata"];
    let name = m["name"].as_str().unwrap_or("");
    let mut hosts: Vec<String> = vec![];
    let mut paths = vec![];
    for r in i["spec"]["rules"].as_array().into_iter().flatten() {
        let host = r["host"].as_str().unwrap_or("").to_string();
        if !hosts.contains(&host) {
            hosts.push(host.clone());
        }
        for p in r["http"]["paths"].as_array().into_iter().flatten() {
            let svc = &p["backend"]["service"];
            let svc_name = svc["name"].as_str().unwrap_or("");
            let mut path = json!({
                "IngressName": name, "Host": host, "ServiceName": svc_name,
                "Port": svc["port"]["number"].as_i64().unwrap_or(0),
                "Path": p["path"].as_str().unwrap_or(""), "PathType": p["pathType"].as_str().unwrap_or(""),
                "HasService": services.is_some_and(|ss| ss.iter().any(|s| s["metadata"]["name"] == svc_name && s["metadata"]["namespace"] == m["namespace"])),
            });
            if let Some(pn) = svc["port"]["name"].as_str() {
                path["PortName"] = pn.into();
            }
            paths.push(path);
        }
    }
    let tls: Vec<Value> = i["spec"]["tls"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| json!({"Hosts": t["hosts"], "SecretName": t["secretName"].as_str().unwrap_or("")}))
        .collect();
    let mut v = json!({
        "Name": name, "UID": m["uid"], "Type": "", "Namespace": m["namespace"],
        "ClassName": i["spec"]["ingressClassName"].as_str().unwrap_or(""),
        "Annotations": m["annotations"], "Hosts": if hosts.is_empty() { Value::Null } else { json!(hosts) },
        "Paths": if paths.is_empty() { Value::Null } else { json!(paths) },
        "TLS": if tls.is_empty() { Value::Null } else { json!(tls) },
        "CreationDate": m["creationTimestamp"],
    });
    if m["labels"].is_object() {
        v["Labels"] = m["labels"].clone();
    }
    v
}

async fn ingresses_in(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    with_services: bool,
) -> ApiResult<Json<Vec<Value>>> {
    let items = list(
        s,
        c,
        id,
        &ns_path("/apis/networking.k8s.io/v1", ns, "ingresses"),
    )
    .await?;
    let classes = list(s, c, id, "/apis/networking.k8s.io/v1/ingressclasses").await?;
    let svcs = if with_services {
        Some(list(s, c, id, &ns_path("/api/v1", ns, "services")).await?)
    } else {
        None
    };
    Ok(Json(
        items
            .iter()
            .map(|i| {
                let mut v = ingress_info(i, svcs.as_deref());
                // The controller type of the ingress class.
                if let Some(cl) = classes
                    .iter()
                    .find(|cl| cl["metadata"]["name"] == v["ClassName"])
                {
                    let ctl = cl["spec"]["controller"].as_str().unwrap_or("");
                    v["Type"] = json!(if ctl.contains("nginx") {
                        "nginx"
                    } else if ctl.contains("traefik") {
                        "traefik"
                    } else {
                        "other"
                    });
                }
                v
            })
            .collect(),
    ))
}

async fn get_ingresses(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    axum::extract::Query(q): axum::extract::Query<ListQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    ingresses_in(&s, &c, id, "", q.with_services.unwrap_or(false)).await
}

async fn get_ingresses_ns(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    axum::extract::Query(q): axum::extract::Query<ListQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    ingresses_in(&s, &c, id, &ns, q.with_services.unwrap_or(false)).await
}

/// Whether a pod mounts or references (env, envFrom, volumes) a ConfigMap or Secret.
pub(super) fn pod_uses(pod: &Value, secret: bool, ns: &Value, name: &str) -> bool {
    if &pod["metadata"]["namespace"] != ns {
        return false;
    }
    let (vol, vol_key, env_ref, from) = if secret {
        ("secret", "secretName", "secretKeyRef", "secretRef")
    } else {
        ("configMap", "name", "configMapKeyRef", "configMapRef")
    };
    let spec = &pod["spec"];
    let vols = spec["volumes"].as_array().into_iter().flatten().any(|v| {
        v[vol][vol_key] == name
            || v["projected"]["sources"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|s| s[vol]["name"] == name)
    });
    let containers = ["containers", "initContainers"]
        .iter()
        .flat_map(|k| spec[*k].as_array().into_iter().flatten());
    vols || containers.into_iter().any(|c| {
        c["env"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| e["valueFrom"][env_ref]["name"] == name)
            || c["envFrom"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|e| e[from]["name"] == name)
    }) || secret
        && spec["imagePullSecrets"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|s| s["name"] == name)
}

async fn configurations(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    secret: bool,
    is_used: bool,
) -> ApiResult<Json<Vec<Value>>> {
    let items = list(
        s,
        c,
        id,
        &ns_path("/api/v1", ns, if secret { "secrets" } else { "configmaps" }),
    )
    .await?;
    let pods = if is_used {
        list(s, c, id, &ns_path("/api/v1", ns, "pods")).await?
    } else {
        vec![]
    };
    Ok(Json(
        items
            .iter()
            .map(|o| {
                let m = &o["metadata"];
                let mut ann = m["annotations"].clone();
                if secret
                    && let Some(a) = ann.as_object_mut()
                {
                        a.remove("kubectl.kubernetes.io/last-applied-configuration");
                }
                let name = m["name"].as_str().unwrap_or("");
                let mut v = json!({
                    "UID": m["uid"].as_str().unwrap_or(""), "Name": name, "Namespace": m["namespace"],
                    "CreationDate": m["creationTimestamp"].as_str().unwrap_or(""),
                    "Annotations": ann, "Data": null,
                    "IsUsed": pods.iter().any(|p| pod_uses(p, secret, &m["namespace"], name)),
                    "Labels": m["labels"], "ConfigurationOwners": null,
                    "ConfigurationOwner": m["labels"]["io.rdockr.kubernetes.configuration.owner"].as_str().unwrap_or(""),
                    "ConfigurationOwnerId": m["labels"]["io.rdockr.kubernetes.configuration.owner.id"].as_str().unwrap_or(""),
                });
                if secret {
                    v["SecretType"] = o["type"].clone();
                }
                v
            })
            .collect(),
    ))
}

async fn get_configmaps(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    axum::extract::Query(q): axum::extract::Query<ListQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    configurations(&s, &c, id, &q.namespace, false, q.is_used.unwrap_or(false)).await
}

async fn get_secrets(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    axum::extract::Query(q): axum::extract::Query<ListQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    configurations(&s, &c, id, &q.namespace, true, q.is_used.unwrap_or(false)).await
}

pub fn access_modes(modes: &Value) -> Vec<String> {
    modes
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m.as_str())
        .map(|m| {
            match m {
                "ReadWriteOnce" => "RWO",
                "ReadOnlyMany" => "ROX",
                "ReadWriteMany" => "RWX",
                "ReadWriteOncePod" => "RWOP",
                other => other,
            }
            .to_string()
        })
        .collect()
}

async fn pvcs_in(s: &AppState, c: &Claims, id: i64, ns: &str) -> ApiResult<Json<Vec<Value>>> {
    let items = list(s, c, id, &ns_path("/api/v1", ns, "persistentvolumeclaims")).await?;
    let classes = list(s, c, id, "/apis/storage.k8s.io/v1/storageclasses").await?;
    let apps = pvc_apps(s, c, id, ns).await?;
    Ok(Json(
        items
            .iter()
            .map(|p| {
                let class = &p["spec"]["storageClassName"];
                let owners = pvc_owners(&apps, p);
                let mut v = pvc_detail(p);
                v["allowVolumeExpansion"] = classes
                    .iter()
                    .any(|c| c["metadata"]["name"] == *class && c["allowVolumeExpansion"] == true)
                    .into();
                if !owners.is_empty() {
                    v["owningApplications"] = owners.into();
                }
                v
            })
            .collect(),
    ))
}

/// The applications (with their pods) that can own the PVCs of `ns` ("" = all).
pub(super) async fn pvc_apps(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
) -> ApiResult<Vec<(Value, Vec<Value>)>> {
    Ok(applications(&workloads(s, c, id, ns, "").await?, false))
}

/// The applications whose pods mount PVC `p` (without their services).
pub(super) fn pvc_owners(apps: &[(Value, Vec<Value>)], p: &Value) -> Vec<Value> {
    let m = &p["metadata"];
    apps.iter()
        .filter(|(_, pods)| {
            pods.iter().any(|pod| {
                pod["metadata"]["namespace"] == m["namespace"]
                    && pod["spec"]["volumes"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|v| v["persistentVolumeClaim"]["claimName"] == m["name"])
            })
        })
        .map(|(a, _)| {
            let mut a = a.clone();
            a.as_object_mut().unwrap().remove("Services");
            a
        })
        .collect()
}

/// A claim's details (allowVolumeExpansion false, no owners).
pub(super) fn pvc_detail(p: &Value) -> Value {
    let (m, sp) = (&p["metadata"], &p["spec"]);
    let storage = &sp["resources"]["requests"]["storage"];
    let mut v = json!({
        "id": m["uid"], "name": m["name"], "namespace": m["namespace"],
        "storage": quantity(storage) as i64, "storageRequest": storage.as_str().unwrap_or("0"),
        "creationDate": m["creationTimestamp"], "accessModes": access_modes(&sp["accessModes"]),
        "humanReadableAccessModes": sp["accessModes"], "volumeName": sp["volumeName"].as_str().unwrap_or(""),
        "resourcesRequests": sp["resources"]["requests"], "storageClass": sp["storageClassName"],
        "allowVolumeExpansion": false,
        "volumeMode": sp["volumeMode"], "phase": p["status"]["phase"].as_str().unwrap_or(""),
    });
    if m["labels"].is_object() {
        v["labels"] = m["labels"].clone();
    }
    v
}

async fn get_pvcs(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    pvcs_in(&s, &c, id, "").await
}

async fn get_pvcs_ns(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
) -> ApiResult<Json<Vec<Value>>> {
    pvcs_in(&s, &c, id, &ns).await
}

async fn get_nodes(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    let mut nodes = list(&s, &c, id, "/api/v1/nodes").await?;
    for n in &mut nodes {
        if let Some(m) = n["metadata"].as_object_mut() {
            m.remove("managedFields");
        }
    }
    Ok(Json(nodes))
}

const ZERO_TIME: &str = "0001-01-01T00:00:00Z";

async fn events_in(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    resource_id: &str,
) -> ApiResult<Json<Vec<Value>>> {
    let items = list(s, c, id, &ns_path("/api/v1", ns, "events")).await?;
    Ok(Json(
        items
            .iter()
            .filter(|e| resource_id.is_empty() || e["involvedObject"]["uid"] == resource_id)
            .map(|e| {
                let io = &e["involvedObject"];
                let mut v = json!({
                    "type": e["type"].as_str().unwrap_or(""), "name": e["metadata"]["name"],
                    "reason": e["reason"].as_str().unwrap_or(""), "message": e["message"].as_str().unwrap_or(""),
                    "namespace": e["metadata"]["namespace"], "eventTime": e["eventTime"].as_str().unwrap_or(ZERO_TIME),
                    "count": e["count"].as_i64().unwrap_or(0), "uid": e["metadata"]["uid"],
                    "involvedObject": {"uid": io["uid"].as_str().unwrap_or(""), "name": io["name"].as_str().unwrap_or(""), "namespace": io["namespace"].as_str().unwrap_or("")},
                });
                if let Some(k) = io["kind"].as_str() {
                    v["involvedObject"]["kind"] = k.into();
                    v["kind"] = k.into();
                }
                for k in ["firstTimestamp", "lastTimestamp"] {
                    if e[k].is_string() {
                        v[k] = e[k].clone();
                    }
                }
                v
            })
            .collect(),
    ))
}

async fn get_events(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    axum::extract::Query(q): axum::extract::Query<ListQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    events_in(&s, &c, id, &q.namespace, &q.resource_id).await
}

async fn get_events_ns(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    axum::extract::Query(q): axum::extract::Query<ListQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    events_in(&s, &c, id, &ns, &q.resource_id).await
}

/// `/metrics/*`: the metrics.k8s.io objects as the cluster returns them.
async fn get_metrics(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, path)): Path<(i64, String)>,
    axum::extract::Query(q): axum::extract::Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    let seg: Vec<&str> = path.split('/').collect();
    let api = match seg.as_slice() {
        ["applications_resources"] => {
            let w = workloads(&s, &c, id, &q.namespace, &q.node).await?;
            let mut sum = json!({});
            for (a, _) in applications(&w, false) {
                for k in ["CpuRequest", "CpuLimit", "MemoryRequest", "MemoryLimit"] {
                    let total =
                        sum[k].as_f64().unwrap_or(0.0) + a["Resource"][k].as_f64().unwrap_or(0.0);
                    if total != 0.0 {
                        sum[k] = if k.starts_with("Cpu") {
                            json!(total)
                        } else {
                            json!(total as i64)
                        };
                    }
                }
            }
            return Ok(Json(sum));
        }
        ["nodes"] => "/apis/metrics.k8s.io/v1beta1/nodes".to_string(),
        ["nodes", n] => format!("/apis/metrics.k8s.io/v1beta1/nodes/{}", encode_seg(n)?),
        ["pods", "namespace", ns] => format!(
            "/apis/metrics.k8s.io/v1beta1/namespaces/{}/pods",
            encode_seg(ns)?
        ),
        ["pods", "namespace", ns, n] => format!(
            "/apis/metrics.k8s.io/v1beta1/namespaces/{}/pods/{}",
            encode_seg(ns)?,
            encode_seg(n)?
        ),
        _ => return Err(not_found("Unknown metrics resource")),
    };
    // Non-admins read metrics as themselves (rdockr-cr-user and `edit` allow it).
    let t = cluster_for(&s, &c, id).await?.caller;
    let (st, v) = kube::send(&t, "GET", &api, None, "rdockr")
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to retrieve metrics",
                &e.to_string(),
            )
        })?;
    if !st.is_success() {
        return Err(kube_err(st, &v, "Unable to retrieve metrics"));
    }
    Ok(Json(v))
}

/// Allocatable CPU (milli) and memory (MB) of all nodes, minus the
/// over-commit reserve and namespace quota limits unless over-commit is enabled.
async fn max_resource_limits(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let conf = endpoints::load(&s, id)?["Kubernetes"]["Configuration"].clone();
    let nodes = list(&s, &c, id, "/api/v1/nodes").await?;
    let mut cpu: i64 = nodes
        .iter()
        .map(|n| (quantity(&n["status"]["allocatable"]["cpu"]) * 1000.0).round() as i64)
        .sum();
    let bytes: f64 = nodes
        .iter()
        .map(|n| quantity(&n["status"]["allocatable"]["memory"]))
        .sum();
    let mut mem = bytes as i64 / 1_000_000;
    if conf["EnableResourceOverCommit"] != true {
        let pct = conf["ResourceOverCommitPercentage"].as_f64().unwrap_or(0.0) / 100.0;
        let (mut rc, mut rm) = (0i64, 0i64);
        for q in list(&s, &c, id, "/api/v1/resourcequotas").await? {
            rc += (quantity(&q["status"]["hard"]["limits.cpu"]) * 1000.0).ceil() as i64;
            rm += (quantity(&q["status"]["hard"]["limits.memory"]) / 1e6).ceil() as i64;
        }
        cpu = cpu - (cpu as f64 * pct) as i64 - rc;
        mem = mem - (mem as f64 * pct) as i64 - rm;
    }
    Ok(Json(json!({"CPU": cpu, "Memory": mem})))
}

/// `/api/users/{id}/helm/repositories`: the global repository from the settings; per-user
/// repositories are not stored yet.
async fn helm_repositories(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(user): Path<i64>,
) -> ApiResult<Json<Value>> {
    if c.role != 1 && c.id != user {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Permission denied",
            "Permission denied",
        ));
    }
    let settings = super::settings::load(&s.db.lock().unwrap())?;
    let global = settings["HelmRepositoryURL"].clone();
    Ok(Json(
        json!({"GlobalRepository": global, "UserRepositories": []}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn dry_run_deletes() {
        assert!(is_dry_run(Some("dryRun=All"), b""));
        assert!(is_dry_run(Some("a=1&dryRun=%41ll"), b""));
        assert!(is_dry_run(None, br#"{"dryRun":["All"]}"#));
        assert!(!is_dry_run(
            Some("propagationPolicy=Foreground"),
            br#"{"dryRun":[]}"#
        ));
        assert!(!is_dry_run(None, b""));
        assert!(!is_dry_run(Some("dryRun=x"), b""));
        assert!(!is_dry_run(Some("dryRun"), br#"{"dryRun":["x"]}"#));
    }

    #[test]
    fn applications_from_workloads() {
        let dep = json!({"metadata":{"name":"web","namespace":"default","uid":"d1","labels":{"io.rdockr.kubernetes.application.owner":"admin"}},
            "spec":{"replicas":2,"selector":{"matchLabels":{"app":"web"}},"template":{"spec":{"containers":[{"image":"nginx","resources":{"requests":{"cpu":"250m","memory":"64Mi"}}}]}}},
            "status":{"replicas":2,"readyReplicas":1}});
        let rs = json!({"metadata":{"name":"web-1","namespace":"default","ownerReferences":[{"kind":"Deployment","name":"web"}]}});
        let pod = |n: &str, owner: Value| {
            json!({"metadata":{"name":n,"namespace":"default","uid":n,"labels":{"app":"web"},"ownerReferences":owner},
            "spec":{"containers":[{"image":"nginx","resources":{"requests":{"cpu":"250m","memory":"64Mi"}}}],"volumes":[{"persistentVolumeClaim":{"claimName":"data"}}]},"status":{"phase":"Running"}})
        };
        let w = Workloads {
            pods: vec![
                pod("p1", json!([{"kind":"ReplicaSet","name":"web-1"}])),
                pod("p2", json!([{"kind":"ReplicaSet","name":"web-1"}])),
                pod("bare", Value::Null),
            ],
            replica_sets: vec![rs],
            deployments: vec![
                dep,
                json!({"metadata":{"name":"idle","namespace":"default","uid":"d2"},"spec":{"replicas":0,"template":{"spec":{}}},"status":{}}),
            ],
            stateful_sets: vec![],
            daemon_sets: vec![],
            services: vec![
                json!({"metadata":{"namespace":"default"},"spec":{"type":"ClusterIP","selector":{"app":"web"}}}),
            ],
        };
        let apps = applications(&w, true);
        assert_eq!(apps.len(), 3);
        let (web, pods) = &apps[0];
        assert_eq!(
            (web["Name"].as_str(), web["Kind"].as_str(), pods.len()),
            (Some("web"), Some("Deployment"), 2)
        );
        assert_eq!(
            (
                &web["TotalPodsCount"],
                &web["RunningPodsCount"],
                &web["ApplicationOwner"]
            ),
            (&json!(2), &json!(1), &json!("admin"))
        );
        assert_eq!(
            (
                &web["ServiceType"],
                &web["Resource"]["CpuRequest"],
                &web["Resource"]["MemoryRequest"]
            ),
            (&json!("ClusterIP"), &json!(0.5), &json!(134217728))
        );
        assert_eq!(
            (
                apps[1].0["Kind"].as_str(),
                apps[1].0["DeploymentType"].as_str()
            ),
            (Some("Pod"), Some("Running"))
        );
        assert_eq!(apps[2].0["Name"], "idle");
        assert!(apps[2].0.get("ApplicationOwner").is_none());
        assert_eq!(split_command("sh -c 'echo a b'"), ["sh", "-c", "echo a b"]);
        assert_eq!(
            go_time_string(&json!("2026-01-02T03:04:05Z")),
            "2026-01-02 03:04:05 +0000 UTC"
        );
    }

    #[test]
    fn namespace_info_shape() {
        let v = namespace_infos(&[
            json!({"metadata":{"name":"kube-system","uid":"u1","creationTimestamp":"2026-01-01T00:00:00Z"},"status":{"phase":"Active"}}),
            json!({"metadata":{"name":"default","uid":"u2","labels":{"io.rdockr.kubernetes.resourcepool.owner":"admin"}},"status":{"phase":"Active"}}),
            json!({"metadata":{"name":"apps","labels":{"io.rdockr.kubernetes.namespace.system":"true"}}}),
        ]);
        let names: Vec<_> = v.iter().map(|n| n["Name"].as_str().unwrap()).collect();
        assert_eq!(names, ["apps", "default", "kube-system"]);
        assert_eq!(v[0]["IsSystem"], true);
        assert_eq!(
            (
                &v[1]["IsDefault"],
                &v[1]["NamespaceOwner"],
                &v[1]["IsSystem"]
            ),
            (&json!(true), &json!("admin"), &json!(false))
        );
        assert_eq!(
            (&v[2]["IsSystem"], &v[2]["Id"]),
            (&json!(true), &json!("u1"))
        );
    }

    /// A fake cluster API that records the request head it receives.
    async fn fake_cluster(body: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let (mut sock, _) = l.accept().await.unwrap();
            let mut buf = vec![0; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let res = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(res.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).to_lowercase()
        });
        (url, h)
    }

    #[tokio::test]
    async fn proxy_swaps_credentials() {
        let dir = std::env::temp_dir().join(format!("rdockr-sa-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("token"), "sa-token\n").unwrap();
        // SAFETY: the only test that reads this variable sets it before use.
        unsafe { std::env::set_var("RDOCKR_KUBE_SA_DIR", &dir) };
        let (url, seen) = fake_cluster(r#"{"items":[{"metadata":{"name":"default"}}]}"#).await;
        let st = state(None);
        let mut e = endpoints::new_endpoint("k8s", LOCAL_KUBE, &url);
        crate::db::insert(&st.db.lock().unwrap(), endpoints::BUCKET, &mut e).unwrap();
        let (app, jwt, _) = app_with_admin_state(st).await;
        let auth = format!("Bearer {jwt}");
        let (code, v) = call_h(
            &app,
            "GET",
            "/api/endpoints/2/kubernetes/api/v1/namespaces?limit=5",
            &[("authorization", &auth), ("cookie", "rdockr_api_key=x")],
            json!({}),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v["items"][0]["metadata"]["name"], "default");
        let head = seen.await.unwrap();
        assert!(
            head.starts_with("get /api/v1/namespaces?limit=5 http/1.1"),
            "{head}"
        );
        assert!(
            head.contains("authorization: bearer sa-token\r\n"),
            "{head}"
        );
        assert!(!head.contains(&jwt.to_lowercase()), "JWT leaked: {head}");
        assert!(!head.contains("cookie"), "cookie leaked: {head}");
        // Not for the local Docker environment.
        let (code, _) = call(
            &app,
            "GET",
            "/api/kubernetes/1/namespaces",
            Some(&jwt),
            json!({}),
        )
        .await;
        assert_eq!(code, StatusCode::NOT_IMPLEMENTED);
    }
}
