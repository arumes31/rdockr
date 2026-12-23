//! The Kubernetes routes that need kubectl itself (describe, manifest dry run, node drain).
//! rdockr runs the `kubectl` binary against a one-shot loopback proxy to the caller's
//! cluster target, so agents, Edge tunnels and non-admin service accounts work as they do for
//! the raw proxy.
use super::{ApiResult, Claims, err};
use crate::AppState;
use crate::kube;
use axum::{
    Extension, Json, Router,
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{Request, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/kubernetes/{id}/describe", get(describe))
        .route("/api/kubernetes/{id}/manifests/dry_run", post(dry_run))
        .route("/api/kubernetes/{id}/nodes/{name}/drain", post(drain))
}

struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
}

/// A kubeconfig pointing kubectl at `server` (a file, so the URL key stays out of `ps`).
fn kubeconfig(server: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: rdockr\n  cluster:\n    server: {server}\nusers:\n- name: rdockr\n  user: {{}}\ncontexts:\n- name: rdockr\n  context:\n    cluster: rdockr\n    user: rdockr\ncurrent-context: rdockr\n"
    )
}

/// Serves `t` on a loopback port for one kubectl run, under a random path prefix.
/// kubectl never sends credentials over plain http, so instead of a token the listener itself
/// stands for the caller: it forwards to the caller's target like the raw proxy does.
async fn serve_target(t: kube::Target) -> std::io::Result<(String, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let prefix = format!("/{}", uuid::Uuid::new_v4().simple());
    let server = format!("http://{}{prefix}", listener.local_addr()?);
    let app = Router::new().fallback(move |req: Request<Body>| {
        let (t, prefix) = (t.clone(), prefix.clone());
        async move {
            let pq = req.uri().path_and_query().map_or("", |p| p.as_str());
            match pq.strip_prefix(prefix.as_str()) {
                Some(rest) if rest.starts_with('/') => {
                    let rest = rest.to_string();
                    kube::forward(&t, &rest, req).await
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    });
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((server, task))
}

/// Runs `kubectl args` as the caller (`t`), feeding `stdin`, reusing `server` and `kubeconfig`.
async fn run_kubectl_with(
    server: &str,
    path: &std::path::Path,
    args: &[String],
    stdin: Option<&str>,
    timeout: Duration,
) -> Result<Output, String> {
    let _ = server;
    use tokio::io::AsyncWriteExt;
    let bin = std::env::var("RDOCKR_KUBECTL").unwrap_or_else(|_| "kubectl".into());
    let mut child = tokio::process::Command::new(bin)
        .arg("--kubeconfig")
        .arg(path)
        .args(args)
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("unable to run kubectl: {e}"))?;
    let mut pipe = child.stdin.take();
    let input = stdin.map(str::to_string);
    let out = tokio::time::timeout(timeout, async {
        if let (Some(mut p), Some(data)) = (pipe.take(), input) {
            if let Err(e) = p.write_all(data.as_bytes()).await
                && e.kind() != std::io::ErrorKind::BrokenPipe
            {
                return Err(e);
            }
            drop(p);
        }
        child.wait_with_output().await
    })
    .await
    .map_err(|_| "context deadline exceeded".to_string())?
    .map_err(|e| e.to_string())?;
    Ok(Output {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
    })
}

fn write_temp_kubeconfig(server: &str) -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
    use std::io::Write;
    let dir = std::env::temp_dir().join(format!("rdockr-kubectl-{}", uuid::Uuid::new_v4()));
    let path = dir.join("config");
    std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
    let mut f = std::fs::OpenOptions::new();
    f.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut f, 0o600);
    f.open(&path)
        .and_then(|mut file| file.write_all(kubeconfig(server).as_bytes()))
        .map_err(|e| {
            let _ = std::fs::remove_dir_all(&dir);
            e.to_string()
        })?;
    Ok((dir, path))
}

/// Runs `kubectl args` as the caller (`t`), feeding `stdin`.
async fn kubectl(
    t: kube::Target,
    args: &[String],
    stdin: Option<&str>,
    timeout: Duration,
) -> Result<Output, String> {
    let (server, task) = serve_target(t).await.map_err(|e| e.to_string())?;
    let (dir, path) = write_temp_kubeconfig(&server).inspect_err(|_| task.abort())?;
    let _cleanup = Cleanup(task, dir);
    run_kubectl_with(&server, &path, args, stdin, timeout).await
}

/// Stops the credentialed proxy and removes the kubeconfig, also when the request is dropped.
struct Cleanup(tokio::task::JoinHandle<()>, std::path::PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        self.0.abort();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// Kubernetes kinds and names never start with `-`; such a value would be a kubectl flag.
fn arg_ok(v: &str) -> bool {
    !v.starts_with('-')
}

fn forbidden(stderr: &str) -> bool {
    stderr.contains("(Forbidden)") || stderr.contains("(Unauthorized)")
}

// ---- describe ----

async fn describe(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let op = "resource describe failed";
    let required = |k: &str| {
        let v = q
            .get(k)
            .filter(|v| !v.is_empty())
            .ok_or("missing query parameter");
        // A leading `-` would reach kubectl as a flag (e.g. another --kubeconfig).
        v.and_then(|v| arg_ok(v).then(|| v.clone()).ok_or("invalid value"))
            .map_err(|d| {
                err(
                    StatusCode::BAD_REQUEST,
                    &format!("{op}, invalid query parameter {k}. Error: "),
                    d,
                )
            })
    };
    let name = required("name")?;
    let kind = required("kind")?;
    let cl = super::kube_access::cluster_for(&s, &c, id).await?;
    let mut args = vec!["describe".to_string(), kind, name];
    if let Some(ns) = q.get("namespace").filter(|n| !n.is_empty()) {
        args.extend(["--namespace".into(), ns.clone()]);
    }
    let out = kubectl(cl.caller.clone(), &args, None, Duration::from_secs(60))
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("{op}, failed to create kubernetes client. Error: "),
                &e,
            )
        })?;
    if !out.ok {
        let d = format!("error describing resources: {}", out.stderr);
        return Err(if forbidden(&out.stderr) {
            err(
                StatusCode::FORBIDDEN,
                &format!("{op}, unauthorized access to the Kubernetes API. Error: "),
                &d,
            )
        } else {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("{op}, failed to describe kubernetes resource. Error: "),
                &d,
            )
        });
    }
    Ok(Json(json!({"describe": out.stdout})))
}

// ---- manifest dry run ----

/// Documents split on `---` lines, blank ones dropped.
fn split_documents(manifest: &str) -> Vec<String> {
    let mut docs = vec![];
    let mut cur = String::new();
    for line in manifest.lines() {
        if line.trim_end() == "---" || line.starts_with("--- ") {
            docs.push(std::mem::take(&mut cur));
        } else {
            cur.push_str(line);
            cur.push('\n');
        }
    }
    docs.push(cur);
    docs.into_iter()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect()
}

/// A document holding only comments decodes to no object and is skipped.
fn only_comments(doc: &str) -> bool {
    doc.lines()
        .all(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
}

/// The top-level `kind` and `metadata.name` of a YAML or JSON document, for the result of a
/// document kubectl rejected.
/// shortcut: scans block-style YAML lines (and JSON through serde) instead of parsing YAML.
fn kind_and_name(doc: &str) -> (String, String) {
    if let Ok(v) = serde_json::from_str::<Value>(doc) {
        let s = |v: &Value| v.as_str().unwrap_or("").to_string();
        return (s(&v["kind"]), s(&v["metadata"]["name"]));
    }
    let unquote = |v: &str| v.trim().trim_matches(['"', '\'']).to_string();
    let (mut kind, mut name, mut in_meta) = (String::new(), String::new(), false);
    for line in doc.lines() {
        if !line.starts_with([' ', '\t']) {
            in_meta = line.trim_end() == "metadata:";
            if let Some(k) = line.strip_prefix("kind:") {
                kind = unquote(k);
            }
        } else if in_meta && name.is_empty() {
            let t = line.trim_start();
            let indent = line.len() - t.len();
            if let Some(n) = t.strip_prefix("name:").filter(|_| indent <= 4) {
                name = unquote(n);
            }
        }
    }
    (kind, name)
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct DryRunPayload {
    manifests: Vec<String>,
    namespace: String,
}

async fn dry_run(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let bad = |d: &str| err(StatusCode::BAD_REQUEST, "Invalid request payload", d);
    let p: DryRunPayload = serde_json::from_slice(&body).map_err(|e| bad(&e.to_string()))?;
    if p.manifests.iter().all(|m| m.trim().is_empty()) {
        return Err(bad("at least one manifest is required"));
    }
    let docs: Vec<String> = p
        .manifests
        .iter()
        .flat_map(|m| split_documents(m))
        .collect();
    if docs.len() > 100 {
        return Err(bad("at most 100 manifest documents are allowed"));
    }
    let cl = super::kube_access::cluster_for(&s, &c, id).await?;
    let op = "manifest dry run failed";
    let (server, task) = serve_target(cl.caller.clone()).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("{op}, failed to create kubernetes client. Error: "),
            &e.to_string(),
        )
    })?;
    let (dir, kc_path) = write_temp_kubeconfig(&server).map_err(|e| {
        task.abort();
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("{op}, failed to create kubernetes client. Error: "),
            &e,
        )
    })?;
    let _cleanup = Cleanup(task, dir);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut results: Vec<Value> = vec![];
    for (i, doc) in docs.into_iter().enumerate() {
        let index = i as i64;
        if only_comments(&doc) {
            continue;
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("{op}, failed to dry-run the manifests. Error: "),
                &format!(
                    "dry-run interrupted after validating {} resources: context deadline exceeded",
                    results.len()
                ),
            ));
        }
        let mut args: Vec<String> = [
            "apply",
            "--server-side",
            "--force-conflicts",
            "--field-manager=rdockr",
            "--dry-run=server",
            "--validate=false",
            "-o",
            "json",
            "-f",
            "-",
        ]
        .map(String::from)
        .into();
        if !p.namespace.is_empty() {
            args.extend(["--namespace".into(), p.namespace.clone()]);
        }
        let out = run_kubectl_with(&server, &kc_path, &args, Some(&doc), left)
            .await
            .map_err(|e| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("{op}, failed to dry-run the manifests. Error: "),
                    &format!(
                        "dry-run interrupted after validating {} resources: {e}",
                        results.len()
                    ),
                )
            })?;
        let applied: Value = serde_json::from_str(&out.stdout).unwrap_or_default();
        let (kind, name, ns) = if out.ok {
            let m = &applied["metadata"];
            let s = |v: &Value| v.as_str().unwrap_or("").to_string();
            (s(&applied["kind"]), s(&m["name"]), s(&m["namespace"]))
        } else {
            let (k, n) = kind_and_name(&doc);
            (k, n, String::new())
        };
        results.push(json!({
            "kind": kind, "name": name, "namespace": ns, "documentIndex": index,
            "status": if out.ok { "pass" } else { "fail" },
            "message": if out.ok { String::new() } else { out.stderr },
        }));
    }
    Ok(Json(json!({"results": results})))
}

// ---- node drain ----

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct DrainPayload {
    #[serde(rename = "Force")]
    force: Option<bool>,
    #[serde(rename = "TimeoutSeconds")]
    timeout: Option<i64>,
    #[serde(rename = "GracePeriodSeconds")]
    grace: Option<i64>,
    #[serde(rename = "IgnoreDaemonSets")]
    ignore_daemon_sets: Option<bool>,
    #[serde(rename = "DeleteEmptyDirData")]
    delete_empty_dir: Option<bool>,
    #[serde(rename = "DisableEviction")]
    disable_eviction: Option<bool>,
}

/// The drain options as `kubectl drain` flags.
fn drain_args(node: &str, p: &DrainPayload) -> Result<Vec<String>, String> {
    if p.timeout.is_some_and(|t| !(0..=3600).contains(&t)) {
        return Err("timeoutSeconds must be between 0 and 3600 seconds".into());
    }
    if p.grace.is_some_and(|g| g < -1) {
        return Err("gracePeriodSeconds must be -1 or a positive number of seconds".into());
    }
    Ok(vec![
        "drain".into(),
        node.into(),
        format!("--force={}", p.force.unwrap_or(false)),
        format!("--grace-period={}", p.grace.unwrap_or(-1)),
        format!(
            "--ignore-daemonsets={}",
            p.ignore_daemon_sets.unwrap_or(true)
        ),
        format!(
            "--delete-emptydir-data={}",
            p.delete_empty_dir.unwrap_or(true)
        ),
        format!("--disable-eviction={}", p.disable_eviction.unwrap_or(false)),
        format!("--timeout={}s", p.timeout.unwrap_or(60)),
    ])
}

const AGENT_NS: &str = "rdockr";
const AGENT_DEPLOYMENT: &str = "rdockr-agent";

/// The label selector of the `rdockr/rdockr-agent` deployment (matchLabels only).
async fn agent_selector(t: &kube::Target) -> Option<Vec<(String, String)>> {
    let p = format!("/apis/apps/v1/namespaces/{AGENT_NS}/deployments/{AGENT_DEPLOYMENT}");
    let d = kube::get_json(t, &p).await.ok()?;
    let sel = &d["spec"]["selector"];
    if sel["matchExpressions"]
        .as_array()
        .is_some_and(|e| !e.is_empty())
    {
        return None;
    }
    let labels: Vec<_> = sel["matchLabels"]
        .as_object()?
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
        .collect();
    (!labels.is_empty()).then_some(labels)
}

/// The pods of the agent deployment (the caller filters them by node).
async fn agent_pods(t: &kube::Target, labels: &[(String, String)]) -> Vec<Value> {
    let sel: Vec<String> = labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let p = format!(
        "/api/v1/namespaces/{AGENT_NS}/pods?labelSelector={}",
        super::kubernetes::encode(&sel.join(","))
    );
    kube::get_json(t, &p)
        .await
        .ok()
        .and_then(|v| v["items"].as_array().cloned())
        .unwrap_or_default()
}

/// A `--pod-selector` for pods carrying none of the agent's labels.
/// shortcut: a pod outside the agent sharing one of its labels (e.g. `app=rdockr-agent`)
/// is skipped too, since a label selector cannot negate a whole AND; switch to evicting pods
/// ourselves if that matters.
fn skip_agent_selector(labels: &[(String, String)]) -> String {
    let parts: Vec<String> = labels.iter().map(|(k, v)| format!("{k}!={v}")).collect();
    format!("--pod-selector={}", parts.join(","))
}

/// Evicts (or deletes) the agent pods left on `node`, then waits
/// up to 3 minutes for an agent pod running on another node. Failures are only logged.
async fn evict_agent(
    t: &kube::Target,
    labels: &[(String, String)],
    pods: &[Value],
    node: &str,
    p: &DrainPayload,
) {
    let single_node = kube::get_json(t, "/api/v1/nodes")
        .await
        .ok()
        .and_then(|v| v["items"].as_array().map(Vec::len))
        .is_some_and(|n| n <= 1);
    for pod in pods {
        let name = pod["metadata"]["name"].as_str().unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let path = format!(
            "/api/v1/namespaces/{AGENT_NS}/pods/{}",
            super::kubernetes::encode(name)
        );
        let grace = p.grace.filter(|g| *g >= 0);
        let options = grace.map_or(json!({}), |g| json!({"gracePeriodSeconds": g}));
        let r = if p.disable_eviction.unwrap_or(false) {
            kube::send(t, "DELETE", &path, Some(&options), "rdockr").await
        } else {
            let ev = json!({"apiVersion": "policy/v1", "kind": "Eviction",
                "metadata": {"name": name, "namespace": AGENT_NS}, "deleteOptions": options});
            kube::send(t, "POST", &format!("{path}/eviction"), Some(&ev), "rdockr").await
        };
        match r {
            Ok((st, v)) if !st.is_success() => {
                eprintln!(
                    "kubernetes: drain: evicting agent pod {name}: {st}: {}",
                    v["message"]
                );
            }
            Err(e) => eprintln!("kubernetes: drain: evicting the agent pod {name}: {e}"),
            Ok(_) => {}
        }
    }
    if single_node {
        return;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
    while tokio::time::Instant::now() < deadline {
        let moved = agent_pods(t, labels).await.iter().any(|p| {
            let on = p["spec"]["nodeName"].as_str().unwrap_or("");
            !on.is_empty() && on != node && p["status"]["phase"] == "Running"
        });
        if moved {
            return;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    eprintln!("kubernetes: drain: no agent running on another node after 3 minutes");
}

/// The agent's pods on the node are left out of the drain and
/// evicted last, after which it waits for the agent to fail over to another node.
async fn drain(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, name)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<axum::http::StatusCode> {
    let bad = |d: &str| err(StatusCode::BAD_REQUEST, "Invalid request payload", d);
    let p: DrainPayload = if body.iter().all(u8::is_ascii_whitespace) {
        DrainPayload::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| bad(&e.to_string()))?
    };
    if !arg_ok(&name) {
        return Err(bad("invalid node name"));
    }
    let mut args = drain_args(&name, &p).map_err(|d| bad(&d))?;
    let cl = super::kube_access::cluster_for(&s, &c, id).await?;
    let labels = agent_selector(&cl.caller).await;
    let mut agents = vec![];
    if let Some(l) = &labels {
        agents = agent_pods(&cl.caller, l).await;
        agents.retain(|p| p["spec"]["nodeName"] == name.as_str());
        if !agents.is_empty() {
            args.push(skip_agent_selector(l));
        }
    }
    let op = "node drain failed";
    let limit = if p.timeout == Some(0) {
        Duration::from_secs(3600)
    } else {
        Duration::from_secs(p.timeout.unwrap_or(60).clamp(0, 3600) as u64 + 30)
    };
    let out = kubectl(cl.caller.clone(), &args, None, limit)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("{op}, failed to create kubernetes client. Error: "),
                &e,
            )
        })?;
    if !out.ok {
        let d = format!("failed to drain node {name}: {}", out.stderr);
        let code = if forbidden(&out.stderr) {
            StatusCode::FORBIDDEN
        } else if out.stderr.contains("(NotFound)") {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        let msg = if code == StatusCode::FORBIDDEN {
            format!("{op}, unauthorized access to the Kubernetes API. Error: ")
        } else {
            format!("{op}, failed to drain node. Error: ")
        };
        return Err(err(code, &msg, &d));
    }
    if let Some(l) = labels.filter(|_| !agents.is_empty()) {
        evict_agent(&cl.caller, &l, &agents, &name, &p).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;

    #[tokio::test]
    async fn cleanup_on_drop() {
        let dir = std::env::temp_dir().join(format!("rdockr-kc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let task = tokio::spawn(std::future::pending::<()>());
        let abort = task.abort_handle();
        drop(Cleanup(task, dir.clone()));
        tokio::task::yield_now().await;
        assert!(abort.is_finished());
        assert!(!dir.exists());
    }

    #[test]
    fn agent_skip_selector() {
        let l = [("app".to_string(), "rdockr-agent".to_string())];
        assert_eq!(skip_agent_selector(&l), "--pod-selector=app!=rdockr-agent");
    }

    #[tokio::test]
    async fn validation_before_the_cluster() {
        let (app, jwt) = app_with_admin().await;
        let t = Some(jwt.as_str());
        let k = "/api/kubernetes/1";
        let (st, v) = call(
            &app,
            "GET",
            &format!("{k}/describe?kind=pod"),
            t,
            json!(null),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(
            v["message"],
            "resource describe failed, invalid query parameter name. Error: "
        );
        let uri = format!("{k}/describe?kind=--kubeconfig=/x&name=a");
        let (st, _) = call(&app, "GET", &uri, t, json!(null)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let uri = format!("{k}/manifests/dry_run");
        let (st, v) = call(&app, "POST", &uri, t, json!({"manifests": []})).await;
        assert_eq!(
            (st, v["details"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("at least one manifest is required")
            )
        );
        let uri = format!("{k}/nodes/n1/drain");
        let (st, _) = call(&app, "POST", &uri, t, json!({"TimeoutSeconds": -1})).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let uri = format!("{k}/nodes/--all/drain");
        let (st, _) = call(&app, "POST", &uri, t, json!({})).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        // Valid input reaches the environment lookup.
        let uri = "/api/kubernetes/99/nodes/n1/drain";
        let (st, _) = call(&app, "POST", uri, t, json!({})).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    #[test]
    fn urls_and_config() {
        assert!(kubeconfig("http://x/k").contains("    server: http://x/k\n"));
    }

    #[test]
    fn manifests() {
        let m = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n  labels:\n    name: x\n---\n# only a comment\n---\n\n---\n{\"kind\": \"Secret\", \"metadata\": {\"name\": \"b\"}}\n";
        let docs = split_documents(m);
        assert_eq!(docs.len(), 3);
        assert!(only_comments(&docs[1]));
        assert_eq!(kind_and_name(&docs[0]), ("ConfigMap".into(), "a".into()));
        assert_eq!(kind_and_name(&docs[2]), ("Secret".into(), "b".into()));
        assert_eq!(
            kind_and_name("kind: 'Pod'\nspec:\n  name: no\n"),
            ("Pod".into(), String::new())
        );
    }

    #[test]
    fn drain_flags() {
        let a = drain_args("n1", &DrainPayload::default()).unwrap();
        assert_eq!(
            a[2..],
            [
                "--force=false",
                "--grace-period=-1",
                "--ignore-daemonsets=true",
                "--delete-emptydir-data=true",
                "--disable-eviction=false",
                "--timeout=60s"
            ]
        );
        let p = DrainPayload {
            timeout: Some(-1),
            ..Default::default()
        };
        assert!(drain_args("n1", &p).is_err());
        let p = DrainPayload {
            grace: Some(-2),
            ..Default::default()
        };
        assert!(drain_args("n1", &p).is_err());
    }
}
