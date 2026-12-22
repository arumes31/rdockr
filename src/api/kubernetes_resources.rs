//! Kubernetes write handlers, the "More resources" lists and the kubectl shell.
//! Writes run as the caller (a non-admin's service account), so Kubernetes RBAC decides.
use super::kube_access::{self, SYSTEM_NAMESPACES, cluster_for};
use super::kubernetes::{encode, list, namespace_infos, quantity};
use super::{ApiError, ApiResult, Claims, bad_request, err, internal};
use crate::{AppState, kube};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::ws::{WebSocketUpgrade, rejection::WebSocketUpgradeRejection},
    extract::{Path, Query, State},
    http::StatusCode,
    response::Response,
    routing::{get, post, put},
};
use serde_json::{Value, json};
use std::collections::HashSet;

const RBAC: &str = "/apis/rbac.authorization.k8s.io/v1";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/kubernetes/{id}/{kind}/delete", post(bulk_delete))
        .route(
            "/api/kubernetes/{id}/namespaces/{ns}/system",
            put(toggle_system),
        )
        .route(
            "/api/kubernetes/{id}/namespaces/{ns}/pods/{name}",
            axum::routing::delete(delete_pod),
        )
        .route(
            "/api/kubernetes/{id}/namespaces/{ns}/pods/{name}/restart",
            post(restart_pod),
        )
        .route(
            "/api/kubernetes/{id}/namespaces/{ns}/resource_quotas",
            get(resource_quotas),
        )
        .route("/api/kubernetes/{id}/storage_classes", get(storage_classes))
        .route(
            "/api/kubernetes/{id}/persistent_volumes",
            get(persistent_volumes),
        )
        .route("/api/kubernetes/{id}/roles", get(roles))
        .route("/api/kubernetes/{id}/role_bindings", get(role_bindings))
        .route("/api/kubernetes/{id}/cluster_roles", get(cluster_roles))
        .route(
            "/api/kubernetes/{id}/cluster_role_bindings",
            get(cluster_role_bindings),
        )
        .route(
            "/api/kubernetes/{id}/service_accounts",
            get(service_accounts),
        )
        .route(
            "/api/kubernetes/{id}/namespaces/{ns}/deployments/{name}/scale",
            put(scale_deployment),
        )
        .route("/api/kubernetes/{id}/jobs", get(jobs))
        .route("/api/kubernetes/{id}/cron_jobs", get(cron_jobs))
}

/// A failed Kubernetes write as an API error.
pub(super) fn write_err(st: StatusCode, v: &Value, action: &str) -> ApiError {
    let d = v["message"].as_str().unwrap_or("").to_string();
    let (code, msg) = match st.as_u16() {
        400 | 422 => (
            StatusCode::BAD_REQUEST,
            format!("unable to {action}, the Kubernetes API rejected it as invalid. Error: "),
        ),
        401 | 403 => (
            StatusCode::FORBIDDEN,
            "unauthorized access to the Kubernetes API. Error: ".to_string(),
        ),
        409 if v["reason"] == "AlreadyExists" => (
            StatusCode::CONFLICT,
            format!("unable to {action}, it already exists. Error: "),
        ),
        409 => (
            StatusCode::CONFLICT,
            format!("unable to {action}, it was modified concurrently. Error: "),
        ),
        404 => (
            StatusCode::NOT_FOUND,
            format!("unable to {action}, it does not exist. Error: "),
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("unable to {action}. Error: "),
        ),
    };
    err(code, &msg, &d)
}

pub(super) async fn send(
    t: &kube::Target,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> ApiResult<(StatusCode, Value)> {
    kube::send(t, method, path, body, "admin")
        .await
        .map_err(internal)
}

// ---- Namespaces ----

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct Quota {
    enabled: bool,
    memory: String,
    cpu: String,
}

#[derive(serde::Deserialize)]
struct NamespaceDetails {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Annotations", default)]
    annotations: Value,
    #[serde(rename = "ResourceQuota", default)]
    quota: Option<Quota>,
    #[serde(rename = "Owner", default)]
    owner: String,
}

/// A label value: runs of invalid characters become one '.', trimmed to 63 chars and `.-_`.
pub(super) fn sanitize_label(v: &str) -> String {
    let mut out = String::new();
    let mut bad = false;
    for ch in v.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
            bad = false;
        } else if !bad {
            out.push('.');
            bad = true;
        }
    }
    let trimmed = out.trim_matches(['.', '-', '_']);
    let capped: String = trimmed.chars().take(63).collect();
    capped.trim_matches(['.', '-', '_']).to_string()
}

/// A Kubernetes quantity, loosely: a non-negative decimal number with an optional SI or binary suffix.
pub(super) fn quantity_ok(v: &str) -> bool {
    let n = [
        "Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "n", "u", "m", "k", "M", "G", "T", "P", "E",
    ]
    .iter()
    .find_map(|s| v.strip_suffix(s))
    .unwrap_or(v);
    !n.is_empty() && n.parse::<f64>().is_ok_and(|f| f.is_finite() && f >= 0.0)
}

fn parse_details(body: &[u8], op: &str) -> ApiResult<NamespaceDetails> {
    let invalid = |d: &str| {
        err(
            StatusCode::BAD_REQUEST,
            &format!("{op} failed, invalid request payload. Error: "),
            d,
        )
    };
    let p: NamespaceDetails = serde_json::from_slice(body).map_err(|e| invalid(&e.to_string()))?;
    if let Some(q) = p.quota.as_ref().filter(|q| q.enabled) {
        for (k, v) in [("memory", &q.memory), ("cpu", &q.cpu)] {
            if !quantity_ok(v) {
                return Err(invalid(&format!(
                    "error parsing {k} quota value: quantities must match the regular expression"
                )));
            }
        }
    }
    Ok(p)
}

/// The namespace's resource quota `rdockr-rq-{name}`, removed when disabled.
async fn apply_quota(
    t: &kube::Target,
    p: &NamespaceDetails,
    labels: &Value,
    op: &str,
) -> ApiResult<()> {
    let ns = super::kubernetes::encode_seg(&p.name)?;
    let path = format!("/api/v1/namespaces/{ns}/resourcequotas/rdockr-rq-{ns}");
    let q = p.quota.as_ref().filter(|q| q.enabled);
    let Some(q) = q else {
        let (st, v) = send(t, "DELETE", &path, None).await?;
        if !st.is_success() && st != StatusCode::NOT_FOUND {
            return Err(write_err(st, &v, op));
        }
        return Ok(());
    };
    let mut hard = json!({});
    if quantity(&json!(q.memory)) > 0.0 {
        hard["limits.memory"] = q.memory.clone().into();
        hard["requests.memory"] = q.memory.clone().into();
    }
    if quantity(&json!(q.cpu)) > 0.0 {
        hard["limits.cpu"] = q.cpu.clone().into();
        hard["requests.cpu"] = q.cpu.clone().into();
    }
    let rq = json!({
        "metadata": {"name": format!("rdockr-rq-{}", p.name), "namespace": p.name, "labels": labels},
        "spec": {"hard": hard},
    });
    let (mut st, mut v) = send(t, "PUT", &path, Some(&rq)).await?;
    if st == StatusCode::NOT_FOUND {
        (st, v) = send(
            t,
            "POST",
            &format!("/api/v1/namespaces/{ns}/resourcequotas"),
            Some(&rq),
        )
        .await?;
    }
    if !st.is_success() {
        return Err(write_err(st, &v, op));
    }
    Ok(())
}

fn ns_labels(p: &NamespaceDetails) -> Value {
    json!({
        "io.rdockr.kubernetes.resourcepool.name": sanitize_label(&p.name),
        "io.rdockr.kubernetes.resourcepool.owner": sanitize_label(&p.owner),
    })
}

/// A new namespace; it enforces the baseline pod security standard.
fn namespace_body(p: &NamespaceDetails, labels: &Value) -> Value {
    let mut l = labels.clone();
    l["pod-security.kubernetes.io/enforce"] = "baseline".into();
    json!({"metadata": {"name": p.name, "annotations": p.annotations, "labels": l}})
}

pub async fn create_namespace(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let p = parse_details(&body, "namespace create")?;
    let _ = super::kubernetes::encode_seg(&p.name)?;
    let t = cluster_for(&s, &c, id).await?.caller;
    let labels = ns_labels(&p);
    let ns = namespace_body(&p, &labels);
    let (st, v) = send(&t, "POST", "/api/v1/namespaces", Some(&ns)).await?;
    if !st.is_success() {
        return Err(write_err(st, &v, "create the namespace"));
    }
    apply_quota(&t, &p, &labels, "create the namespace").await?;
    Ok(Json(v))
}

/// Patches the namespace's annotations; its labels are kept.
pub async fn update_namespace(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns_param)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let p = parse_details(&body, "namespace update")?;
    let enc = super::kubernetes::encode_seg(&p.name)?;
    if !ns_param.is_empty() && p.name != ns_param {
        return Err(bad_request("Namespace name in body does not match URL"));
    }
    let t = cluster_for(&s, &c, id).await?.caller;
    let ns = json!({"metadata": {"annotations": p.annotations}});
    let path = format!("/api/v1/namespaces/{enc}");
    let (st, v) = send(&t, "PATCH", &path, Some(&ns)).await?;
    if !st.is_success() {
        return Err(write_err(st, &v, "update the namespace"));
    }
    apply_quota(&t, &p, &ns_labels(&p), "update the namespace").await?;
    Ok(Json(v))
}

/// The deprecated PUT `/namespaces`: the payload's `Name` picks the
/// namespace, then it is the same update.
pub async fn update_namespace_deprecated(
    State(s): State<AppState>,
    c: Extension<Claims>,
    Path(id): Path<i64>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let name = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| {
            v["Name"]
                .as_str()
                .filter(|n| !n.is_empty())
                .map(String::from)
        })
        .ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                "Invalid request. Unable to parse namespace payload",
                "Name is required",
            )
        })?;
    update_namespace(State(s), c, Path((id, name)), body).await
}

/// DELETE `/namespaces` with a JSON list of names; echoes the list. They are deleted
/// through rdockr's own proxy, so the namespace cleanup (policies, registry access, stacks) runs.
pub async fn delete_namespaces(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    body: Bytes,
) -> ApiResult<Json<Vec<String>>> {
    let bad = |d: &str| {
        err(
            StatusCode::BAD_REQUEST,
            "namespace delete failed, invalid request payload. Error: ",
            d,
        )
    };
    let names: Vec<String> = serde_json::from_slice(&body).map_err(|e| bad(&e.to_string()))?;
    if names.is_empty() {
        return Err(bad("namespace names are required"));
    }
    let cl = cluster_for(&s, &c, id).await?;
    for n in &names {
        let (st, v) = send(
            &cl.caller,
            "DELETE",
            &format!("/api/v1/namespaces/{}", encode(n)),
            None,
        )
        .await?;
        let msg =
            |what: &str| format!("namespace delete failed for the namespace {n}, {what}. Error: ");
        let d = v["message"].as_str().unwrap_or("");
        match st.as_u16() {
            200..=299 => {}
            404 => {
                return Err(err(
                    StatusCode::NOT_FOUND,
                    &msg("unable to find the namespace"),
                    d,
                ));
            }
            _ => {
                return Err(err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &msg("unable to delete the Kubernetes namespace"),
                    d,
                ));
            }
        }
        kube_access::namespace_deleted(&s, id, n)
            .await
            .map_err(internal)?;
    }
    Ok(Json(names))
}

#[derive(serde::Deserialize)]
struct SystemPayload {
    system: bool,
}

/// Admin only: sets the system label; a system namespace loses its policies.
async fn toggle_system(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    super::require_admin(&c)?;
    let p: SystemPayload =
        serde_json::from_slice(&body).map_err(|e| bad_request(&e.to_string()))?;
    if ns == "default" {
        return Ok(StatusCode::NO_CONTENT);
    }
    let t = cluster_for(&s, &c, id).await?.admin;
    let fail = |d: &str| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to toggle system status",
            d,
        )
    };
    let path = format!("/api/v1/namespaces/{}", encode(&ns));
    let (st, mut v) = send(&t, "GET", &path, None).await?;
    if !st.is_success() {
        return Err(fail(&format!(
            "failed fetching namespace object: {}",
            v["message"]
        )));
    }
    let current = namespace_infos(std::slice::from_ref(&v))[0]["IsSystem"] == true;
    if current == p.system {
        return Ok(StatusCode::NO_CONTENT);
    }
    if !v["metadata"]["labels"].is_object() {
        v["metadata"]["labels"] = json!({});
    }
    v["metadata"]["labels"]["io.rdockr.kubernetes.namespace.system"] = p.system.to_string().into();
    let (st, r) = send(&t, "PUT", &path, Some(&v)).await?;
    if !st.is_success() {
        return Err(fail(&format!(
            "failed updating namespace object: {}",
            r["message"]
        )));
    }
    if p.system {
        kube_access::drop_namespace(&s, id, &ns)
            .await
            .map_err(|e| fail(&e.to_string()))?;
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- Bulk deletes (`POST /api/kubernetes/{id}/{kind}/delete`). ----

enum Shape {
    /// `{"namespace": ["name", ...]}`
    ByNamespace,
    /// `["name", ...]` of a cluster-scoped kind.
    Names,
    /// `[{"namespace", "name"}, ...]`
    Pairs,
}

struct Kind {
    api: &'static str,
    plural: &'static str,
    shape: Shape,
    /// Items that are already gone are skipped for these; the others report 403 and 404.
    skip_missing: bool,
    message: &'static str,
}

fn kind_of(k: &str) -> Option<Kind> {
    use Shape::*;
    let (api, plural, shape, skip_missing, message) = match k {
        "services" => (
            "/api/v1",
            "services",
            ByNamespace,
            false,
            "unable to delete services. Error: ",
        ),
        "ingresses" => (
            "/apis/networking.k8s.io/v1",
            "ingresses",
            ByNamespace,
            false,
            "Unable to delete ingresses",
        ),
        "jobs" => (
            "/apis/batch/v1",
            "jobs",
            ByNamespace,
            true,
            "Unable to delete Jobs",
        ),
        "cron_jobs" => (
            "/apis/batch/v1",
            "cronjobs",
            ByNamespace,
            true,
            "Unable to delete Cron Jobs",
        ),
        "roles" => (RBAC, "roles", ByNamespace, true, "Failed to delete roles"),
        "role_bindings" => (
            RBAC,
            "rolebindings",
            ByNamespace,
            true,
            "Failed to delete role bindings",
        ),
        "service_accounts" => (
            "/api/v1",
            "serviceaccounts",
            ByNamespace,
            true,
            "Unable to delete service accounts",
        ),
        "cluster_roles" => (
            RBAC,
            "clusterroles",
            Names,
            true,
            "Failed to delete cluster roles",
        ),
        "cluster_role_bindings" => (
            RBAC,
            "clusterrolebindings",
            Names,
            true,
            "Failed to delete cluster role bindings",
        ),
        "persistent_volumes" => (
            "/api/v1",
            "persistentvolumes",
            Names,
            false,
            "unable to delete persistent volumes",
        ),
        "storage_classes" => (
            "/apis/storage.k8s.io/v1",
            "storageclasses",
            Names,
            false,
            "unable to delete storage classes",
        ),
        "persistent_volume_claims" => (
            "/api/v1",
            "persistentvolumeclaims",
            Pairs,
            false,
            "unable to delete persistent volume claims",
        ),
        _ => return None,
    };
    Some(Kind {
        api,
        plural,
        shape,
        skip_missing,
        message,
    })
}

/// The (namespace, name) pairs of a delete payload; namespace is "" for cluster-scoped kinds.
fn delete_targets(shape: &Shape, body: &[u8]) -> Result<Vec<(String, String)>, String> {
    let out: Vec<(String, String)> = match shape {
        Shape::ByNamespace => {
            let m: std::collections::BTreeMap<String, Vec<String>> =
                serde_json::from_slice(body).map_err(|e| e.to_string())?;
            m.into_iter()
                .flat_map(|(ns, names)| names.into_iter().map(move |n| (ns.clone(), n)))
                .collect()
        }
        Shape::Names => {
            let v: Vec<String> = serde_json::from_slice(body).map_err(|e| e.to_string())?;
            v.into_iter().map(|n| (String::new(), n)).collect()
        }
        Shape::Pairs => {
            #[derive(serde::Deserialize)]
            struct P {
                namespace: String,
                name: String,
            }
            let v: Vec<P> = serde_json::from_slice(body).map_err(|e| e.to_string())?;
            v.into_iter().map(|p| (p.namespace, p.name)).collect()
        }
    };
    if out.is_empty() {
        return Err("missing deletion request list in payload".into());
    }
    Ok(out)
}

async fn bulk_delete(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, kind)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    delete_kind(&s, &c, id, &kind, &body).await
}

/// `POST /api/kubernetes/{id}/{kind}/delete` for a kind that also has static routes of its own
/// (`persistent_volumes/{name}`, `storage_classes/{name}`), so it needs an explicit route.
pub(super) fn delete_route(kind: &'static str) -> axum::routing::MethodRouter<AppState> {
    post(
        move |State(s): State<AppState>,
              Extension(c): Extension<Claims>,
              Path(id): Path<i64>,
              body: Bytes| async move { delete_kind(&s, &c, id, kind, &body).await },
    )
}

async fn delete_kind(
    s: &AppState,
    c: &Claims,
    id: i64,
    kind: &str,
    body: &[u8],
) -> ApiResult<StatusCode> {
    let k = kind_of(kind).ok_or_else(|| super::not_found("Unknown Kubernetes resource"))?;
    let targets = delete_targets(&k.shape, body)
        .map_err(|d| err(StatusCode::BAD_REQUEST, "Invalid request payload", &d))?;
    let cl = cluster_for(s, c, id).await?;
    let mut errors = vec![];
    for (ns, name) in targets {
        if kind == "service_accounts" && SYSTEM_NAMESPACES.contains(&ns.as_str()) {
            return Err(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                k.message,
                &format!("cannot delete system service account \"{ns}/{name}\""),
            ));
        }
        let path = if ns.is_empty() {
            format!(
                "{}/{}/{}",
                k.api,
                k.plural,
                super::kubernetes::encode_seg(&name)?
            )
        } else {
            format!(
                "{}/namespaces/{}/{}/{}",
                k.api,
                super::kubernetes::encode_seg(&ns)?,
                k.plural,
                super::kubernetes::encode_seg(&name)?
            )
        };
        let (st, v) = send(&cl.caller, "DELETE", &path, None).await?;
        let d = v["message"].as_str().unwrap_or("").to_string();
        match st.as_u16() {
            200..=299 => {}
            404 if k.skip_missing => {}
            401 | 403 => {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    "unauthorized access to the Kubernetes API",
                    &d,
                ));
            }
            404 => return Err(err(StatusCode::NOT_FOUND, k.message, &d)),
            _ => errors.push(d),
        }
    }
    if !errors.is_empty() {
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            k.message,
            &errors.join("\n"),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize)]
struct ScalePayload {
    replicas: Option<i64>,
}

/// A strategic merge patch of `spec.replicas`; answers the deployment.
async fn scale_deployment(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): Path<(i64, String, String)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let bad = |d: &str| {
        err(
            StatusCode::BAD_REQUEST,
            "Unable to decode and validate the request payload",
            d,
        )
    };
    let p: ScalePayload = serde_json::from_slice(&body).map_err(|e| bad(&e.to_string()))?;
    let n = p
        .replicas
        .ok_or_else(|| bad("missing replicas from the request payload"))?;
    if n < 0 {
        return Err(bad("replicas cannot be negative"));
    }
    let t = cluster_for(&s, &c, id).await?.caller;
    let path = format!(
        "/apis/apps/v1/namespaces/{}/deployments/{}",
        encode(&ns),
        encode(&name)
    );
    let (st, mut v) = send(&t, "PATCH", &path, Some(&json!({"spec": {"replicas": n}}))).await?;
    if !st.is_success() {
        return Err(write_err(st, &v, "scale the deployment"));
    }
    if let Some(m) = v["metadata"].as_object_mut() {
        m.remove("managedFields");
    }
    Ok(Json(v))
}

// ---- Pods ----

async fn delete_pod(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): Path<(i64, String, String)>,
) -> ApiResult<StatusCode> {
    pod_call(
        &s,
        &c,
        id,
        "DELETE",
        &format!("/api/v1/namespaces/{}/pods/{}", encode(&ns), encode(&name)),
        [
            "Pod not found",
            "Permission denied to delete the pod",
            "Unable to delete the pod",
        ],
    )
    .await
}

/// Uses the Kubernetes 1.35 alpha `pods/{name}/restart` subresource.
async fn restart_pod(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): Path<(i64, String, String)>,
) -> ApiResult<StatusCode> {
    pod_call(&s, &c, id, "POST", &format!("/api/v1/namespaces/{}/pods/{}/restart", encode(&ns), encode(&name)), [
        "Pod or pod-restart subresource not found. The Kubernetes 1.35 alpha pod-restart subresource is required and may need its feature gate enabled.",
        "Permission denied to restart the pod",
        "Unable to restart the pod",
    ]).await
}

async fn pod_call(
    s: &AppState,
    c: &Claims,
    id: i64,
    method: &str,
    path: &str,
    msgs: [&str; 3],
) -> ApiResult<StatusCode> {
    let t = cluster_for(s, c, id).await?.caller;
    let (st, v) = send(&t, method, path, None).await?;
    let d = v["message"].as_str().unwrap_or("");
    match st.as_u16() {
        200..=299 => Ok(StatusCode::NO_CONTENT),
        404 | 405 => Err(err(StatusCode::NOT_FOUND, msgs[0], d)),
        401 | 403 => Err(err(StatusCode::FORBIDDEN, msgs[1], d)),
        _ => Err(err(StatusCode::INTERNAL_SERVER_ERROR, msgs[2], d)),
    }
}

// ---- Reads behind the "More resources", volumes and namespace screens. ----

pub(super) fn created(o: &Value) -> Value {
    o["metadata"]["creationTimestamp"]
        .as_str()
        .unwrap_or("0001-01-01T00:00:00Z")
        .into()
}

async fn resource_quotas(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
) -> ApiResult<Json<Vec<Value>>> {
    let path = format!("/api/v1/namespaces/{}/resourcequotas", encode(&ns));
    Ok(Json(list(&s, &c, id, &path).await?))
}

async fn storage_classes(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    let items = list(&s, &c, id, "/apis/storage.k8s.io/v1/storageclasses").await?;
    Ok(Json(items.iter().map(storage_class_info).collect()))
}

/// A storage class's details.
pub(super) fn storage_class_info(sc: &Value) -> Value {
    let m = &sc["metadata"];
    let mut v = json!({
        "name": m["name"], "provisioner": sc["provisioner"].as_str().unwrap_or(""),
        "reclaimPolicy": sc["reclaimPolicy"], "allowVolumeExpansion": sc["allowVolumeExpansion"],
        "isDefault": m["annotations"]["storageclass.kubernetes.io/is-default-class"] == "true",
        "creationDate": created(sc),
    });
    for (k, src) in [
        ("annotations", &m["annotations"]),
        ("labels", &m["labels"]),
        ("parameters", &sc["parameters"]),
        ("mountOptions", &sc["mountOptions"]),
    ] {
        if !src.is_null() {
            v[k] = src.clone();
        }
    }
    v
}

async fn persistent_volumes(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    let items = list(&s, &c, id, "/api/v1/persistentvolumes").await?;
    Ok(Json(items.iter().map(persistent_volume_info).collect()))
}

/// A persistent volume's details.
pub(super) fn persistent_volume_info(pv: &Value) -> Value {
    let (m, sp) = (&pv["metadata"], &pv["spec"]);
    // The two access mode fields are swapped; kept as it is.
    let mut v = json!({
        "name": m["name"], "capacity": sp["capacity"], "claimRef": sp["claimRef"],
        "persistentVolumeReclaimPolicy": sp["persistentVolumeReclaimPolicy"].as_str().unwrap_or(""),
        "volumeMode": sp["volumeMode"], "status": pv["status"]["phase"].as_str().unwrap_or(""),
        "creationDate": created(pv),
    });
    let modes = super::kubernetes::access_modes(&sp["accessModes"]);
    if !modes.is_empty() {
        v["accessModes"] = json!(modes);
        v["humanReadableAccessModes"] = sp["accessModes"].clone();
    }
    for (k, src) in [
        ("annotations", &m["annotations"]),
        ("labels", &m["labels"]),
        ("storageClassName", &sp["storageClassName"]),
        ("csi", &sp["csi"]),
    ] {
        if !src.is_null() {
            v[k] = src.clone();
        }
    }
    v
}

/// Names of the system namespaces (label, else the defaults) the caller can see.
pub(super) async fn system_namespaces(
    s: &AppState,
    c: &Claims,
    id: i64,
) -> ApiResult<HashSet<String>> {
    let ns = list(s, c, id, "/api/v1/namespaces").await?;
    let mut out: HashSet<String> = namespace_infos(&ns)
        .into_iter()
        .filter(|n| n["IsSystem"] == true)
        .filter_map(|n| n["Name"].as_str().map(String::from))
        .collect();
    // Namespaces hidden from a non-admin are the defaults; keep them system.
    out.extend(SYSTEM_NAMESPACES.iter().map(|s| s.to_string()));
    Ok(out)
}

fn rbac_defaults(o: &Value) -> bool {
    o["metadata"]["name"]
        .as_str()
        .is_some_and(|n| n.starts_with("system:"))
        || o["metadata"]["labels"]["kubernetes.io/bootstrapping"] == "rbac-defaults"
}

fn ns_of(o: &Value) -> &str {
    o["metadata"]["namespace"].as_str().unwrap_or("")
}

/// A system role: a `system:` name or a system namespace.
fn system_role(r: &Value, sys: &HashSet<String>) -> bool {
    r["metadata"]["name"]
        .as_str()
        .is_some_and(|n| n.starts_with("system:"))
        || sys.contains(ns_of(r))
}

async fn roles(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    let sys = system_namespaces(&s, &c, id).await?;
    let items = list(&s, &c, id, &format!("{RBAC}/roles")).await?;
    Ok(Json(items.iter().map(|r| json!({
        "name": r["metadata"]["name"], "uid": r["metadata"]["uid"], "namespace": ns_of(r),
        "creationDate": created(r), "isSystem": system_role(r, &sys),
    })).collect()))
}

fn binding_info(b: &Value, is_system: bool) -> Value {
    json!({
        "name": b["metadata"]["name"], "uid": b["metadata"]["uid"], "namespace": ns_of(b),
        "roleRef": b["roleRef"], "subjects": b["subjects"], "creationDate": created(b), "isSystem": is_system,
    })
}

async fn role_bindings(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    let sys = system_namespaces(&s, &c, id).await?;
    let roles = list(&s, &c, id, &format!("{RBAC}/roles")).await?;
    let items = list(&s, &c, id, &format!("{RBAC}/rolebindings")).await?;
    Ok(Json(
        items
            .iter()
            .map(|b| {
                // A system binding is also one bound to a system Role of its namespace.
                let role_system = b["roleRef"]["kind"] == "Role"
                    && roles.iter().any(|r| {
                        ns_of(r) == ns_of(b)
                            && r["metadata"]["name"] == b["roleRef"]["name"]
                            && system_role(r, &sys)
                    });
                binding_info(b, rbac_defaults(b) || sys.contains(ns_of(b)) || role_system)
            })
            .collect(),
    ))
}

fn require_kube_admin(c: &Claims, what: &str) -> ApiResult<()> {
    if c.is_admin() {
        return Ok(());
    }
    Err(err(
        StatusCode::FORBIDDEN,
        &format!("User is not authorized to fetch {what} from the Kubernetes cluster."),
        "",
    ))
}

async fn cluster_roles(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    require_kube_admin(&c, "cluster roles")?;
    let items = list(&s, &c, id, &format!("{RBAC}/clusterroles")).await?;
    Ok(Json(items.iter().map(|r| json!({
        "name": r["metadata"]["name"], "uid": r["metadata"]["uid"], "creationDate": created(r),
        "isSystem": rbac_defaults(r) || r["metadata"]["name"] == "rdockr-cr-user",
    })).collect()))
}

async fn cluster_role_bindings(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    require_kube_admin(&c, "cluster role bindings")?;
    let items = list(&s, &c, id, &format!("{RBAC}/clusterrolebindings")).await?;
    Ok(Json(
        items
            .iter()
            .map(|b| {
                let subject_system = b["subjects"].as_array().into_iter().flatten().any(|x| {
                    x["name"].as_str().is_some_and(|n| n.starts_with("system:"))
                        || x["namespace"]
                            .as_str()
                            .is_some_and(|n| SYSTEM_NAMESPACES.contains(&n))
                });
                binding_info(b, rbac_defaults(b) || subject_system)
            })
            .collect(),
    ))
}

async fn service_accounts(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    let sys = system_namespaces(&s, &c, id).await?;
    let items = list(&s, &c, id, "/api/v1/serviceaccounts").await?;
    Ok(Json(items.iter().map(|a| {
        let mut v = json!({
            "name": a["metadata"]["name"], "uid": a["metadata"]["uid"], "namespace": ns_of(a),
            "creationDate": created(a), "isSystem": sys.contains(ns_of(a)),
        });
        if a["imagePullSecrets"].as_array().is_some_and(|x| !x.is_empty()) {
            v["imagePullSecrets"] = a["imagePullSecrets"].clone();
        }
        v
    }).collect()))
}

/// A duration in whole seconds ("1h2m3s", "5m0s", "0s").
fn go_duration(secs: i64) -> String {
    let (h, m, s) = (secs / 3600, secs % 3600 / 60, secs % 60);
    match (h, m) {
        (0, 0) => format!("{s}s"),
        (0, _) => format!("{m}m{s}s"),
        _ => format!("{h}h{m}m{s}s"),
    }
}

/// Seconds since the epoch of a Kubernetes `YYYY-MM-DDTHH:MM:SSZ` timestamp.
fn unix(t: &Value) -> Option<i64> {
    let t = t.as_str()?;
    let n = |r: std::ops::Range<usize>| t.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let secs = n(11..13)? * 3600 + n(14..16)? * 60 + n(17..19)?;
    // days_from_civil (Howard Hinnant).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146097 + doe - 719468) * 86400 + secs)
}

/// A job summary. PodName is the newest pod labelled with the job's name.
fn job_info(j: &Value, pods: &[Value], sys: &HashSet<String>, now: i64) -> Value {
    let (sp, st) = (&j["spec"], &j["status"]);
    let c0 = &sp["template"]["spec"]["containers"][0];
    let (start, finish) = (unix(&st["startTime"]), unix(&st["completionTime"]));
    let (start_s, finish_s, duration) = match (start, finish) {
        (Some(a), Some(b)) => (
            st["startTime"].clone(),
            st["completionTime"].clone(),
            go_duration(b - a),
        ),
        // Still running: time since start, truncated to the minute.
        (Some(a), None) => (
            st["startTime"].clone(),
            "N/A".into(),
            go_duration((now - a) / 60 * 60),
        ),
        _ => ("N/A".into(), "N/A".into(), "N/A".into()),
    };
    let count = |k: &str| st[k].as_i64().unwrap_or(0);
    let conds = st["conditions"].as_array();
    let has_cond =
        |t: &str| conds.is_some_and(|a| a.iter().any(|c| c["type"] == t && c["status"] == "True"));
    let (status, reason) = if has_cond("Failed") {
        let mut sorted: Vec<&Value> = conds.into_iter().flatten().collect();
        sorted.sort_by_key(|c| std::cmp::Reverse(unix(&c["lastTransitionTime"])));
        let r = sorted.first().map_or("No conditions".to_string(), |c| {
            format!(
                "{}: {}",
                c["type"].as_str().unwrap_or(""),
                c["message"].as_str().unwrap_or("")
            )
        });
        ("Failed", r)
    } else if has_cond("Complete") {
        ("Succeeded", "N/A".into())
    } else if count("active") > 0 {
        ("Running", "N/A".into())
    } else if count("succeeded") > 0 {
        ("Succeeded", "N/A".into())
    } else if count("failed") > 0 {
        ("Failed", "Job failed".into())
    } else {
        ("Completed", "N/A".into())
    };
    let name = j["metadata"]["name"].as_str().unwrap_or("");
    let pod = pods
        .iter()
        .filter(|p| ns_of(p) == ns_of(j) && p["metadata"]["labels"]["job-name"] == name)
        .max_by_key(|p| unix(&p["metadata"]["creationTimestamp"]));
    let mut v = json!({
        "Id": j["metadata"]["uid"], "Namespace": ns_of(j), "Name": name,
        "PodName": pod.map_or("", |p| p["metadata"]["name"].as_str().unwrap_or("")),
        "StartTime": start_s, "FinishTime": finish_s, "Duration": duration,
        "Status": status, "FailedReason": reason, "IsSystem": sys.contains(ns_of(j)),
    });
    if c0.is_object() {
        v["Container"] = c0.clone();
    }
    let cmd = c0["command"].as_array().map(|a| {
        a.iter()
            .filter_map(|x| x.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    });
    if let Some(cmd) = cmd.filter(|c| !c.is_empty()) {
        v["Command"] = cmd.into();
    }
    for (k, src) in [
        ("BackoffLimit", "backoffLimit"),
        ("Completions", "completions"),
    ] {
        if sp[src].as_i64().is_some_and(|n| n != 0) {
            v[k] = sp[src].clone();
        }
    }
    v
}

fn owned_by_cron(j: &Value, name: Option<&str>) -> bool {
    j["metadata"]["ownerReferences"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|o| o["kind"] == "CronJob" && name.is_none_or(|n| o["name"] == n))
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct JobsQuery {
    #[serde(rename = "includeCronJobChildren")]
    include_children: bool,
}

async fn jobs(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Query(q): Query<JobsQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    let sys = system_namespaces(&s, &c, id).await?;
    let pods = list(&s, &c, id, "/api/v1/pods").await?;
    let now = super::now_secs() as i64;
    let items = list(&s, &c, id, "/apis/batch/v1/jobs").await?;
    Ok(Json(
        items
            .iter()
            .filter(|j| q.include_children || !owned_by_cron(j, None))
            .map(|j| job_info(j, &pods, &sys, now))
            .collect(),
    ))
}

async fn cron_jobs(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    let (sys, pods, mut jobs, items) = tokio::try_join!(
        system_namespaces(&s, &c, id),
        list(&s, &c, id, "/api/v1/pods"),
        list(&s, &c, id, "/apis/batch/v1/jobs"),
        list(&s, &c, id, "/apis/batch/v1/cronjobs"),
    )?;
    jobs.sort_by_key(|j| std::cmp::Reverse(unix(&j["metadata"]["creationTimestamp"])));
    let now = super::now_secs() as i64;
    Ok(Json(items.iter().map(|cj| {
        let name = cj["metadata"]["name"].as_str();
        let sp = &cj["spec"];
        let cmd = sp["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["command"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "))
            .unwrap_or_default();
        // At most five executions.
        let execs: Vec<Value> = jobs.iter()
            .filter(|j| ns_of(j) == ns_of(cj) && owned_by_cron(j, name))
            .take(5)
            .map(|j| job_info(j, &pods, &sys, now))
            .collect();
        json!({
            "Id": cj["metadata"]["uid"], "Name": name, "Namespace": ns_of(cj), "Command": cmd,
            "Schedule": sp["schedule"].as_str().unwrap_or(""),
            "Timezone": sp["timeZone"].as_str().unwrap_or("<none>"),
            "Suspend": sp["suspend"] == true, "Jobs": execs, "IsSystem": sys.contains(ns_of(cj)),
        })
    }).collect()))
}

// ---- kubectl shell ----

#[derive(serde::Deserialize)]
pub struct ShellQuery {
    #[serde(rename = "endpointId")]
    endpoint_id: i64,
    token: Option<String>,
}

const SHELL_COMMAND: &str = "env TERM=xterm-256color /bin/bash";
const KEEP_ALIVE: std::time::Duration = std::time::Duration::from_secs(3600);

/// `/api/websocket/kubernetes-shell`: starts a `kubectl-shell` pod running as the caller's
/// service account (`rdockr-sa-clusteradmin` for administrators) and attaches to it.
pub async fn kubectl_shell(
    State(s): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(q): Query<ShellQuery>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> ApiResult<Response> {
    let c = super::auth::ws_claims(&s, &headers, q.token.as_deref())?;
    let cl = cluster_for(&s, &c, q.endpoint_id).await?;
    let ws = ws.map_err(|e| bad_request(&e.body_text()))?;
    let sa = if c.is_admin() {
        // rdockr may run without an install manifest that creates it.
        kube_access::ensure_cluster_admin(&cl.admin)
            .await
            .map_err(|e| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Unable to find serviceaccount associated with user",
                    &e.to_string(),
                )
            })?;
        kube_access::CLUSTER_ADMIN_SA.to_string()
    } else {
        kube_access::sa_name(&s.instance_id, c.id)
    };
    // Closed when the user loses access to the environment.
    let stop = kube_access::register_shell(q.endpoint_id, c.id).ok_or_else(|| {
        err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many open shells",
            &format!("at most {} shells per user", kube_access::MAX_SHELLS),
        )
    })?;
    let pns = kube_access::RDOCKR_NS;
    let (st, v) = send(
        &cl.admin,
        "GET",
        &format!("/api/v1/namespaces/{pns}/serviceaccounts/{sa}"),
        None,
    )
    .await?;
    if !st.is_success() {
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to find serviceaccount associated with user",
            v["message"].as_str().unwrap_or(""),
        ));
    }
    let image = {
        let set = super::settings::load(&s.db.lock().unwrap_or_else(|e| e.into_inner()))?;
        set["KubectlShellImage"]
            .as_str()
            .filter(|i| !i.is_empty())
            .map(String::from)
    }
    .or_else(|| std::env::var("KUBECTL_SHELL_IMAGE").ok())
    .unwrap_or_else(|| "alpine/k8s:1.35.12".into());
    let pod = shell_pod(&sa, &image);
    let shell_err = |d: &str| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to create user shell",
            d,
        )
    };
    let (st, v) = send(
        &cl.admin,
        "POST",
        &format!("/api/v1/namespaces/{pns}/pods"),
        Some(&pod),
    )
    .await?;
    if !st.is_success() {
        return Err(shell_err(&format!(
            "error creating shell pod: {}",
            v["message"]
        )));
    }
    let name = v["metadata"]["name"].as_str().unwrap_or("").to_string();
    if !super::kubernetes::valid_segment(&name) {
        return Err(shell_err("cluster returned an invalid shell pod name"));
    }
    let pod_path = format!("/api/v1/namespaces/{pns}/pods/{}", encode(&name));
    // Deletes the shell pod if the client disconnects or polling fails before upgrade handoff.
    struct PodGuard {
        t: kube::Target,
        path: String,
        armed: bool,
    }
    impl Drop for PodGuard {
        fn drop(&mut self) {
            if self.armed
                && let Ok(rt) = tokio::runtime::Handle::try_current()
            {
                let (t, path) = (self.t.clone(), self.path.clone());
                rt.spawn(async move {
                    let _ = kube::send(&t, "DELETE", &path, None, "rdockr").await;
                });
            }
        }
    }
    let mut guard = PodGuard {
        t: cl.admin.clone(),
        path: pod_path.clone(),
        armed: true,
    };
    // Wait up to 20s for Running (fail fast on Failed).
    let mut running = false;
    for _ in 0..20 {
        let (_, p) = send(&cl.admin, "GET", &pod_path, None).await?;
        let phase = p["status"]["phase"].as_str().unwrap_or("");
        if phase == "Running" {
            running = true;
            break;
        }
        if phase == "Failed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    if !running {
        return Err(shell_err(
            "aborting pod creation; error waiting for shell pod ready status",
        ));
    }
    guard.armed = false;
    super::activity::record(
        &s,
        &c.username,
        "kubectl shell",
        "/api/websocket/kubernetes-shell",
        101,
    );
    let container = "kubectl-shell-container";
    let path = match &cl.admin {
        kube::Target::Local { .. } => {
            let mut q =
                format!("container={container}&stdin=true&stdout=true&stderr=true&tty=true");
            for a in super::kubernetes::split_command(SHELL_COMMAND) {
                q += &format!("&command={}", encode(&a));
            }
            format!("{pod_path}/exec?{q}")
        }
        kube::Target::Agent { .. } => format!(
            "/websocket/pod?endpointId={}&namespace={pns}&podName={}&containerName={container}&command={}",
            q.endpoint_id,
            encode(&name),
            encode(SHELL_COMMAND)
        ),
    };
    // An administrator's shell is an admin request, anyone else's a kubectl shell.
    let reason = if c.is_admin() {
        "admin"
    } else {
        "kubectl-shell"
    };
    let t = cl.admin;
    Ok(ws.on_upgrade(move |w| async move {
        tokio::select! {
            _ = stop.notified() => {}
            r = super::kubernetes::relay(w, t.clone(), path, reason) => if let Err(e) = r {
                eprintln!("kubectl shell: {e}");
            },
            _ = tokio::time::sleep(KEEP_ALIVE) => {}
        }
        let _ = kube::send(&t, "DELETE", &pod_path, None, "rdockr").await;
    }))
}

fn shell_pod(sa: &str, image: &str) -> Value {
    json!({
        "metadata": {
            "generateName": format!("rdockr-pod-kubectl-shell-{sa}-"),
            "namespace": kube_access::RDOCKR_NS,
            "annotations": {"kubernetes.io/pod.type": "kubectl-shell"},
        },
        "spec": {
            "terminationGracePeriodSeconds": 0,
            "activeDeadlineSeconds": KEEP_ALIVE.as_secs(),
            "serviceAccountName": sa,
            "containers": [{
                "name": "kubectl-shell-container", "image": image,
                "command": ["sleep"], "args": [KEEP_ALIVE.as_secs().to_string()],
                "imagePullPolicy": "IfNotPresent",
                "resources": {
                    "requests": {"cpu": "100m", "memory": "64Mi"},
                    "limits": {"cpu": "500m", "memory": "256Mi"},
                },
                "securityContext": {
                    "runAsNonRoot": true,
                    "allowPrivilegeEscalation": false,
                    "capabilities": {"drop": ["ALL"]},
                },
            }],
            "restartPolicy": "Never",
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_namespace_enforces_baseline() {
        let p: NamespaceDetails = serde_json::from_value(json!({"Name": "dev"})).unwrap();
        let ns = namespace_body(&p, &ns_labels(&p));
        let l = &ns["metadata"]["labels"];
        assert_eq!(l["pod-security.kubernetes.io/enforce"], "baseline");
        assert_eq!(l["io.rdockr.kubernetes.resourcepool.name"], "dev");
    }

    #[test]
    fn helpers() {
        assert_eq!(sanitize_label("john doe@x"), "john.doe.x");
        assert_eq!(sanitize_label("-a b-"), "a.b");
        assert!(quantity_ok("512Mi") && quantity_ok("0.5") && quantity_ok("500m"));
        assert!(!quantity_ok("") && !quantity_ok("lots") && !quantity_ok("Mi"));
        assert_eq!(go_duration(0), "0s");
        assert_eq!(go_duration(300), "5m0s");
        assert_eq!(go_duration(3723), "1h2m3s");
        assert_eq!(unix(&json!("1970-01-02T00:00:01Z")), Some(86401));
        assert_eq!(unix(&json!("2026-03-01T00:00:00Z")), Some(1772323200));
    }

    #[test]
    fn delete_payloads() {
        let t = delete_targets(&Shape::ByNamespace, br#"{"a":["x","y"],"b":["z"]}"#).unwrap();
        assert_eq!(
            t,
            [
                ("a".into(), "x".into()),
                ("a".into(), "y".into()),
                ("b".into(), "z".into())
            ]
        );
        let t = delete_targets(&Shape::Names, br#"["pv1"]"#).unwrap();
        assert_eq!(t, [(String::new(), "pv1".to_string())]);
        let t = delete_targets(&Shape::Pairs, br#"[{"name":"c","namespace":"d"}]"#).unwrap();
        assert_eq!(t, [("d".to_string(), "c".to_string())]);
        assert!(delete_targets(&Shape::Names, b"[]").is_err());
        assert!(delete_targets(&Shape::ByNamespace, b"[]").is_err());
    }

    #[test]
    fn job_shape() {
        let j = json!({"metadata": {"name": "j", "namespace": "dev", "uid": "u"},
            "spec": {"backoffLimit": 6, "template": {"spec": {"containers": [{"name": "c", "command": ["echo", "hi"]}]}}},
            "status": {"startTime": "2026-01-01T00:00:00Z", "completionTime": "2026-01-01T00:01:05Z", "succeeded": 1}});
        let pods = [
            json!({"metadata": {"name": "j-abc", "namespace": "dev", "labels": {"job-name": "j"}, "creationTimestamp": "2026-01-01T00:00:00Z"}}),
        ];
        let v = job_info(&j, &pods, &HashSet::new(), 0);
        assert_eq!(
            (&v["Status"], &v["Duration"], &v["PodName"]),
            (&json!("Succeeded"), &json!("1m5s"), &json!("j-abc"))
        );
        assert_eq!(
            (&v["Command"], &v["BackoffLimit"], &v["FailedReason"]),
            (&json!("echo hi"), &json!(6), &json!("N/A"))
        );
    }

    #[test]
    fn write_errors() {
        let e = write_err(
            StatusCode::FORBIDDEN,
            &json!({"message": "no"}),
            "create the namespace",
        );
        assert_eq!(
            (e.status, e.details.as_str()),
            (StatusCode::FORBIDDEN, "no")
        );
        let e = write_err(
            StatusCode::CONFLICT,
            &json!({"reason": "AlreadyExists"}),
            "create the namespace",
        );
        assert_eq!(
            e.message,
            "unable to create the namespace, it already exists. Error: "
        );
    }
}

#[cfg(test)]
mod handler_tests {
    use crate::api::testutil::*;
    use axum::http::StatusCode;
    use serde_json::json;

    #[tokio::test]
    async fn access_and_payload_checks() {
        let st = state(None);
        let mut e = crate::api::endpoints::new_endpoint("k8s", 5, "https://127.0.0.1:1");
        crate::db::insert(
            &st.db.lock().unwrap(),
            crate::api::endpoints::BUCKET,
            &mut e,
        )
        .unwrap();
        let (app, admin, _) = app_with_admin_state(st).await;
        create_user(&app, &admin, "bob", 2).await;
        let bob = login_as(&app, "bob", test_pw()).await;
        let body = json!({"default": ["web"]});
        // No access to the environment: 403 before the cluster is touched.
        let (code, v) = call(
            &app,
            "POST",
            "/api/kubernetes/2/services/delete",
            Some(&bob),
            body.clone(),
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{v}");
        let (code, v) = call(
            &app,
            "GET",
            "/api/kubernetes/2/namespaces",
            Some(&bob),
            json!({}),
        )
        .await;
        assert_eq!(
            (code, v["message"].as_str()),
            (
                StatusCode::FORBIDDEN,
                Some("Permission denied to access environment")
            )
        );
        let (code, _) = call(
            &app,
            "PUT",
            "/api/kubernetes/2/namespaces/dev/system",
            Some(&bob),
            json!({"system": true}),
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        let (code, _) = call(
            &app,
            "GET",
            "/api/kubernetes/2/cluster_roles",
            Some(&bob),
            json!({}),
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        // Payload errors come before the cluster too.
        let (code, v) = call(
            &app,
            "POST",
            "/api/kubernetes/2/services/delete",
            Some(&admin),
            json!({}),
        )
        .await;
        assert_eq!(
            (code, v["details"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("missing deletion request list in payload")
            )
        );
        let (code, _) = call(
            &app,
            "POST",
            "/api/kubernetes/2/persistent_volumes/delete",
            Some(&admin),
            body,
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let (code, _) = call(
            &app,
            "POST",
            "/api/kubernetes/2/pods/delete",
            Some(&admin),
            json!(["x"]),
        )
        .await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        let quota = json!({"Name": "dev", "ResourceQuota": {"enabled": true, "memory": "lots", "cpu": "1"}});
        let (code, v) = call(
            &app,
            "POST",
            "/api/kubernetes/2/namespaces",
            Some(&admin),
            quota,
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{v}");
        let (code, _) = call(
            &app,
            "DELETE",
            "/api/kubernetes/2/namespaces",
            Some(&admin),
            json!([]),
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }
}
