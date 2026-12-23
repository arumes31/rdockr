//! Kubernetes CRUD routes next to the raw proxy: deployments, ConfigMaps, Secrets, services,
//! ingresses, volumes, storage classes, service accounts, pod logs and version. Writes run as
//! the caller.
use super::kube_access::cluster_for;
use super::kubernetes::{encode, ingress_info, list, ns_path, pod_uses, pvc_detail};
use super::kubernetes_resources::{
    persistent_volume_info, quantity_ok, sanitize_label, send, storage_class_info,
    system_namespaces, write_err,
};
use super::{ApiError, ApiResult, Claims, endpoints, err};
use crate::{AppState, db, kube};
use axum::{
    Extension, Json, Router,
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde_json::{Value, json};
use std::collections::HashMap;

const APPS: &str = "/apis/apps/v1";
const NET: &str = "/apis/networking.k8s.io/v1";
const LAST_APPLIED: &str = "kubectl.kubernetes.io/last-applied-configuration";

pub fn routes() -> Router<AppState> {
    let ns = "/api/kubernetes/{id}/namespaces/{ns}";
    Router::new()
        .route("/api/kubernetes/{id}/deployments", get(deployments_all))
        .route(
            &format!("{ns}/deployments"),
            get(deployments_ns).post(create_deployment),
        )
        .route(
            &format!("{ns}/deployments/{{name}}"),
            get(get_deployment)
                .put(update_deployment)
                .patch(patch_deployment)
                .delete(delete_deployment),
        )
        .route(
            &format!("{ns}/deployments/{{name}}/rollback"),
            post(rollback_deployment),
        )
        .route(&format!("{ns}/configmaps"), post(create_configmap))
        .route(
            &format!("{ns}/configmaps/{{name}}"),
            get(get_configmap)
                .put(update_configmap)
                .delete(delete_configmap),
        )
        .route(&format!("{ns}/secrets"), post(create_secret))
        .route(
            &format!("{ns}/secrets/{{name}}"),
            get(get_secret).put(update_secret).delete(delete_secret),
        )
        .route(&format!("{ns}/ingresses/{{name}}"), get(get_ingress))
        .route(
            "/api/kubernetes/{id}/ingresscontrollers",
            get(ingress_controllers).put(update_ingress_controllers),
        )
        .route(
            &format!("{ns}/ingresscontrollers"),
            get(ingress_controllers_ns).put(update_ingress_controllers_ns),
        )
        .route(
            "/api/kubernetes/{id}/persistent_volume_claims/resize",
            put(resize_pvc),
        )
        .route(
            "/api/kubernetes/{id}/persistent_volume_claims/delete",
            super::kubernetes_resources::delete_route("persistent_volume_claims"),
        )
        .route(
            &format!("{ns}/persistent_volume_claims/{{name}}"),
            get(get_pvc),
        )
        .route(
            "/api/kubernetes/{id}/persistent_volumes/reclaim_policy",
            put(reclaim_policy),
        )
        .route(
            "/api/kubernetes/{id}/persistent_volumes/delete",
            super::kubernetes_resources::delete_route("persistent_volumes"),
        )
        .route(
            "/api/kubernetes/{id}/persistent_volumes/{name}",
            get(get_pv),
        )
        .route(
            "/api/kubernetes/{id}/storage_classes/delete",
            super::kubernetes_resources::delete_route("storage_classes"),
        )
        .route(
            "/api/kubernetes/{id}/storage_classes/{name}",
            get(get_storage_class),
        )
        .route(
            "/api/kubernetes/{id}/storage_classes/{name}/default",
            put(default_storage_class),
        )
        .route(
            &format!("{ns}/service_accounts/{{name}}"),
            get(get_service_account),
        )
        .route(
            &format!("{ns}/service_accounts/{{name}}/image_pull_secrets"),
            put(image_pull_secrets),
        )
        .route(&format!("{ns}/pods/{{name}}/log"), get(pod_logs))
}

fn msg(v: &Value) -> &str {
    v["message"].as_str().unwrap_or("")
}

/// A JSON body, or 400 with the handler's message.
fn decode<T: serde::de::DeserializeOwned>(body: &[u8], message: &str) -> ApiResult<T> {
    serde_json::from_slice(body).map_err(|e| err(StatusCode::BAD_REQUEST, message, &e.to_string()))
}

fn invalid(message: &str, d: &str) -> ApiError {
    err(StatusCode::BAD_REQUEST, message, d)
}

/// A GET's error the way most read handlers map it: 403, 404, else 500.
fn read_err(st: StatusCode, v: &Value, forbid: &str, missing: &str, other: &str) -> ApiError {
    let (code, m) = match st.as_u16() {
        401 | 403 => (StatusCode::FORBIDDEN, forbid),
        404 => (StatusCode::NOT_FOUND, missing),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, other),
    };
    err(code, m, msg(v))
}

fn obj_path(group: &str, ns: &str, kind: &str, name: &str) -> String {
    format!("{}/{}", ns_path(group, ns, kind), encode(name))
}

/// Copies a JSON map field from the payload into `out[key]` unless it is absent or null.
fn set(out: &mut Value, key: &str, v: &Value) {
    if !v.is_null() {
        out[key] = v.clone();
    }
}

// ---- Deployments ----

/// A deployment trimmed for reading, with its TypeMeta.
fn trim_deployment(d: Value) -> Value {
    trim_for_read(d, "Deployment", "apps/v1")
}

/// trim*ForRead (managed fields and the last-applied annotation dropped) + TypeMeta.
pub(super) fn trim_for_read(mut d: Value, kind: &str, api_version: &str) -> Value {
    if let Some(m) = d["metadata"].as_object_mut() {
        m.remove("managedFields");
        if let Some(a) = m.get_mut("annotations").and_then(|a| a.as_object_mut()) {
            a.remove(LAST_APPLIED);
        }
    }
    d["kind"] = kind.into();
    d["apiVersion"] = api_version.into();
    d
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
pub(super) struct ListOptions {
    #[serde(rename = "labelSelector")]
    label_selector: String,
    #[serde(rename = "fieldSelector")]
    field_selector: String,
}

async fn deployments_in(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    q: &ListOptions,
) -> ApiResult<Json<Value>> {
    let items = list(
        s,
        c,
        id,
        &with_selectors(ns_path(APPS, ns, "deployments"), q),
    )
    .await?;
    let items: Vec<Value> = items.into_iter().map(trim_deployment).collect();
    Ok(Json(json!({"metadata": {}, "items": items})))
}

/// The label and field selectors as list query parameters.
pub(super) fn with_selectors(mut path: String, q: &ListOptions) -> String {
    let mut sep = '?';
    for (k, v) in [
        ("labelSelector", &q.label_selector),
        ("fieldSelector", &q.field_selector),
    ] {
        if !v.is_empty() {
            path += &format!("{sep}{k}={}", encode(v));
            sep = '&';
        }
    }
    path
}

async fn deployments_all(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Query(q): Query<ListOptions>,
) -> ApiResult<Json<Value>> {
    deployments_in(&s, &c, id, "", &q).await
}

async fn deployments_ns(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    Query(q): Query<ListOptions>,
) -> ApiResult<Json<Value>> {
    deployments_in(&s, &c, id, &ns, &q).await
}

async fn get_deployment(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): Path<(i64, String, String)>,
) -> ApiResult<Json<Value>> {
    let t = cluster_for(&s, &c, id).await?.caller;
    let (st, v) = send(&t, "GET", &obj_path(APPS, &ns, "deployments", &name), None).await?;
    if !st.is_success() {
        return Err(read_err(
            st,
            &v,
            "Unauthorized access to the Kubernetes API",
            "Unable to retrieve deployment",
            "Unable to retrieve deployment",
        ));
    }
    Ok(Json(trim_deployment(v)))
}

const BAD_PAYLOAD: &str = "Unable to decode and validate the request payload";

/// K8sDeploymentWriteRequest.Validate.
fn validate_deployment(p: &Value) -> Result<(), String> {
    if p["name"].as_str().unwrap_or("").is_empty() {
        return Err("missing deployment name from the request payload".into());
    }
    let pod = &p["pod"];
    if pod.is_null() {
        return Ok(());
    }
    let containers = pod["containers"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if containers.is_empty() {
        return Err("a pod template must declare at least one container".into());
    }
    for (i, c) in containers.iter().enumerate() {
        let name = c["name"].as_str().unwrap_or("");
        if name.is_empty() {
            return Err(format!("missing name for the container at index {i}"));
        }
        if c["image"].as_str().unwrap_or("").is_empty() {
            return Err(format!("missing image for container {name:?}"));
        }
    }
    Ok(())
}

fn nonempty(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    }
}

/// A resource list; unparsable quantities are dropped.
fn resource_list(v: &Value) -> Value {
    let m: serde_json::Map<String, Value> = v
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, q)| q.as_str().is_some_and(quantity_ok))
        .map(|(k, q)| (k.clone(), q.clone()))
        .collect();
    if m.is_empty() {
        Value::Null
    } else {
        Value::Object(m)
    }
}

/// The pod template's containers from the request.
fn container(c: &Value) -> Value {
    let mut out = json!({"name": c["name"], "image": c["image"]});
    for k in ["imagePullPolicy", "command", "args", "workingDir"] {
        if nonempty(&c[k]) {
            out[k] = c[k].clone();
        }
    }
    let ports: Vec<Value> = c["ports"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            let mut o = json!({"containerPort": p["containerPort"].as_i64().unwrap_or(0)});
            for k in ["name", "protocol"] {
                if nonempty(&p[k]) {
                    o[k] = p[k].clone();
                }
            }
            o
        })
        .collect();
    if !ports.is_empty() {
        out["ports"] = ports.into();
    }
    let env: Vec<Value> = c["env"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| match e["secretRef"].as_object() {
            Some(r) => json!({"name": e["name"], "valueFrom": {"secretKeyRef": {"name": r.get("name"), "key": r.get("key")}}}),
            None => json!({"name": e["name"], "value": e["value"].as_str().unwrap_or("")}),
        })
        .collect();
    if !env.is_empty() {
        out["env"] = env.into();
    }
    let env_from: Vec<Value> = c["envFromSecrets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|n| json!({"secretRef": {"name": n}}))
        .collect();
    if !env_from.is_empty() {
        out["envFrom"] = env_from.into();
    }
    let mut res = json!({});
    for k in ["requests", "limits"] {
        set(&mut res, k, &resource_list(&c["resources"][k]));
    }
    out["resources"] = res;
    if nonempty(&c["volumeMounts"]) {
        let mounts: Vec<Value> = c["volumeMounts"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|m| {
                let mut o = json!({"name": m["name"], "mountPath": m["mountPath"]});
                if nonempty(&m["subPath"]) {
                    o["subPath"] = m["subPath"].clone();
                }
                if m["readOnly"] == true {
                    o["readOnly"] = true.into();
                }
                o
            })
            .collect();
        out["volumeMounts"] = mounts.into();
    }
    out
}

/// Only the fields the request carries replace the template's.
fn apply_pod_template(t: &mut Value, pod: &Value) {
    if !t["metadata"].is_object() {
        t["metadata"] = json!({});
    }
    if !t["spec"].is_object() {
        t["spec"] = json!({});
    }
    for k in ["labels", "annotations"] {
        if !pod[k].is_null() {
            t["metadata"][k] = pod[k].clone();
        }
    }
    if let Some(cs) = pod["containers"].as_array() {
        t["spec"]["containers"] = cs.iter().map(container).collect::<Vec<_>>().into();
    }
    if let Some(vs) = pod["volumes"].as_array() {
        let vols: Vec<Value> = vs
            .iter()
            .map(|v| json!({"name": v["name"], "persistentVolumeClaim": {"claimName": v["claimName"]}}))
            .collect();
        t["spec"]["volumes"] = if vols.is_empty() {
            Value::Null
        } else {
            vols.into()
        };
    }
}

/// The Deployment object to create.
fn new_deployment(ns: &str, p: &Value) -> Value {
    let mut template = json!({"metadata": {}, "spec": {}});
    apply_pod_template(&mut template, &p["pod"]);
    let mut d = json!({
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": p["name"], "namespace": ns},
        "spec": {"selector": {"matchLabels": p["selector"]}, "template": template},
    });
    set(&mut d["metadata"], "labels", &p["labels"]);
    set(&mut d["metadata"], "annotations", &p["annotations"]);
    set(&mut d["spec"], "replicas", &p["replicas"]);
    d
}

async fn create_deployment(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let p: Value = decode(&body, BAD_PAYLOAD)?;
    validate_deployment(&p).map_err(|d| invalid(BAD_PAYLOAD, &d))?;
    // Fields required on create.
    if !nonempty(&p["selector"]) {
        return Err(invalid(
            "Unable to validate the request payload",
            "missing selector from the request payload",
        ));
    }
    if p["pod"].is_null() {
        return Err(invalid(
            "Unable to validate the request payload",
            "missing pod template from the request payload",
        ));
    }
    let t = cluster_for(&s, &c, id).await?.caller;
    let (st, v) = send(
        &t,
        "POST",
        &ns_path(APPS, &ns, "deployments"),
        Some(&new_deployment(&ns, &p)),
    )
    .await?;
    if !st.is_success() {
        return Err(write_err(st, &v, "create the deployment"));
    }
    Ok(Json(trim_deployment(v)))
}

async fn update_deployment(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): Path<(i64, String, String)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let p: Value = decode(&body, BAD_PAYLOAD)?;
    validate_deployment(&p).map_err(|d| invalid(BAD_PAYLOAD, &d))?;
    if p["name"] != name.as_str() {
        return Err(invalid(
            "The deployment name in the request payload does not match the one in the route",
            "",
        ));
    }
    let t = cluster_for(&s, &c, id).await?.caller;
    let path = obj_path(APPS, &ns, "deployments", &name);
    let (st, mut d) = send(&t, "GET", &path, None).await?;
    if !st.is_success() {
        return Err(write_err(st, &d, "update the deployment"));
    }
    set(&mut d["metadata"], "labels", &p["labels"]);
    set(&mut d["metadata"], "annotations", &p["annotations"]);
    set(&mut d["spec"], "replicas", &p["replicas"]);
    if !p["pod"].is_null() {
        apply_pod_template(&mut d["spec"]["template"], &p["pod"]);
    }
    let (st, v) = send(&t, "PUT", &path, Some(&d)).await?;
    if !st.is_success() {
        return Err(write_err(st, &v, "update the deployment"));
    }
    Ok(Json(trim_deployment(v)))
}

async fn patch_deployment(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): Path<(i64, String, String)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let p: Value = decode(&body, BAD_PAYLOAD)?;
    if !nonempty(&p["annotations"]) && !nonempty(&p["podAnnotations"]) {
        return Err(invalid(
            BAD_PAYLOAD,
            "the request payload must carry at least one annotation to apply",
        ));
    }
    let mut patch = json!({});
    if nonempty(&p["annotations"]) {
        patch["metadata"] = json!({"annotations": p["annotations"]});
    }
    if nonempty(&p["podAnnotations"]) {
        patch["spec"] = json!({"template": {"metadata": {"annotations": p["podAnnotations"]}}});
    }
    let t = cluster_for(&s, &c, id).await?.caller;
    let path = obj_path(APPS, &ns, "deployments", &name);
    let (st, v) = send(&t, "PATCH", &path, Some(&patch)).await?;
    if !st.is_success() {
        return Err(write_err(st, &v, "annotate the deployment"));
    }
    Ok(Json(trim_deployment(v)))
}

async fn delete_deployment(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): Path<(i64, String, String)>,
) -> ApiResult<StatusCode> {
    let t = cluster_for(&s, &c, id).await?.caller;
    let path = obj_path(APPS, &ns, "deployments", &name);
    let (st, v) = send(&t, "DELETE", &path, None).await?;
    if !st.is_success() {
        return Err(write_err(st, &v, "delete the deployment"));
    }
    Ok(StatusCode::NO_CONTENT)
}

const REVISION: &str = "deployment.kubernetes.io/revision";

/// The rollback target among the deployment's own ReplicaSets: revision 0 is the previous one.
fn rollback_target(owned: &[Value], revision: i64) -> Result<&Value, String> {
    let mut history: Vec<(i64, &Value)> = owned
        .iter()
        .filter_map(|rs| {
            let r = rs["metadata"]["annotations"][REVISION]
                .as_str()?
                .parse()
                .ok()?;
            Some((r, rs))
        })
        .collect();
    let none = "the deployment has no previous revision to roll back to";
    if history.is_empty() {
        return Err(none.into());
    }
    history.sort_by_key(|(r, _)| *r);
    if revision == 0 {
        return match history.len() {
            n if n >= 2 => Ok(history[n - 2].1),
            _ => Err(none.into()),
        };
    }
    history
        .iter()
        .find(|(r, _)| *r == revision)
        .map(|(_, rs)| *rs)
        .ok_or_else(|| {
            format!("revision not found in the deployment rollout history: revision {revision}")
        })
}

async fn rollback_deployment(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): Path<(i64, String, String)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let p: Value = if body.iter().all(u8::is_ascii_whitespace) {
        json!({})
    } else {
        decode(&body, BAD_PAYLOAD)?
    };
    let revision = match &p["revision"] {
        Value::Null => 0,
        v => v
            .as_i64()
            .ok_or_else(|| invalid(BAD_PAYLOAD, "revision must be an integer"))?,
    };
    if revision < 0 {
        return Err(invalid(BAD_PAYLOAD, "revision cannot be negative"));
    }
    let t = cluster_for(&s, &c, id).await?.caller;
    let action = "roll the deployment back";
    let path = obj_path(APPS, &ns, "deployments", &name);
    let (st, mut d) = send(&t, "GET", &path, None).await?;
    if !st.is_success() {
        return Err(write_err(st, &d, action));
    }
    let (st, rs) = send(&t, "GET", &ns_path(APPS, &ns, "replicasets"), None).await?;
    if !st.is_success() {
        return Err(write_err(st, &rs, action));
    }
    // ReplicaSets whose controller owner is the deployment.
    let owned: Vec<Value> = rs["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| {
            r["metadata"]["ownerReferences"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|o| o["controller"] == true && o["uid"] == d["metadata"]["uid"])
        })
        .cloned()
        .collect();
    let target = rollback_target(&owned, revision).map_err(|e| {
        err(
            StatusCode::NOT_FOUND,
            "Unable to find a revision to roll back to",
            &e,
        )
    })?;
    let mut template = target["spec"]["template"].clone();
    if let Some(l) = template["metadata"]["labels"].as_object_mut() {
        l.remove("pod-template-hash");
    }
    d["spec"]["template"] = template;
    let (st, v) = send(&t, "PUT", &path, Some(&d)).await?;
    if !st.is_success() {
        return Err(write_err(st, &v, action));
    }
    Ok(Json(trim_deployment(v)))
}

// ---- ConfigMaps and Secrets ----

/// A ConfigMap or Secret summary. Secret data is already base64 in the API's JSON.
fn configuration(o: &Value, secret: bool, with_data: bool) -> Value {
    let m = &o["metadata"];
    let mut ann = m["annotations"].clone();
    if secret && let Some(a) = ann.as_object_mut() {
        a.remove(LAST_APPLIED);
    }
    let data = match (with_data, secret) {
        (false, _) => Value::Null,
        (true, true) => match &o["data"] {
            Value::Null => json!({}),
            d => d.clone(),
        },
        (true, false) => o["data"].clone(),
    };
    let mut v = json!({
        "UID": m["uid"].as_str().unwrap_or(""), "Name": m["name"], "Namespace": m["namespace"],
        "CreationDate": m["creationTimestamp"].as_str().unwrap_or("0001-01-01T00:00:00Z"),
        "Annotations": ann, "Data": data, "IsUsed": false, "Labels": m["labels"],
        "ConfigurationOwners": null,
        "ConfigurationOwner": m["labels"]["io.rdockr.kubernetes.configuration.owner"].as_str().unwrap_or(""),
        "ConfigurationOwnerId": m["labels"]["io.rdockr.kubernetes.configuration.owner.id"].as_str().unwrap_or(""),
    });
    if secret {
        v["SecretType"] = o["type"].as_str().unwrap_or("").into();
    }
    v
}

/// The first owner reference of each
/// pod using it (taken before the ReplicaSet-to-Deployment rewrite).
fn configuration_owners(v: &mut Value, pods: &[Value], secret: bool) {
    let name = v["Name"].as_str().unwrap_or("").to_string();
    let owners: Vec<Value> = pods
        .iter()
        .filter(|p| pod_uses(p, secret, &v["Namespace"], &name))
        .map(|p| {
            let o = &p["metadata"]["ownerReferences"][0];
            let (kind, n) = if o.is_object() {
                (&o["kind"], &o["name"])
            } else {
                (&json!("Pod"), &p["metadata"]["name"])
            };
            json!({"Id": "", "Name": n, "ResourceKind": kind})
        })
        .collect();
    if !owners.is_empty() {
        v["ConfigurationOwners"] = owners.into();
        v["IsUsed"] = true.into();
    }
}

fn plural(secret: bool) -> &'static str {
    if secret { "secrets" } else { "configmaps" }
}

async fn get_configuration(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    name: &str,
    secret: bool,
) -> ApiResult<Json<Value>> {
    let what = if secret { "secret" } else { "configMap" };
    let t = cluster_for(s, c, id).await?.caller;
    let (st, o) = send(
        &t,
        "GET",
        &obj_path("/api/v1", ns, plural(secret), name),
        None,
    )
    .await?;
    if !st.is_success() {
        let m = format!("Unable to retrieve {what}");
        return Err(read_err(
            st,
            &o,
            "Unauthorized access to the Kubernetes API",
            &m,
            &m,
        ));
    }
    let mut v = configuration(&o, secret, true);
    let (st, pods) = send(&t, "GET", &ns_path("/api/v1", ns, "pods"), None).await?;
    if !st.is_success() {
        let kind = if secret { "secret" } else { "configMap" };
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Unable to combine {kind} with applications"),
            msg(&pods),
        ));
    }
    let pods = pods["items"].as_array().cloned().unwrap_or_default();
    configuration_owners(&mut v, &pods, secret);
    Ok(Json(v))
}

/// The ConfigMap/Secret write payload (`SecretType` for secrets).
#[derive(serde::Deserialize)]
struct ConfigurationWrite {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Data", default)]
    data: Value,
    #[serde(rename = "Labels", default)]
    labels: Value,
    #[serde(rename = "Annotations", default)]
    annotations: Value,
    #[serde(rename = "SecretType", default)]
    secret_type: String,
}

fn parse_configuration(body: &[u8], secret: bool) -> ApiResult<ConfigurationWrite> {
    let p: ConfigurationWrite = decode(body, BAD_PAYLOAD)?;
    if p.name.is_empty() {
        let kind = if secret { "secret" } else { "config map" };
        return Err(invalid(
            BAD_PAYLOAD,
            &format!("missing {kind} name from the request payload"),
        ));
    }
    Ok(p)
}

fn kind_name(secret: bool) -> &'static str {
    if secret { "secret" } else { "config map" }
}

async fn create_configuration(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    body: &[u8],
    secret: bool,
) -> ApiResult<Json<Value>> {
    let p = parse_configuration(body, secret)?;
    let mut o = json!({"metadata": {"name": p.name, "namespace": ns}});
    set(&mut o["metadata"], "labels", &p.labels);
    set(&mut o["metadata"], "annotations", &p.annotations);
    if secret {
        let ty = if p.secret_type.is_empty() {
            "Opaque"
        } else {
            &p.secret_type
        };
        o["type"] = ty.into();
        set(&mut o, "stringData", &p.data);
    } else {
        set(&mut o, "data", &p.data);
    }
    let t = cluster_for(s, c, id).await?.caller;
    let (st, v) = send(
        &t,
        "POST",
        &ns_path("/api/v1", ns, plural(secret)),
        Some(&o),
    )
    .await?;
    if !st.is_success() {
        return Err(write_err(
            st,
            &v,
            &format!("create the {}", kind_name(secret)),
        ));
    }
    Ok(Json(configuration(&v, secret, false)))
}

async fn update_configuration(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    name: &str,
    body: &[u8],
    secret: bool,
) -> ApiResult<Json<Value>> {
    let p = parse_configuration(body, secret)?;
    if p.name != name {
        return Err(invalid(
            &format!(
                "The {} name in the request payload does not match the one in the route",
                kind_name(secret)
            ),
            "",
        ));
    }
    let action = format!("update the {}", kind_name(secret));
    let t = cluster_for(s, c, id).await?.caller;
    let path = obj_path("/api/v1", ns, plural(secret), name);
    let (st, mut o) = send(&t, "GET", &path, None).await?;
    if !st.is_success() {
        return Err(write_err(st, &o, &action));
    }
    if !p.data.is_null() {
        if secret {
            o["data"] = Value::Null;
            o["stringData"] = p.data;
        } else {
            o["data"] = p.data;
        }
    }
    set(&mut o["metadata"], "labels", &p.labels);
    set(&mut o["metadata"], "annotations", &p.annotations);
    let (st, v) = send(&t, "PUT", &path, Some(&o)).await?;
    if !st.is_success() {
        return Err(write_err(st, &v, &action));
    }
    Ok(Json(configuration(&v, secret, false)))
}

async fn delete_configuration(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    name: &str,
    secret: bool,
) -> ApiResult<StatusCode> {
    let t = cluster_for(s, c, id).await?.caller;
    let path = obj_path("/api/v1", ns, plural(secret), name);
    let (st, v) = send(&t, "DELETE", &path, None).await?;
    if !st.is_success() {
        return Err(write_err(
            st,
            &v,
            &format!("delete the {}", kind_name(secret)),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

type NsName = Path<(i64, String, String)>;

async fn get_configmap(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): NsName,
) -> ApiResult<Json<Value>> {
    get_configuration(&s, &c, id, &ns, &name, false).await
}

async fn get_secret(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): NsName,
) -> ApiResult<Json<Value>> {
    get_configuration(&s, &c, id, &ns, &name, true).await
}

async fn create_configmap(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    create_configuration(&s, &c, id, &ns, &body, false).await
}

async fn create_secret(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    create_configuration(&s, &c, id, &ns, &body, true).await
}

async fn update_configmap(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): NsName,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    update_configuration(&s, &c, id, &ns, &name, &body, false).await
}

async fn update_secret(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): NsName,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    update_configuration(&s, &c, id, &ns, &name, &body, true).await
}

async fn delete_configmap(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): NsName,
) -> ApiResult<StatusCode> {
    delete_configuration(&s, &c, id, &ns, &name, false).await
}

async fn delete_secret(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): NsName,
) -> ApiResult<StatusCode> {
    delete_configuration(&s, &c, id, &ns, &name, true).await
}

// ---- Services ----

const SVC_BAD: &str = "unable to decode and validate the request payload. Error: ";

/// Validates the service payload and builds the Service object.
fn service_object(p: &Value) -> Result<Value, String> {
    for (k, what) in [("Name", "name"), ("Namespace", "namespace")] {
        if p[k].as_str().unwrap_or("").is_empty() {
            return Err(format!("missing service {what} from the request payload"));
        }
    }
    let ports = p["Ports"]
        .as_array()
        .ok_or("missing service ports from the request payload")?;
    // TargetPort must be a string: a JSON number is a 400.
    if let Some(i) = ports
        .iter()
        .position(|x| !x["TargetPort"].is_null() && !x["TargetPort"].is_string())
    {
        return Err(format!(
            "Json: cannot unmarshal number into Go struct field K8sServicePort.Ports.{i}.TargetPort of type string"
        ));
    }
    let ports: Vec<Value> = ports
        .iter()
        .map(|x| {
            let mut o = json!({"port": x["Port"].as_i64().unwrap_or(0)});
            for (k, src) in [("name", "Name"), ("protocol", "Protocol")] {
                if nonempty(&x[src]) {
                    o[k] = x[src].clone();
                }
            }
            if let Some(n) = x["NodePort"].as_i64().filter(|n| *n != 0) {
                o["nodePort"] = n.into();
            }
            // Numeric target ports must be JSON integers; named ports stay strings; omit empty.
            if let Some(tp) = x["TargetPort"].as_str().filter(|s| !s.is_empty()) {
                o["targetPort"] = match tp.parse::<u16>().ok().filter(|n| *n > 0) {
                    Some(n) => json!(n),
                    None => json!(tp),
                };
            }
            o
        })
        .collect();
    let mut spec = json!({"ports": ports});
    set(&mut spec, "type", &p["Type"]);
    set(&mut spec, "selector", &p["Selector"]);
    set(
        &mut spec,
        "allocateLoadBalancerNodePorts",
        &p["AllocateLoadBalancerNodePorts"],
    );
    let mut o = json!({"metadata": {"name": p["Name"], "namespace": p["Namespace"]}, "spec": spec});
    set(&mut o["metadata"], "annotations", &p["Annotations"]);
    set(&mut o["metadata"], "labels", &p["Labels"]);
    if let Some(ing) = p["IngressStatus"].as_array().filter(|a| !a.is_empty()) {
        let ing: Vec<Value> = ing
            .iter()
            .map(|i| json!({"ip": i["IP"], "hostname": i["Hostname"]}))
            .collect();
        o["status"] = json!({"loadBalancer": {"ingress": ing}});
    }
    Ok(o)
}

async fn service_write(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    body: &[u8],
    create: bool,
) -> ApiResult<Response> {
    let p: Value = serde_json::from_slice(body)
        .map_err(|e| err(StatusCode::BAD_REQUEST, SVC_BAD, &e.to_string()))?;
    let mut o = service_object(&p).map_err(|d| err(StatusCode::BAD_REQUEST, SVC_BAD, &d))?;
    if p["Namespace"].as_str().unwrap_or("") != ns {
        return Err(err(
            StatusCode::BAD_REQUEST,
            SVC_BAD,
            "service namespace in body does not match URL",
        ));
    }
    let t = cluster_for(s, c, id).await?.caller;
    let coll = ns_path("/api/v1", ns, "services");
    let (st, v) = if create {
        send(&t, "POST", &coll, Some(&o)).await?
    } else {
        let name = p["Name"].as_str().unwrap_or("");
        let target = format!("{coll}/{}", super::kubernetes::encode_seg(name)?);
        let (gst, cur) = send(&t, "GET", &target, None).await?;
        if !gst.is_success() {
            return Err(super::kubernetes::kube_err(
                gst,
                &cur,
                "unable to find the service to update. Error: ",
            ));
        }
        // Preserve resourceVersion and immutable clusterIP fields required by Kubernetes PUT.
        if let Some(rv) = cur["metadata"]["resourceVersion"].as_str() {
            o["metadata"]["resourceVersion"] = rv.into();
        }
        for k in ["clusterIP", "clusterIPs"] {
            if !cur["spec"][k].is_null() {
                o["spec"][k] = cur["spec"][k].clone();
            }
        }
        send(&t, "PUT", &target, Some(&o)).await?
    };
    if st.is_success() {
        // Create answers 204; update answers an empty 200.
        return Ok(if create {
            StatusCode::NO_CONTENT.into_response()
        } else {
            StatusCode::OK.into_response()
        });
    }
    let (code, m) = match (st.as_u16(), create) {
        (400 | 422, _) => (StatusCode::BAD_REQUEST, SVC_BAD),
        (401 | 403, _) => (
            StatusCode::FORBIDDEN,
            "unauthorized access to the Kubernetes API. Error: ",
        ),
        (409, true) if v["reason"] == "AlreadyExists" => (
            StatusCode::CONFLICT,
            "a service with the same name already exists in the namespace. Error: ",
        ),
        (404, false) => (
            StatusCode::NOT_FOUND,
            "unable to find the service to update. Error: ",
        ),
        (_, true) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "unable to create a service. Error: ",
        ),
        (_, false) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "unable to update a service. Error: ",
        ),
    };
    Err(err(code, m, msg(&v)))
}

pub async fn create_service(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<Response> {
    service_write(&s, &c, id, &ns, &body, true).await
}

pub async fn update_service(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<Response> {
    service_write(&s, &c, id, &ns, &body, false).await
}

// ---- Ingresses ----

/// Validates the ingress payload and builds the Ingress object.
fn ingress_object(p: &Value, owner: &str) -> Result<Value, String> {
    if p["Name"].as_str().unwrap_or("").is_empty() {
        return Err("missing ingress name from the request payload".into());
    }
    if p["Namespace"].as_str().unwrap_or("").is_empty() {
        return Err("missing ingress Namespace from the request payload".into());
    }
    let mut spec = json!({});
    if nonempty(&p["ClassName"]) {
        spec["ingressClassName"] = p["ClassName"].clone();
    }
    spec["tls"] = p["TLS"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| json!({"hosts": t["Hosts"], "secretName": t["SecretName"]}))
        .collect::<Vec<_>>()
        .into();
    // Paths grouped per host, in first-seen order.
    let mut rules: Vec<(String, Vec<Value>)> = vec![];
    for path in p["Paths"].as_array().into_iter().flatten() {
        let host = path["Host"].as_str().unwrap_or("").to_string();
        let port = match path["PortName"].as_str().filter(|s| !s.is_empty()) {
            Some(name) => json!({"name": name}),
            None => json!({"number": path["Port"].as_i64().unwrap_or(0)}),
        };
        let item = json!({
            "path": path["Path"], "pathType": path["PathType"],
            "backend": {"service": {"name": path["ServiceName"], "port": port}},
        });
        match rules.iter_mut().find(|(h, _)| *h == host) {
            Some((_, ps)) => ps.push(item),
            None => rules.push((host, vec![item])),
        }
    }
    let mut out: Vec<Value> = rules
        .iter()
        .map(|(h, ps)| json!({"host": h, "http": {"paths": ps}}))
        .collect();
    for h in p["Hosts"].as_array().into_iter().flatten() {
        if let Some(h) = h.as_str()
            && !rules.iter().any(|(x, _)| x == h)
        {
            out.push(json!({"host": h}));
        }
    }
    if !out.is_empty() {
        spec["rules"] = out.into();
    }
    let mut o = json!({
        "metadata": {"name": p["Name"], "namespace": p["Namespace"],
                     "labels": {"io.rdockr.kubernetes.ingress.owner": sanitize_label(owner)}},
        "spec": spec,
    });
    set(&mut o["metadata"], "annotations", &p["Annotations"]);
    Ok(o)
}

const INGRESS_NS_ERR: &str =
    "Unable to retrieve ingresses from the Kubernetes for a namespace level user";

async fn ingress_write(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    body: &[u8],
    create: bool,
) -> ApiResult<StatusCode> {
    let p: Value = decode(body, BAD_PAYLOAD)?;
    if p["Namespace"].as_str().unwrap_or("") != ns {
        return Err(invalid(
            BAD_PAYLOAD,
            "ingress namespace in body does not match URL",
        ));
    }
    let owner = if create { c.username.as_str() } else { "" };
    let mut o = ingress_object(&p, owner).map_err(|d| invalid(BAD_PAYLOAD, &d))?;
    let t = cluster_for(s, c, id).await?.caller;
    let coll = ns_path(NET, ns, "ingresses");
    let (st, v) = if create {
        send(&t, "POST", &coll, Some(&o)).await?
    } else {
        let name = p["Name"].as_str().unwrap_or("");
        let target = format!("{coll}/{}", super::kubernetes::encode_seg(name)?);
        let (gst, cur) = send(&t, "GET", &target, None).await?;
        if !gst.is_success() {
            return Err(super::kubernetes::kube_err(gst, &cur, INGRESS_NS_ERR));
        }
        if let Some(rv) = cur["metadata"]["resourceVersion"].as_str() {
            o["metadata"]["resourceVersion"] = rv.into();
        }
        if let Some(existing_owner) =
            cur["metadata"]["labels"]["io.rdockr.kubernetes.ingress.owner"].as_str()
        {
            o["metadata"]["labels"]["io.rdockr.kubernetes.ingress.owner"] = existing_owner.into();
        }
        send(&t, "PUT", &target, Some(&o)).await?
    };
    if st.is_success() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let (code, m) = match (st.as_u16(), create) {
        (400 | 422, _) => (StatusCode::BAD_REQUEST, BAD_PAYLOAD),
        (401 | 403, _) => (
            StatusCode::FORBIDDEN,
            "Unauthorized access to the Kubernetes API",
        ),
        (409, true) if v["reason"] == "AlreadyExists" => {
            (StatusCode::CONFLICT, "Ingress already exists")
        }
        (404, false) => (StatusCode::NOT_FOUND, INGRESS_NS_ERR),
        (_, true) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to create an ingress",
        ),
        (_, false) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to update ingress in a namespace",
        ),
    };
    Err(err(code, m, msg(&v)))
}

pub async fn create_ingress(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    ingress_write(&s, &c, id, &ns, &body, true).await
}

pub async fn update_ingress(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    ingress_write(&s, &c, id, &ns, &body, false).await
}

async fn get_ingress(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): NsName,
) -> ApiResult<Json<Value>> {
    let t = cluster_for(&s, &c, id).await?.caller;
    let (st, v) = send(&t, "GET", &obj_path(NET, &ns, "ingresses", &name), None).await?;
    if !st.is_success() {
        return Err(read_err(
            st,
            &v,
            "Unauthorized access to the Kubernetes API",
            INGRESS_NS_ERR,
            INGRESS_NS_ERR,
        ));
    }
    Ok(Json(ingress_info(&v, None)))
}

// ---- Ingress controllers and the stored IngressClasses ----

/// The ingress controllers (+ the `none` class when allowed), from rdockr's own credentials.
async fn current_controllers(
    s: &AppState,
    c: &Claims,
    id: i64,
    e: &Value,
) -> ApiResult<Vec<Value>> {
    let admin = cluster_for(s, c, id).await?.admin;
    let get = |path: &'static str| {
        let admin = admin.clone();
        async move {
            let (st, v) = send(&admin, "GET", path, None).await?;
            if !st.is_success() {
                return Err(read_err(
                    st,
                    &v,
                    "Unauthorized access to the Kubernetes API",
                    "Unable to retrieve ingress controllers from the Kubernetes",
                    "Unable to retrieve ingress controllers from the Kubernetes",
                ));
            }
            Ok(v["items"].as_array().cloned().unwrap_or_default())
        }
    };
    let classes = get("/apis/networking.k8s.io/v1/ingressclasses").await?;
    let ingresses = get("/apis/networking.k8s.io/v1/ingresses").await?;
    let mut out: Vec<Value> = classes
        .iter()
        .map(|cl| {
            let ctl = cl["spec"]["controller"].as_str().unwrap_or("");
            let name = &cl["metadata"]["name"];
            let ty = if ctl.contains("nginx") {
                "nginx"
            } else if ctl.contains("traefik") {
                "traefik"
            } else {
                "other"
            };
            let used = ingresses.iter().any(|i| {
                i["spec"]["ingressClassName"].as_str().unwrap_or("") == name.as_str().unwrap_or("")
            });
            json!({"Name": ctl, "ClassName": name, "Type": ty, "Availability": false, "New": false, "Used": used})
        })
        .collect();
    if e["Kubernetes"]["Configuration"]["AllowNoneIngressClass"] == true {
        out.push(json!({"Name": "none", "ClassName": "none", "Type": "custom", "Availability": false, "New": false, "Used": false}));
    }
    Ok(out)
}

fn class_config(name: &Value, ty: &Value, blocked: bool, namespaces: &Value) -> Value {
    let mut v = json!({"Name": name, "Type": ty, "Blocked": blocked});
    if namespaces.as_array().is_some_and(|a| !a.is_empty()) {
        v["BlockedNamespaces"] = namespaces.clone();
    }
    v
}

/// The loop shared by the ingress controller handlers: sets Availability and New from the
/// stored classes and returns the classes to store. `ns` (with per-namespace availability)
/// marks the classes blocked in that namespace unavailable instead of the globally blocked.
fn merge_classes(
    ctrls: &mut [Value],
    existing: &[Value],
    none_is_new: bool,
    ns: Option<(&str, bool)>,
) -> Vec<Value> {
    ctrls
        .iter_mut()
        .map(|ctl| {
            ctl["Availability"] = true.into();
            ctl["New"] = (none_is_new || ctl["ClassName"] != "none").into();
            let mut updated = class_config(&ctl["ClassName"], &ctl["Type"], false, &Value::Null);
            let class = ctl["ClassName"].clone();
            for ex in existing.iter().filter(|x| x["Name"] == class) {
                ctl["New"] = false.into();
                let blocked = ex["Blocked"] == true;
                updated =
                    class_config(&ex["Name"], &ctl["Type"], blocked, &ex["BlockedNamespaces"]);
                match ns {
                    None => ctl["Availability"] = (!blocked).into(),
                    Some((n, true)) => {
                        let listed = ex["BlockedNamespaces"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|b| b == n);
                        if listed {
                            ctl["Availability"] = false.into();
                        }
                    }
                    Some(_) => {}
                }
            }
            updated
        })
        .collect()
}

/// The stored classes with the namespace's blocked/allowed state from `payload`.
fn block_in_namespace(existing: &[Value], payload: &[Value], ns: &str) -> Vec<Value> {
    let mut updated: Vec<Value> = vec![];
    for p in payload {
        if let Some(ex) = existing.iter().find(|x| x["Name"] == p["ClassName"]) {
            let mut list: Vec<Value> = ex["BlockedNamespaces"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if p["Availability"] == true {
                list.retain(|b| b != ns);
            } else if !list.iter().any(|b| b == ns) {
                list.push(ns.into());
            }
            updated.push(class_config(
                &ex["Name"],
                &ex["Type"],
                ex["Blocked"] == true,
                &json!(list),
            ));
        }
    }
    for ex in existing {
        if !updated.iter().any(|u| u["Name"] == ex["Name"]) {
            updated.push(ex.clone());
        }
    }
    updated
}

fn stored_classes(e: &Value) -> Vec<Value> {
    e["Kubernetes"]["Configuration"]["IngressClasses"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// Persists newly discovered classes without overwriting concurrent admin `Blocked` changes.
fn store_new_classes(s: &AppState, id: i64, discovered: &[Value], what: &str) -> ApiResult<()> {
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let fail = |d: &str| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Unable to store {what} inside the database"),
            d,
        )
    };
    let mut e = db::get(&conn, endpoints::BUCKET, id)
        .map_err(|x| fail(&x.to_string()))?
        .ok_or_else(|| fail("object not found inside the database"))?;
    let mut classes = stored_classes(&e);
    let mut changed = false;
    for d in discovered {
        if !classes.iter().any(|c| c["Name"] == d["Name"]) {
            classes.push(d.clone());
            changed = true;
        }
    }
    if changed {
        if !e["Kubernetes"]["Configuration"].is_object() {
            e["Kubernetes"]["Configuration"] = json!({});
        }
        e["Kubernetes"]["Configuration"]["IngressClasses"] = classes.into();
        db::put(&conn, endpoints::BUCKET, id, &e).map_err(|x| fail(&x.to_string()))?;
    }
    Ok(())
}

/// Writes `IngressClasses` into the environment (admin PUT handlers).
fn store_classes(s: &AppState, id: i64, classes: Vec<Value>, what: &str) -> ApiResult<()> {
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let fail = |d: &str| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Unable to store {what} inside the database"),
            d,
        )
    };
    let mut e = db::get(&conn, endpoints::BUCKET, id)
        .map_err(|x| fail(&x.to_string()))?
        .ok_or_else(|| fail("object not found inside the database"))?;
    if !e["Kubernetes"]["Configuration"].is_object() {
        e["Kubernetes"]["Configuration"] = json!({});
    }
    e["Kubernetes"]["Configuration"]["IngressClasses"] = classes.into();
    db::put(&conn, endpoints::BUCKET, id, &e).map_err(|x| fail(&x.to_string()))
}

#[derive(serde::Deserialize)]
struct AllowedOnly {
    #[serde(rename = "allowedOnly", default)]
    allowed_only: bool,
}

async fn ingress_controllers(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Query(q): Query<AllowedOnly>,
) -> ApiResult<Json<Vec<Value>>> {
    let e = endpoints::load_for(&s, &c, id)?;
    let mut ctrls = current_controllers(&s, &c, id, &e).await?;
    let updated = merge_classes(&mut ctrls, &stored_classes(&e), false, None);
    store_new_classes(&s, id, &updated, "found IngressClasses")?;
    if q.allowed_only {
        ctrls.retain(|x| x["Availability"] == true);
    }
    Ok(Json(ctrls))
}

async fn ingress_controllers_ns(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
) -> ApiResult<Json<Vec<Value>>> {
    let e = endpoints::load_for(&s, &c, id)?;
    let per_ns = e["Kubernetes"]["Configuration"]["IngressAvailabilityPerNamespace"] == true;
    let mut ctrls = current_controllers(&s, &c, id, &e).await?;
    let existing = stored_classes(&e);
    let updated = merge_classes(&mut ctrls, &existing, false, Some((&ns, per_ns)));
    store_new_classes(&s, id, &updated, "found IngressClasses")?;
    // The globally blocked classes are left out.
    ctrls.retain(|ctl| {
        !existing
            .iter()
            .any(|x| x["Name"] == ctl["ClassName"] && x["Blocked"] == true)
    });
    Ok(Json(ctrls))
}

async fn update_ingress_controllers(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    super::require_admin(&c)?;
    let e = endpoints::load_for(&s, &c, id)?;
    let payload: Vec<Value> = decode(&body, BAD_PAYLOAD)?;
    let mut ctrls = current_controllers(&s, &c, id, &e).await?;
    let mut updated = merge_classes(&mut ctrls, &stored_classes(&e), true, None);
    for p in &payload {
        for u in updated.iter_mut().filter(|u| u["Name"] == p["ClassName"]) {
            u["Blocked"] = (p["Availability"] != true).into();
        }
    }
    store_classes(&s, id, updated, "found IngressClasses")?;
    Ok(StatusCode::NO_CONTENT)
}

async fn update_ingress_controllers_ns(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    super::require_admin(&c)?;
    let e = endpoints::load_for(&s, &c, id)?;
    let payload: Vec<Value> = decode(&body, BAD_PAYLOAD)?;
    let updated = block_in_namespace(&stored_classes(&e), &payload, &ns);
    store_classes(&s, id, updated, "BlockedIngressClasses")?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- Volumes ----

const QUANTITY_RE: &str =
    "quantities must match the regular expression '^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$'";

async fn get_pvc(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): NsName,
) -> ApiResult<Json<Value>> {
    let enc_ns = super::kubernetes::encode_seg(&ns)?;
    let enc_name = super::kubernetes::encode_seg(&name)?;
    let cl = cluster_for(&s, &c, id).await?;
    if cl.namespaces.as_ref().is_some_and(|n| !n.contains(&ns)) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "unauthorized access to the Kubernetes API",
            &format!("access to namespace {ns} is not authorized: unauthorized"),
        ));
    }
    let (st, v) = send(
        &cl.admin,
        "GET",
        &format!("/api/v1/namespaces/{enc_ns}/persistentvolumeclaims/{enc_name}"),
        None,
    )
    .await?;
    if !st.is_success() {
        let d = format!(
            "unable to get persistent volume claim {ns}/{name}. Error: {}",
            msg(&v)
        );
        return Err(read_err(
            st,
            &json!({"message": d}),
            "unauthorized access to the Kubernetes API",
            "persistent volume claim not found",
            "failed to retrieve persistent volume claim",
        ));
    }
    Ok(Json(pvc_detail(&v)))
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct PvcCreate {
    name: String,
    storage: String,
    #[serde(rename = "storageClass")]
    storage_class: String,
    #[serde(rename = "accessModes")]
    access_modes: Vec<String>,
    #[serde(rename = "volumeMode")]
    volume_mode: Value,
    labels: Value,
    annotations: Value,
}

/// The PersistentVolumeClaim object to create.
fn new_pvc(ns: &str, p: &PvcCreate) -> Value {
    let modes = if p.access_modes.is_empty() {
        vec!["ReadWriteOnce".to_string()]
    } else {
        p.access_modes.clone()
    };
    let mut o = json!({
        "metadata": {"name": p.name, "namespace": ns},
        "spec": {"accessModes": modes, "resources": {"requests": {"storage": p.storage}}},
    });
    set(&mut o["metadata"], "labels", &p.labels);
    set(&mut o["metadata"], "annotations", &p.annotations);
    set(&mut o["spec"], "volumeMode", &p.volume_mode);
    if !p.storage_class.is_empty() {
        o["spec"]["storageClassName"] = p.storage_class.clone().into();
    }
    o
}

pub async fn create_pvc(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let p: PvcCreate = decode(&body, BAD_PAYLOAD)?;
    if p.name.is_empty() {
        return Err(invalid(
            BAD_PAYLOAD,
            "missing PVC name from the request payload",
        ));
    }
    if p.storage.is_empty() {
        return Err(invalid(
            BAD_PAYLOAD,
            "missing storage size from the request payload",
        ));
    }
    if !quantity_ok(&p.storage) {
        return Err(invalid(
            "Invalid storage size in the request payload",
            &format!("invalid storage size {:?}. Error: {QUANTITY_RE}", p.storage),
        ));
    }
    let t = cluster_for(&s, &c, id).await?.caller;
    let (st, v) = send(
        &t,
        "POST",
        &ns_path("/api/v1", &ns, "persistentvolumeclaims"),
        Some(&new_pvc(&ns, &p)),
    )
    .await?;
    if !st.is_success() {
        return Err(write_err(st, &v, "create the persistent volume claim"));
    }
    Ok(Json(pvc_detail(&v)))
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct PvcResize {
    namespace: String,
    name: String,
    #[serde(rename = "newSize")]
    new_size: String,
}

async fn resize_pvc(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let bad = "unable to decode and validate the request payload";
    let p: PvcResize = decode(&body, bad)?;
    for (v, what) in [
        (&p.namespace, "namespace"),
        (&p.name, "PVC name"),
        (&p.new_size, "new size"),
    ] {
        if v.is_empty() {
            return Err(invalid(
                bad,
                &format!("missing {what} from the request payload"),
            ));
        }
    }
    if !quantity_ok(&p.new_size) {
        return Err(invalid(
            bad,
            &format!("invalid size format {:?}. Error: {QUANTITY_RE}", p.new_size),
        ));
    }
    let cl = cluster_for(&s, &c, id).await?;
    let t = &cl.caller;
    let fail = |st: StatusCode, d: String| {
        let code = match st.as_u16() {
            400 | 422 => StatusCode::BAD_REQUEST,
            401 | 403 => StatusCode::FORBIDDEN,
            404 => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let m = match code {
            StatusCode::BAD_REQUEST => "invalid resize request",
            StatusCode::FORBIDDEN => "unauthorized access to the Kubernetes API",
            StatusCode::NOT_FOUND => "persistent volume claim not found",
            _ => "unable to resize persistent volume claim",
        };
        err(code, m, &d)
    };
    let ns = &p.namespace;
    let name = &p.name;
    let _ = super::kubernetes::encode_seg(ns)?;
    let _ = super::kubernetes::encode_seg(name)?;
    let path = obj_path("/api/v1", ns, "persistentvolumeclaims", name);
    let (st, pvc) = send(t, "GET", &path, None).await?;
    if !st.is_success() {
        return Err(fail(
            st,
            format!(
                "unable to get persistent volume claim {ns}/{name}. Error: {}",
                msg(&pvc)
            ),
        ));
    }
    if let Some(sc) = pvc["spec"]["storageClassName"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        let (st, v) = send(
            &cl.admin,
            "GET",
            &format!(
                "/apis/storage.k8s.io/v1/storageclasses/{}",
                super::kubernetes::encode_seg(sc)?
            ),
            None,
        )
        .await?;
        if !st.is_success() {
            return Err(fail(
                st,
                format!("unable to get storage class {sc}. Error: {}", msg(&v)),
            ));
        }
        if v["allowVolumeExpansion"] != true {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                format!("storage class {sc} does not allow volume expansion"),
            ));
        }
    }
    let patch = json!({"spec": {"resources": {"requests": {"storage": p.new_size}}}});
    let (st, v) = send(t, "PATCH", &path, Some(&patch)).await?;
    if !st.is_success() {
        return Err(fail(
            st,
            format!(
                "unable to resize persistent volume claim {ns}/{name}. Error: {}",
                msg(&v)
            ),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct ReclaimPolicy {
    name: String,
    #[serde(rename = "reclaimPolicy")]
    policy: String,
}

async fn reclaim_policy(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let bad = "unable to decode and validate the request payload";
    let p: ReclaimPolicy = decode(&body, bad)?;
    if p.name.is_empty() {
        return Err(invalid(
            bad,
            "missing persistent volume name from the request payload",
        ));
    }
    if p.policy.is_empty() {
        return Err(invalid(
            bad,
            "missing reclaim policy from the request payload",
        ));
    }
    if !matches!(p.policy.as_str(), "Retain" | "Delete" | "Recycle") {
        return Err(invalid(
            bad,
            &format!(
                "invalid reclaim policy {:?}: must be Retain, Delete, or Recycle",
                p.policy
            ),
        ));
    }
    let t = cluster_for(&s, &c, id).await?.caller;
    let other = "unable to update reclaim policy";
    let patch = json!({"spec": {"persistentVolumeReclaimPolicy": p.policy}});
    let path = format!(
        "/api/v1/persistentvolumes/{}",
        super::kubernetes::encode_seg(&p.name)?
    );
    let (st, v) = send(&t, "PATCH", &path, Some(&patch)).await?;
    if !st.is_success() {
        let d = format!(
            "unable to update reclaim policy for persistent volume {}. Error: {}",
            p.name,
            msg(&v)
        );
        return Err(read_err(
            st,
            &json!({"message": d}),
            "unauthorized access to the Kubernetes API",
            "persistent volume not found",
            other,
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn get_pv(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, name)): Path<(i64, String)>,
) -> ApiResult<Json<Value>> {
    let enc_name = super::kubernetes::encode_seg(&name)?;
    let cl = cluster_for(&s, &c, id).await?;
    let path = format!("/api/v1/persistentvolumes/{enc_name}");
    let (st, v) = send(&cl.admin, "GET", &path, None).await?;
    let forbid = "unauthorized access to the Kubernetes API";
    if !st.is_success() {
        // Return a uniform 403 for non-admins so PV names cannot be enumerated.
        if cl.namespaces.is_some() {
            return Err(err(StatusCode::FORBIDDEN, forbid, "access denied"));
        }
        let d = format!("unable to get persistent volume {name}. Error: {}", msg(&v));
        return Err(read_err(
            st,
            &json!({"message": d}),
            forbid,
            "persistent volume not found",
            "failed to retrieve persistent volume",
        ));
    }
    if let Some(allowed) = &cl.namespaces {
        let claim = v["spec"]["claimRef"]["namespace"].as_str();
        if claim.is_none_or(|n| !allowed.contains(n)) {
            return Err(err(StatusCode::FORBIDDEN, forbid, "access denied"));
        }
    }
    Ok(Json(persistent_volume_info(&v)))
}

const SC_API: &str = "/apis/storage.k8s.io/v1/storageclasses";
const DEFAULT_CLASS: &str = "storageclass.kubernetes.io/is-default-class";

async fn get_storage_class(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, name)): Path<(i64, String)>,
) -> ApiResult<Json<Value>> {
    let admin = cluster_for(&s, &c, id).await?.admin;
    let (st, v) = send(&admin, "GET", &format!("{SC_API}/{}", encode(&name)), None).await?;
    if !st.is_success() {
        let d = format!("unable to get storage class {name}. Error: {}", msg(&v));
        return Err(read_err(
            st,
            &json!({"message": d}),
            "unauthorized access to the Kubernetes API",
            "storage class not found",
            "failed to retrieve storage class",
        ));
    }
    Ok(Json(storage_class_info(&v)))
}

/// Marks `name` default and every other default class not default.
async fn default_storage_class(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, name)): Path<(i64, String)>,
) -> ApiResult<StatusCode> {
    let t = cluster_for(&s, &c, id).await?.caller;
    let fail = |st: StatusCode, d: String| {
        read_err(
            st,
            &json!({"message": d}),
            "unauthorized access to the Kubernetes API",
            "storage class not found",
            "unable to set default storage class",
        )
    };
    let (st, v) = send(&t, "GET", &format!("{SC_API}/{}", encode(&name)), None).await?;
    if !st.is_success() {
        return Err(fail(
            st,
            format!("unable to find storage class {name}. Error: {}", msg(&v)),
        ));
    }
    let (st, all) = send(&t, "GET", SC_API, None).await?;
    if !st.is_success() {
        return Err(fail(
            st,
            format!("unable to list storage classes. Error: {}", msg(&all)),
        ));
    }
    for sc in all["items"].as_array().into_iter().flatten() {
        let n = sc["metadata"]["name"].as_str().unwrap_or("");
        let is_default = sc["metadata"]["annotations"][DEFAULT_CLASS] == "true";
        let value = match (n == name, is_default) {
            (true, false) => "true",
            (false, true) => "false",
            _ => continue,
        };
        let patch = json!({"metadata": {"annotations": {DEFAULT_CLASS: value}}});
        let (st, v) = send(
            &t,
            "PATCH",
            &format!("{SC_API}/{}", encode(n)),
            Some(&patch),
        )
        .await?;
        if !st.is_success() {
            return Err(fail(
                st,
                format!(
                    "unable to patch default annotation on storage class {n}. Error: {}",
                    msg(&v)
                ),
            ));
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- Service accounts ----

async fn get_service_account(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): NsName,
) -> ApiResult<Json<Value>> {
    let t = cluster_for(&s, &c, id).await?.caller;
    let (st, a) = send(
        &t,
        "GET",
        &obj_path("/api/v1", &ns, "serviceaccounts", &name),
        None,
    )
    .await?;
    if !st.is_success() {
        return Err(read_err(
            st,
            &a,
            "unauthorized access to the service account. Error: ",
            "service account not found. Error: ",
            "unable to retrieve service account. Error: ",
        ));
    }
    let sys = system_namespaces(&s, &c, id).await?;
    let m = &a["metadata"];
    let mut v = json!({
        "name": m["name"], "uid": m["uid"], "namespace": m["namespace"],
        "creationDate": super::kubernetes_resources::created(&a),
        "isSystem": sys.contains(m["namespace"].as_str().unwrap_or("")),
    });
    if nonempty(&a["imagePullSecrets"]) {
        v["imagePullSecrets"] = a["imagePullSecrets"].clone();
    }
    set(
        &mut v,
        "automountServiceAccountToken",
        &a["automountServiceAccountToken"],
    );
    set(&mut v, "labels", &m["labels"]);
    set(&mut v, "annotations", &m["annotations"]);
    Ok(Json(v))
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct PullSecrets {
    #[serde(rename = "secretNames")]
    secret_names: Option<Vec<String>>,
}

async fn image_pull_secrets(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): NsName,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let p: PullSecrets = decode(&body, "Invalid request payload")?;
    let t = cluster_for(&s, &c, id).await?.caller;
    let path = obj_path(
        "/api/v1",
        &super::kubernetes::encode_seg(&ns)?,
        "serviceaccounts",
        &super::kubernetes::encode_seg(&name)?,
    );
    let (st, mut a) = send(&t, "GET", &path, None).await?;
    if !st.is_success() {
        return Err(super::kubernetes::kube_err(
            st,
            &a,
            "Unable to update image pull secrets",
        ));
    }
    a["imagePullSecrets"] = p
        .secret_names
        .unwrap_or_default()
        .iter()
        .map(|n| json!({"name": n}))
        .collect::<Vec<_>>()
        .into();
    let (st, v) = send(&t, "PUT", &path, Some(&a)).await?;
    if !st.is_success() {
        return Err(super::kubernetes::kube_err(
            st,
            &v,
            "Unable to update image pull secrets",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- Pod logs ----

/// 1/t/T/TRUE/true/True; anything else is false.
fn go_bool(v: Option<&String>) -> bool {
    matches!(
        v.map(String::as_str),
        Some("1" | "t" | "T" | "TRUE" | "true" | "True")
    )
}

/// The log options as the pod `log` subresource query.
fn log_query(q: &HashMap<String, String>) -> ApiResult<String> {
    let mut out = vec![];
    if let Some(c) = q.get("container").filter(|c| !c.is_empty()) {
        out.push(format!("container={}", encode(c)));
    }
    for k in ["tailLines", "sinceSeconds"] {
        if let Some(v) = q.get(k).filter(|v| !v.is_empty()) {
            let n: i64 = v.parse().map_err(|e: std::num::ParseIntError| {
                invalid(&format!("Invalid {k} query parameter"), &e.to_string())
            })?;
            if n < 0 {
                return Err(invalid(
                    &format!("Invalid {k} query parameter"),
                    "must be zero or positive",
                ));
            }
            out.push(format!("{k}={n}"));
        }
    }
    for k in ["timestamps", "previous", "follow"] {
        if go_bool(q.get(k)) {
            out.push(format!("{k}=true"));
        }
    }
    Ok(if out.is_empty() {
        String::new()
    } else {
        format!("?{}", out.join("&"))
    })
}

async fn pod_logs(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): NsName,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let query = log_query(&q)?;
    let t = cluster_for(&s, &c, id).await?.caller;
    let path = format!("{}/log{query}", obj_path("/api/v1", &ns, "pods", &name));
    let res = kube::forward(&t, &path, axum::http::Request::new(Body::empty())).await;
    let st = res.status();
    if !st.is_success() {
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap_or_default();
        let v: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        return Err(read_err(
            st,
            &v,
            "Unauthorized access to the Kubernetes API",
            "Unable to retrieve pod logs",
            "Unable to retrieve pod logs",
        ));
    }
    Ok(Response::builder()
        .header("content-type", "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .body(res.into_body())
        .unwrap())
}

// ---- pod restart support ----

/// Whether the API server's `/metrics` reports the RestartAllContainersOnContainerExits gate on.
pub fn pod_restart_gate(metrics: &str) -> bool {
    let gate = "name=\"RestartAllContainersOnContainerExits\"";
    metrics.lines().any(|l| {
        let Some(rest) = l.strip_prefix("kubernetes_feature_enabled{") else {
            return false;
        };
        let Some((labels, value)) = rest.split_once('}') else {
            return false;
        };
        labels.contains(gate) && value.starts_with(char::is_whitespace) && value.trim_start() == "1"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ingress_controller_updates_need_admin() {
        use crate::api::testutil::*;
        let (app, admin) = app_with_admin().await;
        create_user(&app, &admin, "bob", 2).await;
        let bt = login_as(&app, "bob", test_pw()).await;
        for path in [
            "/api/kubernetes/1/ingresscontrollers",
            "/api/kubernetes/1/namespaces/dev/ingresscontrollers",
        ] {
            let (code, _) = call(&app, "PUT", path, Some(&bt), json!([])).await;
            assert_eq!(code, StatusCode::FORBIDDEN, "{path}");
        }
    }

    #[test]
    fn deployment_builders() {
        let p = json!({"name": "web", "selector": {"app": "web"}, "replicas": 2, "pod": {
            "labels": {"app": "web"},
            "containers": [{"name": "c", "image": "nginx", "ports": [{"containerPort": 80}],
                "env": [{"name": "A", "value": "1"}, {"name": "B", "secretRef": {"name": "s", "key": "k"}}],
                "envFromSecrets": ["s2"], "resources": {"limits": {"cpu": "500m", "memory": "lots"}}}],
            "volumes": [{"name": "data", "claimName": "pvc"}]}});
        assert!(validate_deployment(&p).is_ok());
        let d = new_deployment("dev", &p);
        assert_eq!(d["spec"]["replicas"], 2);
        assert_eq!(d["spec"]["selector"]["matchLabels"]["app"], "web");
        let c = &d["spec"]["template"]["spec"]["containers"][0];
        assert_eq!(c["env"][1]["valueFrom"]["secretKeyRef"]["key"], "k");
        assert_eq!(c["envFrom"][0]["secretRef"]["name"], "s2");
        // The unparsable quantity is dropped.
        assert_eq!(c["resources"]["limits"], json!({"cpu": "500m"}));
        assert_eq!(
            d["spec"]["template"]["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"],
            "pvc"
        );
        let bad = json!({"name": "x", "pod": {"containers": [{"name": "c"}]}});
        assert_eq!(
            validate_deployment(&bad).unwrap_err(),
            "missing image for container \"c\""
        );
        assert!(validate_deployment(&json!({"pod": null})).is_err());
        let t = trim_deployment(
            json!({"metadata": {"managedFields": [1], "annotations": {LAST_APPLIED: "x", "a": "b"}}}),
        );
        assert_eq!(t["metadata"], json!({"annotations": {"a": "b"}}));
        assert_eq!(t["kind"], "Deployment");
    }

    #[test]
    fn rollback_selection() {
        let rs = |r: &str, n: &str| json!({"metadata": {"name": n, "annotations": {REVISION: r}}});
        let owned = [
            rs("3", "c"),
            rs("1", "a"),
            rs("2", "b"),
            json!({"metadata": {"name": "x"}}),
        ];
        assert_eq!(rollback_target(&owned, 0).unwrap()["metadata"]["name"], "b");
        assert_eq!(rollback_target(&owned, 1).unwrap()["metadata"]["name"], "a");
        assert!(
            rollback_target(&owned, 9)
                .unwrap_err()
                .contains("revision 9")
        );
        assert!(rollback_target(&owned[..1], 0).is_err());
        assert!(rollback_target(&[], 1).is_err());
    }

    #[test]
    fn ingress_and_service_builders() {
        let p = json!({"Name": "i", "Namespace": "dev", "ClassName": "nginx", "Hosts": ["a.com", "b.com"],
            "Paths": [{"Host": "a.com", "Path": "/", "PathType": "Prefix", "ServiceName": "web", "Port": 80},
                      {"Host": "a.com", "Path": "/x", "PathType": "Exact", "ServiceName": "web", "Port": 81}],
            "TLS": [{"Hosts": ["a.com"], "SecretName": "tls"}]});
        let o = ingress_object(&p, "john doe").unwrap();
        assert_eq!(
            o["metadata"]["labels"]["io.rdockr.kubernetes.ingress.owner"],
            "john.doe"
        );
        let rules = o["spec"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["http"]["paths"].as_array().unwrap().len(), 2);
        assert_eq!(rules[1], json!({"host": "b.com"}));
        assert_eq!(o["spec"]["tls"][0]["secretName"], "tls");
        assert!(ingress_object(&json!({"Name": "i"}), "").is_err());

        let svc = json!({"Name": "web", "Namespace": "dev", "Type": "NodePort",
            "Ports": [{"Name": "http", "Port": 80, "TargetPort": "8080", "NodePort": 0, "Protocol": "TCP"},
                      {"Port": 81, "TargetPort": "http"}]});
        let o = service_object(&svc).unwrap();
        assert_eq!(o["spec"]["ports"][0]["targetPort"], 8080);
        assert_eq!(o["spec"]["ports"][1]["targetPort"], "http");
        assert!(o["spec"]["ports"][0].get("nodePort").is_none());
        assert_eq!(
            service_object(&json!({"Name": "a", "Namespace": "b"})).unwrap_err(),
            "missing service ports from the request payload"
        );
        let int_port =
            json!({"Name": "a", "Namespace": "b", "Ports": [{"Port": 80, "TargetPort": 8080}]});
        assert!(
            service_object(&int_port)
                .unwrap_err()
                .contains("TargetPort of type string")
        );
    }

    #[test]
    fn ingress_class_merge() {
        let existing = [
            json!({"Name": "nginx", "Type": "nginx", "Blocked": true}),
            json!({"Name": "traefik", "Type": "traefik", "Blocked": false, "BlockedNamespaces": ["dev"]}),
        ];
        let ctl = |n: &str| json!({"Name": "c", "ClassName": n, "Type": "other"});
        let mut ctrls = vec![ctl("nginx"), ctl("traefik"), ctl("new"), ctl("none")];
        let updated = merge_classes(&mut ctrls, &existing, false, None);
        let avail: Vec<_> = ctrls
            .iter()
            .map(|c| (c["Availability"].clone(), c["New"].clone()))
            .collect();
        assert_eq!(
            avail,
            [
                (json!(false), json!(false)),
                (json!(true), json!(false)),
                (json!(true), json!(true)),
                (json!(true), json!(false))
            ]
        );
        assert_eq!(updated[1]["BlockedNamespaces"], json!(["dev"]));
        assert_eq!(
            updated[2],
            json!({"Name": "new", "Type": "other", "Blocked": false})
        );
        let mut ctrls = vec![ctl("traefik")];
        merge_classes(&mut ctrls, &existing, false, Some(("dev", true)));
        assert_eq!(ctrls[0]["Availability"], false);
        let mut ctrls = vec![ctl("traefik")];
        merge_classes(&mut ctrls, &existing, false, Some(("dev", false)));
        assert_eq!(ctrls[0]["Availability"], true);

        let payload = [
            json!({"ClassName": "nginx", "Availability": false}),
            json!({"ClassName": "traefik", "Availability": true}),
        ];
        let out = block_in_namespace(&existing, &payload, "dev");
        assert_eq!(
            out[0],
            json!({"Name": "nginx", "Type": "nginx", "Blocked": true, "BlockedNamespaces": ["dev"]})
        );
        assert_eq!(
            out[1],
            json!({"Name": "traefik", "Type": "traefik", "Blocked": false})
        );
    }

    #[test]
    fn configuration_shapes() {
        let cm = json!({"metadata": {"name": "c", "namespace": "dev", "uid": "u", "creationTimestamp": "2026-01-01T00:00:00Z"}, "data": {"k": "v"}});
        let v = configuration(&cm, false, true);
        assert_eq!(
            (&v["Data"], &v["UID"], &v["IsUsed"]),
            (&json!({"k": "v"}), &json!("u"), &json!(false))
        );
        assert_eq!(configuration(&cm, false, false)["Data"], Value::Null);
        let sec = json!({"metadata": {"name": "s", "namespace": "dev", "annotations": {LAST_APPLIED: "x"}}, "type": "Opaque"});
        let mut v = configuration(&sec, true, true);
        assert_eq!(
            (&v["Data"], &v["SecretType"], &v["Annotations"]),
            (&json!({}), &json!("Opaque"), &json!({}))
        );
        let pods = [
            json!({"metadata": {"name": "p", "namespace": "dev", "ownerReferences": [{"kind": "ReplicaSet", "name": "rs"}]},
            "spec": {"containers": [{"envFrom": [{"secretRef": {"name": "s"}}]}]}}),
        ];
        configuration_owners(&mut v, &pods, true);
        assert_eq!(
            v["ConfigurationOwners"],
            json!([{"Id": "", "Name": "rs", "ResourceKind": "ReplicaSet"}])
        );
        assert_eq!(v["IsUsed"], true);
    }

    #[test]
    fn logs_and_probe() {
        let q: HashMap<String, String> =
            [("tailLines", "10"), ("follow", "1"), ("timestamps", "no")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        assert_eq!(log_query(&q).unwrap(), "?tailLines=10&follow=true");
        let bad: HashMap<String, String> = [("sinceSeconds".to_string(), "x".to_string())].into();
        assert_eq!(log_query(&bad).unwrap_err().status, StatusCode::BAD_REQUEST);
        let m = "# HELP x\nkubernetes_feature_enabled{name=\"RestartAllContainersOnContainerExits\",stage=\"ALPHA\"} 1\n";
        assert!(pod_restart_gate(m));
        assert!(!pod_restart_gate(&m.replace("} 1", "} 0")));
        assert!(!pod_restart_gate(
            "kubernetes_feature_enabled{name=\"Other\"} 1"
        ));
    }
}
