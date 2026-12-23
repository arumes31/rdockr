//! Kubernetes read routes: dashboard, node limits, RBAC check, ingress classes, pod and
//! ReplicaSet lists, volumes and the kubeconfig download.
use super::kube_access::{self, cluster_for};
use super::kubernetes::{
    encode, encode_seg, list, ns_path, pvc_apps, pvc_detail, pvc_owners, quantity,
};
use super::kubernetes_resources::{persistent_volume_info, send};
use super::kubernetes_write::{ListOptions, trim_for_read, with_selectors};
use super::{ApiResult, Claims, access, endpoints, err, internal, settings};
use crate::{AppState, db, kube};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};

pub fn routes() -> Router<AppState> {
    let k = "/api/kubernetes/{id}";
    Router::new()
        .route("/api/kubernetes/config", get(config))
        .route(&format!("{k}/dashboard"), get(dashboard))
        .route(&format!("{k}/nodes_limits"), get(nodes_limits))
        .route(&format!("{k}/rbac_enabled"), get(rbac_enabled))
        .route(&format!("{k}/ingressclasses"), get(ingress_classes))
        .route(&format!("{k}/pods"), get(pods_all))
        .route(&format!("{k}/namespaces/{{ns}}/pods"), get(pods_ns))
        .route(
            &format!("{k}/namespaces/{{ns}}/replicasets"),
            get(replica_sets),
        )
        .route(&format!("{k}/volumes"), get(volumes_all))
        .route(&format!("{k}/namespaces/{{ns}}/volumes"), get(volumes_ns))
        .route(
            &format!("{k}/namespaces/{{ns}}/volumes/{{volume}}"),
            get(volume_one),
        )
}

const UNAUTHORIZED_API: &str = "Unauthorized access to the Kubernetes API";

/// 401/403 from the cluster become 403 `forbid`; anything else 500 `other`.
fn cluster_err(st: StatusCode, v: &Value, forbid: &str, other: &str) -> super::ApiError {
    let d = v["message"].as_str().unwrap_or("").to_string();
    match st.as_u16() {
        401 | 403 => err(StatusCode::FORBIDDEN, forbid, &d),
        _ => err(StatusCode::INTERNAL_SERVER_ERROR, other, &d),
    }
}

// ---- dashboard (as the caller) ----

/// The number of objects at `path`, from one `limit=1` page plus `remainingItemCount`.
async fn count_of(t: &kube::Target, path: &str) -> ApiResult<Result<i64, (StatusCode, Value)>> {
    let (st, v) = send(t, "GET", &format!("{path}?limit=1"), None).await?;
    if !st.is_success() {
        return Ok(Err((st, v)));
    }
    let first = v["items"].as_array().map_or(0, |a| a.len()) as i64;
    Ok(Ok(first
        + v["metadata"]["remainingItemCount"]
            .as_i64()
            .unwrap_or(0)))
}

/// Counts for a namespace: `None` when the caller may not list the namespace's applications.
async fn namespace_counts(t: &kube::Target, ns: &str) -> ApiResult<Option<[i64; 6]>> {
    let fail = |(st, v): (StatusCode, Value)| {
        cluster_err(
            st,
            &v,
            "Unable to retrieve dashboard data",
            "Unable to retrieve dashboard data",
        )
    };
    let mut apps = 0;
    for kind in ["deployments", "statefulsets", "daemonsets"] {
        match count_of(t, &ns_path("/apis/apps/v1", ns, kind)).await? {
            Ok(n) => apps += n,
            Err((st, _)) if st == StatusCode::FORBIDDEN => return Ok(None),
            Err(e) => return Err(fail(e)),
        }
    }
    let mut out = [apps, 0, 0, 0, 0, 0];
    let rest = [
        ns_path("/api/v1", ns, "services"),
        ns_path("/apis/networking.k8s.io/v1", ns, "ingresses"),
        ns_path("/api/v1", ns, "configmaps"),
        ns_path("/api/v1", ns, "secrets"),
        ns_path("/api/v1", ns, "persistentvolumeclaims"),
    ];
    for (i, p) in rest.iter().enumerate() {
        match count_of(t, p).await? {
            Ok(n) => out[i + 1] = n,
            Err((st, _)) if st == StatusCode::FORBIDDEN => out[i + 1] = 0,
            Err(e) => return Err(fail(e)),
        }
    }
    Ok(Some(out))
}

async fn dashboard(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let cl = cluster_for(&s, &c, id).await?;
    if cl.namespaces.is_none() {
        // Admins use 7 cluster-wide count calls concurrently instead of 8 * N namespaces.
        let fail = |(st, v): (StatusCode, Value)| {
            cluster_err(
                st,
                &v,
                "Unable to retrieve dashboard data",
                "Unable to retrieve dashboard data",
            )
        };
        let (ns, dep, ss, ds, svc, ing, cm, sec, pvc) = tokio::try_join!(
            count_of(&cl.caller, "/api/v1/namespaces"),
            count_of(&cl.caller, "/apis/apps/v1/deployments"),
            count_of(&cl.caller, "/apis/apps/v1/statefulsets"),
            count_of(&cl.caller, "/apis/apps/v1/daemonsets"),
            count_of(&cl.caller, "/api/v1/services"),
            count_of(&cl.caller, "/apis/networking.k8s.io/v1/ingresses"),
            count_of(&cl.caller, "/api/v1/configmaps"),
            count_of(&cl.caller, "/api/v1/secrets"),
            count_of(&cl.caller, "/api/v1/persistentvolumeclaims"),
        )?;
        let apps = dep.map_err(fail)? + ss.map_err(fail)? + ds.map_err(fail)?;
        return Ok(Json(json!({
            "namespacesCount": ns.map_err(fail)?,
            "applicationsCount": apps,
            "servicesCount": svc.map_err(fail)?,
            "ingressesCount": ing.map_err(fail)?,
            "configMapsCount": cm.map_err(fail)?,
            "secretsCount": sec.map_err(fail)?,
            "volumesCount": pvc.map_err(fail)?,
        })));
    }
    use futures_util::StreamExt;
    let names: Vec<String> = cl
        .namespaces
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();
    let per_ns: Vec<ApiResult<Option<[i64; 6]>>> = futures_util::stream::iter(names)
        .map(|n| {
            let caller = cl.caller.clone();
            async move { namespace_counts(&caller, &n).await }
        })
        .buffer_unordered(8)
        .collect()
        .await;
    let (mut total, mut namespaces) = ([0i64; 6], 0);
    for res in per_ns {
        if let Some(counts) = res? {
            namespaces += 1;
            for (t, n) in total.iter_mut().zip(counts) {
                *t += n;
            }
        }
    }
    Ok(Json(json!({
        "namespacesCount": namespaces, "applicationsCount": total[0], "servicesCount": total[1],
        "ingressesCount": total[2], "configMapsCount": total[3], "secretsCount": total[4],
        "volumesCount": total[5],
    })))
}

// ---- node limits (privileged client) ----

/// Allocatable CPU (millicores) and memory (bytes) per node, minus the
/// container requests of the pods scheduled there.
fn nodes_limits_of(nodes: &[Value], pods: &[Value]) -> Value {
    let mut out = serde_json::Map::new();
    for n in nodes {
        let a = &n["status"]["allocatable"];
        let name = n["metadata"]["name"].as_str().unwrap_or("").to_string();
        let cpu = (quantity(&a["cpu"]) * 1000.0).round() as i64;
        out.insert(
            name,
            json!({"CPU": cpu, "Memory": quantity(&a["memory"]) as i64}),
        );
    }
    for p in pods {
        if matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed")) {
            continue;
        }
        let Some(l) = p["spec"]["nodeName"].as_str().and_then(|n| out.get_mut(n)) else {
            continue;
        };
        for c in p["spec"]["containers"].as_array().into_iter().flatten() {
            let r = &c["resources"]["requests"];
            let cpu = (quantity(&r["cpu"]) * 1000.0).ceil() as i64;
            l["CPU"] = (l["CPU"].as_i64().unwrap_or(0) - cpu).into();
            let mem = quantity(&r["memory"]).ceil() as i64;
            l["Memory"] = (l["Memory"].as_i64().unwrap_or(0) - mem).into();
        }
    }
    out.into()
}

async fn nodes_limits(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let admin = cluster_for(&s, &c, id).await?.admin;
    let get = |p: &'static str| {
        let admin = admin.clone();
        async move {
            kube::get_json(&admin, p).await.map_err(|e| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Unable to retrieve nodes limits",
                    &e.to_string(),
                )
            })
        }
    };
    let (nodes, pods) = tokio::try_join!(get("/api/v1/nodes"), get("/api/v1/pods"))?;
    let items = |v: &Value| v["items"].as_array().cloned().unwrap_or_default();
    Ok(Json(nodes_limits_of(&items(&nodes), &items(&pods))))
}

// ---- RBAC check (as the caller) ----

async fn rbac_enabled(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<bool>> {
    let t = cluster_for(&s, &c, id).await?.caller;
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..4];
    let sa = format!("rdockr-rbac-test-sa-{suffix}");
    let role = format!("rdockr-rbac-test-role-{suffix}");
    let binding = format!("rdockr-rbac-test-role-binding-{suffix}");
    let base = "/api/v1/namespaces/default";
    let rbac = "/apis/rbac.authorization.k8s.io/v1/namespaces/default";
    let fail = |(st, v): (StatusCode, Value)| {
        cluster_err(
            st,
            &v,
            "unauthorized access to the Kubernetes API. Error: ",
            "Failed to check RBAC status",
        )
    };
    let call = |m: &'static str, p: String, b: Option<Value>| {
        let t = t.clone();
        async move {
            let (st, v) = send(&t, m, &p, b.as_ref()).await?;
            ApiResult::Ok(if st.is_success() { Ok(v) } else { Err((st, v)) })
        }
    };
    let review = || {
        call(
            "POST",
            "/apis/authorization.k8s.io/v1/namespaces/default/localsubjectaccessreviews".into(),
            Some(json!({
                "apiVersion": "authorization.k8s.io/v1", "kind": "LocalSubjectAccessReview",
                "metadata": {"namespace": "default"},
                "spec": {
                    "resourceAttributes": {"namespace": "default", "verb": "list", "resource": "resourcequotas"},
                    "user": format!("system:serviceaccount:default:{sa}"),
                },
            })),
        )
    };
    // Always clean up probe objects even if the client disconnects mid-request.
    struct RbacCleanup {
        t: kube::Target,
        paths: Vec<String>,
    }
    impl Drop for RbacCleanup {
        fn drop(&mut self) {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let t = self.t.clone();
                let paths = std::mem::take(&mut self.paths);
                rt.spawn(async move {
                    for p in paths {
                        let _ = send(&t, "DELETE", &p, None).await;
                    }
                });
            }
        }
    }
    let _guard = RbacCleanup {
        t: t.clone(),
        paths: vec![
            format!("{rbac}/rolebindings/{binding}"),
            format!("{rbac}/roles/{role}"),
            format!("{base}/serviceaccounts/{sa}"),
        ],
    };
    call(
        "POST",
        format!("{base}/serviceaccounts"),
        Some(json!({"metadata": {"name": sa}})),
    )
    .await?
    .map_err(fail)?;
    let result = async {
        if review().await?.map_err(fail)?["status"]["allowed"] == true {
            return Ok(false);
        }
        let rules =
            json!([{"apiGroups": [""], "verbs": ["list"], "resources": ["resourcequotas"]}]);
        call(
            "POST",
            format!("{rbac}/roles"),
            Some(json!({"metadata": {"name": role}, "rules": rules})),
        )
        .await?
        .map_err(fail)?;
        let rb = json!({
            "metadata": {"name": binding},
            "subjects": [{"kind": "ServiceAccount", "name": sa, "namespace": "default"}],
            "roleRef": {"kind": "Role", "name": role, "apiGroup": "rbac.authorization.k8s.io"},
        });
        call("POST", format!("{rbac}/rolebindings"), Some(rb))
            .await?
            .map_err(fail)?;
        Ok(review().await?.map_err(fail)?["status"]["allowed"] == true)
    }
    .await;
    result.map(Json)
}

// ---- ingress classes (as the caller) ----

async fn ingress_classes(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    let t = cluster_for(&s, &c, id).await?.caller;
    let (st, v) = send(&t, "GET", "/apis/networking.k8s.io/v1/ingressclasses", None).await?;
    if !st.is_success() {
        return Err(cluster_err(
            st,
            &v,
            UNAUTHORIZED_API,
            "Unable to retrieve ingress classes",
        ));
    }
    Ok(Json(
        v["items"]
            .as_array()
            .into_iter()
            .flatten()
            .map(ingress_class)
            .collect(),
    ))
}

fn ingress_class(i: &Value) -> Value {
    let a = &i["metadata"]["annotations"];
    let mut v = json!({
        "Name": i["metadata"]["name"], "Controller": i["spec"]["controller"].as_str().unwrap_or(""),
        "IsDefault": a["ingressclass.kubernetes.io/is-default-class"] == "true",
    });
    if a.as_object().is_some_and(|a| !a.is_empty()) {
        v["Annotations"] = a.clone();
    }
    v
}

// ---- pod and ReplicaSet lists (privileged client, filtered to the user's namespaces). ----

async fn pods_in(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    q: &ListOptions,
) -> ApiResult<Json<Value>> {
    let items = list(s, c, id, &with_selectors(ns_path("/api/v1", ns, "pods"), q)).await?;
    Ok(Json(json!({"metadata": {}, "items": items})))
}

async fn pods_all(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Query(q): Query<ListOptions>,
) -> ApiResult<Json<Value>> {
    pods_in(&s, &c, id, "", &q).await
}

async fn pods_ns(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    Query(q): Query<ListOptions>,
) -> ApiResult<Json<Value>> {
    pods_in(&s, &c, id, &ns, &q).await
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct ReplicaSetQuery {
    deployment: String,
    #[serde(flatten)]
    list: ListOptions,
}

async fn replica_sets(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    Query(q): Query<ReplicaSetQuery>,
) -> ApiResult<Json<Value>> {
    let path = with_selectors(ns_path("/apis/apps/v1", &ns, "replicasets"), &q.list);
    let mut items = list(&s, &c, id, &path).await?;
    if !q.deployment.is_empty() {
        let cl = cluster_for(&s, &c, id).await?;
        if cl.namespaces.as_ref().is_some_and(|n| !n.contains(&ns)) {
            return Err(super::forbidden());
        }
        let admin = cl.admin;
        let p = format!(
            "{}/{}",
            ns_path("/apis/apps/v1", &ns, "deployments"),
            encode(&q.deployment)
        );
        let (st, d) = send(&admin, "GET", &p, None).await?;
        if !st.is_success() {
            return Err(match st.as_u16() {
                404 => err(
                    StatusCode::NOT_FOUND,
                    "Unable to find the deployment that owns the replica sets",
                    d["message"].as_str().unwrap_or(""),
                ),
                _ => cluster_err(st, &d, UNAUTHORIZED_API, "Unable to retrieve replica sets"),
            });
        }
        // The controller owner reference carries the deployment's UID.
        let uid = &d["metadata"]["uid"];
        items.retain(|r| {
            r["metadata"]["ownerReferences"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|o| o["controller"] == true && o["uid"] == *uid)
        });
    }
    let items: Vec<Value> = items
        .into_iter()
        .map(|r| {
            let mut r = trim_for_read(r, "ReplicaSet", "apps/v1");
            // The zero creationTimestamp reads as null.
            let m = &mut r["spec"]["template"]["metadata"];
            if m.is_object() && m.get("creationTimestamp").is_none() {
                m["creationTimestamp"] = Value::Null;
            }
            r
        })
        .collect();
    Ok(Json(json!({"metadata": {}, "items": items})))
}

// ---- volumes (privileged client, filtered to the user's namespaces). ----

/// The claim with its bound volume and storage class (summary fields
/// only), or empty objects when there is none.
fn volume_info(pvc: &Value, pvs: &[Value], classes: &[Value]) -> Value {
    let named = |items: &[Value], name: &Value| {
        items
            .iter()
            .find(|i| i["metadata"]["name"] == *name && !name.is_null())
            .cloned()
    };
    let pv = named(pvs, &pvc["spec"]["volumeName"])
        .map(|p| persistent_volume_info(&p))
        .unwrap_or_else(|| json!({"capacity": null, "claimRef": null, "persistentVolumeReclaimPolicy": "", "volumeMode": null, "status": "", "creationDate": "0001-01-01T00:00:00Z"}));
    let sc = named(classes, &pvc["spec"]["storageClassName"]).map_or_else(
        || json!({"name": "", "provisioner": "", "reclaimPolicy": null, "allowVolumeExpansion": null}),
        |c| json!({"name": c["metadata"]["name"], "provisioner": c["provisioner"].as_str().unwrap_or(""),
            "reclaimPolicy": c["reclaimPolicy"], "allowVolumeExpansion": c["allowVolumeExpansion"]}),
    );
    let mut sc = sc;
    sc["isDefault"] = false.into();
    sc["creationDate"] = "0001-01-01T00:00:00Z".into();
    json!({"persistentVolume": pv, "persistentVolumeClaim": pvc_detail(pvc), "storageClass": sc})
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct VolumeQuery {
    #[serde(rename = "withApplications")]
    with_applications: Option<String>,
}

async fn volumes_in(
    s: &AppState,
    c: &Claims,
    id: i64,
    ns: &str,
    q: &VolumeQuery,
) -> ApiResult<Json<Vec<Value>>> {
    // Anything but 1/t/T/true/TRUE/True reads as false.
    let with_apps = matches!(
        q.with_applications.as_deref(),
        Some("1" | "t" | "T" | "true" | "TRUE" | "True")
    );
    let claims = list(s, c, id, &ns_path("/api/v1", ns, "persistentvolumeclaims")).await?;
    if claims.is_empty() {
        return Ok(Json(vec![]));
    }
    let pvs = list(s, c, id, "/api/v1/persistentvolumes").await?;
    let classes = list(s, c, id, "/apis/storage.k8s.io/v1/storageclasses").await?;
    let apps = if with_apps {
        pvc_apps(s, c, id, ns).await?
    } else {
        vec![]
    };
    Ok(Json(
        claims
            .iter()
            .map(|p| {
                let mut v = volume_info(p, &pvs, &classes);
                // Application summary without dependencies: zero-valued extras kept.
                let owners: Vec<Value> = pvc_owners(&apps, p)
                    .into_iter()
                    .map(|mut a| {
                        a["CustomResourceMetadata"] = json!({"name": "", "kind": "", "scope": "", "apiVersion": "", "plural": ""});
                        a["Resource"] = json!({});
                        a["Services"] = json!([]);
                        a["Status"] = "".into();
                        a
                    })
                    .collect();
                if !owners.is_empty() {
                    v["persistentVolumeClaim"]["owningApplications"] = owners.into();
                }
                v
            })
            .collect(),
    ))
}

async fn volumes_all(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Query(q): Query<VolumeQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    volumes_in(&s, &c, id, "", &q).await
}

async fn volumes_ns(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns)): Path<(i64, String)>,
    Query(q): Query<VolumeQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    volumes_in(&s, &c, id, &ns, &q).await
}

/// A missing claim is `null`, not 404.
async fn volume_one(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, ns, name)): Path<(i64, String, String)>,
) -> ApiResult<Json<Value>> {
    let enc_ns = encode_seg(&ns)?;
    let enc_name = encode_seg(&name)?;
    let cl = cluster_for(&s, &c, id).await?;
    if cl.namespaces.as_ref().is_some_and(|n| !n.contains(&ns)) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Unauthorized access to volume",
            "namespace not allowed",
        ));
    }
    let p = format!("/api/v1/namespaces/{enc_ns}/persistentvolumeclaims/{enc_name}");
    let (st, pvc) = send(&cl.caller, "GET", &p, None).await?;
    match st.as_u16() {
        404 => return Ok(Json(Value::Null)),
        401 | 403 => {
            return Err(err(
                StatusCode::FORBIDDEN,
                "Unauthorized access to volume",
                pvc["message"].as_str().unwrap_or(""),
            ));
        }
        _ if !st.is_success() => {
            return Err(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to retrieve volume",
                pvc["message"].as_str().unwrap_or(""),
            ));
        }
        _ => {}
    }
    let pvs = list(&s, &c, id, "/api/v1/persistentvolumes").await?;
    let classes = list(&s, &c, id, "/apis/storage.k8s.io/v1/storageclasses").await?;
    Ok(Json(volume_info(&pvc, &pvs, &classes)))
}

// ---- kubeconfig download ----

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct ConfigQuery {
    ids: Option<String>,
    #[serde(rename = "excludeIds")]
    exclude_ids: Option<String>,
}

/// A kubeconfig for the caller pointing at rdockr's own proxy for each Kubernetes environment
/// the caller may use, with a rdockr token for the caller (never a cluster credential): the
/// proxy then acts as the caller's own service account.
async fn config(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Query(q): Query<ConfigQuery>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let parse_ids = |k: &str, v: &Option<String>| -> ApiResult<Vec<i64>> {
        let Some(raw) = v.as_deref().filter(|s| !s.is_empty()) else {
            return Ok(vec![]);
        };
        serde_json::from_str(raw)
            .map_err(|_| super::bad_request(&format!("Invalid '{k}' parameter")))
    };
    let (only, exclude) = (
        parse_ids("ids", &q.ids)?,
        parse_ids("excludeIds", &q.exclude_ids)?,
    );
    if !only.is_empty() && !exclude.is_empty() {
        let m = "Can't provide both 'ids' and 'excludeIds' parameters";
        return Err(err(StatusCode::BAD_REQUEST, m, "invalid parameters"));
    }
    let envs: Vec<Value> = {
        let conn = s.db.lock().unwrap();
        let mut out = vec![];
        let all = db::list(&conn, endpoints::BUCKET)?;
        let order: Vec<&Value> = if only.is_empty() {
            all.iter().collect()
        } else {
            only.iter()
                .filter_map(|i| all.iter().find(|e| e["Id"] == *i))
                .collect()
        };
        for e in order {
            let id = e["Id"].as_i64().unwrap_or(0);
            if kube_access::is_kube(e)
                && !exclude.contains(&id)
                && access::can_use_endpoint(&conn, &c, e)?
            {
                out.push(e.clone());
            }
        }
        out
    };
    if envs.is_empty() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "empty endpoints list",
            "empty endpoints list",
        ));
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("localhost");
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .filter(|s| matches!(*s, "http" | "https"))
        .unwrap_or("http");
    let token = kubeconfig_token(&s, &c)?;
    let sa = kube_access::sa_name(&s.instance_id, c.id);
    let doc = kubeconfig(scheme, host, &sa, &token, &envs);
    let suffix = match envs.as_slice() {
        [one] => one["Name"].as_str().unwrap_or("").to_string(),
        _ => "kubeconfig".into(),
    };
    // Quotes and control characters would break out of the quoted filename.
    let base: String = format!("{}-{suffix}", c.username)
        .chars()
        .filter(|ch| !ch.is_control() && !matches!(ch, '"' | '\\'))
        .collect();
    let yaml = headers
        .get(header::ACCEPT)
        .is_some_and(|a| a == "text/yaml");
    Ok(if yaml {
        (
            [
                (header::CONTENT_TYPE, "text/yaml".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{base}.yaml\""),
                ),
            ],
            to_yaml(&doc),
        )
            .into_response()
    } else {
        (
            [(
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{base}.json\""),
            )],
            Json(doc),
        )
            .into_response()
    })
}

/// The caller's session claims with `scope: "kubeconfig"` and the `KubeconfigExpiry`
/// lifetime ("0" = no expiry, here ten years since the token must carry `exp`).
fn kubeconfig_token(s: &AppState, c: &Claims) -> ApiResult<String> {
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    let expiry =
        settings::load(&s.db.lock().unwrap_or_else(|e| e.into_inner()))?["KubeconfigExpiry"]
            .as_str()
            .and_then(settings::parse_duration)
            .unwrap_or(10 * 365 * 24 * 3600);
    let now = super::now_secs();
    let claims = Claims {
        scope: "kubeconfig".into(),
        exp: now.saturating_add(expiry),
        iat: now,
        jti: uuid::Uuid::new_v4().to_string(),
        ..c.clone()
    };
    EncodingKey::from_secret(&s.secret)
        .and_then(|k| jsonwebtoken::encode(&Header::new(Algorithm::HS384), &claims, &k))
        .map_err(internal)
}

/// One cluster, context and user per environment.
fn kubeconfig(scheme: &str, host: &str, sa: &str, token: &str, envs: &[Value]) -> Value {
    let mut clusters = vec![];
    let mut contexts = vec![];
    let mut users = vec![];
    for e in envs {
        let name = e["Name"].as_str().unwrap_or("");
        let id = e["Id"].as_i64().unwrap_or(0);
        let user = format!("{sa}-{id}");
        clusters.push(
            json!({"name": format!("rdockr-cluster-{name}"), "cluster": {
            "server": format!("{scheme}://{host}/api/endpoints/{id}/kubernetes")}}),
        );
        contexts.push(json!({"name": format!("rdockr-ctx-{name}"), "context": {
            "cluster": format!("rdockr-cluster-{name}"), "user": user}}));
        users.push(json!({"name": user, "user": {"token": token}}));
    }
    json!({
        "kind": "Config", "apiVersion": "v1", "preferences": {}, "clusters": clusters,
        "users": users, "contexts": contexts, "current-context": contexts[0]["name"],
    })
}

/// A YAML scalar: plain when unambiguous, else JSON-quoted (valid YAML).
fn scalar(v: &Value) -> String {
    match v.as_str() {
        Some(s)
            if !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c) || c == ':')
                && !s.starts_with(['-', ':'])
                && !s.contains(": ")
                && s.parse::<f64>().is_err()
                && !["true", "false", "null", "yes", "no", "on", "off", "~"]
                    .contains(&s.to_ascii_lowercase().as_str()) =>
        {
            s.to_string()
        }
        _ => v.to_string(),
    }
}

/// Block-style YAML for the kubeconfig; empty maps are left out.
fn to_yaml(v: &Value) -> String {
    fn walk(v: &Value, indent: usize, out: &mut String) {
        let pad = " ".repeat(indent);
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    match x {
                        Value::Object(o) if o.is_empty() => {}
                        Value::Object(_) | Value::Array(_)
                            if !x.as_array().is_some_and(|a| a.is_empty()) =>
                        {
                            out.push_str(&format!("{pad}{k}:\n"));
                            // Sequence items sit at their key's indent, as kubectl writes them.
                            walk(x, if x.is_array() { indent } else { indent + 2 }, out);
                        }
                        Value::Array(_) => out.push_str(&format!("{pad}{k}: []\n")),
                        _ => out.push_str(&format!("{pad}{k}: {}\n", scalar(x))),
                    }
                }
            }
            Value::Array(a) => {
                for x in a {
                    let mut item = String::new();
                    walk(x, indent + 2, &mut item);
                    out.push_str(&format!("{pad}- {}", item.trim_start()));
                }
            }
            _ => out.push_str(&format!("{pad}{}\n", scalar(v))),
        }
    }
    let mut out = String::new();
    walk(v, 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;

    #[test]
    fn limits_and_classes() {
        let nodes = [
            json!({"metadata": {"name": "n1"}, "status": {"allocatable": {"cpu": "2", "memory": "1Gi"}}}),
        ];
        let pods = [
            json!({"spec": {"nodeName": "n1", "containers": [{"resources": {"requests": {"cpu": "250m", "memory": "64Mi"}}}, {}]}}),
            json!({"spec": {"nodeName": "other", "containers": [{"resources": {"requests": {"cpu": "1"}}}]}}),
        ];
        assert_eq!(
            nodes_limits_of(&nodes, &pods),
            json!({"n1": {"CPU": 1750, "Memory": 1073741824i64 - 67108864}})
        );
        let ic = json!({"metadata": {"name": "traefik", "annotations": {"ingressclass.kubernetes.io/is-default-class": "true"}}, "spec": {"controller": "traefik.io/ingress-controller"}});
        assert_eq!(ingress_class(&ic)["IsDefault"], true);
        let bare = json!({"metadata": {"name": "x"}, "spec": {}});
        assert_eq!(
            ingress_class(&bare),
            json!({"Name": "x", "Controller": "", "IsDefault": false})
        );
    }

    #[test]
    fn volume_parts() {
        let pvc = json!({"metadata": {"name": "data", "namespace": "a", "uid": "u"}, "spec": {"volumeName": "pv1", "storageClassName": "local", "resources": {"requests": {"storage": "1Gi"}}}, "status": {"phase": "Bound"}});
        let pv = json!({"metadata": {"name": "pv1"}, "spec": {"persistentVolumeReclaimPolicy": "Delete"}, "status": {"phase": "Bound"}});
        let sc = json!({"metadata": {"name": "local", "annotations": {"storageclass.kubernetes.io/is-default-class": "true"}}, "provisioner": "p"});
        let v = volume_info(&pvc, &[pv], &[sc]);
        assert_eq!(v["persistentVolume"]["name"], "pv1");
        assert_eq!(v["persistentVolumeClaim"]["storage"], 1073741824i64);
        // isDefault stays false.
        assert_eq!(v["storageClass"]["isDefault"], false);
        assert_eq!(v["storageClass"]["provisioner"], "p");
        let none = volume_info(&json!({"metadata": {"name": "x"}, "spec": {}}), &[], &[]);
        assert_eq!(none["persistentVolume"]["status"], "");
        assert_eq!(none["storageClass"]["name"], "");
    }

    #[test]
    fn kubeconfig_yaml() {
        let envs = [json!({"Id": 3, "Name": "k3s"})];
        let doc = kubeconfig(
            "https",
            "rd.example:9443",
            "rdockr-sa-user-i-2",
            "tok",
            &envs,
        );
        assert_eq!(doc["current-context"], "rdockr-ctx-k3s");
        assert_eq!(
            doc["clusters"][0]["cluster"]["server"],
            "https://rd.example:9443/api/endpoints/3/kubernetes"
        );
        let y = to_yaml(&doc);
        assert!(
            y.contains("users:\n- name: rdockr-sa-user-i-2-3\n  user:\n    token: tok\n"),
            "{y}"
        );
        assert!(
            y.contains("clusters:\n- cluster:\n    server: https://rd.example:9443/api/endpoints/3/kubernetes\n  name: rdockr-cluster-k3s\n"),
            "{y}"
        );
        assert!(!y.contains("preferences"), "{y}");
        assert_eq!(scalar(&json!("true")), "\"true\"");
        assert_eq!(scalar(&json!("a b")), "\"a b\"");
    }

    #[tokio::test]
    async fn kubeconfig_route() {
        let (app, admin, st) = app_with_admin_state(state(None)).await;
        let t = Some(admin.as_str());
        let (code, v) = call(&app, "GET", "/api/kubernetes/config", t, json!(null)).await;
        assert_eq!(
            (code, v["message"].as_str()),
            (StatusCode::BAD_REQUEST, Some("empty endpoints list"))
        );
        for name in ["a", "b"] {
            let mut e =
                endpoints::new_endpoint(name, super::super::kubernetes::LOCAL_KUBE, "https://x");
            db::insert(&st.db.lock().unwrap(), endpoints::BUCKET, &mut e).unwrap();
        }
        let bob = create_user(&app, &admin, "bob", 2).await;
        let bt = login_as(&app, "bob", test_pw()).await;
        // bob may use neither environment.
        let (code, _) = call(
            &app,
            "GET",
            "/api/kubernetes/config",
            Some(&bt),
            json!(null),
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let ids: Vec<i64> = db::list(&st.db.lock().unwrap(), endpoints::BUCKET)
            .unwrap()
            .iter()
            .map(|e| e["Id"].as_i64().unwrap())
            .collect();
        let body = json!({"UserAccessPolicies": {bob.to_string(): {"RoleId": 0}}});
        call(&app, "PUT", &format!("/api/endpoints/{}", ids[1]), t, body).await;
        let (code, v) = call(
            &app,
            "GET",
            "/api/kubernetes/config",
            Some(&bt),
            json!(null),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v["clusters"].as_array().unwrap().len(), 1);
        let token = v["users"][0]["user"]["token"].as_str().unwrap().to_string();
        assert!(
            v["users"][0]["name"]
                .as_str()
                .unwrap()
                .ends_with(&format!("-{bob}-{}", ids[1]))
        );
        // The kubeconfig token is scoped strictly to Kubernetes proxy routes, not /api/users/me.
        let (code, _) = call(&app, "GET", "/api/users/me", Some(&token), json!(null)).await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        let uri = format!("/api/kubernetes/config?ids=[{}]&excludeIds=[1]", ids[0]);
        let (code, _) = call(&app, "GET", &uri, t, json!(null)).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let b = db::list(&st.db.lock().unwrap(), endpoints::BUCKET)
            .unwrap()
            .into_iter()
            .find(|e| e["Name"] == "b")
            .unwrap()["Id"]
            .clone();
        let uri = format!("/api/kubernetes/config?excludeIds=[{b}]");
        let (_, v) = call(&app, "GET", &uri, t, json!(null)).await;
        assert_eq!(v["contexts"][0]["name"], "rdockr-ctx-a");
    }
}
