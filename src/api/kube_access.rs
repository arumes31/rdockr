//! Non-admin Kubernetes access: each user acts as the service account
//! `rdockr-sa-user-{instanceID}-{userID}` in namespace `rdockr`, bound to ClusterRole
//! `edit` (RoleBinding `rdockr-rb-{instanceID}-{ns}`) in every namespace its namespace access
//! policies allow. The policies live in ConfigMap `rdockr/rdockr-config`, key
//! `NamespaceAccessPolicies`, which the frontend writes through the raw proxy.
use super::{ApiResult, Claims, access, endpoints};
use crate::{AppState, db, kube};
use axum::http::StatusCode;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

pub const RDOCKR_NS: &str = "rdockr";
pub const CONFIG_MAP: &str = "rdockr-config";
pub const POLICIES_KEY: &str = "NamespaceAccessPolicies";
pub const CLUSTER_ADMIN_SA: &str = "rdockr-sa-clusteradmin";
const USER_CR: &str = "rdockr-cr-user";
const USER_CRB: &str = "rdockr-crb-user";
const RBAC: &str = "/apis/rbac.authorization.k8s.io/v1";
pub const SYSTEM_NAMESPACES: [&str; 4] =
    ["kube-system", "kube-public", "kube-node-lease", "rdockr"];

pub type BoxError = kube::BoxError;

/// How one caller reaches one Kubernetes environment.
pub struct Cluster {
    /// rdockr's own (cluster-admin) credentials.
    pub admin: kube::Target,
    /// The caller's: the admin credentials for administrators, the user service account otherwise.
    pub caller: kube::Target,
    /// Namespaces a non-admin may see (system namespaces excluded); None for administrators.
    pub namespaces: Option<HashSet<String>>,
}

type Cache = Mutex<HashMap<(i64, i64), (String, HashSet<String>)>>;

/// Token and namespaces per (environment, user); cached.
fn cache() -> &'static Cache {
    static C: OnceLock<Cache> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// Per-endpoint lock serializing service account setup so one slow cluster never blocks others.
fn setup_lock(id: i64) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    static L: OnceLock<Mutex<HashMap<i64, std::sync::Arc<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let map = L.get_or_init(Default::default);
    let mut m = map.lock().unwrap_or_else(|e| e.into_inner());
    m.retain(|_, l| std::sync::Arc::strong_count(l) > 1);
    m.entry(id).or_default().clone()
}

/// Drops every cached token and namespace set, so the next request re-reads them.
pub fn forget() {
    cache().lock().unwrap_or_else(|e| e.into_inner()).clear();
}

pub fn sa_name(instance: &str, user: i64) -> String {
    format!("rdockr-sa-user-{instance}-{user}")
}

fn restrict_default(e: &Value) -> bool {
    e["Kubernetes"]["Configuration"]["RestrictDefaultNamespace"] == true
}

/// The caller's view of environment `id`; 403 without access to the environment.
pub async fn cluster_for(s: &AppState, c: &Claims, id: i64) -> ApiResult<Cluster> {
    let e = endpoints::load_for(s, c, id)?;
    let admin = super::kubernetes::cluster_of(s, id).await?;
    if c.is_admin() {
        return Ok(Cluster {
            caller: admin.clone(),
            admin,
            namespaces: None,
        });
    }
    let hit = cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&(id, c.id))
        .cloned();
    let lock = if hit.is_none() {
        Some(setup_lock(id))
    } else {
        None
    };
    let _guard = match &lock {
        Some(l) => Some(l.lock().await),
        None => None,
    };
    let hit = hit.or_else(|| {
        cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(id, c.id))
            .cloned()
    });
    let (token, namespaces) = match hit {
        Some(v) => v,
        None => {
            let teams = access::team_ids(&s.db.lock().unwrap_or_else(|e| e.into_inner()), c.id)?;
            let v = setup_user(&admin, &s.instance_id, c.id, &teams, restrict_default(&e))
                .await
                .map_err(|e| {
                    super::err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "failed retrieving service account token",
                        &e.to_string(),
                    )
                })?;
            cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((id, c.id), v.clone());
            v
        }
    };
    Ok(Cluster {
        caller: admin.as_user(&token),
        admin,
        namespaces: Some(namespaces),
    })
}

/// After the policies, the environment's access or team memberships changed, re-applies every
/// non-admin user's bindings now. Users without access to the environment lose all their
/// bindings, their namespace policy entries and their open kubectl shells.
/// shortcut: every non-admin user is reconciled, not only the ones the change affects; fine for
/// small user counts.
pub async fn refresh(s: &AppState, id: i64) -> Result<(), BoxError> {
    let lock = setup_lock(id);
    let _guard = lock.lock().await;
    cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|k, _| k.0 != id);
    let e = endpoints::load(s, id).map_err(|e| e.details)?;
    let admin = super::kubernetes::cluster_of(s, id)
        .await
        .map_err(|e| e.details)?;
    let (mut users, teams_with_access) = {
        let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
        let mut users = vec![];
        for u in db::list(&conn, super::users::BUCKET)? {
            let Some(uid) = u["Id"].as_i64().filter(|_| u["Role"] != 1) else {
                continue;
            };
            let has = access::can_use_endpoint(&conn, &non_admin(uid), &e)?;
            users.push((uid, access::team_ids(&conn, uid)?, has));
        }
        (
            users,
            keys(&e["TeamAccessPolicies"]).collect::<HashSet<i64>>(),
        )
    };
    let with_access: HashSet<i64> = users.iter().filter(|u| u.2).map(|u| u.0).collect();
    let mut p = policies(&admin).await?;
    if prune_policies(&mut p, &with_access, &teams_with_access) {
        put_policies(&admin, &p).await?;
    }
    // Revoke access before reconciling remaining users so timeouts never leave revoked users active.
    users.sort_by_key(|u| u.2);
    for (u, teams, has) in users {
        let r = if has {
            setup_user(&admin, &s.instance_id, u, &teams, restrict_default(&e))
                .await
                .map(|_| ())
        } else {
            close_shells(id, u);
            remove_bindings(&admin, &s.instance_id, u).await
        };
        if let Err(err) = r {
            eprintln!("kubernetes: service account setup for user {u}: {err}");
        }
    }
    Ok(())
}

/// Claims of a standard user, for the access checks.
fn non_admin(id: i64) -> Claims {
    Claims {
        id,
        username: String::new(),
        role: 2,
        scope: String::new(),
        force_change_password: false,
        exp: 0,
        iat: 0,
        jti: String::new(),
        token_gen: 0,
    }
}

/// Drops the namespace policy entries of users and teams that
/// no longer have access to the environment. Returns whether anything changed.
pub fn prune_policies(p: &mut Value, users: &HashSet<i64>, teams: &HashSet<i64>) -> bool {
    let mut changed = false;
    for pol in p.as_object_mut().into_iter().flat_map(|o| o.values_mut()) {
        for (field, keep) in [("UserAccessPolicies", users), ("TeamAccessPolicies", teams)] {
            if let Some(m) = pol[field].as_object_mut() {
                let before = m.len();
                m.retain(|k, _| k.parse().is_ok_and(|id: i64| keep.contains(&id)));
                changed |= m.len() != before;
            }
        }
    }
    changed
}

/// The user's subject leaves every namespace RoleBinding and
/// the user ClusterRoleBinding.
pub async fn remove_bindings(
    admin: &kube::Target,
    instance: &str,
    user: i64,
) -> Result<(), BoxError> {
    let sa = sa_name(instance, user);
    let all = kube::get_json(admin, "/api/v1/namespaces").await?;
    for n in all["items"].as_array().into_iter().flatten() {
        let Some(ns) = n["metadata"]["name"].as_str() else {
            continue;
        };
        let path = format!("{RBAC}/namespaces/{ns}/rolebindings/rdockr-rb-{instance}-{ns}");
        unbind(admin, &path, &sa).await?;
    }
    unbind(
        admin,
        &format!("{RBAC}/clusterrolebindings/{USER_CRB}"),
        &sa,
    )
    .await
}

/// Re-applies the bindings of every Kubernetes environment in the background, after access
/// policies or team memberships changed. Evicts cache synchronously first so stale reads stop
/// immediately even before the async reconcile finishes.
pub fn reconcile(s: &AppState, deleted: Option<i64>, only: Option<i64>) {
    match only {
        Some(id) => cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|k, _| k.0 != id),
        None => forget(),
    }
    let s = s.clone();
    tokio::spawn(async move {
        let ids: Vec<i64> = match db::list(&s.db.lock().unwrap(), endpoints::BUCKET) {
            Ok(all) => all
                .iter()
                .filter(|e| is_kube(e))
                .filter_map(|e| e["Id"].as_i64())
                .filter(|id| only.is_none_or(|o| o == *id))
                .collect(),
            Err(e) => return eprintln!("kubernetes: reconcile: {e}"),
        };
        for id in ids {
            // An unreachable cluster must not hold the others up.
            let one = async {
                if let Some(u) = deleted {
                    close_shells(id, u);
                    let admin = super::kubernetes::cluster_of(&s, id)
                        .await
                        .map_err(|e| e.details)?;
                    remove_bindings(&admin, &s.instance_id, u).await?;
                    let path = format!(
                        "/api/v1/namespaces/{RDOCKR_NS}/serviceaccounts/{}",
                        sa_name(&s.instance_id, u)
                    );
                    kube::send(&admin, "DELETE", &path, None, "rdockr").await?;
                }
                refresh(&s, id).await
            };
            match tokio::time::timeout(std::time::Duration::from_secs(60), one).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("kubernetes: reconcile environment {id}: {e}"),
                Err(_) => eprintln!("kubernetes: reconcile environment {id}: timed out"),
            }
        }
    });
}

pub(super) fn is_kube(e: &Value) -> bool {
    matches!(
        e["Type"].as_i64(),
        Some(
            super::kubernetes::LOCAL_KUBE | super::kubernetes::AGENT_KUBE | super::edge::EDGE_KUBE
        )
    )
}

type Shells = Mutex<HashMap<(i64, i64), Vec<std::sync::Weak<tokio::sync::Notify>>>>;

fn shells() -> &'static Shells {
    static S: OnceLock<Shells> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Registers an open kubectl shell of `user` on environment `id`; it is told to stop when the
/// user loses access to the environment.
/// Most shells one user may have open on one environment.
pub const MAX_SHELLS: usize = 3;

/// Registers a shell; `None` when the user already has `MAX_SHELLS` open.
pub fn register_shell(id: i64, user: i64) -> Option<std::sync::Arc<tokio::sync::Notify>> {
    let n = std::sync::Arc::new(tokio::sync::Notify::new());
    let mut all = shells().lock().unwrap();
    let list = all.entry((id, user)).or_default();
    list.retain(|w| w.strong_count() > 0);
    if list.len() >= MAX_SHELLS {
        return None;
    }
    list.push(std::sync::Arc::downgrade(&n));
    Some(n)
}

fn close_shells(id: i64, user: i64) {
    for w in shells()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(id, user))
        .unwrap_or_default()
    {
        if let Some(n) = w.upgrade() {
            n.notify_one();
        }
    }
}

/// Closes all open kubectl shells and pod consoles for `user` across every environment (used on
/// administrator demotion).
pub fn close_shells_for_user(user: i64) {
    let mut all = shells().lock().unwrap_or_else(|e| e.into_inner());
    let keys: Vec<(i64, i64)> = all.keys().copied().filter(|&(_, u)| u == user).collect();
    for k in keys {
        for w in all.remove(&k).unwrap_or_default() {
            if let Some(n) = w.upgrade() {
                n.notify_one();
            }
        }
    }
}

fn keys(m: &Value) -> impl Iterator<Item = i64> + '_ {
    m.as_object()
        .into_iter()
        .flat_map(|o| o.keys().filter_map(|k| k.parse().ok()))
}

/// Access checked for every namespace in the policies, plus `default` unless
/// restricted: the namespaces the user's service account is bound in.
pub fn granted_namespaces(
    policies: &Value,
    user: i64,
    teams: &[i64],
    restrict: bool,
) -> HashSet<String> {
    let has = |p: &Value, field: &str, id: i64| p[field].get(id.to_string()).is_some();
    let mut out: HashSet<String> = policies
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, p)| {
            has(p, "UserAccessPolicies", user)
                || teams.iter().any(|t| has(p, "TeamAccessPolicies", *t))
        })
        .map(|(ns, _)| ns.clone())
        // System namespaces are never bound: `edit` there would escalate to the cluster.
        .filter(|ns| !SYSTEM_NAMESPACES.contains(&ns.as_str()))
        .collect();
    if !restrict {
        out.insert("default".into());
    }
    out
}

/// The policies map, empty when the ConfigMap does not exist.
pub async fn policies(admin: &kube::Target) -> Result<Value, BoxError> {
    let path = format!("/api/v1/namespaces/{RDOCKR_NS}/configmaps/{CONFIG_MAP}");
    let (st, cm) = kube::send(admin, "GET", &path, None, "rdockr").await?;
    if st == StatusCode::NOT_FOUND {
        return Ok(json!({}));
    }
    check(st, &cm)?;
    Ok(cm["data"][POLICIES_KEY]
        .as_str()
        .and_then(|d| serde_json::from_str(d).ok())
        .unwrap_or_else(|| json!({})))
}

/// Drops the namespace's access policies under the per-endpoint lock, then re-applies bindings.
pub async fn drop_namespace(s: &AppState, id: i64, ns: &str) -> Result<(), BoxError> {
    {
        let lock = setup_lock(id);
        let _guard = lock.lock().await;
        let admin = super::kubernetes::cluster_of(s, id)
            .await
            .map_err(|e| e.details)?;
        let mut p = policies(&admin).await?;
        if p.as_object_mut().and_then(|o| o.remove(ns)).is_some() {
            put_policies(&admin, &p).await?;
        }
    }
    refresh(s, id).await
}

/// A namespace deleted from environment `id` loses its
/// access policies, its registry access entries and its stacks.
pub async fn namespace_deleted(s: &AppState, id: i64, ns: &str) -> Result<(), BoxError> {
    drop_namespace(s, id, ns).await?;
    forget_namespace_records(&s.db.lock().unwrap(), id, ns)?;
    Ok(())
}

/// Drops the registry access entries and stacks of namespace `ns`.
pub fn forget_namespace_records(conn: &db::Db, id: i64, ns: &str) -> rusqlite::Result<()> {
    for mut r in db::list(conn, super::registries::BUCKET)? {
        let list = &mut r["RegistryAccesses"][id.to_string()]["Namespaces"];
        let Some(a) = list.as_array_mut().filter(|a| a.iter().any(|n| n == ns)) else {
            continue;
        };
        a.retain(|n| n != ns);
        db::put(
            conn,
            super::registries::BUCKET,
            r["Id"].as_i64().unwrap_or(0),
            &r,
        )?;
    }
    for st in db::list(conn, super::stacks::BUCKET)? {
        if st["Namespace"] == ns && st["EndpointId"] == id {
            db::delete(conn, super::stacks::BUCKET, st["Id"].as_i64().unwrap_or(0))?;
        }
    }
    Ok(())
}

/// The ServiceAccount `rdockr-sa-clusteradmin` bound to `cluster-admin` by the
/// ClusterRoleBinding `rdockr`.
pub async fn ensure_cluster_admin(admin: &kube::Target) -> Result<(), BoxError> {
    create(
        admin,
        "/api/v1/namespaces",
        json!({"metadata": {"name": RDOCKR_NS}}),
    )
    .await?;
    create(
        admin,
        &format!("/api/v1/namespaces/{RDOCKR_NS}/serviceaccounts"),
        json!({"metadata": {"name": CLUSTER_ADMIN_SA}}),
    )
    .await?;
    bind(
        admin,
        &format!("{RBAC}/clusterrolebindings"),
        "rdockr",
        "cluster-admin",
        CLUSTER_ADMIN_SA,
    )
    .await
}

/// Stores the namespace access policies.
pub async fn put_policies(admin: &kube::Target, p: &Value) -> Result<(), BoxError> {
    let path = format!("/api/v1/namespaces/{RDOCKR_NS}/configmaps/{CONFIG_MAP}");
    let (st, mut cm) = kube::send(admin, "GET", &path, None, "rdockr").await?;
    check(st, &cm)?;
    cm["data"][POLICIES_KEY] = p.to_string().into();
    let (st, v) = kube::send(admin, "PUT", &path, Some(&cm), "rdockr").await?;
    check(st, &v)
}

fn check(st: StatusCode, v: &Value) -> Result<(), BoxError> {
    if st.is_success() {
        Ok(())
    } else {
        Err(format!("{st}: {}", v["message"].as_str().unwrap_or("")).into())
    }
}

async fn create(admin: &kube::Target, path: &str, body: Value) -> Result<(), BoxError> {
    let (st, v) = kube::send(admin, "POST", path, Some(&body), "rdockr").await?;
    if st == StatusCode::CONFLICT {
        return Ok(());
    }
    check(st, &v)
}

fn subject(sa: &str) -> Value {
    json!({"kind": "ServiceAccount", "name": sa, "namespace": RDOCKR_NS})
}

/// Adds `sa` to the subjects of the binding at `collection/name`, creating it with `role`.
async fn bind(
    admin: &kube::Target,
    collection: &str,
    name: &str,
    role: &str,
    sa: &str,
) -> Result<(), BoxError> {
    let path = format!("{collection}/{name}");
    let (st, mut b) = kube::send(admin, "GET", &path, None, "rdockr").await?;
    if st == StatusCode::NOT_FOUND {
        let body = json!({
            "metadata": {"name": name}, "subjects": [subject(sa)],
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
        });
        return create(admin, collection, body).await;
    }
    check(st, &b)?;
    if b["subjects"]
        .as_array()
        .is_some_and(|s| s.iter().any(|x| x["name"] == sa))
    {
        return Ok(());
    }
    if !b["subjects"].is_array() {
        b["subjects"] = json!([]);
    }
    b["subjects"].as_array_mut().unwrap().push(subject(sa));
    let (st, v) = kube::send(admin, "PUT", &path, Some(&b), "rdockr").await?;
    check(st, &v)
}

/// Removes `sa` from the subjects of the binding at `path`, if both exist.
async fn unbind(admin: &kube::Target, path: &str, sa: &str) -> Result<(), BoxError> {
    let (st, mut b) = kube::send(admin, "GET", path, None, "rdockr").await?;
    if st == StatusCode::NOT_FOUND {
        return Ok(());
    }
    check(st, &b)?;
    let Some(subjects) = b["subjects"].as_array_mut() else {
        return Ok(());
    };
    let before = subjects.len();
    subjects.retain(|x| x["name"] != sa);
    if subjects.len() == before {
        return Ok(());
    }
    let (st, v) = kube::send(admin, "PUT", path, Some(&b), "rdockr").await?;
    check(st, &v)
}

/// Namespace labels that stop "edit" users from running privileged pods.
pub fn pod_security() -> Value {
    json!({"metadata": {"labels": {"pod-security.kubernetes.io/enforce": "baseline"}}})
}

/// True unless the namespace already enforces baseline or the stricter "restricted".
fn needs_baseline(ns: &Value) -> bool {
    let l = &ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"];
    !matches!(l.as_str(), Some("baseline" | "restricted"))
}

/// The ClusterRole every non-admin user is bound to.
fn user_cluster_role() -> Value {
    json!({
        "metadata": {"name": USER_CR},
        "rules": [
            {"verbs": ["list", "get"], "resources": ["namespaces", "nodes"], "apiGroups": [""]},
            {"verbs": ["list", "get"], "resources": ["storageclasses"], "apiGroups": ["storage.k8s.io"]},
            {"verbs": ["list", "get"], "resources": ["namespaces", "nodes"], "apiGroups": ["metrics.k8s.io"]},
            {"verbs": ["list"], "resources": ["ingressclasses"], "apiGroups": ["networking.k8s.io"]},
        ],
    })
}

/// Sets up the user's service account; returns the token and the
/// namespaces the user may see.
pub async fn setup_user(
    admin: &kube::Target,
    instance: &str,
    user: i64,
    teams: &[i64],
    restrict: bool,
) -> Result<(String, HashSet<String>), BoxError> {
    let sa = sa_name(instance, user);
    let crs = format!("{RBAC}/clusterroles");
    let (st, v) = kube::send(admin, "POST", &crs, Some(&user_cluster_role()), "rdockr").await?;
    if st == StatusCode::CONFLICT {
        let (st, cur) =
            kube::send(admin, "GET", &format!("{crs}/{USER_CR}"), None, "rdockr").await?;
        check(st, &cur)?;
        let mut cr = user_cluster_role();
        cr["metadata"]["resourceVersion"] = cur["metadata"]["resourceVersion"].clone();
        let (st, v) = kube::send(
            admin,
            "PUT",
            &format!("{crs}/{USER_CR}"),
            Some(&cr),
            "rdockr",
        )
        .await?;
        check(st, &v)?;
    } else {
        check(st, &v)?;
    }
    // rdockr may not run in this namespace, so make sure it exists.
    create(
        admin,
        "/api/v1/namespaces",
        json!({"metadata": {"name": RDOCKR_NS}}),
    )
    .await?;
    let ns_api = format!("/api/v1/namespaces/{RDOCKR_NS}");
    create(
        admin,
        &format!("{ns_api}/serviceaccounts"),
        json!({"metadata": {"name": sa}}),
    )
    .await?;
    let secret = format!("{instance}-{sa}-secret");
    create(
        admin,
        &format!("{ns_api}/secrets"),
        json!({"metadata": {"name": secret, "annotations": {"kubernetes.io/service-account.name": sa}},
               "type": "kubernetes.io/service-account-token"}),
    )
    .await?;
    bind(
        admin,
        &format!("{RBAC}/clusterrolebindings"),
        USER_CRB,
        USER_CR,
        &sa,
    )
    .await?;

    let granted = granted_namespaces(&policies(admin).await?, user, teams, restrict);
    let all = kube::get_json(admin, "/api/v1/namespaces").await?;
    for n in all["items"].as_array().into_iter().flatten() {
        let Some(ns) = n["metadata"]["name"].as_str() else {
            continue;
        };
        let rbs = format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings");
        let rb = format!("rdockr-rb-{instance}-{ns}");
        if granted.contains(ns) {
            if !SYSTEM_NAMESPACES.contains(&ns) && needs_baseline(n) {
                let p = format!("/api/v1/namespaces/{ns}");
                let (st, v) =
                    kube::send(admin, "PATCH", &p, Some(&pod_security()), "rdockr").await?;
                check(st, &v)?;
            }
            bind(admin, &rbs, &rb, "edit", &sa).await?;
        } else {
            unbind(admin, &format!("{rbs}/{rb}"), &sa).await?;
        }
    }

    // The token controller fills the secret asynchronously; wait up to 5s.
    let mut token = None;
    for _ in 0..6 {
        let v = kube::get_json(admin, &format!("{ns_api}/secrets/{secret}")).await?;
        if let Some(t) = v["data"]["token"].as_str() {
            use base64::Engine;
            token = Some(String::from_utf8(
                base64::engine::general_purpose::STANDARD.decode(t)?,
            )?);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    let token =
        token.ok_or("unable to find secret token associated to user service account (timeout)")?;
    let visible = granted
        .into_iter()
        .filter(|n| !SYSTEM_NAMESPACES.contains(&n.as_str()))
        .collect();
    Ok((token, visible))
}

/// Whether a non-admin allowed `ns` sees `item` of the list at `path`.
/// Cluster-scoped kinds are visible only where rdockr-cr-user may list them.
pub fn visible(path: &str, item: &Value, ns: &HashSet<String>) -> bool {
    let m = &item["metadata"];
    let allowed = |v: &Value| v.as_str().is_some_and(|n| ns.contains(n));
    if m["namespace"].is_string() {
        return allowed(&m["namespace"]);
    }
    let kind = path
        .split('?')
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("");
    match kind {
        "namespaces" => allowed(&m["name"]),
        "persistentvolumes" => allowed(&item["spec"]["claimRef"]["namespace"]),
        "nodes" | "storageclasses" | "ingressclasses" => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn granted_from_policies() {
        let p = json!({
            "dev": {"UserAccessPolicies": {"2": {"RoleId": 0}}, "TeamAccessPolicies": {}},
            "ops": {"UserAccessPolicies": {}, "TeamAccessPolicies": {"7": {"RoleId": 0}}},
            "prod": {"UserAccessPolicies": {"3": {"RoleId": 0}}},
            "rdockr": {"UserAccessPolicies": {"2": {"RoleId": 0}}},
        });
        let mut g: Vec<_> = granted_namespaces(&p, 2, &[7], false).into_iter().collect();
        g.sort();
        assert_eq!(g, ["default", "dev", "ops"]);
        let g = granted_namespaces(&p, 2, &[], true);
        assert_eq!(g.into_iter().collect::<Vec<_>>(), ["dev"]);
        assert!(granted_namespaces(&json!({}), 9, &[], true).is_empty());
    }

    use futures_util::FutureExt;

    #[tokio::test]
    async fn access_changes_answer_while_reconciling() {
        use crate::api::testutil::*;
        let (app, admin, st) = app_with_admin_state(state(None)).await;
        // An unreachable cluster: the background reconcile fails and only logs.
        let mut e = endpoints::new_endpoint(
            "k",
            super::super::kubernetes::LOCAL_KUBE,
            "https://127.0.0.1:1",
        );
        let eid = db::insert(&st.db.lock().unwrap(), endpoints::BUCKET, &mut e).unwrap();
        let bob = create_user(&app, &admin, "bob", 2).await;
        let t = Some(admin.as_str());
        let (_, team) = call(&app, "POST", "/api/teams", t, json!({"Name": "ops"})).await;
        let m = json!({"UserID": bob, "TeamID": team["Id"], "Role": 2});
        let (s1, m) = call(&app, "POST", "/api/team_memberships", t, m).await;
        let body = json!({"UserAccessPolicies": {}});
        let (s2, _) = call(&app, "PUT", &format!("/api/endpoints/{eid}"), t, body).await;
        let uri = format!("/api/team_memberships/{}", m["Id"]);
        let (s3, _) = call(&app, "DELETE", &uri, t, json!(null)).await;
        let (s4, _) = call(&app, "DELETE", &format!("/api/users/{bob}"), t, json!(null)).await;
        assert_eq!([s1, s2, s3, s4].map(|s| s.as_u16()), [200, 200, 204, 204]);
    }

    #[test]
    fn policies_pruned() {
        let mut p = json!({
            "dev": {"UserAccessPolicies": {"2": {"RoleId": 0}, "3": {"RoleId": 0}}, "TeamAccessPolicies": {"7": {}}},
            "ops": {"UserAccessPolicies": {}, "TeamAccessPolicies": {"8": {}}},
        });
        let users: HashSet<i64> = [2].into();
        let teams: HashSet<i64> = [8].into();
        assert!(prune_policies(&mut p, &users, &teams));
        assert_eq!(p["dev"]["UserAccessPolicies"], json!({"2": {"RoleId": 0}}));
        assert_eq!(p["dev"]["TeamAccessPolicies"], json!({}));
        assert_eq!(p["ops"]["TeamAccessPolicies"], json!({"8": {}}));
        assert!(!prune_policies(&mut p, &users, &teams));
    }

    #[test]
    fn namespace_records_removed() {
        let conn = db::open(":memory:").unwrap();
        let reg = |ns: Value| json!({"Name": "r", "RegistryAccesses": {"2": {"Namespaces": ns}, "3": {"Namespaces": ["dev"]}}});
        db::insert(
            &conn,
            super::super::registries::BUCKET,
            &mut reg(json!(["dev", "ops"])),
        )
        .unwrap();
        for (ns, e) in [("dev", 2), ("dev", 3), ("ops", 2)] {
            let mut st = json!({"Name": "s", "Namespace": ns, "EndpointId": e});
            db::insert(&conn, super::super::stacks::BUCKET, &mut st).unwrap();
        }
        forget_namespace_records(&conn, 2, "dev").unwrap();
        let r = &db::list(&conn, super::super::registries::BUCKET).unwrap()[0];
        assert_eq!(r["RegistryAccesses"]["2"]["Namespaces"], json!(["ops"]));
        assert_eq!(r["RegistryAccesses"]["3"]["Namespaces"], json!(["dev"]));
        let left: Vec<_> = db::list(&conn, super::super::stacks::BUCKET)
            .unwrap()
            .iter()
            .map(|s| (s["Namespace"].clone(), s["EndpointId"].clone()))
            .collect();
        assert_eq!(left, [(json!("dev"), json!(3)), (json!("ops"), json!(2))]);
    }

    #[test]
    fn shells_closed() {
        let n = register_shell(9, 4).unwrap();
        let other = register_shell(9, 5).unwrap();
        close_shells(9, 4);
        // notify_one stores a permit, so the shell stops even if it was not waiting yet.
        assert!(n.notified().now_or_never().is_some());
        assert!(other.notified().now_or_never().is_none());
    }

    #[test]
    fn shell_cap() {
        let held: Vec<_> = (0..MAX_SHELLS)
            .map(|_| register_shell(8, 1).unwrap())
            .collect();
        assert!(register_shell(8, 1).is_none());
        drop(held);
        assert!(register_shell(8, 1).is_some());
    }

    #[test]
    fn baseline_never_weakens_restricted() {
        let ns =
            |l: &str| json!({"metadata": {"labels": {"pod-security.kubernetes.io/enforce": l}}});
        assert!(!super::needs_baseline(&ns("restricted")));
        assert!(!super::needs_baseline(&ns("baseline")));
        assert!(super::needs_baseline(&ns("privileged")));
        assert!(super::needs_baseline(&json!({"metadata": {}})));
    }

    #[test]
    fn user_role_and_pod_security() {
        let r = user_cluster_role().to_string();
        assert!(!r.contains("endpoints") && !r.contains("\"pods\""));
        assert_eq!(
            pod_security()["metadata"]["labels"]["pod-security.kubernetes.io/enforce"],
            "baseline"
        );
    }

    #[test]
    fn non_admin_visibility() {
        let ns: HashSet<String> = ["dev".to_string()].into();
        let pod = |n: &str| json!({"metadata": {"name": "p", "namespace": n}});
        assert!(visible("/api/v1/pods", &pod("dev"), &ns));
        assert!(!visible("/api/v1/pods", &pod("kube-system"), &ns));
        let named = |n: &str| json!({"metadata": {"name": n}});
        assert!(visible("/api/v1/namespaces", &named("dev"), &ns));
        assert!(!visible("/api/v1/namespaces", &named("prod"), &ns));
        assert!(visible("/api/v1/nodes", &named("n1"), &ns));
        assert!(!visible(
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            &named("x"),
            &ns
        ));
        let pv = json!({"metadata": {"name": "pv"}, "spec": {"claimRef": {"namespace": "dev"}}});
        assert!(visible("/api/v1/persistentvolumes?x=1", &pv, &ns));
        assert!(!visible("/api/v1/persistentvolumes", &named("pv2"), &ns));
    }
}
