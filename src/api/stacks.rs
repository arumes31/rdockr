//! Compose stacks (`/api/stacks`), deployed with `docker compose` on the environment's socket.
//! Files live in `$RDOCKR_DATA/compose/<id>/docker-compose.yml`. User input never passes
//! through a shell: compose runs as a direct process with argument vectors.
use super::{
    ApiResult, Claims, access, bad_request, endpoints, err, internal, not_found, now_secs,
    require_admin,
};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::{Multipart, Path, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

pub const BUCKET: &str = "stacks";
const ENTRY: &str = "docker-compose.yml";
const ACTIVE: i64 = 1;
const INACTIVE: i64 = 2;
const DEPLOYING: i64 = 3;
/// Swarm stacks (swarm.rs) share this bucket but deploy with `docker stack`.
const SWARM: i64 = 1;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/stacks", get(list))
        .route("/api/stacks/create/standalone/string", post(create_string))
        .route("/api/stacks/create/standalone/file", post(create_file))
        .route("/api/stacks/{id}", get(get_one).put(update).delete(remove))
        .route("/api/stacks/{id}/file", get(file))
        .route("/api/stacks/{id}/start", post(start))
        .route("/api/stacks/{id}/stop", post(stop))
}

/// Normalisation: lowercase, keep only `[a-z0-9_-]`. A name must also start with
/// a letter or digit, so it can never be read as a command-line flag by compose.
pub fn normalize_name(name: &str) -> ApiResult<String> {
    let n: String = name
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '-')
        .collect();
    if !n.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return Err(bad_request("Invalid stack name"));
    }
    Ok(n)
}

/// Refuses `file` unless its real parent stays inside `base` and `file` is not a symlink, so
/// a symlink in the stack directory cannot redirect the read or write elsewhere.
pub(super) fn check_inside(base: &std::path::Path, file: &std::path::Path) -> ApiResult<()> {
    let bad = || bad_request("Invalid compose file path");
    let base = base.canonicalize().map_err(|_| bad())?;
    let parent = file
        .parent()
        .ok_or_else(bad)?
        .canonicalize()
        .map_err(|_| bad())?;
    let link = std::fs::symlink_metadata(file).is_ok_and(|m| m.file_type().is_symlink());
    if !parent.starts_with(&base) || link {
        return Err(bad());
    }
    Ok(())
}

fn dir(id: i64) -> std::path::PathBuf {
    super::data_dir().join("compose").join(id.to_string())
}

fn load(s: &AppState, id: i64) -> ApiResult<Value> {
    db::get(&s.db.lock().unwrap(), BUCKET, id)?.ok_or_else(|| {
        super::not_found_key("Unable to find a stack with this identifier", BUCKET, id)
    })
}

/// The stack's resource control (type 6, id `<endpoint>_<name>`), if any.
fn rc_of(conn: &db::Db, st: &Value) -> ApiResult<Option<Value>> {
    let id = access::stack_rc_id(&st["EndpointId"], st["Name"].as_str().unwrap_or(""));
    Ok(access::find_rc(conn, &id, access::rc_type::STACK)?)
}

/// Loads a stack `c` may use, decorated with its resource control. Regular
/// users need stack management enabled on the environment, access to the environment and to
/// the stack's resource control (none = admins only).
fn load_for(s: &AppState, c: &Claims, id: i64) -> ApiResult<Value> {
    let mut st = load(s, id)?;
    let conn = s.db.lock().unwrap();
    let rc = rc_of(&conn, &st)?;
    if !c.is_admin() {
        let e = db::get(
            &conn,
            endpoints::BUCKET,
            st["EndpointId"].as_i64().unwrap_or(0),
        )?
        .ok_or_else(|| not_found("Unable to find an environment with this identifier"))?;
        let deny = |m: &str| err(StatusCode::FORBIDDEN, m, m);
        if e["SecuritySettings"]["allowStackManagementForRegularUsers"] != true {
            return Err(deny("Stack management is disabled for non-admin users"));
        }
        if !access::can_use_endpoint(&conn, c, &e)? {
            return Err(deny("Permission denied to access environment"));
        }
        if !access::rc_allows(rc.as_ref(), c, &access::team_ids(&conn, c.id)?) {
            return Err(deny("Access denied to resource"));
        }
    }
    st["ResourceControl"] = rc.unwrap_or(Value::Null);
    Ok(st)
}

fn save(s: &AppState, st: &Value) -> ApiResult<()> {
    let id = st["Id"].as_i64().unwrap_or_default();
    // The resource control lives in its own bucket; responses are decorated on read.
    let mut st = st.clone();
    st["ResourceControl"] = Value::Null;
    Ok(db::put(&s.db.lock().unwrap(), BUCKET, id, &st)?)
}

/// EntryPoint then AdditionalFiles; git stacks (gitops.rs) keep their repository's file names.
fn compose_files(st: &Value) -> impl Iterator<Item = &str> {
    std::iter::once(st["EntryPoint"].as_str().unwrap_or(ENTRY)).chain(
        st["AdditionalFiles"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str),
    )
}

fn strip_webhook(st: &mut Value, is_admin: bool) {
    if !is_admin && let Some(au) = st.get_mut("AutoUpdate").and_then(Value::as_object_mut) {
        au.remove("Webhook");
    }
}

/// Runs `docker compose <args>` for this stack against its environment's engine.
async fn compose(s: &AppState, st: &Value, args: &[&str]) -> ApiResult<()> {
    let endpoint = endpoints::load(s, st["EndpointId"].as_i64().unwrap_or(0))?;
    let d = dir(st["Id"].as_i64().unwrap_or_default());
    let name = st["Name"].as_str().unwrap_or_default();
    let files: Vec<std::path::PathBuf> = compose_files(st)
        .map(|f| {
            if !super::gitops::safe_relative(f) {
                return Err(bad_request("Invalid compose file path"));
            }
            let p = d.join(f);
            check_inside(&d, &p)?;
            Ok(p)
        })
        .collect::<ApiResult<_>>()?;
    // Stack variables go through a private env file outside the project dir so they can't
    // override PATH/LD_PRELOAD or leak into containers that bind-mount `.`.
    let mut cmd = tokio::process::Command::new("docker");
    let env_file = super::gitops::stack_env(&mut cmd, &st["Env"])?;
    super::gitops::target(&mut cmd, &endpoint)?;
    cmd.arg("compose")
        .arg("-p")
        .arg(name)
        .arg("--project-directory")
        .arg(&d)
        .arg("--env-file")
        .arg(&env_file.0)
        .args(
            files
                .iter()
                .flat_map(|f| [std::ffi::OsStr::new("-f"), f.as_os_str()]),
        )
        .args(args);
    super::gitops::run(
        cmd,
        "Failed to deploy a stack",
        super::gitops::DEPLOY_TIMEOUT,
    )
    .await
    .map(drop)
}

fn set_status(st: &mut Value, status: i64) {
    st["Status"] = status.into();
    let entry = json!({ "Status": status, "Time": now_secs() });
    match st["DeploymentStatus"].as_array_mut() {
        Some(a) => a.push(entry),
        None => st["DeploymentStatus"] = json!([entry]),
    }
}

#[derive(Deserialize)]
struct EndpointQuery {
    #[serde(rename = "endpointId")]
    endpoint_id: Option<i64>,
}

#[derive(Deserialize)]
struct ListQuery {
    filters: Option<String>,
}

async fn list(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    let filters: Value = q
        .filters
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| bad_request("Invalid query parameter: filters"))?
        .unwrap_or(Value::Null);
    let conn = s.db.lock().unwrap();
    let mut all = db::list(&conn, BUCKET)?;
    if let Some(e) = filters["EndpointID"].as_i64() {
        all.retain(|st| st["EndpointId"] == e);
    }
    let teams = access::team_ids(&conn, c.id)?;
    let mut out = vec![];
    for mut st in all {
        let rc = rc_of(&conn, &st)?;
        if !c.is_admin() {
            let Some(e) = db::get(
                &conn,
                endpoints::BUCKET,
                st["EndpointId"].as_i64().unwrap_or(0),
            )?
            else {
                continue;
            };
            if !(rc.is_some()
                && e["SecuritySettings"]["allowStackManagementForRegularUsers"] == true
                && access::can_use_endpoint(&conn, &c, &e)?
                && access::rc_allows(rc.as_ref(), &c, &teams))
            {
                continue;
            }
        }
        if let Some(rc) = rc {
            st["ResourceControl"] = rc;
        }
        strip_webhook(&mut st, c.is_admin());
        out.push(st);
    }
    Ok(Json(out))
}

async fn get_one(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let mut st = load_for(&s, &c, id)?;
    strip_webhook(&mut st, c.is_admin());
    Ok(Json(st))
}

async fn file(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let st = load_for(&s, &c, id)?;
    let entry = st["EntryPoint"].as_str().unwrap_or(ENTRY);
    if !super::gitops::safe_relative(entry) {
        return Err(bad_request("Invalid compose file path"));
    }
    let base = dir(id);
    let path = base.join(entry);
    check_inside(&base, &path)?;
    let content = tokio::fs::read_to_string(&path).await.map_err(internal)?;
    Ok(Json(json!({ "StackFileContent": content })))
}

#[derive(Deserialize)]
struct CreateString {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "StackFileContent")]
    content: String,
    #[serde(rename = "Env", default)]
    env: Value,
}

async fn create_string(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Query(q): Query<EndpointQuery>,
    Json(b): Json<CreateString>,
) -> ApiResult<Json<Value>> {
    create(s, c, q.endpoint_id, &b.name, b.content, b.env).await
}

/// Multipart form: `Name`, `Env` (JSON text), `file`.
async fn create_file(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Query(q): Query<EndpointQuery>,
    mut form: Multipart,
) -> ApiResult<Json<Value>> {
    let (mut name, mut env, mut content) = (String::new(), Value::Null, String::new());
    while let Some(f) = form
        .next_field()
        .await
        .map_err(|e| bad_request(&e.to_string()))?
    {
        let field = f.name().unwrap_or("").to_string();
        let value = f.text().await.map_err(|e| bad_request(&e.to_string()))?;
        match field.as_str() {
            "Name" => name = value,
            "Env" => env = serde_json::from_str(&value).map_err(|_| bad_request("Invalid Env"))?,
            "file" => content = value,
            _ => {}
        }
    }
    create(s, c, q.endpoint_id, &name, content, env).await
}

async fn create(
    s: AppState,
    c: Claims,
    endpoint_id: Option<i64>,
    name: &str,
    content: String,
    env: Value,
) -> ApiResult<Json<Value>> {
    // shortcut: creating and updating stacks stays admin-only, since compose files are not yet
    // checked against the environment's security settings (bind mounts, privileged, ...).
    require_admin(&c)?;
    let endpoint_id =
        endpoint_id.ok_or_else(|| bad_request("Invalid query parameter: endpointId"))?;
    let name = normalize_name(name)?;
    super::gitops::validate_env(&env)?;
    if content.trim().is_empty() {
        return Err(bad_request("Invalid stack file content"));
    }
    super::gitops::ensure_new_project(&endpoints::load(&s, endpoint_id)?, &name).await?;
    let mut st = json!({
        "Name": name, "Type": 2, "EndpointId": endpoint_id, "SwarmId": "", "EntryPoint": ENTRY,
        "Env": env, "ResourceControl": null, "Status": ACTIVE, "DeploymentStartStatus": 0,
        "ProjectPath": "", "CreationDate": now_secs(), "CreatedBy": c.username, "UpdateDate": 0,
        "UpdatedBy": "", "AdditionalFiles": null, "AutoUpdate": null, "Option": null,
        "GitConfig": null, "FromAppTemplate": false, "Namespace": "", "DeploymentStatus": [],
    });
    let id = {
        let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
        if db::list(&conn, BUCKET)?
            .iter()
            .any(|x| x["Name"] == name && x["EndpointId"] == endpoint_id)
        {
            let m = format!("A stack with the normalized name '{name}' already exists");
            return Err(err(StatusCode::CONFLICT, &m, &m));
        }
        db::insert(&conn, BUCKET, &mut st)?
    };
    tokio::spawn(async move {
        let lock = super::gitops::stack_lock(id);
        let _guard = lock.lock().await;
        let d = dir(id);
        st["ProjectPath"] = d.to_string_lossy().into();
        let deployed = async {
            std::fs::create_dir_all(&d).map_err(internal)?;
            std::fs::write(d.join(ENTRY), &content).map_err(internal)?;
            compose(&s, &st, &["up", "-d"]).await
        }
        .await;
        if let Err(e) = deployed {
            // A stack that failed its first deploy is not kept, nor are the containers it made.
            let removed = !d.join(ENTRY).exists()
                || compose(&s, &st, &["down", "--remove-orphans"])
                    .await
                    .is_ok();
            if !removed {
                // Keep it, inactive, so its containers can still be removed through the stack.
                st["Status"] = INACTIVE.into();
                save(&s, &st)?;
                return Err(e);
            }
            let _ = std::fs::remove_dir_all(&d);
            db::delete(&s.db.lock().unwrap_or_else(|e| e.into_inner()), BUCKET, id)?;
            return Err(e);
        }
        // Answers while deploying (status 3) and records "active" right after.
        set_status(&mut st, DEPLOYING);
        let mut out = st.clone();
        set_status(&mut st, ACTIVE);
        save(&s, &st)?;
        let st = &mut out;
        // A stack created by an admin is administrators-only.
        let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
        let rc_id = access::stack_rc_id(&st["EndpointId"], &name);
        access::delete_rcs_for(&conn, &rc_id, access::rc_type::STACK)?;
        let mut rc = access::new_rc(&rc_id, access::rc_type::STACK, &[], &[]);
        rc["AdministratorsOnly"] = true.into();
        db::insert(&conn, access::RESOURCE_CONTROLS, &mut rc)?;
        st["ResourceControl"] = rc;
        Ok(Json(out))
    })
    .await
    .map_err(internal)?
}

#[derive(Deserialize)]
struct Update {
    #[serde(rename = "StackFileContent")]
    content: Option<String>,
    #[serde(rename = "Env")]
    env: Option<Value>,
    #[serde(rename = "Prune", default)]
    prune: bool,
}

async fn update(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(u): Json<Update>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    tokio::spawn(async move {
        let lock = super::gitops::stack_lock(id);
        let _guard = lock.lock().await;
        let mut st = load_for(&s, &c, id)?;
        let swarm = st["Type"] == SWARM;
        if let Some(env) = &u.env {
            super::gitops::validate_env(env)?;
            if swarm {
                super::swarm::env_pairs(env)?;
            }
        }
        let entry = st["EntryPoint"].as_str().unwrap_or(ENTRY).to_string();
        if !super::gitops::safe_relative(&entry) {
            return Err(bad_request("Invalid compose file path"));
        }
        let file = dir(id).join(&entry);
        let prev_content = if let Some(content) = &u.content {
            check_inside(&dir(id), &file)?;
            let old = std::fs::read(&file).ok();
            std::fs::write(&file, content).map_err(internal)?;
            Some(old)
        } else {
            None
        };
        if let Some(env) = u.env {
            st["Env"] = env;
        }
        st["Option"] = json!({ "Prune": u.prune, "HelmAtomic": false });
        st["UpdateDate"] = now_secs().into();
        st["UpdatedBy"] = c.username.into();
        let args: &[&str] = if u.prune {
            &["up", "-d", "--remove-orphans"]
        } else {
            &["up", "-d"]
        };
        let res = if swarm {
            let endpoint = endpoints::load(&s, st["EndpointId"].as_i64().unwrap_or(0))?;
            let env = super::swarm::env_pairs(&st["Env"])?;
            let name = st["Name"].as_str().unwrap_or_default();
            super::swarm::stack_deploy(&endpoint, &file.to_string_lossy(), name, &env, u.prune)
                .await
                .map_err(|e| {
                    err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed to deploy a stack",
                        &e,
                    )
                })
        } else {
            compose(&s, &st, args).await
        };
        if let Err(e) = res {
            // Restore the previous compose file on deploy failure.
            if let Some(Some(old)) = prev_content {
                let _ = std::fs::write(&file, old);
            }
            return Err(e);
        }
        set_status(&mut st, ACTIVE);
        save(&s, &st)?;
        Ok(Json(st))
    })
    .await
    .map_err(internal)?
}

async fn start(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    switch(s, c, id, ACTIVE).await
}

async fn stop(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    switch(s, c, id, INACTIVE).await
}

async fn switch(s: AppState, c: Claims, id: i64, to: i64) -> ApiResult<Json<Value>> {
    let lock = super::gitops::stack_lock(id);
    let _guard = lock.lock().await;
    let mut st = load_for(&s, &c, id)?;
    if st["Type"] == SWARM {
        let m = "Starting or stopping a swarm stack is not supported";
        return Err(err(StatusCode::BAD_REQUEST, m, m));
    }
    if st["Status"] == to {
        let m = if to == ACTIVE {
            "Stack is already active"
        } else {
            "Stack is already inactive"
        };
        return Err(err(StatusCode::BAD_REQUEST, m, m));
    }
    // Stop is a compose down; start brings the project back up.
    let args: &[&str] = if to == ACTIVE {
        &["up", "-d"]
    } else {
        &["down"]
    };
    compose(&s, &st, args).await?;
    if to == ACTIVE {
        st["DeploymentStatus"] = json!([]); // Start begins a fresh history.
    }
    set_status(&mut st, to);
    save(&s, &st)?;
    st["ResourceControl"] = Value::Null; // Start/stop answers leave it out.
    Ok(Json(st))
}

async fn remove(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    tokio::spawn(async move {
        let lock = super::gitops::stack_lock(id);
        let _guard = lock.lock().await;
        let st = load_for(&s, &c, id)?;
        let eid = st["EndpointId"].as_i64().unwrap_or(0);
        // If the endpoint was already deleted, skip engine teardown so the orphaned stack can be removed.
        let endpoint = match endpoints::load(&s, eid) {
            Ok(e) => Some(e),
            Err(e) if e.status == StatusCode::NOT_FOUND => None,
            Err(e) => return Err(e),
        };
        if let Some(ep) = endpoint {
            if st["Type"] == SWARM {
                let mut cmd = tokio::process::Command::new("docker");
                super::gitops::target(&mut cmd, &ep)?;
                cmd.args(["stack", "rm", st["Name"].as_str().unwrap_or_default()]);
                super::gitops::run(
                    cmd,
                    "Failed to remove a swarm stack",
                    super::gitops::DEPLOY_TIMEOUT,
                )
                .await?;
            } else if st["Status"] == ACTIVE || dir(id).exists() {
                compose(&s, &st, &["down", "--remove-orphans"]).await?;
            }
        }
        let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
        db::delete(&conn, BUCKET, id)?;
        db::delete(&conn, super::gitops::CREDENTIALS, id)?;
        let rc_id = access::stack_rc_id(&st["EndpointId"], st["Name"].as_str().unwrap_or(""));
        access::delete_rcs_for(&conn, &rc_id, access::rc_type::STACK)?;
        let _ = std::fs::remove_dir_all(dir(id));
        Ok(StatusCode::NO_CONTENT)
    })
    .await
    .map_err(internal)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;

    #[tokio::test]
    async fn stack_access_follows_resource_controls() {
        let (app, admin, state) = app_with_admin_state(state(None)).await;
        let bob = create_user(&app, &admin, "bob", 2).await;
        let bob_jwt = login_as(&app, "bob", test_pw()).await;
        {
            let conn = state.db.lock().unwrap();
            let mut e = json!({"Name": "local", "Type": 1, "UserAccessPolicies": {bob.to_string(): {"RoleId": 0}},
                "SecuritySettings": {"allowStackManagementForRegularUsers": true}});
            let eid = db::insert(&conn, endpoints::BUCKET, &mut e).unwrap();
            for name in ["mine", "admins"] {
                let mut st = json!({"Name": name, "EndpointId": eid, "Status": INACTIVE});
                db::insert(&conn, BUCKET, &mut st).unwrap();
            }
            let mut rc =
                access::new_rc(&format!("{eid}_mine"), access::rc_type::STACK, &[bob], &[]);
            db::insert(&conn, access::RESOURCE_CONTROLS, &mut rc).unwrap();
            let mut rc = access::new_rc(&format!("{eid}_admins"), access::rc_type::STACK, &[], &[]);
            rc["AdministratorsOnly"] = true.into();
            db::insert(&conn, access::RESOURCE_CONTROLS, &mut rc).unwrap();
        }
        let (_, l) = call(&app, "GET", "/api/stacks", Some(&bob_jwt), json!({})).await;
        assert_eq!(l.as_array().unwrap().len(), 1);
        assert_eq!(l[0]["Name"], "mine");
        assert_eq!(l[0]["ResourceControl"]["Type"], 6);
        let (_, l) = call(&app, "GET", "/api/stacks", Some(&admin), json!({})).await;
        assert_eq!(l.as_array().unwrap().len(), 2);
        let (st, one) = call(&app, "GET", "/api/stacks/1", Some(&bob_jwt), json!({})).await;
        assert_eq!(
            (
                st,
                one["ResourceControl"]["UserAccesses"][0]["UserId"].clone()
            ),
            (StatusCode::OK, json!(bob))
        );
        for uri in ["/api/stacks/2", "/api/stacks/2/file"] {
            let (st, e) = call(&app, "GET", uri, Some(&bob_jwt), json!({})).await;
            assert_eq!(
                (st, e["message"].clone()),
                (StatusCode::FORBIDDEN, json!("Access denied to resource"))
            );
        }
        let (st, _) = call(&app, "PUT", "/api/stacks/1", Some(&bob_jwt), json!({})).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "updates stay admin-only");
    }

    #[tokio::test]
    async fn swarm_stacks_and_remove() {
        let (app, jwt, state) = app_with_admin_state(state(None)).await;
        {
            let conn = state.db.lock().unwrap();
            let mut e = json!({"Name": "local", "Type": 1, "URL": "unix:///nonexistent.sock"});
            let eid = db::insert(&conn, endpoints::BUCKET, &mut e).unwrap();
            let mut sw = json!({"Name": "sw", "Type": SWARM, "EndpointId": eid, "Status": ACTIVE});
            db::insert(&conn, BUCKET, &mut sw).unwrap(); // id 1
            let mut c = json!({"Name": "c", "Type": 2, "EndpointId": eid, "Status": INACTIVE});
            let cid = db::insert(&conn, BUCKET, &mut c).unwrap(); // id 2
            db::put(
                &conn,
                super::super::gitops::CREDENTIALS,
                cid,
                &json!({"Password": "p"}),
            )
            .unwrap();
        }
        for op in ["start", "stop"] {
            let (st, e) = call(
                &app,
                "POST",
                &format!("/api/stacks/1/{op}"),
                Some(&jwt),
                json!({}),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
        }
        // No docker CLI here: the swarm path fails with its own message and keeps the stack.
        let (st, e) = call(&app, "DELETE", "/api/stacks/1", Some(&jwt), json!({})).await;
        assert_eq!(
            (st, e["message"].clone()),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!("Failed to remove a swarm stack")
            )
        );
        assert_eq!(
            call(&app, "GET", "/api/stacks/1", Some(&jwt), json!({}))
                .await
                .0,
            StatusCode::OK
        );
        let (st, _) = call(&app, "DELETE", "/api/stacks/2", Some(&jwt), json!({})).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let conn = state.db.lock().unwrap();
        assert!(
            db::get(&conn, super::super::gitops::CREDENTIALS, 2)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn names() {
        assert_eq!(normalize_name("Bad Name").unwrap(), "badname");
        assert_eq!(normalize_name("x_y-1").unwrap(), "x_y-1");
        assert_eq!(normalize_name("../../etc").unwrap(), "etc");
        assert_eq!(normalize_name("a;rm -rf /").unwrap(), "arm-rf");
        for bad in ["", "-x", "_x", "!!!", "--help"] {
            assert!(normalize_name(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn routes_without_engine() {
        let (app, jwt) = app_with_admin().await;
        let (st, l) = call(&app, "GET", "/api/stacks", Some(&jwt), json!({})).await;
        assert_eq!((st, l), (StatusCode::OK, json!([])));
        assert_eq!(
            call(&app, "GET", "/api/stacks/1", Some(&jwt), json!({}))
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        let create = "/api/stacks/create/standalone/string?endpointId=1";
        let (st, _) = call(
            &app,
            "POST",
            create,
            Some(&jwt),
            json!({"Name":"--help","StackFileContent":"services: {}"}),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        // No engine in the test container: the deploy fails and the stack is not kept.
        let (st, _) = call(
            &app,
            "POST",
            create,
            Some(&jwt),
            json!({"Name":"web","StackFileContent":"services: {}"}),
        )
        .await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
        let (_, l) = call(&app, "GET", "/api/stacks", Some(&jwt), json!({})).await;
        assert_eq!(l, json!([]));
    }
}
