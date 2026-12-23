//! Git-backed compose stacks: `POST /api/stacks/create/standalone/repository` and
//! `PUT /api/stacks/{id}/git/redeploy`. Clones with the `git` CLI (arguments, no shell) into
//! `<data>/compose/<id>/` and deploys with `docker compose`. Stacks live in the
//! shared `stacks` bucket; git credentials are stored but never returned.
use super::{
    ApiResult, Claims, bad_request, endpoints, err, internal, not_found, now_secs, require_admin,
};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{post, put},
};
use base64::{Engine, engine::general_purpose};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path as FsPath, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::process::Command;

const MAX_CMD_OUTPUT: usize = 1 << 20;
static WEBHOOK_RUNNING: LazyLock<Mutex<HashSet<i64>>> = LazyLock::new(Default::default);
static WEBHOOK_PENDING: LazyLock<Mutex<HashSet<i64>>> = LazyLock::new(Default::default);

pub const GIT_TIMEOUT: Duration = Duration::from_secs(120);
// shortcut: one fixed cap; 1000 containers took ~15 min on Docker Desktop. Make it a setting if
// bigger stacks need more.
pub const DEPLOY_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// One async lock per stack id so concurrent redeploys don't race on the project directory.
static LOCKS: LazyLock<Mutex<HashMap<i64, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(Default::default);

/// The per-stack lock; hold it across any change to a stack's files, record or deployment.
pub(super) fn stack_lock(id: i64) -> Arc<tokio::sync::Mutex<()>> {
    let mut m = LOCKS.lock().unwrap();
    // Drop locks nobody holds, so the map doesn't grow with every stack id ever seen.
    m.retain(|_, l| Arc::strong_count(l) > 1);
    m.entry(id).or_default().clone()
}

pub const BUCKET: &str = "stacks";
/// Git passwords, keyed by stack id, kept out of the `stacks` objects other modules return.
pub const CREDENTIALS: &str = "stack_git_credentials";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/stacks/create/standalone/repository", post(create))
        .route("/api/stacks/{id}/git", post(update_git))
        .route("/api/stacks/{id}/git/redeploy", put(redeploy))
}

/// Public: the webhook UUID is the credential.
pub fn open_routes() -> Router<AppState> {
    Router::new().route("/api/stacks/webhooks/{uuid}", post(webhook))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EndpointQuery {
    endpoint_id: i64,
}

/// Stores the stack without its git password; the password goes to `CREDENTIALS`.
fn save(conn: &db::Db, id: i64, stack: &Value) -> ApiResult<()> {
    let pw = stack["GitConfig"]["Authentication"]["Password"]
        .as_str()
        .unwrap_or("");
    if pw.is_empty() {
        db::delete(conn, CREDENTIALS, id)?;
    } else {
        db::put(conn, CREDENTIALS, id, &json!({ "Password": pw }))?;
    }
    db::put(conn, BUCKET, id, &public(stack.clone()))?;
    Ok(())
}

/// The stack with its git password filled back in.
fn load_with_secret(conn: &db::Db, id: i64) -> ApiResult<Option<Value>> {
    let Some(mut stack) = db::get(conn, BUCKET, id)? else {
        return Ok(None);
    };
    // pointer_mut, not IndexMut: indexing would turn a missing GitConfig into an object.
    if let (Some(a), Some(c)) = (
        stack
            .pointer_mut("/GitConfig/Authentication")
            .and_then(Value::as_object_mut),
        db::get(conn, CREDENTIALS, id)?,
    ) {
        a.insert("Password".into(), c["Password"].clone());
    }
    Ok(Some(stack))
}

/// The stack without git credentials.
pub fn public(mut s: Value) -> Value {
    if let Some(a) = s
        .pointer_mut("/GitConfig/Authentication")
        .and_then(Value::as_object_mut)
    {
        a.insert("Password".into(), "".into());
    }
    s
}

fn project_dir(id: i64) -> PathBuf {
    super::data_dir().join("compose").join(id.to_string())
}

/// A path inside the repository: relative and without `..`.
pub(super) fn safe_relative(p: &str) -> bool {
    !p.is_empty()
        && FsPath::new(p)
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

/// `refs/heads/main` -> `main` for `git clone --branch`; empty means the default branch.
fn branch_of(reference: &str) -> &str {
    reference
        .strip_prefix("refs/heads/")
        .or_else(|| reference.strip_prefix("refs/tags/"))
        .unwrap_or(reference)
}

/// Compose project names: lowercase letters, digits, `-` and `_`, starting with a letter or digit.
fn valid_name(n: &str) -> bool {
    n.chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// A `git` command carrying the GitConfig's credentials and TLS setting, plus its checked URL.
fn git_cmd(git: &Value) -> ApiResult<(Command, &str)> {
    let url = git["URL"].as_str().unwrap_or("");
    // Only http(s) without embedded userinfo credentials (prevents secret leaks in DB/logs).
    let parsed = reqwest::Url::parse(url)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .ok_or_else(|| {
            bad_request("Invalid repository URL. Must correspond to a valid http(s) URL")
        })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(bad_request(
            "Repository URL must not contain embedded credentials",
        ));
    }
    let origin = match parsed.port() {
        Some(p) => format!(
            "{}://{}:{}",
            parsed.scheme(),
            parsed.host_str().unwrap_or(""),
            p
        ),
        None => format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or("")),
    };
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_HTTP_LOW_SPEED_LIMIT", "1000")
        .env("GIT_HTTP_LOW_SPEED_TIME", "60");
    let a = &git["Authentication"];
    if a.is_object() && !a["Password"].as_str().unwrap_or("").is_empty() {
        // Scope the header to the repo origin and disable redirects so credentials never leak.
        let user = a["Username"]
            .as_str()
            .filter(|u| !u.is_empty())
            .unwrap_or("token");
        let token = general_purpose::STANDARD
            .encode(format!("{user}:{}", a["Password"].as_str().unwrap_or("")));
        cmd.env("GIT_CONFIG_COUNT", "2")
            .env("GIT_CONFIG_KEY_0", format!("http.{origin}.extraHeader"))
            .env(
                "GIT_CONFIG_VALUE_0",
                format!("Authorization: Basic {token}"),
            )
            .env("GIT_CONFIG_KEY_1", "http.followRedirects")
            .env("GIT_CONFIG_VALUE_1", "false");
    }
    if git["TLSSkipVerify"] == true {
        cmd.env("GIT_SSL_NO_VERIFY", "1");
    }
    Ok((cmd, url))
}

/// Clones `git` (the stack's GitConfig) into `dest` and returns the checked-out commit.
pub async fn clone(git: &Value, dest: &FsPath) -> ApiResult<String> {
    let (mut cmd, url) = git_cmd(git)?;
    cmd.args(["clone", "--depth", "1"]);
    let branch = branch_of(git["ReferenceName"].as_str().unwrap_or(""));
    if !branch.is_empty() {
        cmd.args(["--branch", branch]);
    }
    cmd.arg("--").arg(url).arg(dest);
    run(cmd, "Unable to clone git repository", GIT_TIMEOUT).await?;
    let mut rev = Command::new("git");
    rev.arg("-C").arg(dest).args(["rev-parse", "HEAD"]);
    Ok(
        run(rev, "Unable to read the repository commit", GIT_TIMEOUT)
            .await?
            .trim()
            .to_string(),
    )
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(mut r: R) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    while let Ok(n) = r.read(&mut chunk).await {
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_CMD_OUTPUT {
            let drain = buf.len() - MAX_CMD_OUTPUT;
            buf.drain(..drain);
        }
    }
    buf
}

/// Runs `cmd` to completion with bounded stdout/stderr, killing it after `limit`.
pub(super) async fn run(mut cmd: Command, what: &str, limit: Duration) -> ApiResult<String> {
    cmd.kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, what, &e.to_string()))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let res = tokio::time::timeout(limit, async {
        let (out_b, err_b, status) = tokio::join!(
            async move {
                match stdout {
                    Some(r) => read_capped(r).await,
                    None => vec![],
                }
            },
            async move {
                match stderr {
                    Some(r) => read_capped(r).await,
                    None => vec![],
                }
            },
            child.wait()
        );
        (out_b, err_b, status)
    })
    .await
    .map_err(|_| {
        err(
            StatusCode::GATEWAY_TIMEOUT,
            what,
            &format!("timed out after {}s", limit.as_secs()),
        )
    })?;
    let status = res
        .2
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, what, &e.to_string()))?;
    if !status.success() {
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            what,
            String::from_utf8_lossy(&res.1).trim(),
        ));
    }
    Ok(String::from_utf8_lossy(&res.0).to_string())
}

/// Points `docker` at a Type 1 Docker API environment's engine, TLS included.
pub(super) fn target(cmd: &mut Command, endpoint: &Value) -> ApiResult<()> {
    let url = endpoint["URL"].as_str().unwrap_or("");
    if endpoint["Type"] != 1 || !(url.starts_with("unix://") || url.starts_with("tcp://")) {
        return Err(err(
            StatusCode::NOT_IMPLEMENTED,
            "Unsupported environment",
            "Stacks require a unix:// or tcp:// Docker API environment",
        ));
    }
    cmd.env("DOCKER_HOST", url);
    if url.starts_with("tcp://") && endpoint["TLSConfig"]["TLS"] == true {
        let tls = endpoints::tls_dir(endpoint["Id"].as_i64().unwrap_or(0));
        cmd.env("DOCKER_TLS", "1").env("DOCKER_CERT_PATH", tls);
        if endpoint["TLSConfig"]["TLSSkipVerify"] != true {
            cmd.env("DOCKER_TLS_VERIFY", "1");
        }
    }
    Ok(())
}

/// A new stack must not take over a compose project that already has containers: a failed
/// first deploy runs `down` on the project, which would remove them.
pub(super) async fn ensure_new_project(endpoint: &Value, name: &str) -> ApiResult<()> {
    let mut cmd = Command::new("docker");
    target(&mut cmd, endpoint)?;
    let label = format!("label=com.docker.compose.project={name}");
    cmd.args(["ps", "-aq", "--filter", &label]);
    if run(cmd, "Unable to list containers", GIT_TIMEOUT)
        .await?
        .trim()
        .is_empty()
    {
        return Ok(());
    }
    let m = format!("Containers of a compose project named '{name}' already exist");
    Err(err(StatusCode::CONFLICT, &m, &m))
}

/// Runs `docker compose up` for the stack against its environment.
async fn deploy(stack: &Value, endpoint: &Value, pull: bool) -> ApiResult<()> {
    let mut args = vec!["up", "-d", "--remove-orphans"];
    if pull {
        args.extend(["--pull", "always"]);
    }
    compose(stack, endpoint, &args).await
}

/// Runs `docker compose <args>` for the stack against its environment.
async fn compose(stack: &Value, endpoint: &Value, args: &[&str]) -> ApiResult<()> {
    let dir = PathBuf::from(stack["ProjectPath"].as_str().unwrap_or(""));
    let mut cmd = Command::new("docker");
    // Before target(), so a stack variable can't unset DOCKER_HOST and the like.
    let env_file = stack_env(&mut cmd, &stack["Env"])?;
    target(&mut cmd, endpoint)?;
    cmd.current_dir(&dir)
        .args(["compose", "-p", stack["Name"].as_str().unwrap_or("")])
        .arg("--env-file")
        .arg(&env_file.0);
    let files = std::iter::once(&stack["EntryPoint"])
        .chain(stack["AdditionalFiles"].as_array().into_iter().flatten());
    for f in files.filter_map(Value::as_str) {
        if !safe_relative(f) {
            return Err(bad_request("Invalid compose file path"));
        }
        let p = dir.join(f);
        super::stacks::check_inside(&dir, &p)?;
        cmd.arg("-f").arg(p);
    }
    cmd.args(args);
    run(cmd, "Failed to deploy a stack", DEPLOY_TIMEOUT)
        .await
        .map(drop)
}

/// Rejects stack `Env` entries that are not `{name: string, value: string}` or contain line breaks / NUL.
pub(super) fn validate_env(env: &Value) -> ApiResult<()> {
    if env.is_null() {
        return Ok(());
    }
    let Some(arr) = env.as_array() else {
        return Err(bad_request("Invalid Env"));
    };
    for p in arr {
        let Some(name) = p["name"].as_str() else {
            return Err(bad_request("Invalid environment variable name"));
        };
        let value = match p.get("value") {
            None | Some(Value::Null) => "",
            Some(Value::String(s)) => s.as_str(),
            _ => return Err(bad_request("Invalid environment variable value")),
        };
        if !super::swarm::env_name_chars(name) || value.contains(['\n', '\r', '\0']) {
            return Err(bad_request(&format!(
                "Invalid environment variable '{}'",
                name.escape_debug()
            )));
        }
    }
    Ok(())
}

/// Writes the stack `Env` as a compose env file with `0600` permissions, quoted so `#`, spaces,
/// quotes and `$` stay literal.
pub(super) fn write_env_file(path: &FsPath, env: &Value) -> ApiResult<()> {
    validate_env(env)?;
    let mut out = String::new();
    for p in env.as_array().into_iter().flatten() {
        let name = p["name"].as_str().unwrap_or("");
        let value = p["value"].as_str().unwrap_or("");
        if !value.contains('\'') && !value.ends_with('\\') {
            out.push_str(&format!("{name}='{value}'\n"));
            continue;
        }
        let v = value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('$', "$$");
        out.push_str(&format!("{name}=\"{v}\"\n"));
    }
    crate::tunnel::write_private(path, &out).map_err(internal)
}

/// A per-invocation env file, deleted on drop: concurrent compose runs never share one.
pub(super) struct EnvFile(pub PathBuf);

impl Drop for EnvFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Writes the stack `Env` to a private env file under `<data>/tmp/` (outside the bind-mountable
/// project dir) and unsets those names in `cmd`.
pub(super) fn stack_env(cmd: &mut Command, env: &Value) -> ApiResult<EnvFile> {
    let tmp = super::data_dir().join("tmp");
    std::fs::create_dir_all(&tmp).map_err(internal)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700));
    }
    let f = EnvFile(tmp.join(format!("stack-{}.env", uuid::Uuid::new_v4().simple())));
    write_env_file(&f.0, env)?;
    for p in env.as_array().into_iter().flatten() {
        // Keep PATH: the command itself still has to be found.
        if let Some(name) = p["name"].as_str().filter(|n| *n != "PATH") {
            cmd.env_remove(name);
        }
    }
    Ok(f)
}

fn check_files(entry: &str, extra: &Value) -> ApiResult<()> {
    let all = std::iter::once(entry).chain(
        extra
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str),
    );
    for f in all {
        if !safe_relative(f) {
            return Err(bad_request("Invalid compose file path"));
        }
    }
    Ok(())
}

async fn create(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Query(q): Query<EndpointQuery>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    // shortcut: admins only until stack access control lands with RBAC (Phase 3).
    require_admin(&c)?;
    let endpoint = endpoints::load(&s, q.endpoint_id)?;
    let name = p["Name"].as_str().unwrap_or("").trim().to_string();
    if !valid_name(&name) {
        return Err(bad_request("Invalid stack name"));
    }
    let entry = p["ComposeFile"]
        .as_str()
        .filter(|f| !f.is_empty())
        .unwrap_or("docker-compose.yml");
    let extra = if p["AdditionalFiles"].is_array() {
        p["AdditionalFiles"].clone()
    } else {
        json!([])
    };
    check_files(entry, &extra)?;
    validate_env(&p["Env"])?;
    {
        let conn = s.db.lock().unwrap();
        if db::list(&conn, BUCKET)?
            .iter()
            .any(|x| x["Name"] == name.as_str() && x["EndpointId"] == q.endpoint_id)
        {
            return Err(err(
                StatusCode::CONFLICT,
                &format!("A stack with the normalized name '{name}' already exists"),
                "A stack with this name already exists",
            ));
        }
    }
    let mut auto_update = p["AutoUpdate"].clone();
    let canonical_webhook = if let Some(w) = webhook_of(&p) {
        let u = uuid::Uuid::parse_str(w)
            .map_err(|_| bad_request("Invalid webhook identifier"))?
            .hyphenated()
            .to_string();
        auto_update["Webhook"] = u.clone().into();
        Some(u)
    } else {
        None
    };
    if let Some(ref w) = canonical_webhook
        && webhook_taken(&s, w, 0)?
    {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("Webhook ID: {w} already exists"),
            "Webhook ID already exists",
        ));
    }
    let auth = p["RepositoryAuthentication"] == true;
    let git = json!({
        "URL": p["RepositoryURL"].as_str().unwrap_or(""),
        "ReferenceName": p["RepositoryReferenceName"].as_str().unwrap_or(""),
        "ConfigFilePath": entry,
        "Authentication": if auth { json!({
            "Username": p["RepositoryUsername"].as_str().unwrap_or(""),
            "Password": p["RepositoryPassword"].as_str().unwrap_or(""),
            "AuthorizationType": 0,
        }) } else { Value::Null },
        "ConfigHash": "",
        "TLSSkipVerify": p["TLSSkipVerify"] == true,
    });
    let data = super::data_dir();
    std::fs::create_dir_all(data.join("compose")).map_err(internal)?;
    let tmp = data
        .join("compose")
        .join(format!(".clone-{}", uuid::Uuid::new_v4().simple()));
    let cloned = match clone(&git, &tmp).await {
        Ok(h) => ensure_new_project(&endpoint, &name).await.map(|()| h),
        Err(e) => Err(e),
    };
    let hash = match cloned {
        Ok(h) => h,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };
    let mut stack = json!({
        "Name": name, "Type": 2, "EndpointId": q.endpoint_id, "SwarmId": "", "EntryPoint": entry,
        "Env": if p["Env"].is_array() { p["Env"].clone() } else { json!([]) },
        "ResourceControl": null, "Status": 1, "ProjectPath": "", "CreationDate": now_secs(),
        "CreatedBy": c.username, "UpdateDate": 0, "UpdatedBy": "", "AdditionalFiles": extra,
        "AutoUpdate": auto_update, "Option": null, "GitConfig": git,
        "FromAppTemplate": p["FromAppTemplate"] == true, "Namespace": "", "IsComposeFormat": false,
    });
    stack["GitConfig"]["ConfigHash"] = hash.into();
    let id = {
        let mut stored = public(stack.clone());
        let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
        // Checked again under the lock: a create with the same name or webhook may have won during clone.
        let list = db::list(&conn, BUCKET)?;
        let taken = list
            .iter()
            .any(|x| x["Name"] == name.as_str() && x["EndpointId"] == q.endpoint_id);
        if taken {
            let _ = std::fs::remove_dir_all(&tmp);
            let m = "A stack with this name already exists";
            return Err(err(StatusCode::CONFLICT, m, m));
        }
        if let Some(ref w) = canonical_webhook
            && list
                .iter()
                .any(|x| x["AutoUpdate"]["Webhook"] == w.as_str())
        {
            let _ = std::fs::remove_dir_all(&tmp);
            let m = "Webhook ID already exists";
            return Err(err(StatusCode::CONFLICT, m, m));
        }
        let id = db::insert(&conn, BUCKET, &mut stored)?;
        stack["Id"] = id.into();
        id
    };
    tokio::spawn(async move {
        let lock = stack_lock(id);
        let _guard = lock.lock().await;
        let dir = project_dir(id);
        let _ = std::fs::remove_dir_all(&dir);
        let moved = std::fs::rename(&tmp, &dir);
        stack["ProjectPath"] = dir.to_string_lossy().into();
        let res = match moved {
            Ok(()) => deploy(&stack, &endpoint, false).await,
            Err(e) => Err(internal(e)),
        };
        // Don't leave the containers of a half-done deploy behind. If that fails too, keep the
        // stack (inactive) so they can still be removed through it.
        let removed = res.is_ok()
            || compose(&stack, &endpoint, &["down", "--remove-orphans"])
                .await
                .is_ok();
        let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = res {
            if !removed {
                stack["Status"] = 2.into();
                save(&conn, id, &stack)?;
                return Err(e);
            }
            // A stack that fails to deploy is not kept.
            db::delete(&conn, BUCKET, id)?;
            db::delete(&conn, CREDENTIALS, id)?;
            let _ = std::fs::remove_dir_all(&tmp);
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        save(&conn, id, &stack)?;
        Ok(Json(public(stack)))
    })
    .await
    .map_err(internal)?
}

async fn redeploy(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let stack_not_found = || not_found("Unable to find a stack with this identifier");
    let stack = load_with_secret(&s.db.lock().unwrap(), id)?.ok_or_else(stack_not_found)?;
    if !stack["GitConfig"].is_object() {
        return Err(bad_request("Stack is not created from git"));
    }
    let pull = p["PullImage"] == true || p["RepullImageAndRedeploy"] == true;
    validate_env(&p["Env"])?;
    let apply = move |stack: &mut Value| {
        if let Some(r) = p["RepositoryReferenceName"]
            .as_str()
            .filter(|r| !r.is_empty())
        {
            stack["GitConfig"]["ReferenceName"] = r.into();
        }
        if p["RepositoryAuthentication"] == true {
            let old = stack["GitConfig"]["Authentication"]["Password"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let pw = p["RepositoryPassword"]
                .as_str()
                .filter(|p| !p.is_empty())
                .unwrap_or(&old)
                .to_string();
            stack["GitConfig"]["Authentication"] = json!({
                "Username": p["RepositoryUsername"].as_str().unwrap_or(""), "Password": pw, "AuthorizationType": 0,
            });
        } else if p.get("RepositoryAuthentication").is_some() {
            stack["GitConfig"]["Authentication"] = Value::Null;
        }
        if p["Env"].is_array() {
            stack["Env"] = p["Env"].clone();
        }
    };
    refresh(&s, id, &c.username, pull, false, apply)
        .await
        .map(Json)
}

/// Clones the stack's repository again and redeploys it. With `only_if_changed` (auto update
/// without ForceUpdate) nothing happens when the commit still equals `ConfigHash`.
/// `apply` carries the caller's edits; it runs on the loaded stack and again on the copy reloaded
/// before saving, so edits made meanwhile by others survive.
async fn refresh(
    s: &AppState,
    id: i64,
    user: &str,
    pull: bool,
    only_if_changed: bool,
    apply: impl Fn(&mut Value),
) -> ApiResult<Value> {
    let lock = stack_lock(id);
    let _guard = lock.lock().await;
    let gone = || not_found("Unable to find a stack with this identifier");
    let mut stack = load_with_secret(&s.db.lock().unwrap(), id)?.ok_or_else(gone)?;
    apply(&mut stack);
    let endpoint = endpoints::load(s, stack["EndpointId"].as_i64().unwrap_or(0))?;
    let dir = project_dir(id);
    let tmp = dir.with_extension(format!("clone-{}", uuid::Uuid::new_v4().simple()));
    let hash = match clone(&stack["GitConfig"], &tmp).await {
        Ok(h) => h,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };
    if only_if_changed && stack["GitConfig"]["ConfigHash"] == hash.as_str() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Ok(public(stack));
    }
    // Removed while cloning: don't redeploy it.
    if db::get(&s.db.lock().unwrap_or_else(|e| e.into_inner()), BUCKET, id)?.is_none() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(gone());
    }
    let bak = dir.with_extension(format!("bak-{}", uuid::Uuid::new_v4().simple()));
    let had_dir = dir.exists();
    if had_dir {
        std::fs::rename(&dir, &bak).map_err(|e| {
            let _ = std::fs::remove_dir_all(&tmp);
            internal(e)
        })?;
    }
    if let Err(e) = std::fs::rename(&tmp, &dir) {
        if had_dir {
            let _ = std::fs::rename(&bak, &dir);
        }
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(internal(e));
    }
    stack["ProjectPath"] = dir.to_string_lossy().into();
    stack["GitConfig"]["ConfigHash"] = hash.into();
    if let Err(e) = deploy(&stack, &endpoint, pull).await {
        let _ = std::fs::remove_dir_all(&dir);
        if had_dir {
            let _ = std::fs::rename(&bak, &dir);
        }
        return Err(e);
    }
    if had_dir {
        let _ = std::fs::remove_dir_all(&bak);
    }
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut fresh = load_with_secret(&conn, id)?.ok_or_else(gone)?;
    apply(&mut fresh);
    fresh["ProjectPath"] = stack["ProjectPath"].take();
    fresh["GitConfig"]["ConfigHash"] = stack["GitConfig"]["ConfigHash"].take();
    fresh["UpdateDate"] = now_secs().into();
    fresh["UpdatedBy"] = user.into();
    save(&conn, id, &fresh)?;
    Ok(public(fresh))
}

fn webhook_of(p: &Value) -> Option<&str> {
    p["AutoUpdate"]["Webhook"]
        .as_str()
        .filter(|w| !w.is_empty())
}

/// Whether another stack than `except` already uses webhook `w`.
fn webhook_taken(s: &AppState, w: &str, except: i64) -> ApiResult<bool> {
    let conn = s.db.lock().unwrap();
    Ok(db::list(&conn, BUCKET)?
        .iter()
        .any(|x| x["Id"] != except && x["AutoUpdate"]["Webhook"] == w))
}

/// `POST /api/stacks/{id}/git`: stores new git and auto-update settings without redeploying.
async fn update_git(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let lock = stack_lock(id);
    let _guard = lock.lock().await;
    let mut stack = load_with_secret(&s.db.lock().unwrap(), id)?
        .ok_or_else(|| not_found("Unable to find a stack with this identifier"))?;
    if !stack["GitConfig"].is_object() {
        let m = "No Git config in the found stack";
        return Err(err(StatusCode::INTERNAL_SERVER_ERROR, m, m));
    }
    let mut auto_update = p["AutoUpdate"].clone();
    if let Some(w) = webhook_of(&p) {
        let u = uuid::Uuid::parse_str(w)
            .map_err(|_| bad_request("Invalid webhook identifier"))?
            .hyphenated()
            .to_string();
        if webhook_taken(&s, &u, id)? {
            return Err(err(
                StatusCode::CONFLICT,
                "Webhook ID already exists",
                "webhook ID already exists",
            ));
        }
        auto_update["Webhook"] = u.into();
    }
    let entry = p["ConfigFilePath"].as_str().filter(|f| !f.is_empty());
    let extra = if p["AdditionalFiles"].is_array() {
        p["AdditionalFiles"].clone()
    } else {
        stack["AdditionalFiles"].clone()
    };
    check_files(
        entry.unwrap_or(stack["EntryPoint"].as_str().unwrap_or("docker-compose.yml")),
        &extra,
    )?;
    let g = &mut stack["GitConfig"];
    let prev_url = g["URL"].as_str().unwrap_or("").to_string();
    g["ReferenceName"] = p["RepositoryReferenceName"].as_str().unwrap_or("").into();
    if let Some(f) = entry {
        g["ConfigFilePath"] = f.into();
    }
    g["TLSSkipVerify"] = (p["TLSSkipVerify"] == true).into();
    if let Some(u) = p["RepositoryURL"].as_str().filter(|u| !u.is_empty()) {
        g["URL"] = u.into();
    }
    // Validate the URL unconditionally, even when authentication is off.
    let _ = git_cmd(g)?;
    if p["RepositoryAuthentication"] == true {
        let url_changed = g["URL"].as_str().unwrap_or("") != prev_url;
        let old = if url_changed {
            String::new()
        } else {
            g["Authentication"]["Password"]
                .as_str()
                .unwrap_or("")
                .to_string()
        };
        let pw = p["RepositoryPassword"]
            .as_str()
            .filter(|p| !p.is_empty())
            .unwrap_or(&old)
            .to_string();
        g["Authentication"] = json!({
            "Username": p["RepositoryUsername"].as_str().unwrap_or(""), "Password": pw, "AuthorizationType": 0,
        });
        // New credentials are checked against the remote before they are kept.
        let (mut cmd, url) = git_cmd(g)?;
        cmd.args(["ls-remote", "--"]).arg(url);
        run(cmd, "Unable to fetch git repository", GIT_TIMEOUT).await?;
    } else {
        g["Authentication"] = Value::Null;
    }
    if let Some(f) = entry {
        stack["EntryPoint"] = f.into();
    }
    stack["AdditionalFiles"] = extra;
    stack["AutoUpdate"] = auto_update;
    if p["Env"].is_array() {
        validate_env(&p["Env"])?;
        stack["Env"] = p["Env"].clone();
    }
    if stack["Type"] == 1 {
        stack["Option"] = json!({ "Prune": p["Prune"] == true });
    }
    stack["UpdatedBy"] = c.username.clone().into();
    stack["UpdateDate"] = now_secs().into();
    save(&s.db.lock().unwrap(), id, &stack)?;
    Ok(Json(public(stack)))
}

/// `POST /api/stacks/webhooks/{uuid}`: answers 204 at once and redeploys in the background when
/// the repository moved (or always with ForceUpdate). Coalesces overlapping triggers per stack.
async fn webhook(State(s): State<AppState>, Path(w): Path<String>) -> ApiResult<StatusCode> {
    let want = uuid::Uuid::parse_str(&w)
        .map_err(|_| bad_request("Invalid webhook identifier route variable"))?
        .hyphenated()
        .to_string();
    let stack = {
        let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
        db::list(&conn, BUCKET)?.into_iter().find(|x| {
            x["AutoUpdate"]["Webhook"].as_str().is_some_and(|stored| {
                super::auth::constant_time_eq(stored.as_bytes(), want.as_bytes())
            })
        })
    };
    let Some(stack) = stack else {
        return Err(not_found("Unable to find the stack by webhook ID"));
    };
    if stack["Status"] != 1 {
        return Err(err(
            StatusCode::CONFLICT,
            "Autoupdate for the stack isn't available",
            "stack is not active",
        ));
    }
    let id = stack["Id"].as_i64().unwrap_or(0);
    let author = [&stack["UpdatedBy"], &stack["CreatedBy"]]
        .into_iter()
        .filter_map(Value::as_str)
        .find(|a| !a.is_empty())
        .unwrap_or("")
        .to_string();
    let author_is_admin = db::list(&s.db.lock().unwrap_or_else(|e| e.into_inner()), "users")?
        .iter()
        .any(|u| u["Username"] == author.as_str() && u["Role"] == 1);
    if !author_is_admin {
        return Err(err(
            StatusCode::CONFLICT,
            "Autoupdate for the stack isn't available",
            "stack author user is missing or no longer an administrator",
        ));
    }
    let au = &stack["AutoUpdate"];
    let (pull, force) = (au["ForcePullImage"] == true, au["ForceUpdate"] == true);
    let should_spawn = {
        let mut running = WEBHOOK_RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        if running.insert(id) {
            true
        } else {
            WEBHOOK_PENDING
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id);
            false
        }
    };
    if should_spawn {
        tokio::spawn(async move {
            loop {
                if let Err(e) = refresh(&s, id, &author, pull, !force, |_| {}).await {
                    eprintln!("webhook failed to redeploy stack {id}: {}", e.details);
                }
                let again = WEBHOOK_PENDING
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                if !again {
                    WEBHOOK_RUNNING
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id);
                    // Re-check in case a trigger arrived right between remove(&id) above.
                    if WEBHOOK_PENDING
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id)
                    {
                        WEBHOOK_RUNNING
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(id);
                        continue;
                    }
                    break;
                }
            }
        });
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;

    #[test]
    fn env_file_rejects_line_breaks() {
        let f = std::env::temp_dir().join(format!("rdockr-env-{}", uuid::Uuid::new_v4()));
        let ok = json!([
            {"name": "A", "value": "x=y"},
            {"name": "B", "value": "abc # tail"},
            {"name": "C", "value": "it's \"q\" $X \\"},
            {"name": "D", "value": "$X \"q\""},
        ]);
        write_env_file(&f, &ok).unwrap();
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            "A='x=y'\nB='abc # tail'\nC=\"it's \\\"q\\\" $$X \\\\\"\nD='$X \"q\"'\n"
        );
        for bad in [
            json!([{"name": "A", "value": "x\nB=1"}]),
            json!([{"name": "A", "value": "x\r"}]),
            json!([{"name": "A=B", "value": ""}]),
            json!([{"name": "A\nB", "value": ""}]),
            json!([{"name": "1A", "value": ""}]),
            json!([{"name": "A-B", "value": ""}]),
            json!([{"name": "", "value": ""}]),
        ] {
            assert!(write_env_file(&f, &bad).is_err(), "{bad}");
        }
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn helpers() {
        assert_eq!(public(json!({"Name": "x"})), json!({"Name": "x"}));
        assert!(safe_relative("deploy/docker-compose.yml"));
        assert!(!safe_relative("../etc/passwd"));
        assert!(!safe_relative("/etc/passwd"));
        assert!(!safe_relative("a/../../b"));
        assert_eq!(branch_of("refs/heads/main"), "main");
        assert_eq!(branch_of("refs/tags/v1"), "v1");
        assert!(valid_name("web-1") && !valid_name("Web") && !valid_name("-x"));
        let s =
            public(json!({"GitConfig": {"Authentication": {"Username": "u", "Password": "p"}}}));
        assert_eq!(s["GitConfig"]["Authentication"]["Password"], "");
        let conn = db::open(":memory:").unwrap();
        let st =
            json!({"Id": 1, "GitConfig": {"Authentication": {"Username": "u", "Password": "p"}}});
        save(&conn, 1, &st).unwrap();
        assert!(
            !db::get(&conn, BUCKET, 1)
                .unwrap()
                .unwrap()
                .to_string()
                .contains("\"p\"")
        );
        assert_eq!(load_with_secret(&conn, 1).unwrap().unwrap(), st);
    }

    #[tokio::test]
    async fn create_validates_before_cloning() {
        let (app, jwt) = app_with_admin().await;
        let uri = "/api/stacks/create/standalone/repository?endpointId=1";
        let bad_url =
            json!({"Name": "web", "RepositoryURL": "file:///etc", "ComposeFile": "c.yml"});
        let (st, _) = call(&app, "POST", uri, Some(&jwt), bad_url).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let escape =
            json!({"Name": "web", "RepositoryURL": "https://x/y.git", "ComposeFile": "../c.yml"});
        let (st, _) = call(&app, "POST", uri, Some(&jwt), escape).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = call(
            &app,
            "PUT",
            "/api/stacks/9/git/redeploy?endpointId=1",
            Some(&jwt),
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn update_git_and_webhook() {
        let (app, jwt, st) = app_with_admin_state(state(None)).await;
        let wh = "05de31a2-79fa-4644-9c12-faa67e5c49f0";
        {
            let conn = st.db.lock().unwrap();
            let mut plain = json!({"Name": "plain", "EndpointId": 1});
            db::insert(&conn, BUCKET, &mut plain).unwrap(); // id 1, no git
            let mut g = json!({"Name": "web", "EndpointId": 1, "Type": 2, "Status": 1, "EntryPoint": "a.yml",
                "CreatedBy": "ghost", "GitConfig": {"URL": "https://x/y.git", "ConfigHash": "h",
                "Authentication": null}, "AutoUpdate": {"Webhook": wh}});
            db::insert(&conn, BUCKET, &mut g).unwrap(); // id 2
        }
        let (code, _) = call(&app, "POST", "/api/stacks/9/git", Some(&jwt), json!({})).await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        let (code, b) = call(&app, "POST", "/api/stacks/1/git", Some(&jwt), json!({})).await;
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR, "{b}");
        let body = json!({"RepositoryReferenceName": "refs/heads/dev", "ConfigFilePath": "b.yml",
            "AutoUpdate": {"Webhook": wh, "ForceUpdate": true}, "Env": [{"name": "A", "value": "1"}]});
        let (code, b) = call(&app, "POST", "/api/stacks/2/git", Some(&jwt), body).await;
        assert_eq!(code, StatusCode::OK, "{b}");
        assert_eq!(b["GitConfig"]["ReferenceName"], "refs/heads/dev");
        assert_eq!(
            (&b["EntryPoint"], &b["GitConfig"]["ConfigFilePath"]),
            (&json!("b.yml"), &json!("b.yml"))
        );
        assert_eq!(b["AutoUpdate"]["ForceUpdate"], true);
        assert_eq!(b["UpdatedBy"], "admin");
        // Without Env in the request the stack keeps its variables.
        let body = json!({"AutoUpdate": {"Webhook": wh, "ForceUpdate": true}});
        let (code, b) = call(&app, "POST", "/api/stacks/2/git", Some(&jwt), body).await;
        assert_eq!((code, &b["Env"][0]["name"]), (StatusCode::OK, &json!("A")));
        // Another stack may not take the same webhook.
        {
            let conn = st.db.lock().unwrap();
            let mut g = json!({"Name": "x", "GitConfig": {"URL": "https://x/y.git"}});
            db::insert(&conn, BUCKET, &mut g).unwrap(); // id 3
        }
        let (code, _) = call(
            &app,
            "POST",
            "/api/stacks/3/git",
            Some(&jwt),
            json!({"AutoUpdate": {"Webhook": wh}}),
        )
        .await;
        assert_eq!(code, StatusCode::CONFLICT);
        let bad = json!({"ConfigFilePath": "../x.yml"});
        let (code, _) = call(&app, "POST", "/api/stacks/2/git", Some(&jwt), bad).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        // Webhooks need no login.
        let (code, _) = call(&app, "POST", "/api/stacks/webhooks/nope", None, json!({})).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let other = "/api/stacks/webhooks/15de31a2-79fa-4644-9c12-faa67e5c49f0";
        let (code, _) = call(&app, "POST", other, None, json!({})).await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        // Stack 2 was last updated by admin, so the hook is accepted (deploy runs in the background).
        let (code, _) = call(
            &app,
            "POST",
            &format!("/api/stacks/webhooks/{wh}"),
            None,
            json!({}),
        )
        .await;
        assert_eq!(code, StatusCode::NO_CONTENT);
        {
            let conn = st.db.lock().unwrap();
            let mut g = db::get(&conn, BUCKET, 2).unwrap().unwrap();
            g["UpdatedBy"] = "".into();
            db::put(&conn, BUCKET, 2, &g).unwrap();
        }
        let (code, _) = call(
            &app,
            "POST",
            &format!("/api/stacks/webhooks/{wh}"),
            None,
            json!({}),
        )
        .await;
        assert_eq!(code, StatusCode::CONFLICT); // author "ghost" does not exist
    }
}
