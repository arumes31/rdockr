//! Resource-control enforcement for the Docker proxy. Admins reach every route; for other
//! users every Docker route is denied unless `classify` knows it. Lists are filtered to the
//! resources the user may access, single resources need access, and creating a container,
//! volume or network gives the creator (admins too) a private resource control. Lists and inspects of containers, volumes and networks carry the resource control that
//! applies (own, inherited from a service or stack, or the system one of built-in networks) under
//! `Rdockr.ResourceControl`, for admins as well.
use super::{ApiResult, Claims, access, bad_request, err, internal};
use crate::AppState;
use access::rc_type;
use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::{Method, StatusCode, header},
    response::Response,
};
use serde_json::{Value, json};

const MAX_REQ_JSON: usize = 4 << 20;
const MAX_RES_JSON: usize = 32 << 20;

#[derive(Debug, PartialEq)]
enum Rule<'a> {
    Pass,
    Deny,
    List(i64),
    Create(i64),
    Resource(i64, &'a str),
    Exec(&'a str),
    NetworkConnect(&'a str),
}

/// Strips a leading Docker API version segment (`v1.45/`), returning the remaining path.
pub fn strip_api_version(path: &str) -> &str {
    let path = path.trim_start_matches('/');
    match path.split_once('/') {
        Some((v, rest))
            if v.starts_with('v')
                && v.len() > 1
                && v[1..].chars().all(|ch| ch.is_ascii_digit() || ch == '.') =>
        {
            rest
        }
        _ => path,
    }
}

/// Rebuilds an `images/create` query string from allowlisted keys only, rejecting `fromSrc`
/// (even percent-encoded like `from%53rc`) or empty `fromImage`.
fn sanitize_pull_query(query: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(&format!("http://x/?{query}")).ok()?;
    let mut from_image = false;
    let mut kept = vec![];
    for (k, v) in parsed.query_pairs() {
        if k.eq_ignore_ascii_case("fromSrc") {
            return None;
        }
        if k == "fromImage" && !v.is_empty() {
            from_image = true;
        }
        if matches!(k.as_ref(), "fromImage" | "tag" | "platform" | "repo") {
            kept.push((k.into_owned(), v.into_owned()));
        }
    }
    if !from_image {
        return None;
    }
    let mut out = reqwest::Url::parse("http://x/").ok()?;
    out.query_pairs_mut().extend_pairs(kept);
    out.query().map(str::to_string)
}

/// Maps a non-admin's Docker request (path without the API version prefix) to its rule.
fn classify<'a>(m: &Method, p: &[&'a str], query: &str) -> Rule<'a> {
    use rc_type::*;
    let get = m == Method::GET || m == Method::HEAD;
    match p {
        ["_ping" | "version" | "info"] if get => Rule::Pass,
        ["images", "json"] if get => Rule::Pass,
        ["images", .., "json" | "history"] if get => Rule::Pass,
        ["images", "create"] if m == Method::POST && sanitize_pull_query(query).is_some() => {
            Rule::Pass
        }
        ["containers", "json"] if get => Rule::List(CONTAINER),
        ["volumes"] if get => Rule::List(VOLUME),
        ["networks"] if get => Rule::List(NETWORK),
        ["secrets"] if get => Rule::List(SECRET),
        ["configs"] if get => Rule::List(CONFIG),
        ["containers", "create"] if m == Method::POST => Rule::Create(CONTAINER),
        ["volumes", "create"] if m == Method::POST => Rule::Create(VOLUME),
        ["networks", "create"] if m == Method::POST => Rule::Create(NETWORK),
        [
            "containers" | "volumes" | "networks",
            "prune" | "create" | "json",
        ] => Rule::Deny,
        ["containers", id, ..] => Rule::Resource(CONTAINER, id),
        ["volumes", name] => Rule::Resource(VOLUME, name),
        ["networks", id, "connect" | "disconnect"] if m == Method::POST => Rule::NetworkConnect(id),
        ["networks", id] => Rule::Resource(NETWORK, id),
        ["exec", id, ..] => Rule::Exec(id),
        _ => Rule::Deny,
    }
}

fn denied() -> super::ApiError {
    err(
        StatusCode::FORBIDDEN,
        "access denied to resource",
        "access denied to resource",
    )
}

/// Docker object ids and names only use these characters.
fn plain_ref(r: &str) -> bool {
    !r.is_empty()
        && r.chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_.-".contains(ch))
}

struct Ctx<'a> {
    s: &'a AppState,
    c: &'a Claims,
    teams: Vec<i64>,
    endpoint: &'a Value,
}

impl Ctx<'_> {
    /// One request to the engine; `None` unless it answers 2xx with JSON.
    async fn engine(&self, method: Method, path: &str, body: Option<&Value>) -> Option<Value> {
        self.engine_opt(method, path, body).await.ok().flatten()
    }

    /// Distinguishes HTTP 404 (`Ok(None)`) from engine/network errors (`Err`) so volume
    /// existence checks fail closed.
    async fn engine_opt(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> ApiResult<Option<Value>> {
        let req = Request::builder()
            .method(method)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .map_err(internal)?;
        let res = super::docker::send(self.s, self.endpoint, path, req).await;
        if res.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !res.status().is_success() {
            return Err(err(
                StatusCode::BAD_GATEWAY,
                "Unable to inspect Docker resource",
                &format!("engine answered {}", res.status()),
            ));
        }
        let bytes = to_bytes(res.into_body(), MAX_RES_JSON)
            .await
            .map_err(internal)?;
        let v = serde_json::from_slice(&bytes).map_err(|e| {
            err(
                StatusCode::BAD_GATEWAY,
                "Unexpected Docker response",
                &e.to_string(),
            )
        })?;
        Ok(Some(v))
    }

    async fn engine_id(&self) -> ApiResult<String> {
        self.engine(Method::GET, "/info", None)
            .await
            .and_then(|i| i["ID"].as_str().map(str::to_string))
            .ok_or_else(|| internal("unable to read the Docker engine id"))
    }

    /// The id a resource control of `kind` uses for this resource (from its id or name), and
    /// the resource as the engine describes it.
    async fn resolve(&self, kind: i64, r: &str) -> ApiResult<Option<(String, Value)>> {
        if !plain_ref(r) {
            return Ok(None);
        }
        let path = match kind {
            rc_type::CONTAINER => format!("/containers/{r}/json"),
            rc_type::NETWORK => format!("/networks/{r}"),
            rc_type::VOLUME => format!("/volumes/{r}"),
            _ => return Ok(None),
        };
        let Some(obj) = self.engine(Method::GET, &path, None).await else {
            return Ok(None);
        };
        let id = if kind == rc_type::VOLUME {
            format!(
                "{}_{}",
                obj["Name"].as_str().unwrap_or(r),
                self.engine_id().await?
            )
        } else {
            obj["Id"].as_str().unwrap_or_default().to_string()
        };
        Ok(Some((id, obj)))
    }

    /// The resource control that applies to a resource described by `obj` (list or inspect form).
    fn rc_for(&self, rcs: &[Value], kind: i64, id: &str, obj: &Value) -> Option<Value> {
        if kind == rc_type::NETWORK
            && let Some(rc) = access::system_network_rc(id, obj["Name"].as_str().unwrap_or(""))
        {
            return Some(rc);
        }
        let labels = if obj["Config"].is_object() {
            &obj["Config"]["Labels"]
        } else {
            &obj["Labels"]
        };
        access::find_docker_rc(rcs, kind, id, labels, &self.endpoint["Id"])
    }

    fn rcs(&self) -> ApiResult<Vec<Value>> {
        Ok(crate::db::list(
            &self.s.db.lock().unwrap_or_else(|e| e.into_inner()),
            access::RESOURCE_CONTROLS,
        )?)
    }

    /// Access to an existing resource; unknown resources are denied. Enforces
    /// `allowHostNamespaceForRegularUsers` on the `host` network even when referenced by ID.
    async fn may_use(&self, kind: i64, r: &str) -> ApiResult<bool> {
        if kind == rc_type::NETWORK {
            if r == "host" && !allowed(self.endpoint, "allowHostNamespaceForRegularUsers") {
                return Ok(false);
            }
            if ["bridge", "host", "none"].contains(&r) {
                return Ok(true);
            }
        }
        let Some((id, obj)) = self.resolve(kind, r).await? else {
            return Ok(false);
        };
        if kind == rc_type::NETWORK
            && obj["Name"] == "host"
            && !allowed(self.endpoint, "allowHostNamespaceForRegularUsers")
        {
            return Ok(false);
        }
        let rc = self.rc_for(&self.rcs()?, kind, &id, &obj);
        Ok(access::rc_allows(rc.as_ref(), self.c, &self.teams))
    }

    async fn require(&self, kind: i64, r: &str) -> ApiResult<()> {
        if self.may_use(kind, r).await? {
            Ok(())
        } else {
            Err(denied())
        }
    }

    /// Requires the same exec authorization for HTTP and websocket requests.
    async fn require_exec(&self, id: &str) -> ApiResult<()> {
        if !plain_ref(id) {
            return Err(denied());
        }
        let info = self
            .engine(Method::GET, &format!("/exec/{id}/json"), None)
            .await
            .ok_or_else(denied)?;
        // Docker's Linux exec inspect includes this boolean; Windows omits it.
        if info["ProcessConfig"]["privileged"] == true
            && !allowed(self.endpoint, "allowPrivilegedModeForRegularUsers")
        {
            return Err(denied());
        }
        let cid = info["ContainerID"].as_str().ok_or_else(denied)?;
        self.require(rc_type::CONTAINER, cid).await
    }
}

/// Checks if a non-admin may access an exec/attach websocket target on `endpoint`.
pub async fn check_ws_access(
    s: &AppState,
    c: &Claims,
    endpoint: &Value,
    is_exec: bool,
    id: &str,
) -> ApiResult<()> {
    if c.is_admin() {
        return Ok(());
    }
    let ctx = Ctx {
        s,
        c,
        teams: access::team_ids(&s.db.lock().unwrap_or_else(|e| e.into_inner()), c.id)?,
        endpoint,
    };
    if is_exec {
        ctx.require_exec(id).await
    } else {
        ctx.require(rc_type::CONTAINER, id).await
    }
}

/// Rejects encoded traversal/query/fragment characters in the raw URI path before routing.
fn validate_raw_path(req_path: &str, decoded_path: &str) -> ApiResult<()> {
    let lower = req_path.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%3f")
        || lower.contains("%23")
        || decoded_path
            .bytes()
            .any(|b| matches!(b, b'?' | b'#' | b'\\' | b' ' | b'\t') || b.is_ascii_control())
    {
        return Err(bad_request("Invalid Docker API path"));
    }
    Ok(())
}

/// Forwards a Docker API call for `c`. `path` is the proxied path without leading slash.
pub async fn forward(
    s: &AppState,
    c: &Claims,
    endpoint: &Value,
    path: &str,
    req: Request<Body>,
) -> ApiResult<Response> {
    validate_raw_path(req.uri().path(), path)?;
    let segs: Vec<&str> = path.split('/').collect();
    if segs.iter().any(|x| x.is_empty() || *x == "." || *x == "..") {
        return Err(bad_request("Invalid Docker API path"));
    }
    let stripped = strip_api_version(path);
    let p_segs: Vec<&str> = stripped.split('/').collect();
    let p = p_segs.as_slice();
    let query = req.uri().query().unwrap_or("").to_string();
    let mut target = format!(
        "/{path}{}",
        if query.is_empty() {
            String::new()
        } else {
            format!("?{query}")
        }
    );
    let ctx = Ctx {
        s,
        c,
        teams: access::team_ids(&s.db.lock().unwrap_or_else(|e| e.into_inner()), c.id)?,
        endpoint,
    };
    let rule = classify(req.method(), p, &query);
    if !c.is_admin() && matches!(rule, Rule::Pass) && p == ["images", "create"] {
        let clean_q = sanitize_pull_query(&query).ok_or_else(denied)?;
        target = format!("/{path}?{clean_q}");
    }
    let inspect_path = req.method() == Method::GET
        && matches!(
            p,
            ["containers", _, "json"] | ["networks", _] | ["volumes", _]
        );
    if c.is_admin() {
        // Admins reach everything; resource controls are still created, shown and deleted.
        return match rule {
            Rule::List(kind) => list(&ctx, kind, &target, req).await,
            Rule::Create(kind) => create(&ctx, endpoint, kind, &target, req).await,
            Rule::Resource(kind, _) if inspect_path => inspect(&ctx, kind, &target, req).await,
            Rule::Resource(kind, r) if req.method() == Method::DELETE => {
                delete(&ctx, kind, r, &target, req).await
            }
            _ => Ok(super::docker::send(s, endpoint, &target, req).await),
        };
    }
    match rule {
        Rule::Pass => Ok(super::docker::send(s, endpoint, &target, req).await),
        Rule::Deny => Err(denied()),
        Rule::List(kind) => list(&ctx, kind, &target, req).await,
        Rule::Create(kind) => create(&ctx, endpoint, kind, &target, req).await,
        Rule::Resource(kind, r) => {
            ctx.require(kind, r).await?;
            if req.method() == Method::DELETE {
                return delete(&ctx, kind, r, &target, req).await;
            }
            if inspect_path {
                return inspect(&ctx, kind, &target, req).await;
            }
            if kind == rc_type::CONTAINER && matches!(p, ["containers", _, "exec"]) {
                let (req, body) = checked_json(req).await?;
                canonical_keys(&body, EXEC_FIELDS)?;
                if body["Privileged"] == true
                    && !allowed(endpoint, "allowPrivilegedModeForRegularUsers")
                {
                    return Err(denied());
                }
                return Ok(super::docker::send(s, endpoint, &target, req).await);
            }
            Ok(super::docker::send(s, endpoint, &target, req).await)
        }
        Rule::Exec(id) => {
            ctx.require_exec(id).await?;
            Ok(super::docker::send(s, endpoint, &target, req).await)
        }
        Rule::NetworkConnect(id) => {
            ctx.require(rc_type::NETWORK, id).await?;
            let (req, body) = checked_json(req).await?;
            canonical_keys(&body, NETWORK_CONNECT_FIELDS)?;
            ctx.require(rc_type::CONTAINER, body["Container"].as_str().unwrap_or(""))
                .await?;
            Ok(super::docker::send(s, endpoint, &target, req).await)
        }
    }
}

/// Reads a JSON request body, returning the request rebuilt with the same bytes.
async fn buffer_json(req: Request<Body>) -> ApiResult<(Request<Body>, Value)> {
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, MAX_REQ_JSON)
        .await
        .map_err(|e| bad_request(&e.to_string()))?;
    let v = if bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&bytes).map_err(|e| bad_request(&e.to_string()))?
    };
    Ok((Request::from_parts(parts, Body::from(bytes)), v))
}

/// Forward the same JSON object the authorization checks read, not the original
/// encoding. In particular, Docker must never interpret repeated fields differently.
async fn checked_json(req: Request<Body>) -> ApiResult<(Request<Body>, Value)> {
    let (req, value) = buffer_json(req).await?;
    if !value.is_object() {
        return Err(bad_request("Docker request body must be an object"));
    }
    let (mut parts, _) = req.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::TRANSFER_ENCODING);
    parts.headers.remove(header::CONTENT_ENCODING);
    Ok((
        Request::from_parts(parts, Body::from(value.to_string())),
        value,
    ))
}

const EXEC_FIELDS: &[&str] = &["Privileged"];
const NETWORK_CONNECT_FIELDS: &[&str] = &["Container"];
const VOLUME_FIELDS: &[&str] = &[
    "Name",
    "Driver",
    "DriverOpts",
    "ClusterVolumeSpec",
    "Labels",
];
const NETWORK_FIELDS: &[&str] = &["Name", "Driver", "Options", "IPAM", "Labels"];
const CONTAINER_FIELDS: &[&str] = &["HostConfig", "NetworkingConfig", "Labels"];
const HOST_FIELDS: &[&str] = &[
    "Privileged",
    "Devices",
    "DeviceRequests",
    "DeviceCgroupRules",
    "CapAdd",
    "Sysctls",
    "SecurityOpt",
    "MaskedPaths",
    "ReadonlyPaths",
    "Runtime",
    "CgroupParent",
    "NetworkMode",
    "Links",
    "PidMode",
    "IpcMode",
    "UTSMode",
    "UsernsMode",
    "CgroupnsMode",
    "VolumesFrom",
    "Binds",
    "Mounts",
];

/// Docker's Go decoder matches case variants; the authorization checks below
/// use exact keys. Only inspect structural maps, not caller-defined map entries
/// such as labels or the network names in EndpointsConfig.
fn canonical_keys(value: &Value, fields: &[&str]) -> ApiResult<()> {
    if let Some(fields_in_request) = value.as_object() {
        for key in fields_in_request.keys() {
            if !key.is_ascii()
                || fields
                    .iter()
                    .any(|field| key != *field && key.eq_ignore_ascii_case(field))
            {
                return Err(bad_request("Noncanonical Docker request field"));
            }
        }
    }
    Ok(())
}

fn check_no_reserved_labels(labels: &Value) -> ApiResult<()> {
    if let Some(map) = labels.as_object() {
        for k in map.keys() {
            if [
                "com.docker.compose.",
                "com.docker.stack.",
                "com.docker.swarm.",
            ]
            .iter()
            .any(|p| k.starts_with(p))
            {
                return Err(denied());
            }
        }
    }
    Ok(())
}

fn container_keys(value: &Value) -> ApiResult<()> {
    canonical_keys(value, CONTAINER_FIELDS)?;
    let host = &value["HostConfig"];
    canonical_keys(host, HOST_FIELDS)?;
    for mount in host["Mounts"].as_array().into_iter().flatten() {
        canonical_keys(mount, &["Type", "Source", "VolumeOptions"])?;
        canonical_keys(&mount["VolumeOptions"], &["DriverConfig", "Labels"])?;
    }
    let networking = &value["NetworkingConfig"];
    canonical_keys(networking, &["EndpointsConfig"])?;
    if let Some(endpoints) = networking["EndpointsConfig"].as_object() {
        for endpoint in endpoints.values() {
            canonical_keys(endpoint, &["Links"])?;
        }
    }
    Ok(())
}

async fn read_json(res: Response) -> ApiResult<(StatusCode, Value)> {
    let status = res.status();
    let bytes = to_bytes(res.into_body(), MAX_RES_JSON)
        .await
        .map_err(internal)?;
    let v = serde_json::from_slice(&bytes).map_err(|e| {
        err(
            StatusCode::BAD_GATEWAY,
            "Unexpected Docker response",
            &e.to_string(),
        )
    })?;
    Ok((status, v))
}

fn json_response(status: StatusCode, v: &Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(v.to_string()))
        .unwrap()
}

fn decorate(item: &mut Value, rc: Option<&Value>) {
    if let Some(rc) = rc {
        item["Rdockr"] = json!({ "ResourceControl": rc });
    }
}

async fn list(ctx: &Ctx<'_>, kind: i64, target: &str, req: Request<Body>) -> ApiResult<Response> {
    let res = super::docker::send(ctx.s, ctx.endpoint, target, req).await;
    if res.status() != StatusCode::OK {
        return Ok(res);
    }
    let (status, mut v) = read_json(res).await?;
    let rcs = ctx.rcs()?;
    let engine_id = if kind == rc_type::VOLUME {
        ctx.engine_id().await?
    } else {
        String::new()
    };
    let items = match kind {
        rc_type::VOLUME => v["Volumes"].as_array_mut(),
        _ => v.as_array_mut(),
    };
    let Some(items) = items else {
        if kind == rc_type::VOLUME && v["Volumes"].is_null() {
            return Ok(json_response(status, &v));
        }
        return Err(err(
            StatusCode::BAD_GATEWAY,
            "Unexpected Docker response",
            "list is not an array",
        ));
    };
    items.retain_mut(|item| {
        let id = match kind {
            rc_type::VOLUME => format!("{}_{engine_id}", item["Name"].as_str().unwrap_or("")),
            // Swarm secrets and configs spell it `ID`.
            _ => item["Id"]
                .as_str()
                .or(item["ID"].as_str())
                .unwrap_or("")
                .to_string(),
        };
        let rc = ctx.rc_for(&rcs, kind, &id, item);
        if !access::rc_allows(rc.as_ref(), ctx.c, &ctx.teams) {
            return false;
        }
        if kind == rc_type::VOLUME {
            item["ResourceID"] = id.into();
        }
        decorate(item, rc.as_ref());
        true
    });
    Ok(json_response(status, &v))
}

/// Inspect of a container, volume or network the caller may access, decorated with its resource control.
async fn inspect(
    ctx: &Ctx<'_>,
    kind: i64,
    target: &str,
    req: Request<Body>,
) -> ApiResult<Response> {
    let res = super::docker::send(ctx.s, ctx.endpoint, target, req).await;
    if res.status() != StatusCode::OK {
        return Ok(res);
    }
    let (status, mut v) = read_json(res).await?;
    let id = if kind == rc_type::VOLUME {
        let id = format!(
            "{}_{}",
            v["Name"].as_str().unwrap_or(""),
            ctx.engine_id().await?
        );
        v["ResourceID"] = id.clone().into();
        id
    } else {
        v["Id"].as_str().unwrap_or("").to_string()
    };
    let rc = ctx.rc_for(&ctx.rcs()?, kind, &id, &v);
    decorate(&mut v, rc.as_ref());
    Ok(json_response(status, &v))
}

fn allowed(endpoint: &Value, setting: &str) -> bool {
    endpoint["SecuritySettings"][setting] == true
}

fn non_empty(v: &Value) -> bool {
    v.as_array().is_some_and(|a| !a.is_empty()) || v.as_object().is_some_and(|o| !o.is_empty())
}

/// Rejects container settings a regular user may not use on this environment.
async fn check_container(ctx: &Ctx<'_>, endpoint: &Value, v: &Value) -> ApiResult<()> {
    let hc = &v["HostConfig"];
    let ok = |cond: bool, setting: &str| {
        if cond && !allowed(endpoint, setting) {
            Err(denied())
        } else {
            Ok(())
        }
    };
    ok(
        hc["Privileged"] == true,
        "allowPrivilegedModeForRegularUsers",
    )?;
    ok(
        non_empty(&hc["Devices"])
            || non_empty(&hc["DeviceRequests"])
            || non_empty(&hc["DeviceCgroupRules"]),
        "allowDeviceMappingForRegularUsers",
    )?;
    ok(
        non_empty(&hc["CapAdd"]),
        "allowContainerCapabilitiesForRegularUsers",
    )?;
    ok(
        non_empty(&hc["Sysctls"]),
        "allowSysctlSettingForRegularUsers",
    )?;
    ok(
        non_empty(&hc["SecurityOpt"]),
        "allowSecurityOptForRegularUsers",
    )?;
    // Settings that loosen confinement and have no per-environment switch.
    for k in ["MaskedPaths", "ReadonlyPaths", "Runtime", "CgroupParent"] {
        if !(hc[k].is_null() || hc[k] == "") {
            return Err(denied());
        }
    }
    let mut networks: Vec<String> = v["NetworkingConfig"]["EndpointsConfig"]
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    let mode = hc["NetworkMode"].as_str().unwrap_or("");
    if !(mode.is_empty() || mode == "default" || mode.contains(':')) {
        networks.push(mode.to_string());
    }
    for n in networks {
        ctx.require(rc_type::NETWORK, &n).await?;
    }
    let links = hc["Links"].as_array().into_iter().flatten().chain(
        v["NetworkingConfig"]["EndpointsConfig"]
            .as_object()
            .into_iter()
            .flat_map(|o| o.values())
            .flat_map(|e| e["Links"].as_array().into_iter().flatten()),
    );
    for l in links {
        let name = l.as_str().unwrap_or("").split(':').next().unwrap_or("");
        ctx.require(rc_type::CONTAINER, name.trim_start_matches('/'))
            .await?;
    }
    for ns in [
        "PidMode",
        "IpcMode",
        "UTSMode",
        "UsernsMode",
        "NetworkMode",
        "CgroupnsMode",
    ] {
        let mode = hc[ns].as_str().unwrap_or("");
        ok(mode == "host", "allowHostNamespaceForRegularUsers")?;
        if let Some(other) = mode.strip_prefix("container:") {
            ctx.require(rc_type::CONTAINER, other).await?;
        }
    }
    for from in hc["VolumesFrom"].as_array().into_iter().flatten() {
        let name = from.as_str().unwrap_or("").split(':').next().unwrap_or("");
        ctx.require(rc_type::CONTAINER, name).await?;
    }
    let mut volumes = vec![];
    for b in hc["Binds"].as_array().into_iter().flatten() {
        let src = b.as_str().unwrap_or("/").split(':').next().unwrap_or("/");
        if plain_ref(src) {
            volumes.push(src.to_string());
        } else {
            ok(true, "allowBindMountsForRegularUsers")?;
        }
    }
    for m in hc["Mounts"].as_array().into_iter().flatten() {
        match m["Type"].as_str().unwrap_or("volume") {
            "bind" => ok(true, "allowBindMountsForRegularUsers")?,
            "tmpfs" => {}
            "volume" => {
                ok(
                    !m["VolumeOptions"]["DriverConfig"].is_null(),
                    "allowBindMountsForRegularUsers",
                )?;
                check_no_reserved_labels(&m["VolumeOptions"]["Labels"])?;
                if let Some(src) = m["Source"].as_str().filter(|s| !s.is_empty()) {
                    volumes.push(src.to_string());
                }
            }
            _ => return Err(denied()),
        }
    }
    check_no_reserved_labels(&v["Labels"])?;
    // Existing volumes must be the user's; missing ones are created fresh by the engine.
    for name in volumes {
        if !plain_ref(&name) {
            return Err(denied());
        }
        if ctx
            .engine_opt(Method::GET, &format!("/volumes/{name}"), None)
            .await?
            .is_some()
        {
            ctx.require(rc_type::VOLUME, &name).await?;
        }
    }
    Ok(())
}

async fn create(
    ctx: &Ctx<'_>,
    endpoint: &Value,
    kind: i64,
    target: &str,
    req: Request<Body>,
) -> ApiResult<Response> {
    let (req, body) = if ctx.c.is_admin() {
        buffer_json(req).await?
    } else {
        checked_json(req).await?
    };
    if !ctx.c.is_admin() {
        match kind {
            rc_type::VOLUME => canonical_keys(&body, VOLUME_FIELDS)?,
            rc_type::NETWORK => canonical_keys(&body, NETWORK_FIELDS)?,
            _ => {}
        }
    }
    match kind {
        _ if ctx.c.is_admin() => {}
        rc_type::CONTAINER => {
            container_keys(&body)?;
            check_container(ctx, endpoint, &body).await?;
        }
        rc_type::VOLUME => {
            check_no_reserved_labels(&body["Labels"])?;
            let driver = body["Driver"].as_str().unwrap_or("");
            let custom_driver = !driver.is_empty() && driver != "local";
            // Local-driver options, custom drivers, and cluster volume specs can mount host paths.
            if (non_empty(&body["DriverOpts"])
                || custom_driver
                || !body["ClusterVolumeSpec"].is_null())
                && !allowed(endpoint, "allowBindMountsForRegularUsers")
            {
                return Err(denied());
            }
            // The engine answers an existing name with that volume; it must not change hands.
            let name = body["Name"].as_str().unwrap_or("");
            if !name.is_empty()
                && (!plain_ref(name)
                    || ctx
                        .engine_opt(Method::GET, &format!("/volumes/{name}"), None)
                        .await?
                        .is_some())
            {
                return Err(err(
                    StatusCode::CONFLICT,
                    "volume already exists",
                    "volume already exists",
                ));
            }
        }
        rc_type::NETWORK => {
            check_no_reserved_labels(&body["Labels"])?;
            let driver = body["Driver"].as_str().unwrap_or("");
            if !matches!(driver, "" | "bridge" | "overlay") {
                return Err(denied());
            }
            if let Some(opts) = body["Options"].as_object()
                && opts.keys().any(|k| {
                    k.eq_ignore_ascii_case("parent")
                        || k.eq_ignore_ascii_case("macvlan_mode")
                        || k.eq_ignore_ascii_case("ipvlan_mode")
                        || k.eq_ignore_ascii_case("com.docker.network.bridge.name")
                })
            {
                return Err(denied());
            }
        }
        _ => {}
    }
    let res = super::docker::send(ctx.s, ctx.endpoint, target, req).await;
    if !res.status().is_success() {
        return Ok(res);
    }
    let (status, mut v) = read_json(res).await?;
    let resource_id = match kind {
        rc_type::VOLUME => format!(
            "{}_{}",
            v["Name"].as_str().unwrap_or(""),
            ctx.engine_id().await?
        ),
        _ => v["Id"].as_str().unwrap_or("").to_string(),
    };
    if resource_id.is_empty() || resource_id.starts_with('_') {
        return Err(internal("Docker did not return the new resource's id"));
    }
    let conn = ctx.s.db.lock().unwrap_or_else(|e| e.into_inner());
    // Never replace an existing resource control (guards against idempotent create races).
    if let Some(existing) = access::find_rc(&conn, &resource_id, kind)? {
        if !ctx.c.is_admin() {
            return Err(err(
                StatusCode::CONFLICT,
                "resource already exists",
                "resource already exists",
            ));
        }
        if kind == rc_type::VOLUME {
            v["ResourceID"] = resource_id.into();
        }
        decorate(&mut v, Some(&existing));
        return Ok(json_response(status, &v));
    }
    let mut rc = access::new_rc(&resource_id, kind, &[ctx.c.id], &[]);
    crate::db::insert(&conn, access::RESOURCE_CONTROLS, &mut rc)?;
    if kind == rc_type::VOLUME {
        v["ResourceID"] = resource_id.into();
    }
    decorate(&mut v, Some(&rc));
    Ok(json_response(status, &v))
}

/// Deletes a resource and, on success, its resource control.
async fn delete(
    ctx: &Ctx<'_>,
    kind: i64,
    r: &str,
    target: &str,
    req: Request<Body>,
) -> ApiResult<Response> {
    let id = ctx.resolve(kind, r).await?;
    let res = super::docker::send(ctx.s, ctx.endpoint, target, req).await;
    if res.status().is_success()
        && let Some((id, _)) = id
    {
        access::delete_rcs_for(&ctx.s.db.lock().unwrap(), &id, kind)?;
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_default_to_deny() {
        let c = |m: Method, p: &str, q: &str| {
            let segs: Vec<&str> = p.split('/').collect();
            format!("{:?}", classify(&m, &segs, q))
        };
        assert_eq!(c(Method::GET, "containers/json", ""), "List(1)");
        assert_eq!(
            c(Method::POST, "containers/abc/start", ""),
            "Resource(1, \"abc\")"
        );
        assert_eq!(c(Method::DELETE, "volumes/v1", ""), "Resource(3, \"v1\")");
        assert_eq!(c(Method::GET, "secrets", ""), "List(5)");
        assert_eq!(c(Method::GET, "configs", ""), "List(7)");
        assert_eq!(c(Method::GET, "secrets/s1", ""), "Deny");
        assert_eq!(c(Method::POST, "exec/e1/start", ""), "Exec(\"e1\")");
        assert_eq!(c(Method::POST, "images/create", "fromImage=nginx"), "Pass");
        for (m, p, q) in [
            (Method::POST, "images/create", "fromSrc=-"),
            (
                Method::POST,
                "images/create",
                "fromImage=&from%53rc=http://169.254.169.254/",
            ),
            (Method::POST, "containers/prune", ""),
            (Method::POST, "volumes/prune", ""),
            (Method::GET, "events", ""),
            (Method::GET, "system/df", ""),
            (Method::POST, "build", ""),
            (Method::POST, "commit", "container=x"),
            (Method::GET, "services", ""),
            (Method::DELETE, "images/nginx", ""),
            (Method::POST, "swarm/init", ""),
            (Method::GET, "volumes/a/b", ""),
        ] {
            assert_eq!(c(m.clone(), p, q), "Deny", "{m} {p}");
        }
    }

    #[test]
    fn authorized_json_fields_are_canonical() {
        assert!(canonical_keys(&json!({"Name": "demo"}), VOLUME_FIELDS).is_ok());
        assert!(canonical_keys(&json!({"name": "demo"}), VOLUME_FIELDS).is_err());
        assert!(
            container_keys(&json!({
                "NetworkingConfig": {"EndpointsConfig": {"test-network": {}}},
                "Labels": {"example.test/例": "x"}
            }))
            .is_ok()
        );
        assert!(container_keys(&json!({"NetworkingConfig": {"endpointsconfig": {}}})).is_err());
    }

    #[tokio::test]
    async fn forward_only_the_parsed_json_representation() {
        let req = Request::builder()
            .header(header::CONTENT_LENGTH, "23")
            .body(Body::from(r#"{"Name":"a","Name":"b"}"#))
            .unwrap();
        let (req, parsed) = checked_json(req).await.unwrap();
        assert!(!req.headers().contains_key(header::CONTENT_LENGTH));
        assert_eq!(parsed, json!({"Name": "b"}));
        let body = to_bytes(req.into_body(), MAX_REQ_JSON).await.unwrap();
        assert_eq!(body.as_ref(), br#"{"Name":"b"}"#);
    }

    #[test]
    fn raw_path_and_pull_query_validation() {
        assert!(
            validate_raw_path(
                "/api/endpoints/1/docker/containers/c1/exec",
                "containers/c1/exec"
            )
            .is_ok()
        );
        assert!(
            validate_raw_path(
                "/api/endpoints/1/docker/containers/c1/exec%3Fx=1",
                "containers/c1/exec?x=1"
            )
            .is_err()
        );
        assert!(
            validate_raw_path(
                "/api/endpoints/1/docker/containers/..%2Fc2",
                "containers/../c2"
            )
            .is_err()
        );
        assert_eq!(
            sanitize_pull_query("fromImage=nginx&tag=latest&evil=1").as_deref(),
            Some("fromImage=nginx&tag=latest")
        );
        assert!(sanitize_pull_query("fromImage=&from%53rc=-").is_none());
        assert!(sanitize_pull_query("fromImage=nginx&fromSrc=http://127.0.0.1").is_none());
        assert!(check_no_reserved_labels(&json!({"com.docker.compose.project": "prod"})).is_err());
        assert!(check_no_reserved_labels(&json!({"app": "demo"})).is_ok());
    }

    /// A tiny Docker engine: containers c1, c2; volumes v1, v2; engine id ENG.
    async fn fake_engine() -> String {
        use axum::{Json, Router, extract::Request, http::StatusCode, response::IntoResponse};
        let path = std::env::temp_dir().join(format!("fake-docker-{}.sock", uuid::Uuid::new_v4()));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let app = Router::new().fallback(|req: Request| async move {
            let (m, p) = (req.method().clone(), req.uri().path().to_string());
            let mut segs: Vec<&str> = p.trim_start_matches('/').split('/').collect();
            if segs[0].starts_with("v1.") {
                segs.remove(0);
            }
            let body: Value = serde_json::from_slice(
                &axum::body::to_bytes(req.into_body(), 1 << 20)
                    .await
                    .unwrap(),
            )
            .unwrap_or_default();
            let known = |r: &str| ["c1", "c2", "new1"].contains(&r);
            match (m.as_str(), segs.as_slice()) {
                ("GET", ["info"]) => Json(json!({"ID": "ENG"})).into_response(),
                ("GET", ["containers", "json"]) => {
                    Json(json!([{"Id": "c1"}, {"Id": "c2"}])).into_response()
                }
                ("GET", ["containers", r, "json"]) if known(r) => {
                    Json(json!({"Id": r})).into_response()
                }
                // Synthetic inspection records only: this fake engine never executes a process.
                ("GET", ["exec", id, "json"]) => match *id {
                    "ordinary" => Json(json!({
                        "ContainerID": "c1", "ProcessConfig": {"privileged": false}
                    }))
                    .into_response(),
                    "restricted" => Json(json!({
                        "ContainerID": "c1", "ProcessConfig": {"privileged": true}
                    }))
                    .into_response(),
                    "windows" => Json(json!({
                        "ContainerID": "c1", "ProcessConfig": {}
                    }))
                    .into_response(),
                    "foreign" => Json(json!({
                        "ContainerID": "c2", "ProcessConfig": {"privileged": false}
                    }))
                    .into_response(),
                    "orphan" => {
                        Json(json!({"ProcessConfig": {"privileged": false}})).into_response()
                    }
                    _ => StatusCode::NOT_FOUND.into_response(),
                },
                ("POST", ["containers", "create"]) => (
                    StatusCode::CREATED,
                    Json(json!({"Id": "new1", "Warnings": []})),
                )
                    .into_response(),
                ("POST", ["containers", r, "start"]) if known(r) => {
                    StatusCode::NO_CONTENT.into_response()
                }
                ("DELETE", ["containers", r]) if known(r) => StatusCode::NO_CONTENT.into_response(),
                ("GET", ["secrets"]) => Json(json!([{"ID": "s1"}, {"ID": "s2"}])).into_response(),
                ("GET", ["volumes"]) => {
                    Json(json!({"Volumes": [{"Name": "v1"}, {"Name": "v2"}], "Warnings": null}))
                        .into_response()
                }
                ("GET", ["volumes", n]) if ["v1", "v2"].contains(n) => {
                    Json(json!({"Name": n})).into_response()
                }
                ("POST", ["volumes", "create"]) => {
                    (StatusCode::CREATED, Json(json!({"Name": body["Name"]}))).into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        path.to_string_lossy().into_owned()
    }

    #[tokio::test]
    async fn exec_permission_is_consistent_across_http_and_websocket() {
        use crate::api::testutil::*;
        let (app, admin, st) = app_with_admin_state(state(None)).await;
        let sock = fake_engine().await;
        let bob = create_user(&app, &admin, "bob", 2).await;
        let bt = login_as(&app, "bob", test_pw()).await;
        let mut endpoint =
            crate::api::endpoints::new_endpoint("fake", 1, &format!("unix://{sock}"));
        endpoint["UserAccessPolicies"] = json!({bob.to_string(): {"RoleId": 0}});
        let eid = crate::db::insert(
            &st.db.lock().unwrap(),
            crate::api::endpoints::BUCKET,
            &mut endpoint,
        )
        .unwrap();
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/resource_controls",
                Some(&admin),
                json!({"ResourceID":"c1","Type":1,"Users":[bob]}),
            )
            .await
            .0,
            StatusCode::OK
        );
        let d = |id: &str| format!("/api/endpoints/{eid}/docker/exec/{id}/json");

        // Test the genuine HTTP router and the websocket authorization entry point,
        // with only synthetic inspect records on the local fake engine.
        for allow_privileged in [false, true] {
            endpoint["SecuritySettings"]["allowPrivilegedModeForRegularUsers"] =
                json!(allow_privileged);
            crate::db::put(
                &st.db.lock().unwrap(),
                crate::api::endpoints::BUCKET,
                eid,
                &endpoint,
            )
            .unwrap();
            for (id, permitted) in [
                ("ordinary", true),
                ("restricted", allow_privileged),
                ("windows", true),
                ("foreign", false),
                ("orphan", false),
                ("unknown", false),
            ] {
                let status = call(&app, "GET", &d(id), Some(&bt), json!({})).await.0;
                assert_eq!(
                    status,
                    if permitted {
                        StatusCode::OK
                    } else {
                        StatusCode::FORBIDDEN
                    },
                    "{id}, allow_privileged={allow_privileged}"
                );
                assert_eq!(
                    check_ws_access(&st, &claims(&bt), &endpoint, true, id)
                        .await
                        .is_ok(),
                    permitted,
                    "{id}, allow_privileged={allow_privileged}"
                );
            }
            // Admins still have access irrespective of the regular-user setting.
            assert_eq!(
                call(&app, "GET", &d("restricted"), Some(&admin), json!({}))
                    .await
                    .0,
                StatusCode::OK
            );
            assert!(
                check_ws_access(&st, &claims(&admin), &endpoint, true, "restricted")
                    .await
                    .is_ok()
            );
        }
    }

    #[tokio::test]
    async fn non_admin_isolation() {
        use crate::api::testutil::*;
        let (app, admin, st) = app_with_admin_state(state(None)).await;
        let sock = fake_engine().await;
        let mut e = crate::api::endpoints::new_endpoint("fake", 1, &format!("unix://{sock}"));
        let eid = crate::db::insert(
            &st.db.lock().unwrap(),
            crate::api::endpoints::BUCKET,
            &mut e,
        )
        .unwrap();
        let bob = create_user(&app, &admin, "bob", 2).await;
        let eve = create_user(&app, &admin, "eve", 2).await;
        let (bt, et) = (
            login_as(&app, "bob", test_pw()).await,
            login_as(&app, "eve", test_pw()).await,
        );
        let d = |p: &str| format!("/api/endpoints/{eid}/docker/{p}");
        let ids = |v: &Value| -> Vec<String> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|c| c["Id"].as_str().unwrap().to_string())
                .collect()
        };

        // No access policy: the environment is invisible and unusable.
        let (_, list) = call(&app, "GET", "/api/endpoints", Some(&bt), json!({})).await;
        assert_eq!(list, json!([]));
        assert_eq!(
            call(
                &app,
                "GET",
                &format!("/api/endpoints/{eid}"),
                Some(&bt),
                json!({})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "GET", &d("containers/json"), Some(&bt), json!({}))
                .await
                .0,
            StatusCode::FORBIDDEN
        );

        // bob directly, eve through a team.
        let (_, t) = call(
            &app,
            "POST",
            "/api/teams",
            Some(&admin),
            json!({"Name":"t"}),
        )
        .await;
        let team = t["Id"].as_i64().unwrap();
        call(
            &app,
            "POST",
            "/api/team_memberships",
            Some(&admin),
            json!({"UserID": eve, "TeamID": team, "Role": 2}),
        )
        .await;
        let (st_, _) = call(&app, "PUT", &format!("/api/endpoints/{eid}"), Some(&admin),
            json!({"UserAccessPolicies": {bob.to_string(): {"RoleId": 0}}, "TeamAccessPolicies": {team.to_string(): {"RoleId": 0}}})).await;
        assert_eq!(st_, StatusCode::OK);
        let (_, list) = call(&app, "GET", "/api/endpoints", Some(&et), json!({})).await;
        assert_eq!(list.as_array().unwrap().len(), 1);

        // Without resource controls, only admins see resources.
        let (_, cs) = call(&app, "GET", &d("containers/json"), Some(&admin), json!({})).await;
        assert_eq!(ids(&cs), ["c1", "c2"]);
        let (st_, cs) = call(&app, "GET", &d("containers/json"), Some(&bt), json!({})).await;
        assert_eq!((st_, cs), (StatusCode::OK, json!([])));
        let (_, vs) = call(&app, "GET", &d("volumes"), Some(&bt), json!({})).await;
        assert_eq!(vs["Volumes"], json!([]));

        // bob owns c1.
        call(
            &app,
            "POST",
            "/api/resource_controls",
            Some(&admin),
            json!({"ResourceID":"c1","Type":1,"Users":[bob]}),
        )
        .await;
        let (_, cs) = call(&app, "GET", &d("containers/json"), Some(&bt), json!({})).await;
        assert_eq!(ids(&cs), ["c1"]);
        assert_eq!(
            cs[0]["Rdockr"]["ResourceControl"]["UserAccesses"][0]["UserId"],
            bob
        );
        let (_, cs) = call(&app, "GET", &d("containers/json"), Some(&et), json!({})).await;
        assert_eq!(cs, json!([]));
        assert_eq!(
            call(
                &app,
                "POST",
                &d("containers/c1/start"),
                Some(&bt),
                json!({})
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &d("v1.41/containers/c1/start"),
                Some(&bt),
                json!({})
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        for (m, p) in [
            ("POST", "containers/c2/start"),
            ("POST", "containers/c1/start"),
            ("POST", "containers/zz/start"),
            ("DELETE", "containers/c1"),
        ] {
            assert_eq!(
                call(&app, m, &d(p), Some(&et), json!({})).await.0,
                StatusCode::FORBIDDEN,
                "eve {m} {p}"
            );
        }
        for (m, p) in [
            ("GET", "events"),
            ("GET", "system/df"),
            ("POST", "containers/prune"),
            ("GET", "containers/c1/../c2/json"),
        ] {
            let st_ = call(&app, m, &d(p), Some(&bt), json!({})).await.0;
            assert!(
                st_ == StatusCode::FORBIDDEN || st_ == StatusCode::BAD_REQUEST,
                "bob {m} {p}: {st_}"
            );
        }

        // A noncanonical, otherwise harmless option is rejected at the proxy.
        assert_eq!(
            call(
                &app,
                "POST",
                &d("volumes/create"),
                Some(&bt),
                json!({"name": "ordinary-test-volume"}),
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );

        // Create: dangerous settings are refused, a plain container gets a private control.
        for hc in [
            json!({"Privileged": true}),
            json!({"Binds": ["/var/run/docker.sock:/s"]}),
            json!({"NetworkMode": "privnet"}),
            json!({"Links": ["c2:db"]}),
            json!({"MaskedPaths": []}),
            json!({"Runtime": "runc"}),
            json!({"CgroupParent": "/x"}),
            json!({"Mounts": [{"Type": "bind", "Source": "/", "Target": "/h"}]}),
            json!({"PidMode": "host"}),
            json!({"CapAdd": ["SYS_ADMIN"]}),
            json!({"Devices": [{"PathOnHost": "/dev/sda"}]}),
            json!({"Binds": ["v2:/data"]}),
            json!({"NetworkMode": "container:c2"}),
            json!({"VolumesFrom": ["c2"]}),
        ] {
            let (st_, _) = call(
                &app,
                "POST",
                &d("containers/create"),
                Some(&bt),
                json!({"Image":"x","HostConfig": hc.clone()}),
            )
            .await;
            assert_eq!(st_, StatusCode::FORBIDDEN, "{hc}");
        }
        let (st_, c) = call(
            &app,
            "POST",
            &d("containers/create?name=n"),
            Some(&bt),
            json!({"Image":"x","HostConfig":{"Binds":["fresh:/data"]}}),
        )
        .await;
        assert_eq!(st_, StatusCode::CREATED);
        assert_eq!(c["Rdockr"]["ResourceControl"]["ResourceId"], "new1");
        assert_eq!(
            call(
                &app,
                "POST",
                &d("containers/new1/start"),
                Some(&bt),
                json!({})
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &d("containers/new1/start"),
                Some(&et),
                json!({})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        // Volumes use "<name>_<engine id>" as resource id.
        let (st_, v) = call(
            &app,
            "POST",
            &d("volumes/create"),
            Some(&et),
            json!({"Name":"v3"}),
        )
        .await;
        assert_eq!(
            (st_, &v["ResourceID"]),
            (StatusCode::CREATED, &json!("v3_ENG"))
        );
        let (st_, _) = call(
            &app,
            "POST",
            &d("volumes/create"),
            Some(&et),
            json!({"Name":"v1"}),
        )
        .await;
        assert_eq!(
            st_,
            StatusCode::CONFLICT,
            "creating an existing volume must not claim it"
        );
        let (_, vs) = call(&app, "GET", &d("volumes"), Some(&et), json!({})).await;
        assert_eq!(vs["Volumes"], json!([]));
        assert_eq!(
            call(
                &app,
                "POST",
                &d("volumes/create"),
                Some(&et),
                json!({"Name":"b","DriverOpts":{"device":"/"}})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // Sharing c1 with the team lets eve in; deleting it drops the control.
        let rcs = crate::db::list(&st.db.lock().unwrap(), access::RESOURCE_CONTROLS).unwrap();
        let c1 = rcs.iter().find(|r| r["ResourceId"] == "c1").unwrap()["Id"].clone();
        call(
            &app,
            "PUT",
            &format!("/api/resource_controls/{c1}"),
            Some(&bt),
            json!({"Users":[bob],"Teams":[]}),
        )
        .await;
        call(
            &app,
            "PUT",
            &format!("/api/resource_controls/{c1}"),
            Some(&admin),
            json!({"Users":[bob],"Teams":[team]}),
        )
        .await;
        let (_, cs) = call(&app, "GET", &d("containers/json"), Some(&et), json!({})).await;
        assert_eq!(ids(&cs), ["c1"]);
        assert_eq!(
            call(&app, "DELETE", &d("containers/c1"), Some(&et), json!({}))
                .await
                .0,
            StatusCode::NO_CONTENT
        );
        let (_, cs) = call(&app, "GET", &d("containers/json"), Some(&bt), json!({})).await;
        assert_eq!(cs, json!([]), "control removed with the container");

        // Swarm secrets (and configs) are filtered and decorated by their `ID`.
        let (_, ss) = call(&app, "GET", &d("secrets"), Some(&bt), json!({})).await;
        assert_eq!(ss, json!([]));
        call(
            &app,
            "POST",
            "/api/resource_controls",
            Some(&admin),
            json!({"ResourceID":"s1","Type":5,"Users":[bob]}),
        )
        .await;
        let (_, ss) = call(&app, "GET", &d("secrets"), Some(&bt), json!({})).await;
        assert_eq!(ss[0]["ID"], "s1");
        assert_eq!(ss.as_array().unwrap().len(), 1);
        assert_eq!(ss[0]["Rdockr"]["ResourceControl"]["Type"], 5);

        // Removing bob from the environment cuts him off.
        call(
            &app,
            "PUT",
            &format!("/api/endpoints/{eid}"),
            Some(&admin),
            json!({"UserAccessPolicies": {}}),
        )
        .await;
        assert_eq!(
            call(
                &app,
                "POST",
                &d("containers/new1/start"),
                Some(&bt),
                json!({})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }
}
