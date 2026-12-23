//! `/api/registries` and the registry credentials rdockr injects into image pulls and pushes.
use super::{ApiResult, Claims, bad_request, err, not_found, require_admin};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    routing::get,
};
use base64::{Engine, engine::general_purpose};
use serde_json::{Value, json};

pub const BUCKET: &str = "registries";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/registries", get(list).post(create))
        .route(
            "/api/registries/{id}",
            get(get_one).put(update).delete(remove),
        )
}

fn registry_not_found() -> super::ApiError {
    not_found("Unable to find a registry with this identifier")
}

/// The registry without its secrets.
pub fn public(mut r: Value) -> Value {
    if let Some(o) = r.as_object_mut() {
        o.remove("Password");
        o.remove("AccessToken");
    }
    if let Some(m) = r["ManagementConfiguration"].as_object_mut() {
        m.insert("Password".into(), "".into());
    }
    r
}

async fn list(State(s): State<AppState>) -> ApiResult<Json<Vec<Value>>> {
    // shortcut: every logged-in user sees every registry (without secrets) until RBAC lands.
    let all = db::list(&s.db.lock().unwrap(), BUCKET)?;
    Ok(Json(all.into_iter().map(public).collect()))
}

async fn get_one(State(s): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let r = db::get(&s.db.lock().unwrap(), BUCKET, id)?.ok_or_else(registry_not_found)?;
    Ok(Json(public(r)))
}

const EDITABLE: [&str; 9] = [
    "Name",
    "URL",
    "BaseURL",
    "Authentication",
    "Username",
    "Password",
    "Gitlab",
    "Quay",
    "Github",
];

fn check_unique(conn: &db::Db, name: &str, except: i64) -> ApiResult<()> {
    if db::list(conn, BUCKET)?
        .iter()
        .any(|r| r["Name"] == name && r["Id"] != except)
    {
        return Err(err(
            StatusCode::CONFLICT,
            "Another registry with the same name already exists",
            "Another registry with the same name already exists",
        ));
    }
    Ok(())
}

async fn create(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let name = p["Name"].as_str().unwrap_or("").trim().to_string();
    if name.is_empty() {
        return Err(bad_request("Invalid registry name"));
    }
    if p["URL"].as_str().unwrap_or("").is_empty() {
        return Err(bad_request("Invalid registry URL"));
    }
    if !(1..=8).contains(&p["Type"].as_i64().unwrap_or(0)) {
        return Err(bad_request("Invalid registry type"));
    }
    if p["Authentication"] == true
        && (p["Username"].as_str().unwrap_or("").is_empty()
            || p["Password"].as_str().unwrap_or("").is_empty())
    {
        return Err(bad_request(
            "invalid credentials. Username and password must be specified when authentication is enabled",
        ));
    }
    let mut r = json!({
        "Type": p["Type"], "Name": name, "URL": "", "BaseURL": "", "Authentication": false,
        "Username": "", "Password": "",
        "ManagementConfiguration": {"Type": 0, "Authentication": false, "Username": "", "Password": "",
            "TLSConfig": {"TLS": false, "TLSSkipVerify": false}, "Ecr": {"Region": ""}},
        "Gitlab": {"ProjectId": 0, "InstanceURL": "", "ProjectPath": ""},
        "Github": {"UseOrganisation": false, "OrganisationName": ""},
        "Quay": {"OrganisationName": ""}, "Ecr": {"Region": ""},
        "RegistryAccesses": {}, "UserAccessPolicies": null, "TeamAccessPolicies": null,
        "AuthorizedUsers": null, "AuthorizedTeams": null
    });
    apply(&mut r, &p);
    let conn = s.db.lock().unwrap();
    check_unique(&conn, &name, 0)?;
    db::insert(&conn, BUCKET, &mut r)?;
    Ok(Json(public(r)))
}

/// Copies the editable fields; trims `Name` and clears stored `Password` if `URL` changes
/// without supplying a new password.
fn apply(r: &mut Value, p: &Value) {
    let prev_url = r["URL"].clone();
    let supplied_pw = p["Password"].as_str().is_some_and(|s| !s.is_empty());
    for k in EDITABLE {
        match p.get(k) {
            Some(Value::String(v)) if k == "Password" && v.is_empty() => {}
            Some(Value::String(v)) if k == "Name" => r[k] = v.trim().into(),
            Some(v) if !v.is_null() => r[k] = v.clone(),
            _ => {}
        }
    }
    if !supplied_pw && r["URL"] != prev_url {
        r["Password"] = "".into();
    }
    if r["Authentication"] != true {
        r["Username"] = "".into();
        r["Password"] = "".into();
    }
}

async fn update(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = db::get(&conn, BUCKET, id)?.ok_or_else(registry_not_found)?;
    apply(&mut r, &p);
    let name = r["Name"].as_str().unwrap_or("").trim().to_string();
    if name.is_empty() {
        return Err(bad_request("Invalid registry name"));
    }
    if r["URL"].as_str().unwrap_or("").trim().is_empty() {
        return Err(bad_request("Invalid registry URL"));
    }
    if r["Authentication"] == true
        && (r["Username"].as_str().unwrap_or("").is_empty()
            || r["Password"].as_str().unwrap_or("").is_empty())
    {
        return Err(bad_request(
            "invalid credentials. Username and password must be specified when authentication is enabled",
        ));
    }
    check_unique(&conn, &name, id)?;
    db::put(&conn, BUCKET, id, &r)?;
    Ok(Json(public(r)))
}

async fn remove(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_admin(&c)?;
    if db::delete(&s.db.lock().unwrap(), BUCKET, id)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(registry_not_found())
    }
}

/// Registry credentials are only injected for admins: non-admins may pull through the proxy
/// and there is no per-user registry access, so a `registryId` from them is refused (403).
/// On image pull (`images/create`) and push, the frontend sends
/// `X-Registry-Auth: base64({"registryId": N})`; this replaces it with the registry's
/// credentials. `{}` drops the header; a header without `registryId` passes unchanged.
pub fn decorate_auth(
    s: &AppState,
    c: &Claims,
    method: &str,
    path: &str,
    h: &mut HeaderMap,
) -> ApiResult<()> {
    let path = super::docker_access::strip_api_version(path);
    if !(path == "images/create" || (method == "POST" && path.ends_with("/push"))) {
        return Ok(());
    }
    let Some(orig) = h.get("x-registry-auth") else {
        return Ok(());
    };
    let decoded = general_purpose::STANDARD
        .decode(orig.as_bytes())
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(orig.as_bytes()))
        .or_else(|_| general_purpose::URL_SAFE.decode(orig.as_bytes()))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(orig.as_bytes()))
        .map_err(|e| bad_request(&format!("Invalid X-Registry-Auth header: {e}")))?;
    let v: Value = serde_json::from_slice(&decoded)
        .map_err(|e| bad_request(&format!("Invalid X-Registry-Auth header: {e}")))?;
    if v == json!({}) {
        h.remove("x-registry-auth");
        return Ok(());
    }
    let Some(id) = v.get("registryId").and_then(Value::as_i64) else {
        return Ok(());
    };
    if id != 0 {
        require_admin(c)?;
    }
    let auth = if id == 0 {
        json!({"username": "", "password": "", "serveraddress": "docker.io"})
    } else {
        // An unknown registry yields empty credentials.
        let r = db::get(&s.db.lock().unwrap(), BUCKET, id)?.unwrap_or(json!({}));
        json!({
            "username": r["Username"].as_str().unwrap_or(""),
            "password": r["Password"].as_str().unwrap_or(""),
            "serveraddress": r["URL"].as_str().unwrap_or(""),
        })
    };
    let enc = general_purpose::URL_SAFE.encode(auth.to_string());
    h.insert(
        "x-registry-auth",
        HeaderValue::from_str(&enc).map_err(super::internal)?,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;
    use serde_json::json;

    #[tokio::test]
    async fn crud_hides_password_and_injects_auth() {
        let (app, jwt) = app_with_admin().await;
        let body = json!({"Name":"r1","Type":3,"URL":"reg.example.com","Authentication":true,"Username":"u","Password":"secret"});
        let (st, r) = call(&app, "POST", "/api/registries", Some(&jwt), body.clone()).await;
        assert_eq!(st, StatusCode::OK);
        assert!(r.get("Password").is_none());
        assert_eq!(r["Username"], "u");
        let (st, _) = call(&app, "POST", "/api/registries", Some(&jwt), body).await;
        assert_eq!(st, StatusCode::CONFLICT);
        let (st, r) = call(
            &app,
            "PUT",
            "/api/registries/1",
            Some(&jwt),
            json!({"Name":"r2","Password":""}),
        )
        .await;
        assert_eq!((st, r["Name"].as_str()), (StatusCode::OK, Some("r2")));
        let (_, l) = call(&app, "GET", "/api/registries", Some(&jwt), json!({})).await;
        assert!(!l.to_string().contains("secret"));

        let s = state(None);
        let admin = claims(&jwt);
        let mut reg =
            json!({"Name":"r","URL":"reg.example.com","Username":"u","Password":"secret"});
        db::insert(&s.db.lock().unwrap(), BUCKET, &mut reg).unwrap();
        let mut h = HeaderMap::new();
        let hdr = general_purpose::STANDARD.encode(r#"{"registryId":1}"#);
        h.insert("x-registry-auth", hdr.parse().unwrap());
        decorate_auth(&s, &admin, "POST", "/v1.41/images/create", &mut h).unwrap();
        let out: Value = serde_json::from_slice(
            &general_purpose::URL_SAFE
                .decode(h["x-registry-auth"].as_bytes())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            out,
            json!({"username":"u","password":"secret","serveraddress":"reg.example.com"})
        );
        h.insert(
            "x-registry-auth",
            general_purpose::STANDARD.encode("{}").parse().unwrap(),
        );
        decorate_auth(&s, &admin, "POST", "images/create", &mut h).unwrap();
        assert!(h.get("x-registry-auth").is_none());
        // Other paths are left alone.
        h.insert("x-registry-auth", "garbage".parse().unwrap());
        decorate_auth(&s, &admin, "GET", "containers/json", &mut h).unwrap();
        assert_eq!(h["x-registry-auth"], "garbage");
        // A standard user cannot have stored credentials sent to the registry it names.
        let user = Claims { role: 2, ..admin };
        h.insert("x-registry-auth", hdr.parse().unwrap());
        let e = decorate_auth(&s, &user, "POST", "images/create", &mut h).unwrap_err();
        assert_eq!(e.status, StatusCode::FORBIDDEN);
        assert_eq!(h["x-registry-auth"], hdr.as_str());
    }
}
