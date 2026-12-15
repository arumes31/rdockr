//! App templates (`/api/templates`): rdockr's built-in list, or a JSON file at a configured
//! URL; and custom templates
//! (`/api/custom_templates`) stored under `<data>/custom_templates/<id>/`.
use super::{ApiResult, Claims, bad_request, forbidden, internal, not_found};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::{Multipart, Path, State},
    http::StatusCode,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const BUCKET: &str = "custom_templates";
/// The built-in app templates, served unless a templates URL is configured.
const BUILTIN_TEMPLATES: &str = include_str!("templates.json");
const ENTRY_POINT: &str = "docker-compose.yml";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/templates", get(app_templates))
        .route("/api/custom_templates", get(list))
        .route("/api/custom_templates/create/string", post(create_string))
        .route("/api/custom_templates/create/file", post(create_file))
        .route(
            "/api/custom_templates/{id}",
            get(get_one).put(update).delete(remove),
        )
        .route("/api/custom_templates/{id}/file", get(file))
}

static CACHE: Mutex<Option<(Instant, String, Value)>> = Mutex::new(None);
/// The last failed fetch: not retried for a minute.
static FAILED: Mutex<Option<(Instant, String)>> = Mutex::new(None);
const MAX_TEMPLATES_BYTES: usize = 5 << 20;

/// The app templates: built in, or the file at the `TemplatesURL` setting (else
/// `RDOCKR_TEMPLATES_URL`), cached for an hour (offline, an empty list).
async fn app_templates(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    let set = super::settings::load(&s.db.lock().unwrap())?;
    let url = set["TemplatesURL"]
        .as_str()
        .filter(|u| !u.is_empty())
        .map(String::from)
        .or_else(|| std::env::var("RDOCKR_TEMPLATES_URL").ok());
    let Some(url) = url else {
        return Ok(Json(
            serde_json::from_str(BUILTIN_TEMPLATES).expect("valid templates.json"),
        ));
    };
    if let Some((at, u, v)) = CACHE.lock().unwrap().as_ref()
        && *u == url
        && at.elapsed() < Duration::from_secs(3600)
    {
        return Ok(Json(v.clone()));
    }
    Ok(Json(load_templates(&url).await))
}

async fn load_templates(url: &str) -> Value {
    let recently_failed = FAILED
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|(at, u)| u == url && at.elapsed() < Duration::from_secs(60));
    let fetched = if recently_failed {
        None
    } else {
        let v = fetch(url).await;
        if v.is_none() {
            *FAILED.lock().unwrap() = Some((Instant::now(), url.to_string()));
        }
        v
    };
    match fetched {
        Some(v) => {
            *CACHE.lock().unwrap() = Some((Instant::now(), url.to_string(), v.clone()));
            v
        }
        // Offline: the last good copy, however old, else an empty list.
        None => CACHE
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(_, u, _)| u == url)
            .map(|(_, _, v)| v.clone())
            .unwrap_or_else(|| json!({"version": "3", "templates": []})),
    }
}

async fn fetch(url: &str) -> Option<Value> {
    let c = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .ok()?;
    let mut res = c.get(url).send().await.ok()?.error_for_status().ok()?;
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.ok()? {
        if body.len() + chunk.len() > MAX_TEMPLATES_BYTES {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    let v: Value = serde_json::from_slice(&body).ok()?;
    v["templates"].is_array().then_some(v)
}

fn template_not_found() -> super::ApiError {
    not_found("Unable to find a custom template with this identifier")
}

fn dir(id: i64) -> std::path::PathBuf {
    super::data_dir()
        .join("custom_templates")
        .join(id.to_string())
}

async fn list(State(s): State<AppState>) -> ApiResult<Json<Vec<Value>>> {
    // shortcut: every user sees every custom template until resource controls land (Phase 3).
    Ok(Json(db::list(&s.db.lock().unwrap(), BUCKET)?))
}

async fn get_one(State(s): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    db::get(&s.db.lock().unwrap(), BUCKET, id)?
        .ok_or_else(template_not_found)
        .map(Json)
}

/// Copies the client-editable fields from `p`.
fn apply(t: &mut Value, p: &Value) {
    for k in [
        "Title",
        "Description",
        "Note",
        "Logo",
        "Platform",
        "Type",
        "Variables",
        "EdgeTemplate",
        "IsComposeFormat",
    ] {
        if let Some(v) = p.get(k).filter(|v| !v.is_null()) {
            t[k] = v.clone();
        }
    }
}

fn validate(t: &Value) -> ApiResult<()> {
    if t["Title"].as_str().unwrap_or("").trim().is_empty() {
        return Err(bad_request("Invalid custom template title"));
    }
    if t["Description"].as_str().unwrap_or("").trim().is_empty() {
        return Err(bad_request("Invalid custom template description"));
    }
    if !(1..=2).contains(&t["Platform"].as_i64().unwrap_or(0)) {
        return Err(bad_request("Invalid custom template platform"));
    }
    if !(1..=3).contains(&t["Type"].as_i64().unwrap_or(0)) {
        return Err(bad_request("Invalid custom template type"));
    }
    Ok(())
}

fn create(s: &AppState, c: &Claims, p: &Value, content: &[u8]) -> ApiResult<Json<Value>> {
    if content.is_empty() {
        return Err(bad_request("Invalid file content"));
    }
    let mut t = json!({"Title": "", "Description": "", "ProjectPath": "", "EntryPoint": ENTRY_POINT,
        "CreatedByUserId": c.id, "Note": "", "Platform": 1, "Logo": "", "Type": 2,
        "ResourceControl": null, "Variables": null, "GitConfig": null, "IsComposeFormat": false,
        "EdgeTemplate": false});
    apply(&mut t, p);
    validate(&t)?;
    let conn = s.db.lock().unwrap();
    if db::list(&conn, BUCKET)?
        .iter()
        .any(|x| x["Title"] == t["Title"])
    {
        return Err(super::err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Template name must be unique",
            "Template name must be unique",
        ));
    }
    let id = db::insert(&conn, BUCKET, &mut t)?;
    let d = dir(id);
    let written =
        std::fs::create_dir_all(&d).and_then(|_| std::fs::write(d.join(ENTRY_POINT), content));
    if let Err(e) = written {
        db::delete(&conn, BUCKET, id)?;
        return Err(internal(e));
    }
    t["ProjectPath"] = d.to_string_lossy().into();
    db::put(&conn, BUCKET, id, &t)?;
    Ok(Json(t))
}

async fn create_string(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    create(
        &s,
        &c,
        &p,
        p["FileContent"].as_str().unwrap_or("").as_bytes(),
    )
}

async fn create_file(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    form: Multipart,
) -> ApiResult<Json<Value>> {
    let f = super::read_form(form).await?;
    let text =
        |k: &str| String::from_utf8_lossy(f.get(k).map(Vec::as_slice).unwrap_or(b"")).to_string();
    let num = |k: &str| {
        text(k)
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or(Value::Null)
    };
    let p = json!({"Title": text("Title"), "Description": text("Description"), "Note": text("Note"),
        "Logo": text("Logo"), "Platform": num("Platform"), "Type": num("Type"),
        "Variables": serde_json::from_str::<Value>(&text("Variables")).unwrap_or(Value::Null)});
    create(&s, &c, &p, f.get("File").map(Vec::as_slice).unwrap_or(b""))
}

/// Admins and the template's creator may change it.
fn load_owned(conn: &db::Db, c: &Claims, id: i64) -> ApiResult<Value> {
    let t = db::get(conn, BUCKET, id)?.ok_or_else(template_not_found)?;
    if !c.is_admin() && t["CreatedByUserId"] != c.id {
        return Err(forbidden());
    }
    Ok(t)
}

async fn update(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    let conn = s.db.lock().unwrap();
    let mut t = load_owned(&conn, &c, id)?;
    apply(&mut t, &p);
    validate(&t)?;
    let content = p["FileContent"].as_str().unwrap_or("");
    if content.is_empty() {
        return Err(bad_request("Invalid file content"));
    }
    std::fs::write(dir(id).join(ENTRY_POINT), content).map_err(internal)?;
    db::put(&conn, BUCKET, id, &t)?;
    Ok(Json(t))
}

async fn remove(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let conn = s.db.lock().unwrap();
    load_owned(&conn, &c, id)?;
    db::delete(&conn, BUCKET, id)?;
    let _ = std::fs::remove_dir_all(dir(id));
    Ok(StatusCode::NO_CONTENT)
}

async fn file(State(s): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let t = db::get(&s.db.lock().unwrap(), BUCKET, id)?.ok_or_else(template_not_found)?;
    let entry = t["EntryPoint"].as_str().unwrap_or(ENTRY_POINT);
    let content = std::fs::read_to_string(dir(id).join(entry)).map_err(internal)?;
    Ok(Json(json!({"FileContent": content})))
}

#[cfg(test)]
mod tests {
    use crate::api::testutil::*;
    use axum::http::StatusCode;
    use serde_json::json;

    #[tokio::test]
    async fn custom_template_crud() {
        let (app, jwt) = app_with_admin().await;
        let yml = "services:\n  a:\n    image: nginx\n";
        let body = json!({"Title":"ct","Description":"d","Platform":1,"Type":2,"FileContent":yml});
        let (st, t) = call(
            &app,
            "POST",
            "/api/custom_templates/create/string",
            Some(&jwt),
            body,
        )
        .await;
        assert_eq!(
            (st, t["Id"].as_i64(), t["EntryPoint"].as_str()),
            (StatusCode::OK, Some(1), Some("docker-compose.yml"))
        );
        let (_, f) = call(
            &app,
            "GET",
            "/api/custom_templates/1/file",
            Some(&jwt),
            json!({}),
        )
        .await;
        assert_eq!(f["FileContent"], yml);
        let upd = json!({"Title":"ct2","Description":"d","Platform":1,"Type":2,"FileContent":"x"});
        let (st, t) = call(&app, "PUT", "/api/custom_templates/1", Some(&jwt), upd).await;
        assert_eq!((st, t["Title"].as_str()), (StatusCode::OK, Some("ct2")));
        let (_, f) = call(
            &app,
            "GET",
            "/api/custom_templates/1/file",
            Some(&jwt),
            json!({}),
        )
        .await;
        assert_eq!(f["FileContent"], "x");
        let bad = json!({"Title":"","Description":"d","Platform":1,"Type":2,"FileContent":"x"});
        let st = call(
            &app,
            "POST",
            "/api/custom_templates/create/string",
            Some(&jwt),
            bad,
        )
        .await
        .0;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let st = call(
            &app,
            "DELETE",
            "/api/custom_templates/1",
            Some(&jwt),
            json!({}),
        )
        .await
        .0;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn app_templates_fail_soft() {
        let v = super::load_templates("http://127.0.0.1:1/none.json").await;
        assert_eq!(v, json!({"version":"3","templates":[]}));
    }

    #[tokio::test]
    async fn app_templates_capped_and_negative_cached() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/big.json", l.local_addr().unwrap());
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            // Valid JSON with a real template, padded past the cap: only the size rejects it.
            let pad = " ".repeat(super::MAX_TEMPLATES_BYTES);
            let big = format!(r#"{{"version":"3","templates":[{{"title":"t"}}]{pad}}}"#);
            while let Ok((mut c, _)) = l.accept().await {
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = c.read(&mut [0; 1024]).await;
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", big.len());
                let _ = c.write_all(head.as_bytes()).await;
                let _ = c.write_all(big.as_bytes()).await;
            }
        });
        let empty = json!({"version":"3","templates":[]});
        assert_eq!(super::load_templates(&url).await, empty);
        assert_eq!(super::load_templates(&url).await, empty);
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "refetched"
        );
    }

    #[test]
    fn builtin_templates_parse() {
        let v: serde_json::Value = serde_json::from_str(super::BUILTIN_TEMPLATES).unwrap();
        assert_eq!(v["templates"].as_array().unwrap().len(), 10);
    }
}
