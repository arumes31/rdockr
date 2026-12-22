//! Activity log (`GET /api/rdockr/activity`, admin).
//! Records logins, logouts and every mutating authenticated call: time, user, method, path
//! (no query, no body) and status.
use super::{ApiResult, Claims, now_secs, require_admin};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::{Request, State},
    http::Method,
    middleware::Next,
    response::Response,
    routing::get,
};
use serde_json::{Value, json};

pub const BUCKET: &str = "rdockr_activity";
/// Entries kept; older ones are dropped as new ones arrive.
const KEEP: i64 = 1000;

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/rdockr/activity", get(list))
}

/// The first 128 chars of `s`, so a huge username or path cannot bloat the log.
fn cap(s: &str) -> &str {
    s.char_indices().nth(128).map_or(s, |(i, _)| &s[..i])
}

/// `cap`, plus a short digest of the whole path when cut, so distinct paths stay distinct.
fn cap_path(p: &str) -> String {
    let c = cap(p);
    if c.len() == p.len() {
        return p.to_string();
    }
    let d = <sha2::Sha256 as sha2::Digest>::digest(p.as_bytes());
    let h: String = d[..6].iter().map(|b| format!("{b:02x}")).collect();
    format!("{c}~{h}")
}

pub fn record(s: &AppState, username: &str, action: &str, path: &str, status: u16) {
    let (username, path) = (cap(username), cap_path(path));
    let mut e = json!({ "Timestamp": now_secs(), "Username": username, "Action": action,
        "Path": path, "Status": status });
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    // Losing an audit line must not fail the request it describes.
    if let Ok(id) = db::insert(&conn, BUCKET, &mut e)
        && id > KEEP
    {
        let _ = conn.execute(
            "DELETE FROM objects WHERE bucket=?1 AND id<=?2",
            rusqlite::params![BUCKET, id - KEEP],
        );
    }
}

/// Middleware inside `require_auth`: logs non-GET calls once they have an answer.
/// Long-running stack deploys detach themselves inside their handlers so client disconnects
/// do not leak arbitrary writes (such as image pulls).
pub async fn track(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let m = req.method().clone();
    if [Method::GET, Method::HEAD, Method::OPTIONS].contains(&m) {
        return next.run(req).await;
    }
    let user = req.extensions().get::<Claims>().map(|c| c.username.clone());
    let path = req.uri().path().to_string();
    let res = next.run(req).await;
    let status = res.status().as_u16();
    record(&s, &user.unwrap_or_default(), m.as_str(), &path, status);
    res
}

async fn list(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let mut v = db::list(&s.db.lock().unwrap_or_else(|e| e.into_inner()), BUCKET)?;
    v.sort_by_key(|e| std::cmp::Reverse(e["Id"].as_i64().unwrap_or_default()));
    Ok(Json(v.into()))
}

#[cfg(test)]
mod tests {
    use crate::api::testutil::*;
    use axum::http::StatusCode;
    use serde_json::json;

    #[test]
    fn long_paths_keep_a_digest() {
        let (a, b) = ("/x".repeat(100) + "a", "/x".repeat(100) + "b");
        assert_ne!(super::cap_path(&a), super::cap_path(&b));
        assert_eq!(super::cap_path("/short"), "/short");
    }

    #[tokio::test]
    async fn records_logins_and_writes() {
        let (app, admin) = app_with_admin().await;
        create_user(&app, &admin, "bob", 2).await;
        let bt = login_as(&app, "bob", test_pw()).await;
        let (st, _) = call(
            &app,
            "POST",
            "/api/auth",
            None,
            json!({"username":"bob","password":"wrong-password"}),
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        call(&app, "GET", "/api/users", Some(&admin), json!({})).await;
        call(&app, "POST", "/api/auth/logout", Some(&bt), json!({})).await;
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/rdockr/activity",
                Some(&login_as(&app, "bob", test_pw()).await),
                json!({})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (st, log) = call(&app, "GET", "/api/rdockr/activity", Some(&admin), json!({})).await;
        assert_eq!(st, StatusCode::OK);
        let rows: Vec<String> = log
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                format!(
                    "{} {} {} {}",
                    e["Username"].as_str().unwrap(),
                    e["Action"].as_str().unwrap(),
                    e["Path"].as_str().unwrap(),
                    e["Status"]
                )
            })
            .collect();
        // Newest first; GETs are not logged; no passwords anywhere.
        assert!(
            rows.contains(&"admin POST /api/users 200".to_string()),
            "{rows:?}"
        );
        assert!(
            rows.contains(&"bob login /api/auth 200".to_string()),
            "{rows:?}"
        );
        assert!(
            rows.contains(&"bob login failed /api/auth 422".to_string()),
            "{rows:?}"
        );
        assert!(
            rows.contains(&"bob logout /api/auth/logout 204".to_string()),
            "{rows:?}"
        );
        assert!(!rows.iter().any(|r| r.contains("GET")), "{rows:?}");
        assert!(
            !log.to_string().contains("wrong-password") && !log.to_string().contains(test_pw())
        );
        assert!(log[0]["Id"].as_i64() > log[1]["Id"].as_i64());
    }

    #[test]
    fn cap_is_char_safe() {
        assert_eq!(super::cap("abc"), "abc");
        let long = "é".repeat(200);
        assert_eq!(super::cap(&long).chars().count(), 128);
    }
}
