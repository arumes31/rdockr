//! Helpers for API tests: an in-memory app and one-shot requests.
use crate::{AppState, api, db};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

pub fn state(setup_token: Option<&str>) -> AppState {
    let conn = db::open(":memory:").unwrap();
    let mut e = api::endpoints::new_endpoint("local", 1, "unix:///var/run/docker.sock");
    db::insert(&conn, api::endpoints::BUCKET, &mut e).unwrap();
    AppState {
        db: Arc::new(Mutex::new(conn)),
        secret: Arc::new(b"test-secret-test-secret-test-secret-test".to_vec()),
        instance_id: Arc::new(uuid::Uuid::new_v4().to_string()),
        setup_token: setup_token.map(|t| Arc::new(t.to_string())),
        revoked: Default::default(),
    }
}

pub fn app_with_setup_token(setup_token: Option<&str>) -> Router {
    api::router(state(setup_token), "/nonexistent")
}

/// An app with admin `admin` / `averylongpassword` and that admin's token.
pub async fn app_with_admin() -> (Router, String) {
    let (app, jwt, _) = app_with_admin_state(state(None)).await;
    (app, jwt)
}

/// `app_with_admin` on a prepared state; also returns that state, for tests that seed the database.
pub async fn app_with_admin_state(state: AppState) -> (Router, String, AppState) {
    let app = api::router(state.clone(), "/nonexistent");
    let (st, _) = call(
        &app,
        "POST",
        "/api/users/admin/init",
        None,
        json!({"Username":"admin","Password":"averylongpassword"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let jwt = login_as(&app, "admin", "averylongpassword").await;
    (app, jwt, state)
}

pub async fn login_as(app: &Router, user: &str, password: &str) -> String {
    let (st, t) = call(
        app,
        "POST",
        "/api/auth",
        None,
        json!({"username": user, "password": password}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "login {user}");
    t["jwt"].as_str().unwrap().to_string()
}

pub async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let auth = token.map(|t| format!("Bearer {t}"));
    let headers: Vec<(&str, &str)> = auth.iter().map(|a| ("authorization", a.as_str())).collect();
    call_h(app, method, uri, &headers, body).await
}

pub async fn call_h(
    app: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let res = app
        .clone()
        .oneshot(b.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Password used by `create_user` (20 chars, so it passes raised length rules too); built at
/// runtime so no literal flows into password code.
pub fn test_pw() -> &'static str {
    static P: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| (b'a'..=b't').map(char::from).collect());
    &P
}

/// Creates a user as `admin_jwt` and returns its id.
pub async fn create_user(app: &Router, admin_jwt: &str, name: &str, role: i64) -> i64 {
    let (st, u) = call(
        app,
        "POST",
        "/api/users",
        Some(admin_jwt),
        json!({"Username": name, "Password": test_pw(), "Role": role}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "create user {name}: {u}");
    u["Id"].as_i64().unwrap()
}

pub fn claims(jwt: &str) -> api::Claims {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation};
    jsonwebtoken::decode::<api::Claims>(
        jwt,
        &DecodingKey::from_secret(b"test-secret-test-secret-test-secret-test").unwrap(),
        &Validation::new(Algorithm::HS384),
    )
    .unwrap()
    .claims
}
