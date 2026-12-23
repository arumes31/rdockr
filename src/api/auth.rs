use super::{
    ApiResult, Claims, bad_request, cookie_value, err, internal, now_secs, settings, users,
};
use crate::AppState;
use crate::db;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use tokio::sync::Semaphore;

pub const COOKIE: &str = "rdockr_api_key";
pub const SETUP_TOKEN_HEADER: &str = "X-Setup-Token";
const MAX_REVOKED: usize = 50_000;
const MAX_RATE_KEYS: usize = 10_000;
const LOGIN_WINDOW_SECS: u64 = 60;
const LOGIN_MAX_FAILS: usize = 20;
const AUDIT_FAIL_INTERVAL_SECS: u64 = 10;

static BCRYPT_PERMITS: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(8));
static FAIL_LIMITER: LazyLock<Mutex<HashMap<String, Vec<u64>>>> = LazyLock::new(Default::default);
static AUDIT_FAIL_AT: LazyLock<Mutex<HashMap<String, u64>>> = LazyLock::new(Default::default);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/users/admin/check", get(admin_check))
        .route("/api/users/admin/init", post(admin_init))
        .route("/api/auth", post(login))
        .route("/api/auth/logout", post(logout))
}

#[derive(Deserialize)]
pub struct Credentials {
    #[serde(alias = "Username")]
    pub username: String,
    #[serde(alias = "Password")]
    pub password: String,
}

async fn admin_check(State(s): State<AppState>) -> ApiResult<StatusCode> {
    if users::admin_exists(&s.db.lock().unwrap_or_else(|e| e.into_inner()))? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(err(
            StatusCode::NOT_FOUND,
            "No administrator account found inside the database",
            "Object not found inside the database",
        ))
    }
}

/// bcrypt is slow: run it off the async runtime behind a concurrency cap.
pub async fn hash_password(p: &str) -> ApiResult<String> {
    if p.len() > 72 {
        return Err(bad_request("Password must be at most 72 bytes"));
    }
    let _permit = BCRYPT_PERMITS
        .acquire()
        .await
        .map_err(|_| err(StatusCode::TOO_MANY_REQUESTS, "Too many requests", "Busy"))?;
    let p = p.to_string();
    tokio::task::spawn_blocking(move || bcrypt::hash(p, bcrypt::DEFAULT_COST))
        .await
        .map_err(internal)?
        .map_err(internal)
}

/// `bcrypt::verify` off the async runtime behind a concurrency cap; any error counts as a mismatch.
pub async fn verify_password(p: &str, hash: &str) -> bool {
    if hash.is_empty() || p.len() > 72 {
        return false;
    }
    let Ok(_permit) = BCRYPT_PERMITS.acquire().await else {
        return false;
    };
    let (p, hash) = (p.to_string(), hash.to_string());
    tokio::task::spawn_blocking(move || bcrypt::verify(p, &hash).unwrap_or(false))
        .await
        .unwrap_or(false)
}

/// Checks `p` against the configured `InternalAuthSettings.RequiredPasswordLength` and bcrypt's
/// 72-byte limit.
pub fn check_password_rules(c: &db::Db, p: &str) -> ApiResult<()> {
    if p.len() > 72 {
        return Err(bad_request("Password must be at most 72 bytes"));
    }
    if p.chars().count() < settings::required_password_length(c)? {
        return Err(bad_request(
            "Password does not meet the minimum length requirement",
        ));
    }
    Ok(())
}

/// Before the first admin exists, setup calls must carry the token printed at startup.
pub fn check_setup_token(s: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if let Some(expected) = &s.setup_token {
        let given = headers
            .get(SETUP_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !constant_time_eq(given.as_bytes(), expected.as_bytes()) {
            return Err(err(
                StatusCode::UNAUTHORIZED,
                "Invalid or missing setup token. Provide the X-Setup-Token header with the token printed in the server logs at startup.",
                "Invalid or missing setup token",
            ));
        }
    }
    Ok(())
}

async fn admin_init(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(c): Json<Credentials>,
) -> ApiResult<Json<Value>> {
    check_setup_token(&s, &headers)?;
    let name = c.username.trim();
    users::check_username(name)?;
    check_password_rules(&s.db.lock().unwrap_or_else(|e| e.into_inner()), &c.password)?;
    let hash = hash_password(&c.password).await?;
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    // Checked under the same lock as the insert, so two racing inits cannot both win.
    if users::admin_exists(&conn)? {
        return Err(err(
            StatusCode::CONFLICT,
            "Unable to create administrator user",
            "An administrator user already exists",
        ));
    }
    let user = users::create(&conn, name, &hash, 1)?;
    drop(conn);
    super::activity::record(&s, name, "admin init", "/api/users/admin/init", 200);
    Ok(Json(users::public(user)))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn issue_token_with_ttl(
    s: &AppState,
    user: &Value,
    secs: u64,
    scope: &str,
) -> ApiResult<String> {
    let now = now_secs();
    let claims = Claims {
        id: user["Id"].as_i64().unwrap_or_default(),
        username: user["Username"].as_str().unwrap_or_default().into(),
        role: user["Role"].as_i64().unwrap_or(2),
        scope: scope.into(),
        force_change_password: false,
        exp: now.saturating_add(secs),
        iat: now,
        jti: uuid::Uuid::new_v4().to_string(),
        token_gen: user["TokenGen"].as_u64().unwrap_or(0),
    };
    EncodingKey::from_secret(&s.secret)
        .and_then(|k| jsonwebtoken::encode(&Header::new(Algorithm::HS384), &claims, &k))
        .map_err(internal)
}

#[cfg(test)]
pub fn issue_token(s: &AppState, user: &Value) -> ApiResult<String> {
    let st = settings::load(&s.db.lock().unwrap_or_else(|e| e.into_inner()))?;
    let secs = settings::session_secs_from(&st);
    issue_token_with_ttl(s, user, secs, "default")
}

/// `"; Secure"` when ForceSecureCookies is on, else empty.
pub fn secure_flag_from(st: &Value) -> &'static str {
    if st["ForceSecureCookies"] == true {
        "; Secure"
    } else {
        ""
    }
}

pub fn secure_flag(conn: &db::Db) -> ApiResult<&'static str> {
    Ok(secure_flag_from(&settings::load(conn)?))
}

pub fn session_cookie_with_flag(jwt: &str, secs: u64, flag: &str) -> String {
    format!("{COOKIE}={jwt}; Path=/; HttpOnly; SameSite=Strict; Max-Age={secs}{flag}")
}

#[cfg(test)]
pub fn session_cookie(conn: &db::Db, jwt: &str, secs: u64) -> ApiResult<String> {
    Ok(session_cookie_with_flag(jwt, secs, secure_flag(conn)?))
}

fn login_key(instance_id: &str, username: &str) -> String {
    format!("{instance_id}\0{}", username.to_ascii_lowercase())
}

fn rate_limited(instance_id: &str, username: &str, now: u64) -> bool {
    let key = login_key(instance_id, username);
    let m = FAIL_LIMITER.lock().unwrap_or_else(|e| e.into_inner());
    m.get(&key).is_some_and(|ts| {
        ts.iter()
            .filter(|&&t| now.saturating_sub(t) < LOGIN_WINDOW_SECS)
            .count()
            >= LOGIN_MAX_FAILS
    })
}

fn record_login_failure(instance_id: &str, username: &str, now: u64) {
    let key = login_key(instance_id, username);
    let mut m = FAIL_LIMITER.lock().unwrap_or_else(|e| e.into_inner());
    if m.len() >= MAX_RATE_KEYS {
        m.retain(|_, ts| {
            ts.iter()
                .any(|&t| now.saturating_sub(t) < LOGIN_WINDOW_SECS)
        });
        if m.len() >= MAX_RATE_KEYS {
            m.clear();
        }
    }
    let list = m.entry(key).or_default();
    list.retain(|&t| now.saturating_sub(t) < LOGIN_WINDOW_SECS);
    list.push(now);
}

fn clear_login_failures(instance_id: &str, username: &str) {
    let key = login_key(instance_id, username);
    FAIL_LIMITER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
}

fn should_audit_login_failure(instance_id: &str, username: &str, now: u64) -> bool {
    let key = login_key(instance_id, username);
    let mut m = AUDIT_FAIL_AT.lock().unwrap_or_else(|e| e.into_inner());
    if m.len() >= MAX_RATE_KEYS {
        m.retain(|_, &mut t| now.saturating_sub(t) < AUDIT_FAIL_INTERVAL_SECS);
        if m.len() >= MAX_RATE_KEYS {
            m.clear();
        }
    }
    match m.get(&key) {
        Some(&last) if now.saturating_sub(last) < AUDIT_FAIL_INTERVAL_SECS => false,
        _ => {
            m.insert(key, now);
            true
        }
    }
}

async fn login(State(s): State<AppState>, Json(c): Json<Credentials>) -> ApiResult<Response> {
    let now = now_secs();
    if rate_limited(&s.instance_id, &c.username, now) {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed login attempts",
            "Try again later",
        ));
    }
    let res = login_inner(&s, &c).await;
    match &res {
        Ok(r) => {
            clear_login_failures(&s.instance_id, &c.username);
            super::activity::record(&s, &c.username, "login", "/api/auth", r.status().as_u16());
        }
        Err(e) => {
            record_login_failure(&s.instance_id, &c.username, now);
            if should_audit_login_failure(&s.instance_id, &c.username, now) {
                super::activity::record(
                    &s,
                    &c.username,
                    "login failed",
                    "/api/auth",
                    e.status.as_u16(),
                );
            }
        }
    }
    res
}

async fn login_inner(s: &AppState, c: &Credentials) -> ApiResult<Response> {
    let bad = || {
        err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Invalid credentials",
            "Unauthorized",
        )
    };
    let (user, st) = {
        let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
        (users::by_name(&conn, &c.username)?, settings::load(&conn)?)
    };
    // Local-password administrators keep internal break-glass login; demoted users do not.
    let internal = super::extauth::auth_method(&st) == 1
        || user
            .as_ref()
            .is_some_and(|u| u["Role"] == 1 && !u["Password"].as_str().unwrap_or("").is_empty());
    let user = if internal {
        // Unknown or passwordless users still pay for a bcrypt check to avoid timing oracles.
        static DUMMY: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            bcrypt::hash("rdockr-dummy", bcrypt::DEFAULT_COST).unwrap_or_default()
        });
        let stored_hash = user
            .as_ref()
            .and_then(|u| u["Password"].as_str())
            .filter(|h| !h.is_empty())
            .unwrap_or(DUMMY.as_str());
        let ok = verify_password(&c.password, stored_hash).await;
        match user {
            Some(u) if ok && !u["Password"].as_str().unwrap_or("").is_empty() => u,
            _ => return Err(bad()),
        }
    } else {
        super::extauth::external_login(s, &st, user, &c.username, &c.password).await?
    };
    let secs = settings::session_secs_from(&st);
    let flag = secure_flag_from(&st);
    let jwt = issue_token_with_ttl(s, &user, secs, "default")?;
    let cookie = session_cookie_with_flag(&jwt, secs, flag);
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "jwt": jwt }))).into_response())
}

async fn logout(State(s): State<AppState>, headers: HeaderMap) -> Response {
    // Revoke the token server-side too, so a copied token stops working at logout.
    if let Some(c) = decode_headers(&s, &headers) {
        super::activity::record(&s, &c.username, "logout", "/api/auth/logout", 204);
        let mut r = s.revoked.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_secs();
        let leeway = Validation::new(Algorithm::HS384).leeway;
        r.retain(|_, exp| exp.saturating_add(leeway) >= now);
        if r.len() >= MAX_REVOKED {
            // Drop the soonest-expiring entry rather than letting RAM grow unboundedly.
            if let Some(oldest) = r
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                r.remove(&oldest);
            }
        }
        r.insert(c.jti, c.exp);
    }
    let flag = secure_flag(&s.db.lock().unwrap_or_else(|e| e.into_inner())).unwrap_or("");
    let cookie = format!("{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{flag}");
    ([(header::SET_COOKIE, cookie)], StatusCode::NO_CONTENT).into_response()
}

fn token_from(headers: &HeaderMap) -> Option<String> {
    if let Some(t) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return Some(t.to_string());
    }
    cookie_value(headers, COOKIE).map(str::to_string)
}

fn decode_str(s: &AppState, token: &str) -> Option<Claims> {
    let c = DecodingKey::from_secret(&s.secret)
        .and_then(|k| jsonwebtoken::decode::<Claims>(token, &k, &Validation::new(Algorithm::HS384)))
        .ok()?
        .claims;
    (!s.revoked
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&c.jti))
    .then_some(c)
}

fn decode_headers(s: &AppState, headers: &HeaderMap) -> Option<Claims> {
    decode_str(s, &token_from(headers)?)
}

fn current_from_claims(s: &AppState, mut c: Claims) -> Option<Claims> {
    let u = db::get(
        &s.db.lock().unwrap_or_else(|e| e.into_inner()),
        users::BUCKET,
        c.id,
    )
    .ok()??;
    if c.token_gen != u["TokenGen"].as_u64().unwrap_or(0) {
        return None;
    }
    c.role = u["Role"].as_i64()?;
    if let Some(name) = u["Username"].as_str() {
        c.username = name.to_string();
    }
    Some(c)
}

/// Decodes and refreshes the caller's token from the database so demotions, deletions, renames,
/// and password changes take effect immediately.
pub fn current(s: &AppState, headers: &HeaderMap) -> Option<Claims> {
    current_from_claims(s, decode_headers(s, headers)?)
}

/// Validates WebSocket auth using DB-checked `current` claims. When authenticating via cookie
/// (not an explicit `Authorization` header or query `token`), verifies that `Origin` matches
/// `Host` to block Cross-Site WebSocket Hijacking (CSWSH).
pub fn ws_claims(
    s: &AppState,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> ApiResult<Claims> {
    let (token, from_cookie) = if let Some(t) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        (t.to_string(), false)
    } else if let Some(t) = query_token.filter(|t| !t.is_empty()) {
        (t.to_string(), false)
    } else if let Some(t) = cookie_value(headers, COOKIE) {
        (t.to_string(), true)
    } else {
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            "A valid authorisation token is missing",
        ));
    };
    if from_cookie && !origin_matches_host(headers) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Invalid origin",
            "WebSocket origin does not match host",
        ));
    }
    decode_str(s, &token)
        .and_then(|c| current_from_claims(s, c))
        .ok_or_else(|| {
            err(
                StatusCode::UNAUTHORIZED,
                "Invalid JWT token",
                "Unauthorized",
            )
        })
}

fn origin_matches_host(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(uri) = origin.parse::<axum::http::Uri>() else {
        return false;
    };
    let Some(orig_auth) = uri.authority().map(|a| a.as_str()) else {
        return false;
    };
    orig_auth.eq_ignore_ascii_case(host)
}

fn is_kube_proxy_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/endpoints/") else {
        return false;
    };
    let Some((id, tail)) = rest.split_once('/') else {
        return false;
    };
    !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_digit())
        && (tail == "kubernetes" || tail.starts_with("kubernetes/"))
}

/// Middleware: puts the caller's `Claims` into request extensions, or answers 401/403.
pub async fn require_auth(State(s): State<AppState>, mut req: Request, next: Next) -> Response {
    match current(&s, req.headers()) {
        Some(c) => {
            if c.scope == "kubeconfig" && !is_kube_proxy_path(req.uri().path()) {
                return err(
                    StatusCode::FORBIDDEN,
                    "Kubeconfig token is limited to Kubernetes proxy routes",
                    "Access denied to resource",
                )
                .into_response();
            }
            req.extensions_mut().insert(c);
            next.run(req).await
        }
        // A bad token gets a different message from a missing one.
        None if req.headers().contains_key(header::AUTHORIZATION) => err(
            StatusCode::UNAUTHORIZED,
            "Invalid JWT token",
            "Unauthorized",
        )
        .into_response(),
        None => err(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            "A valid authorisation token is missing",
        )
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;

    #[test]
    fn secure_cookie_setting() {
        let st = state(None);
        let conn = st.db.lock().unwrap();
        assert!(!session_cookie(&conn, "j", 1).unwrap().contains("Secure"));
        db::put(
            &conn,
            settings::BUCKET,
            1,
            &json!({"ForceSecureCookies": true}),
        )
        .unwrap();
        assert!(session_cookie(&conn, "j", 1).unwrap().ends_with("; Secure"));
    }

    #[test]
    fn ws_claims_checks_origin_and_db_state() {
        let st = state(None);
        let u = {
            let conn = st.db.lock().unwrap();
            users::create(&conn, "admin", "hash", 1).unwrap()
        };
        let jwt = issue_token(&st, &u).unwrap();
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "rdockr.local:9000".parse().unwrap());
        h.insert(header::COOKIE, format!("{COOKIE}={jwt}").parse().unwrap());
        assert!(ws_claims(&st, &h, None).is_err(), "missing Origin rejected");
        h.insert(header::ORIGIN, "http://evil.local:9000".parse().unwrap());
        assert!(
            ws_claims(&st, &h, None).is_err(),
            "mismatched Origin rejected"
        );
        h.insert(header::ORIGIN, "http://rdockr.local:9000".parse().unwrap());
        assert_eq!(ws_claims(&st, &h, None).unwrap().role, 1);

        // Demoting in DB invalidates admin role immediately even with old token.
        {
            let conn = st.db.lock().unwrap();
            let mut u2 = u.clone();
            u2["Role"] = 2.into();
            u2["Username"] = "admin2".into();
            db::put(&conn, users::BUCKET, u["Id"].as_i64().unwrap(), &u2).unwrap();
        }
        let c = ws_claims(&st, &h, None).unwrap();
        assert_eq!((c.role, c.username.as_str()), (2, "admin2"));

        // Deleting user invalidates token immediately.
        db::delete(
            &st.db.lock().unwrap(),
            users::BUCKET,
            u["Id"].as_i64().unwrap(),
        )
        .unwrap();
        assert!(ws_claims(&st, &h, None).is_err());
    }

    #[test]
    fn kubeconfig_scope_matcher() {
        assert!(is_kube_proxy_path("/api/endpoints/1/kubernetes"));
        assert!(is_kube_proxy_path(
            "/api/endpoints/42/kubernetes/api/v1/pods"
        ));
        assert!(!is_kube_proxy_path(
            "/api/endpoints/1/docker/containers/json"
        ));
        assert!(!is_kube_proxy_path("/api/users/me"));
        assert!(!is_kube_proxy_path("/api/endpoints/abc/kubernetes"));
    }

    #[tokio::test]
    async fn password_change_revokes_old_tokens() {
        let (app, admin) = app_with_admin().await;
        let bob = create_user(&app, &admin, "bob", 2).await;
        let old = login_as(&app, "bob", test_pw()).await;
        let np = &format!("{}-new", test_pw());
        let url = format!("/api/users/{bob}/passwd");
        let body = json!({"Password": test_pw(), "NewPassword": np});
        assert_eq!(
            call(&app, "PUT", &url, Some(&old), body).await.0,
            StatusCode::NO_CONTENT
        );
        let me = |t: String| {
            let app = app.clone();
            async move {
                call(&app, "GET", "/api/users/me", Some(&t), json!({}))
                    .await
                    .0
            }
        };
        assert_eq!(me(old).await, StatusCode::UNAUTHORIZED);
        assert_eq!(me(login_as(&app, "bob", np).await).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn init_login_logout() {
        let app = app_with_setup_token(Some("tok"));
        assert_eq!(
            call(&app, "GET", "/api/users/admin/check", None, json!({}))
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        let bad_name = json!({"Username":"bad name","Password":"averylongpassword"});
        assert_eq!(
            call_h(
                &app,
                "POST",
                "/api/users/admin/init",
                &[("X-Setup-Token", "tok")],
                bad_name
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        let body = json!({"Username":"admin","Password":"averylongpassword"});
        assert_eq!(
            call(&app, "POST", "/api/users/admin/init", None, body.clone())
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let (st, u) = call_h(
            &app,
            "POST",
            "/api/users/admin/init",
            &[("X-Setup-Token", "tok")],
            body.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(u["Role"], 1);
        assert!(u.get("Password").is_none(), "hash must not leak");
        assert_eq!(
            call_h(
                &app,
                "POST",
                "/api/users/admin/init",
                &[("X-Setup-Token", "tok")],
                body
            )
            .await
            .0,
            StatusCode::CONFLICT
        );

        assert_eq!(
            call(
                &app,
                "POST",
                "/api/auth",
                None,
                json!({"username":"admin","password":"wrongpassword1"})
            )
            .await
            .0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let jwt = login_as(&app, "admin", "averylongpassword").await;
        assert_eq!(
            call(&app, "GET", "/api/users/me", Some(&jwt), json!({}))
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "GET", "/api/users/me", Some("garbage"), json!({}))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&app, "POST", "/api/auth/logout", Some(&jwt), json!({}))
                .await
                .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(&app, "GET", "/api/users/me", Some(&jwt), json!({}))
                .await
                .0,
            StatusCode::UNAUTHORIZED,
            "revoked at logout"
        );
    }

    #[tokio::test]
    async fn login_without_content_type() {
        let (app, _) = app_with_admin().await;
        for ct in [None, Some("application/x-www-form-urlencoded")] {
            let mut r = axum::http::Request::post("/api/auth");
            if let Some(ct) = ct {
                r = r.header("content-type", ct);
            }
            let res = tower::ServiceExt::oneshot(
                app.clone(),
                r.body(axum::body::Body::from(
                    r#"{"username":"admin","password":"averylongpassword"}"#,
                ))
                .unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{ct:?}");
        }
    }

    #[test]
    fn token_from_cookie() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "a=b; rdockr_api_key=tok".parse().unwrap());
        assert_eq!(token_from(&h).as_deref(), Some("tok"));
    }

    #[tokio::test]
    async fn bad_and_missing_token_messages() {
        let app = app_with_setup_token(None);
        let (st, b) = call(&app, "GET", "/api/users/me", Some("invalid"), json!({})).await;
        assert_eq!(
            (st, b["message"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("Invalid JWT token"))
        );
        let (st, b) = call(&app, "GET", "/api/users/me", None, json!({})).await;
        assert_eq!(
            (st, b["message"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("Unauthorized"))
        );
    }
}
