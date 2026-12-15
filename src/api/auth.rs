use super::{ApiResult, Claims, bad_request, err, internal, now_secs, settings, users};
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

pub const COOKIE: &str = "rdockr_api_key";
pub const SETUP_TOKEN_HEADER: &str = "X-Setup-Token";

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
    if users::admin_exists(&s.db.lock().unwrap())? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(err(
            StatusCode::NOT_FOUND,
            "No administrator account found inside the database",
            "Object not found inside the database",
        ))
    }
}

/// bcrypt is slow: run it off the async runtime.
pub async fn hash_password(p: &str) -> ApiResult<String> {
    let p = p.to_string();
    tokio::task::spawn_blocking(move || bcrypt::hash(p, bcrypt::DEFAULT_COST))
        .await
        .map_err(internal)?
        .map_err(internal)
}

/// `bcrypt::verify` off the async runtime; any error counts as a mismatch.
pub async fn verify_password(p: &str, hash: &str) -> bool {
    let (p, hash) = (p.to_string(), hash.to_string());
    tokio::task::spawn_blocking(move || bcrypt::verify(p, &hash).unwrap_or(false))
        .await
        .unwrap_or(false)
}

/// Checks `p` against the configured `InternalAuthSettings.RequiredPasswordLength`.
pub fn check_password_rules(c: &db::Db, p: &str) -> ApiResult<()> {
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
    if name.is_empty() {
        return Err(bad_request("Invalid username"));
    }
    check_password_rules(&s.db.lock().unwrap(), &c.password)?;
    let hash = hash_password(&c.password).await?;
    let conn = s.db.lock().unwrap();
    // Checked under the same lock as the insert, so two racing inits cannot both win.
    if users::admin_exists(&conn)? {
        return Err(err(
            StatusCode::CONFLICT,
            "Unable to create administrator user",
            "An administrator user already exists",
        ));
    }
    let user = users::create(&conn, name, &hash, 1)?;
    Ok(Json(users::public(user)))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn issue_token(s: &AppState, user: &Value) -> ApiResult<String> {
    let now = now_secs();
    let secs = settings::session_secs(&s.db.lock().unwrap())?;
    let claims = Claims {
        id: user["Id"].as_i64().unwrap_or_default(),
        username: user["Username"].as_str().unwrap_or_default().into(),
        role: user["Role"].as_i64().unwrap_or(2),
        scope: "default".into(),
        force_change_password: false,
        exp: now + secs,
        iat: now,
        jti: uuid::Uuid::new_v4().to_string(),
        token_gen: user["TokenGen"].as_u64().unwrap_or(0),
    };
    EncodingKey::from_secret(&s.secret)
        .and_then(|k| jsonwebtoken::encode(&Header::new(Algorithm::HS384), &claims, &k))
        .map_err(internal)
}

/// `"; Secure"` when ForceSecureCookies is on, else empty.
pub fn secure_flag(conn: &db::Db) -> ApiResult<&'static str> {
    let secure = settings::load(conn)?["ForceSecureCookies"] == true;
    Ok(if secure { "; Secure" } else { "" })
}

pub fn session_cookie(conn: &db::Db, jwt: &str, secs: u64) -> ApiResult<String> {
    let flag = secure_flag(conn)?;
    Ok(format!(
        "{COOKIE}={jwt}; Path=/; HttpOnly; SameSite=Strict; Max-Age={secs}{flag}"
    ))
}

async fn login(State(s): State<AppState>, Json(c): Json<Credentials>) -> ApiResult<Response> {
    let res = login_inner(&s, &c).await;
    let (action, status) = match &res {
        Ok(r) => ("login", r.status().as_u16()),
        Err(e) => ("login failed", e.status.as_u16()),
    };
    super::activity::record(&s, &c.username, action, "/api/auth", status);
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
    let (user, settings) = {
        let conn = s.db.lock().unwrap();
        (
            users::by_name(&conn, &c.username)?,
            super::extauth::settings(&conn)?,
        )
    };
    // The initial admin (id 1) always logs in internally, whatever the method.
    let internal =
        super::extauth::auth_method(&settings) == 1 || user.as_ref().is_some_and(|u| u["Id"] == 1);
    let user = if internal {
        // Unknown users still pay for a bcrypt check, so timing does not reveal usernames.
        static DUMMY: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            bcrypt::hash("rdockr-dummy", bcrypt::DEFAULT_COST).unwrap_or_default()
        });
        let hash = user.as_ref().map_or(DUMMY.as_str(), |u| {
            u["Password"].as_str().unwrap_or_default()
        });
        let ok = verify_password(&c.password, hash).await;
        match user {
            Some(u) if ok => u,
            _ => return Err(bad()),
        }
    } else {
        super::extauth::external_login(s, &settings, user, &c.username, &c.password).await?
    };
    let jwt = issue_token(s, &user)?;
    let cookie = {
        let conn = s.db.lock().unwrap();
        session_cookie(&conn, &jwt, settings::session_secs(&conn)?)?
    };
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "jwt": jwt }))).into_response())
}

async fn logout(State(s): State<AppState>, headers: HeaderMap) -> Response {
    // Revoke the token server-side too, so a copied token stops working at logout.
    if let Some(c) = decode(&s, &headers) {
        super::activity::record(&s, &c.username, "logout", "/api/auth/logout", 204);
        let mut r = s.revoked.lock().unwrap();
        // Expired tokens fail validation anyway, so their ids can go once past the leeway.
        let now = now_secs();
        let leeway = Validation::new(Algorithm::HS384).leeway;
        r.retain(|_, exp| exp.saturating_add(leeway) >= now);
        r.insert(c.jti, c.exp);
    }
    let cookie = format!("{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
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
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            kv.trim()
                .strip_prefix(COOKIE)
                .and_then(|r| r.strip_prefix('='))
                .map(str::to_string)
        })
}

/// Decodes and validates the request's token, rejecting revoked ones.
pub fn decode(s: &AppState, headers: &HeaderMap) -> Option<Claims> {
    let t = token_from(headers)?;
    let c = DecodingKey::from_secret(&s.secret)
        .and_then(|k| jsonwebtoken::decode::<Claims>(&t, &k, &Validation::new(Algorithm::HS384)))
        .ok()?
        .claims;
    (!s.revoked.lock().unwrap().contains_key(&c.jti)).then_some(c)
}

/// `decode` plus the stored user: the role comes from the database, so a demotion or deletion
/// applies at once, and tokens issued before the last password change are refused.
pub fn current(s: &AppState, headers: &HeaderMap) -> Option<Claims> {
    let mut c = decode(s, headers)?;
    let u = db::get(&s.db.lock().unwrap(), users::BUCKET, c.id).ok()??;
    if c.token_gen != u["TokenGen"].as_u64().unwrap_or(0) {
        return None;
    }
    c.role = u["Role"].as_i64()?;
    Some(c)
}

/// Middleware: puts the caller's `Claims` into request extensions, or answers 401.
pub async fn require_auth(State(s): State<AppState>, mut req: Request, next: Next) -> Response {
    match current(&s, req.headers()) {
        Some(c) => {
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
