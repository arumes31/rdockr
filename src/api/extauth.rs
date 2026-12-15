//! Settings-driven external authentication: LDAP (AuthenticationMethod 2) and OAuth (3).
//! Settings live in the `settings` bucket, id 1.
use super::{ApiResult, Claims, auth, err, internal, require_admin, users};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry, ldap_escape};
use serde_json::{Value, json};
use std::time::Duration;

pub const SETTINGS_BUCKET: &str = "settings";

/// Routes that need no login (`/api/auth/oauth/validate`).
pub fn open_routes() -> Router<AppState> {
    Router::new().route("/api/auth/oauth/validate", post(oauth_validate))
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/ldap/check", post(ldap_check))
}

pub fn settings(c: &db::Db) -> rusqlite::Result<Value> {
    Ok(db::get(c, SETTINGS_BUCKET, 1)?.unwrap_or(Value::Null))
}

pub fn auth_method(settings: &Value) -> i64 {
    settings["AuthenticationMethod"].as_i64().unwrap_or(1)
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn invalid_credentials() -> super::ApiError {
    err(
        StatusCode::UNPROCESSABLE_ENTITY,
        "Invalid credentials",
        "Unauthorized",
    )
}

/// Login for a non-internal method. `user` is the matching local user, if any.
/// Returns the (possibly just created) local user to issue a token for.
pub async fn external_login(
    st: &AppState,
    settings: &Value,
    user: Option<Value>,
    username: &str,
    password: &str,
) -> ApiResult<Value> {
    match auth_method(settings) {
        3 => Err(err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Only initial admin is allowed to login without oauth",
            "Unauthorized",
        )),
        2 => {
            let l = &settings["LDAPSettings"];
            match ldap_authenticate(l, username, password).await {
                Ok(true) => {}
                Ok(false) => return Err(invalid_credentials()),
                Err(e) => {
                    return Err(err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Unable to authenticate user against LDAP",
                        &e,
                    ));
                }
            }
            match user {
                Some(u) => Ok(u),
                None if l["AutoCreateUsers"].as_bool().unwrap_or(false) => {
                    // Empty hash: the account can never log in with an internal password.
                    users::create(&st.db.lock().unwrap(), username, "", 2)
                }
                None => Err(invalid_credentials()),
            }
        }
        _ => Err(invalid_credentials()),
    }
}

/// User search filter: `(&<Filter>(<attr>=<escaped username>))`.
pub fn user_filter(filter: &str, attr: &str, username: &str) -> String {
    format!("(&{filter}({attr}={}))", ldap_escape(username))
}

/// Stored as `host:port`; TLS picks the scheme. A full URL is taken as is.
fn ldap_url(l: &Value) -> String {
    let url = s(l, "URL");
    if url.contains("://") {
        return url.to_string();
    }
    let tls = l["TLSConfig"]["TLS"].as_bool().unwrap_or(false);
    format!("{}://{url}", if tls { "ldaps" } else { "ldap" })
}

/// Connects and, unless anonymous mode is on, binds as the reader account.
async fn ldap_connect(l: &Value) -> Result<ldap3::Ldap, String> {
    let cs = LdapConnSettings::new()
        .set_conn_timeout(Duration::from_secs(10))
        .set_starttls(l["StartTLS"].as_bool().unwrap_or(false))
        .set_no_tls_verify(l["TLSConfig"]["TLSSkipVerify"].as_bool().unwrap_or(false));
    let (conn, mut ldap) = LdapConnAsync::with_settings(cs, &ldap_url(l))
        .await
        .map_err(|e| format!("Failed creating LDAP connection: {e}"))?;
    ldap3::drive!(conn);
    ldap.with_timeout(Duration::from_secs(10));
    if !l["AnonymousMode"].as_bool().unwrap_or(false) {
        ldap.simple_bind(s(l, "ReaderDN"), s(l, "Password"))
            .await
            .and_then(|r| r.success())
            .map_err(|e| format!("Failed binding with reader account: {e}"))?;
    }
    Ok(ldap)
}

/// Ok(true) if `username`/`password` bind as a user found by the search settings.
/// Ok(false) for wrong credentials or no such user; Err for server/config errors.
pub async fn ldap_authenticate(l: &Value, username: &str, password: &str) -> Result<bool, String> {
    // An empty password would be an unauthenticated bind, which servers accept.
    if password.is_empty() || username.is_empty() {
        return Ok(false);
    }
    let mut ldap = ldap_connect(l).await?;
    let mut dn = None;
    for ss in l["SearchSettings"].as_array().into_iter().flatten() {
        let attr = s(ss, "UserNameAttribute");
        if attr.is_empty() {
            continue;
        }
        let filter = user_filter(s(ss, "Filter"), attr, username);
        let (entries, _) = ldap
            .search(s(ss, "BaseDN"), Scope::Subtree, &filter, vec!["dn"])
            .await
            .and_then(|r| r.success())
            .map_err(|e| format!("LDAP search failed: {e}"))?;
        if let Some(e) = entries.into_iter().next() {
            dn = Some(SearchEntry::construct(e).dn);
            break;
        }
    }
    let Some(dn) = dn else {
        let _ = ldap.unbind().await;
        return Ok(false);
    };
    let ok = ldap
        .simple_bind(&dn, password)
        .await
        .is_ok_and(|r| r.success().is_ok());
    let _ = ldap.unbind().await;
    Ok(ok)
}

/// The UI never gets the stored password back, so an empty one means "keep the stored one",
/// but only for the stored server and reader: never send it to another URL or DN.
fn keep_stored_password(l: &mut Value, stored: &Value) {
    if s(l, "Password").is_empty()
        && l["URL"] == stored["URL"]
        && l["ReaderDN"] == stored["ReaderDN"]
    {
        l["Password"] = stored["Password"].clone();
    }
}

async fn ldap_check(
    State(st): State<AppState>,
    Extension(c): Extension<Claims>,
    Json(body): Json<Value>,
) -> ApiResult<StatusCode> {
    require_admin(&c)?;
    let mut l = body["LDAPSettings"].clone();
    if !l.is_object() {
        l = json!({});
    }
    let stored = settings(&st.db.lock().unwrap())?;
    keep_stored_password(&mut l, &stored["LDAPSettings"]);
    let mut ldap = ldap_connect(&l).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to connect to LDAP server",
            &e,
        )
    })?;
    let _ = ldap.unbind().await;
    Ok(StatusCode::NO_CONTENT)
}

fn oauth_failed(details: &str) -> super::ApiError {
    err(
        StatusCode::UNPROCESSABLE_ENTITY,
        "Unable to authenticate through OAuth",
        details,
    )
}

/// Exchanges the code for an access token, then reads the user identifier from the resource URL.
async fn oauth_username(o: &Value, code: &str) -> Result<String, String> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", s(o, "RedirectURI")),
    ];
    let mut req = http
        .post(s(o, "AccessTokenURI"))
        .header(header::ACCEPT, "application/json");
    // AuthStyle 2 = client credentials in a basic auth header, otherwise in the form.
    if o["AuthStyle"].as_i64() == Some(2) {
        req = req.basic_auth(s(o, "ClientID"), Some(s(o, "ClientSecret")));
    } else {
        form.push(("client_id", s(o, "ClientID")));
        form.push(("client_secret", s(o, "ClientSecret")));
    }
    let res = req.form(&form).send().await.map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!("token endpoint answered {}", res.status()));
    }
    let text = res.text().await.map_err(|e| e.to_string())?;
    // Some providers (GitHub without Accept) answer form-encoded.
    let token = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| v["access_token"].as_str().map(str::to_string))
        .or_else(|| {
            text.split('&')
                .find_map(|kv| kv.strip_prefix("access_token="))
                .map(str::to_string)
        })
        .filter(|t| !t.is_empty())
        .ok_or("no access_token in token response")?;
    let info: Value = http
        .get(s(o, "ResourceURI"))
        .bearer_auth(&token)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    let name = match &info[s(o, "UserIdentifier")] {
        Value::String(v) => v.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    if name.is_empty() {
        return Err("user identifier not found in resource response".into());
    }
    Ok(name)
}

async fn oauth_validate(
    State(st): State<AppState>,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let settings = settings(&st.db.lock().unwrap())?;
    if auth_method(&settings) != 3 {
        return Err(err(
            StatusCode::FORBIDDEN,
            "OAuth authentication is not enabled",
            "OAuth authentication is not enabled",
        ));
    }
    let code = body["code"].as_str().unwrap_or("");
    if code.is_empty() {
        return Err(super::bad_request("Invalid OAuth authorization code"));
    }
    let o = &settings["OAuthSettings"];
    let name = oauth_username(o, code)
        .await
        .map_err(|e| oauth_failed(&e))?;
    let mut joined_team = false;
    let user = {
        let c = st.db.lock().unwrap();
        match users::by_name(&c, &name)? {
            Some(u) => u,
            None if o["OAuthAutoCreateUsers"].as_bool().unwrap_or(false) => {
                let u = users::create(&c, &name, "", 2)?;
                if let Some(team) = o["DefaultTeamID"].as_i64().filter(|t| *t != 0) {
                    let mut m = json!({"UserID": u["Id"], "TeamID": team, "Role": 2});
                    db::insert(&c, super::access::MEMBERSHIPS, &mut m)?;
                    joined_team = true;
                }
                u
            }
            None => {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    "Account not created beforehand in rdockr and automatic user provisioning not enabled",
                    "Unauthorized",
                ));
            }
        }
    };
    if joined_team {
        super::kube_access::reconcile(&st, None, None);
    }
    let jwt = auth::issue_token(&st, &user).map_err(|e| internal(e.details))?;
    let cookie = {
        let c = st.db.lock().unwrap();
        auth::session_cookie(&c, &jwt, super::settings::session_secs(&c)?)?
    };
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "jwt": jwt }))).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;

    #[test]
    fn filter_escapes_injection() {
        assert_eq!(
            user_filter("(objectClass=person)", "uid", "bob"),
            "(&(objectClass=person)(uid=bob))"
        );
        assert_eq!(
            user_filter("", "uid", "*)(uid=*))(|(uid=*"),
            "(&(uid=\\2a\\29\\28uid=\\2a\\29\\29\\28|\\28uid=\\2a))"
        );
        assert_eq!(user_filter("", "cn", "a\\b\0"), "(&(cn=a\\5cb\\00))");
    }

    #[test]
    fn url_scheme() {
        assert_eq!(ldap_url(&json!({"URL":"h:389"})), "ldap://h:389");
        assert_eq!(
            ldap_url(&json!({"URL":"h:636","TLSConfig":{"TLS":true}})),
            "ldaps://h:636"
        );
        assert_eq!(ldap_url(&json!({"URL":"ldap://x"})), "ldap://x");
    }

    #[tokio::test]
    async fn empty_password_never_binds() {
        assert_eq!(
            ldap_authenticate(&json!({"URL":"127.0.0.1:1"}), "bob", "").await,
            Ok(false)
        );
    }

    /// A mock provider: token endpoint wants code "good", user info returns `login`.
    async fn mock_provider() -> String {
        use axum::routing::{get, post};
        let app = Router::new()
            .route(
                "/token",
                post(|body: String| async move {
                    if body.contains("code=good") && body.contains("client_secret=sec") {
                        (
                            StatusCode::OK,
                            Json(json!({"access_token":"t1","token_type":"bearer"})),
                        )
                    } else {
                        (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error":"invalid_grant"})),
                        )
                    }
                }),
            )
            .route(
                "/user",
                get(|h: axum::http::HeaderMap| async move {
                    if h.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer t1") {
                        (StatusCode::OK, Json(json!({"login":"octo","id":7})))
                    } else {
                        (StatusCode::UNAUTHORIZED, Json(json!({})))
                    }
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn app_with_settings(settings: Value) -> Router {
        let st = state(None);
        db::put(&st.db.lock().unwrap(), SETTINGS_BUCKET, 1, &settings).unwrap();
        crate::api::router(st, "/nonexistent")
    }

    #[tokio::test]
    async fn oauth_flow() {
        let base = mock_provider().await;
        let oauth = |auto: bool| {
            json!({"AuthenticationMethod": 3, "OAuthSettings": {
                "ClientID":"cid","ClientSecret":"sec","AccessTokenURI": format!("{base}/token"),
                "ResourceURI": format!("{base}/user"),"RedirectURI":"http://x","UserIdentifier":"login",
                "OAuthAutoCreateUsers": auto, "DefaultTeamID": 0}})
        };
        let v = |c: &str| json!({"code": c});
        let app = app_with_settings(oauth(false));
        let (st, _) = call(&app, "POST", "/api/auth/oauth/validate", None, v("good")).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "no auto-create");
        let (st, _) = call(&app, "POST", "/api/auth/oauth/validate", None, v("bad")).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

        let app = app_with_settings(oauth(true));
        let (st, b) = call(&app, "POST", "/api/auth/oauth/validate", None, v("good")).await;
        assert_eq!(st, StatusCode::OK);
        let jwt = b["jwt"].as_str().unwrap();
        let (st, me) = call(&app, "GET", "/api/users/me", Some(jwt), json!({})).await;
        assert_eq!(
            (st, me["Username"].as_str(), me["Role"].as_i64()),
            (StatusCode::OK, Some("octo"), Some(2))
        );

        let app = app_with_settings(json!({"AuthenticationMethod": 1}));
        let (st, _) = call(&app, "POST", "/api/auth/oauth/validate", None, v("good")).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "OAuth disabled");
    }

    /// Live test against an OpenLDAP server (bitnami defaults: dc=example,dc=org, admin /
    /// adminpassword, user alice / alicepass12345): `RDOCKR_TEST_LDAP=host:1389 cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn ldap_live() {
        let url = std::env::var("RDOCKR_TEST_LDAP").unwrap();
        let l = json!({"URL": url, "ReaderDN": "cn=admin,dc=example,dc=org", "Password": "adminpassword",
            "AutoCreateUsers": true, "SearchSettings": [{"BaseDN": "ou=users,dc=example,dc=org",
            "Filter": "(objectClass=inetOrgPerson)", "UserNameAttribute": "uid"}]});
        assert_eq!(
            ldap_authenticate(&l, "alice", "alicepass12345").await,
            Ok(true)
        );
        assert_eq!(ldap_authenticate(&l, "alice", "wrong").await, Ok(false));
        assert_eq!(
            ldap_authenticate(&l, "*", "alicepass12345").await,
            Ok(false),
            "no wildcard match"
        );
        assert_eq!(ldap_authenticate(&l, "nobody", "x").await, Ok(false));

        let (app, jwt) = app_with_admin().await;
        let (st, _) = call(
            &app,
            "POST",
            "/api/ldap/check",
            Some(&jwt),
            json!({"LDAPSettings": l}),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let bad = json!({"LDAPSettings": {"URL": url, "ReaderDN": "cn=admin,dc=example,dc=org", "Password": "nope"}});
        let (st, _) = call(&app, "POST", "/api/ldap/check", Some(&jwt), bad).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);

        let st = state(None);
        db::put(
            &st.db.lock().unwrap(),
            SETTINGS_BUCKET,
            1,
            &json!({"AuthenticationMethod": 2, "LDAPSettings": l}),
        )
        .unwrap();
        let app = crate::api::router(st, "/nonexistent");
        let jwt = login_as(&app, "alice", "alicepass12345").await;
        let (_, me) = call(&app, "GET", "/api/users/me", Some(&jwt), json!({})).await;
        assert_eq!(me["Role"], 2, "auto-created standard user");
    }

    #[test]
    fn stored_password_only_for_same_server() {
        let stored = json!({"URL":"h:389","ReaderDN":"cn=r","Password":"secret"});
        let mut same = json!({"URL":"h:389","ReaderDN":"cn=r","Password":""});
        keep_stored_password(&mut same, &stored);
        assert_eq!(same["Password"], "secret");
        for mut other in [
            json!({"URL":"evil:389","ReaderDN":"cn=r","Password":""}),
            json!({"URL":"h:389","ReaderDN":"cn=x","Password":""}),
        ] {
            keep_stored_password(&mut other, &stored);
            assert_eq!(other["Password"], "", "{other}");
        }
    }

    #[tokio::test]
    async fn oauth_default_team_membership() {
        let base = mock_provider().await;
        let st = state(None);
        let settings = json!({"AuthenticationMethod": 3, "OAuthSettings": {
            "ClientID":"cid","ClientSecret":"sec","AccessTokenURI": format!("{base}/token"),
            "ResourceURI": format!("{base}/user"),"RedirectURI":"http://x","UserIdentifier":"login",
            "OAuthAutoCreateUsers": true, "DefaultTeamID": 5}});
        db::put(&st.db.lock().unwrap(), SETTINGS_BUCKET, 1, &settings).unwrap();
        let app = crate::api::router(st.clone(), "/nonexistent");
        let (s, _) = call(
            &app,
            "POST",
            "/api/auth/oauth/validate",
            None,
            json!({"code":"good"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let ms = db::list(&st.db.lock().unwrap(), crate::api::access::MEMBERSHIPS).unwrap();
        assert_eq!(ms.len(), 1);
        assert_eq!(
            (ms[0]["TeamID"].as_i64(), ms[0]["Role"].as_i64()),
            (Some(5), Some(2))
        );
    }

    #[tokio::test]
    async fn initial_admin_keeps_internal_login() {
        let st = state(None);
        let app = crate::api::router(st.clone(), "/nonexistent");
        call(
            &app,
            "POST",
            "/api/users/admin/init",
            None,
            json!({"Username":"admin","Password":"averylongpassword"}),
        )
        .await;
        {
            let c = st.db.lock().unwrap();
            users::create(
                &c,
                "bob",
                &auth::hash_password("averylongpassword").unwrap(),
                2,
            )
            .unwrap();
            db::put(&c, SETTINGS_BUCKET, 1, &json!({"AuthenticationMethod": 3})).unwrap();
        }
        login_as(&app, "admin", "averylongpassword").await;
        let (s, _) = call(
            &app,
            "POST",
            "/api/auth",
            None,
            json!({"username":"bob","password":"averylongpassword"}),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::UNPROCESSABLE_ENTITY,
            "OAuth mode blocks other internal users"
        );
    }
}
