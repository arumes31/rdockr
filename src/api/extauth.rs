//! Settings-driven external authentication: LDAP (AuthenticationMethod 2) and OAuth (3).
//! Settings live in the `settings` bucket, id 1.
use super::{ApiResult, Claims, auth, cookie_value, err, internal, require_admin, settings, users};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry, ldap_escape};
use serde_json::{Value, json};
use std::sync::OnceLock;
use std::time::Duration;

fn oauth_http() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("oauth http client")
    })
}

/// Routes that need no login (OAuth login redirect and code validation).
pub fn open_routes() -> Router<AppState> {
    Router::new()
        .route("/api/auth/oauth/login", get(oauth_login))
        .route("/api/auth/oauth/validate", post(oauth_validate))
}

/// Cookie holding the OAuth `state` between the login redirect and the code validation.
const STATE_COOKIE: &str = "rdockr_oauth_state";

/// Redirects to the provider's authorization URL with a fresh `state`, kept in a cookie.
async fn oauth_login(State(st): State<AppState>) -> ApiResult<Response> {
    let (st, flag) = {
        let c = st.db.lock().unwrap_or_else(|e| e.into_inner());
        let st = settings::load(&c)?;
        let flag = auth::secure_flag_from(&st);
        (st, flag)
    };
    let o = &st["OAuthSettings"];
    if auth_method(&st) != 3 {
        return Err(err(
            StatusCode::FORBIDDEN,
            "OAuth authentication is not enabled",
            "OAuth authentication is not enabled",
        ));
    }
    let mut url = reqwest::Url::parse(s(o, "AuthorizationURI"))
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .ok_or_else(|| super::bad_request("Invalid OAuth authorization URL"))?;
    let state = uuid::Uuid::new_v4().simple().to_string();
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", s(o, "ClientID"))
        .append_pair("redirect_uri", s(o, "RedirectURI"))
        .append_pair("scope", s(o, "Scopes"))
        .append_pair("state", &state);
    // Lax: the provider's redirect back is a top-level cross-site navigation.
    let cookie = format!(
        "{STATE_COOKIE}={state}; Path=/api/auth/oauth; HttpOnly; SameSite=Lax; Max-Age=600{flag}"
    );
    Ok((
        StatusCode::FOUND,
        [
            (header::SET_COOKIE, cookie),
            (header::LOCATION, url.to_string()),
        ],
    )
        .into_response())
}

fn state_cookie(headers: &HeaderMap) -> Option<&str> {
    cookie_value(headers, STATE_COOKIE)
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/ldap/check", post(ldap_check))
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
                    eprintln!("ldap login error: {e}");
                    return Err(err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Unable to authenticate user against LDAP",
                        "LDAP authentication failed",
                    ));
                }
            }
            let conn = st.db.lock().unwrap_or_else(|e| e.into_inner());
            let current_user = users::by_name(&conn, username)?.or(user);
            match current_user {
                Some(u) => {
                    // Reject if the user was deleted while LDAP was running.
                    if db::get(&conn, users::BUCKET, u["Id"].as_i64().unwrap_or(0))?.is_some() {
                        Ok(u)
                    } else if l["AutoCreateUsers"].as_bool().unwrap_or(false) {
                        users::create(&conn, username, "", 2)
                    } else {
                        Err(invalid_credentials())
                    }
                }
                None if l["AutoCreateUsers"].as_bool().unwrap_or(false) => {
                    // Empty hash: the account can never log in with an internal password.
                    users::create(&conn, username, "", 2)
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
        if entries.len() > 1 {
            let _ = ldap.unbind().await;
            return Err("LDAP search matched multiple users".into());
        }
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
    let downgraded = (stored["TLSConfig"]["TLS"] == true && l["TLSConfig"]["TLS"] != true)
        || (stored["StartTLS"] == true && l["StartTLS"] != true);
    if s(l, "Password").is_empty()
        && l["URL"] == stored["URL"]
        && l["ReaderDN"] == stored["ReaderDN"]
        && !downgraded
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
    let stored = settings::load(&st.db.lock().unwrap_or_else(|e| e.into_inner()))?;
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
    let http = oauth_http();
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
            reqwest::Url::parse(&format!("http://x/?{text}"))
                .ok()
                .and_then(|u| {
                    u.query_pairs()
                        .find(|(k, _)| k == "access_token")
                        .map(|(_, v)| v.into_owned())
                })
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
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let cfg = settings::load(&st.db.lock().unwrap_or_else(|e| e.into_inner()))?;
    if auth_method(&cfg) != 3 {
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
    // CSRF: the state must be the one this browser got at the login redirect.
    let state = body["state"].as_str().unwrap_or("");
    if !state_cookie(&headers)
        .is_some_and(|c| !c.is_empty() && auth::constant_time_eq(c.as_bytes(), state.as_bytes()))
    {
        super::activity::record(
            &st,
            "",
            "oauth login failed",
            "/api/auth/oauth/validate",
            401,
        );
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "Invalid OAuth state",
            "Invalid OAuth state",
        ));
    }
    let o = &cfg["OAuthSettings"];
    let name = match oauth_username(o, code).await {
        Ok(n) => n,
        Err(e) => {
            super::activity::record(
                &st,
                "",
                "oauth login failed",
                "/api/auth/oauth/validate",
                422,
            );
            return Err(oauth_failed(&e));
        }
    };
    let mut joined_team = false;
    let user = {
        let c = st.db.lock().unwrap_or_else(|e| e.into_inner());
        match users::by_name(&c, &name)? {
            // Never let OAuth log into a local-password administrator account (break-glass).
            Some(u) if u["Role"] == 1 && !u["Password"].as_str().unwrap_or("").is_empty() => {
                drop(c);
                super::activity::record(
                    &st,
                    &name,
                    "oauth login denied",
                    "/api/auth/oauth/validate",
                    403,
                );
                return Err(err(
                    StatusCode::FORBIDDEN,
                    "Local administrator accounts cannot log in through OAuth",
                    "Access denied to resource",
                ));
            }
            Some(u) => u,
            None if o["OAuthAutoCreateUsers"].as_bool().unwrap_or(false) => db::tx(&c, |c| {
                let u =
                    users::create(c, &name, "", 2).map_err(|_| rusqlite::Error::InvalidQuery)?;
                if let Some(team) = o["DefaultTeamID"].as_i64().filter(|t| *t != 0)
                    && db::get(c, super::teams::BUCKET, team)?.is_some()
                {
                    let mut m = json!({"UserID": u["Id"], "TeamID": team, "Role": 2});
                    db::insert(c, super::access::MEMBERSHIPS, &mut m)?;
                    joined_team = true;
                }
                Ok(u)
            })
            .map_err(|_| {
                err(
                    StatusCode::CONFLICT,
                    "Another user with the same username already exists",
                    "User already exists",
                )
            })?,
            None => {
                drop(c);
                super::activity::record(
                    &st,
                    &name,
                    "oauth login failed",
                    "/api/auth/oauth/validate",
                    403,
                );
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
    let secs = settings::session_secs_from(&cfg);
    let flag = auth::secure_flag_from(&cfg);
    let jwt = auth::issue_token_with_ttl(&st, &user, secs, "default")?;
    let cookie = auth::session_cookie_with_flag(&jwt, secs, flag);
    let clear =
        format!("{STATE_COOKIE}=; Path=/api/auth/oauth; HttpOnly; SameSite=Lax; Max-Age=0{flag}");
    super::activity::record(&st, &name, "oauth login", "/api/auth/oauth/validate", 200);
    let mut res = ([(header::SET_COOKIE, cookie)], Json(json!({ "jwt": jwt }))).into_response();
    res.headers_mut()
        .append(header::SET_COOKIE, clear.parse().map_err(internal)?);
    Ok(res)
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
        {
            let c = st.db.lock().unwrap();
            db::put(
                &c,
                crate::api::teams::BUCKET,
                5,
                &json!({"Id": 5, "Name": "default", "TeamLeaders": []}),
            )
            .unwrap();
            db::put(&c, settings::BUCKET, 1, &settings).unwrap();
        }
        crate::api::router(st, "/nonexistent")
    }

    #[tokio::test]
    async fn oauth_flow() {
        let base = mock_provider().await;
        let oauth = |auto: bool| {
            json!({"AuthenticationMethod": 3, "OAuthSettings": {
                "ClientID":"cid","ClientSecret":"sec","AccessTokenURI": format!("{base}/token"),
                "AuthorizationURI": format!("{base}/authorize"), "Scopes": "openid email",
                "ResourceURI": format!("{base}/user"),"RedirectURI":"http://x","UserIdentifier":"login",
                "OAuthAutoCreateUsers": auto, "DefaultTeamID": 0}})
        };
        let ck = [("cookie", "rdockr_oauth_state=st1")];
        let v = |c: &str| json!({"code": c, "state": "st1"});
        const V: &str = "/api/auth/oauth/validate";
        let app = app_with_settings(oauth(false));
        let (st, _) = call_h(&app, "POST", V, &ck, v("good")).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "no auto-create");
        let (st, _) = call_h(&app, "POST", V, &ck, v("bad")).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        let (st, _) = call_h(&app, "POST", V, &[], v("good")).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "no state cookie");
        let (st, _) = call_h(
            &app,
            "POST",
            V,
            &[("cookie", "rdockr_oauth_state=other")],
            v("good"),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "wrong state");
        let (st, _) = call_h(&app, "POST", V, &ck, json!({"code": "good"})).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "missing state");

        // The login redirect carries the settings and a state that matches its cookie.
        use tower::ServiceExt;
        let res = app
            .clone()
            .oneshot(
                axum::http::Request::get("/api/auth/oauth/login")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FOUND);
        let loc = reqwest::Url::parse(res.headers()["location"].to_str().unwrap()).unwrap();
        let q: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
        assert_eq!(loc.path(), "/authorize");
        assert_eq!(
            (
                q["client_id"].as_str(),
                q["redirect_uri"].as_str(),
                q["scope"].as_str()
            ),
            ("cid", "http://x", "openid email")
        );
        let cookie = res.headers()["set-cookie"].to_str().unwrap();
        assert!(
            cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax"),
            "{cookie}"
        );
        assert!(cookie.starts_with(&format!("rdockr_oauth_state={};", q["state"])));

        let app = app_with_settings(oauth(true));
        let (st, b) = call_h(&app, "POST", "/api/auth/oauth/validate", &ck, v("good")).await;
        assert_eq!(st, StatusCode::OK);
        let jwt = b["jwt"].as_str().unwrap();
        let (st, me) = call(&app, "GET", "/api/users/me", Some(jwt), json!({})).await;
        assert_eq!(
            (st, me["Username"].as_str(), me["Role"].as_i64()),
            (StatusCode::OK, Some("octo"), Some(2))
        );

        let app = app_with_settings(json!({"AuthenticationMethod": 1}));
        let (st, _) = call_h(&app, "POST", "/api/auth/oauth/validate", &ck, v("good")).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "OAuth disabled");
        let (st, _) = call(&app, "GET", "/api/auth/oauth/login", None, json!({})).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "OAuth login disabled");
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
            settings::BUCKET,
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
        {
            let c = st.db.lock().unwrap();
            db::put(
                &c,
                crate::api::teams::BUCKET,
                5,
                &json!({"Id": 5, "Name": "default", "TeamLeaders": []}),
            )
            .unwrap();
            db::put(&c, settings::BUCKET, 1, &settings).unwrap();
        }
        let app = crate::api::router(st.clone(), "/nonexistent");
        let (s, _) = call_h(
            &app,
            "POST",
            "/api/auth/oauth/validate",
            &[("cookie", "rdockr_oauth_state=s")],
            json!({"code":"good","state":"s"}),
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
        let hash = auth::hash_password("averylongpassword").await.unwrap();
        {
            let c = st.db.lock().unwrap();
            users::create(&c, "bob", &hash, 2).unwrap();
            db::put(&c, settings::BUCKET, 1, &json!({"AuthenticationMethod": 3})).unwrap();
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
