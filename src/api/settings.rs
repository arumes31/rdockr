//! `GET/PUT /api/settings` (admin). Stored as object 1 of the `settings` bucket, merged over
//! rdockr's defaults.
use super::{ApiResult, Claims, bad_request, require_admin};
use crate::{AppState, db};
use axum::{Extension, Json, Router, extract::State, routing::get};
use serde_json::{Value, json};

pub const BUCKET: &str = "settings";

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/settings", get(get_settings).put(update))
}

fn defaults() -> Value {
    json!({
        "LogoURL": "", "BlackListedLabels": [], "AuthenticationMethod": 1,
        "InternalAuthSettings": { "RequiredPasswordLength": 12 },
        "LDAPSettings": {
            "AnonymousMode": true, "ReaderDN": "", "URL": "",
            "TLSConfig": { "TLS": false, "TLSSkipVerify": false }, "StartTLS": false,
            "SearchSettings": [{ "BaseDN": "", "Filter": "", "UserNameAttribute": "" }],
            "GroupSearchSettings": [{ "GroupBaseDN": "", "GroupFilter": "", "GroupAttribute": "" }],
            "AutoCreateUsers": true
        },
        "OAuthSettings": {
            "ClientID": "", "AccessTokenURI": "", "AuthorizationURI": "", "ResourceURI": "",
            "RedirectURI": "", "UserIdentifier": "", "Scopes": "", "OAuthAutoCreateUsers": false,
            "DefaultTeamID": 0, "SSO": true, "LogoutURI": "", "KubeSecretKey": null, "AuthStyle": 0
        },
        "FeatureFlagSettings": null, "SnapshotInterval": "5m", "TemplatesURL": "",
        "GlobalDeploymentOptions": { "hideStacksFunctionality": false },
        "EdgeAgentCheckinInterval": 5, "EnableEdgeComputeFeatures": false,
        "UserSessionTimeout": "8h", "KubeconfigExpiry": "0",
        "HelmRepositoryURL": "https://charts.bitnami.com/bitnami",
        "KubectlShellImage": "alpine/k8s:1.35.12", "TrustOnFirstConnect": false,
        "EnforceEdgeID": true, "AgentSecret": "", "EdgeRdockrUrl": "",
        "Edge": { "CommandInterval": 0, "PingInterval": 0, "SnapshotInterval": 0 },
        "ForceSecureCookies": false
    })
}

/// The stored settings over the defaults.
pub fn load(c: &db::Db) -> rusqlite::Result<Value> {
    let mut s = defaults();
    if let Some(Value::Object(stored)) = db::get(c, BUCKET, 1)? {
        for (k, v) in stored {
            s[k] = v;
        }
    }
    Ok(s)
}

pub fn required_password_length(c: &db::Db) -> rusqlite::Result<usize> {
    Ok(load(c)?["InternalAuthSettings"]["RequiredPasswordLength"]
        .as_u64()
        .unwrap_or(12) as usize)
}

pub fn session_secs_from(st: &Value) -> u64 {
    st["UserSessionTimeout"]
        .as_str()
        .and_then(parse_duration)
        .unwrap_or(8 * 3600)
        .clamp(1, 365 * 86400)
}

/// A duration made of whole d/h/m/s parts ("7d", "8h", "1h30m"); `None` if invalid or zero.
pub fn parse_duration(s: &str) -> Option<u64> {
    let (mut total, mut num) = (0u64, String::new());
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num.push(ch);
            continue;
        }
        let unit = match ch {
            'd' => 86400,
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return None,
        };
        total = total.checked_add(num.parse::<u64>().ok()?.checked_mul(unit)?)?;
        num.clear();
    }
    (num.is_empty() && total > 0).then_some(total)
}

/// Settings as the API returns them: never with LDAP/OAuth/agent secrets.
pub fn redact(mut s: Value) -> Value {
    if let Some(o) = s["LDAPSettings"].as_object_mut() {
        o.remove("Password");
    }
    if let Some(o) = s["OAuthSettings"].as_object_mut() {
        o.remove("ClientSecret");
        o.insert("KubeSecretKey".into(), Value::Null);
    }
    if let Some(o) = s.as_object_mut() {
        o.remove("AgentSecret");
    }
    s
}

async fn get_settings(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    Ok(Json(redact(load(&s.db.lock().unwrap())?)))
}

/// Partial update of the editable keys; each must keep its default's JSON type.
async fn update(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let conn = s.db.lock().unwrap();
    let mut cur = load(&conn)?;
    let same_type = |a: &Value, b: &Value| std::mem::discriminant(a) == std::mem::discriminant(b);
    for k in [
        "LogoURL",
        "BlackListedLabels",
        "AuthenticationMethod",
        "InternalAuthSettings",
        "SnapshotInterval",
        "TemplatesURL",
        "GlobalDeploymentOptions",
        "EdgeAgentCheckinInterval",
        "EnableEdgeComputeFeatures",
        "UserSessionTimeout",
        "KubeconfigExpiry",
        "HelmRepositoryURL",
        "TrustOnFirstConnect",
        "EnforceEdgeID",
        "EdgeRdockrUrl",
        "ForceSecureCookies",
    ] {
        let Some(v) = p.get(k).filter(|v| !v.is_null()) else {
            continue;
        };
        if !same_type(v, &cur[k]) {
            return Err(bad_request(&format!("Invalid {k}")));
        }
        cur[k] = v.clone();
    }
    // Local-password administrators always log in internally, so LDAP/OAuth cannot lock everyone out.
    if !cur["AuthenticationMethod"]
        .as_i64()
        .is_some_and(|m| (1..=3).contains(&m))
    {
        return Err(bad_request("Invalid authentication method"));
    }
    // Allowlist known LDAP/OAuth keys; an empty/missing secret keeps the stored one ONLY when
    // the destination server/reader/TLS settings did not change or downgrade.
    const LDAP_KEYS: &[&str] = &[
        "AnonymousMode",
        "ReaderDN",
        "Password",
        "URL",
        "TLSConfig",
        "StartTLS",
        "SearchSettings",
        "GroupSearchSettings",
        "AutoCreateUsers",
    ];
    const OAUTH_KEYS: &[&str] = &[
        "ClientID",
        "ClientSecret",
        "AccessTokenURI",
        "AuthorizationURI",
        "ResourceURI",
        "RedirectURI",
        "UserIdentifier",
        "Scopes",
        "OAuthAutoCreateUsers",
        "DefaultTeamID",
        "SSO",
        "LogoutURI",
        "AuthStyle",
    ];
    let prev_ldap = cur["LDAPSettings"].clone();
    let prev_oauth = cur["OAuthSettings"].clone();
    for (k, secret, allowed) in [
        ("LDAPSettings", "Password", LDAP_KEYS),
        ("OAuthSettings", "ClientSecret", OAUTH_KEYS),
    ] {
        let Some(v) = p.get(k).filter(|v| !v.is_null()) else {
            continue;
        };
        let Some(obj) = v.as_object() else {
            return Err(bad_request(&format!("Invalid {k}")));
        };
        for (f, fv) in obj {
            if !allowed.contains(&f.as_str()) {
                continue;
            }
            if f == secret && fv.as_str().is_none_or(str::is_empty) {
                continue;
            }
            cur[k][f] = fv.clone();
        }
    }
    let supplied_ldap_pw = p["LDAPSettings"]["Password"]
        .as_str()
        .is_some_and(|s| !s.is_empty());
    if !supplied_ldap_pw {
        let downgraded = (prev_ldap["TLSConfig"]["TLS"] == true
            && cur["LDAPSettings"]["TLSConfig"]["TLS"] != true)
            || (prev_ldap["StartTLS"] == true && cur["LDAPSettings"]["StartTLS"] != true);
        if cur["LDAPSettings"]["URL"] != prev_ldap["URL"]
            || cur["LDAPSettings"]["ReaderDN"] != prev_ldap["ReaderDN"]
            || downgraded
        {
            cur["LDAPSettings"]["Password"] = "".into();
        }
    }
    let supplied_oauth_secret = p["OAuthSettings"]["ClientSecret"]
        .as_str()
        .is_some_and(|s| !s.is_empty());
    if !supplied_oauth_secret
        && cur["OAuthSettings"]["AccessTokenURI"] != prev_oauth["AccessTokenURI"]
    {
        cur["OAuthSettings"]["ClientSecret"] = "".into();
    }
    let sess = cur["UserSessionTimeout"].as_str().and_then(parse_duration);
    if !sess.is_some_and(|s| (1..=365 * 86400).contains(&s)) {
        return Err(bad_request("Invalid user session timeout"));
    }
    let kc_exp = cur["KubeconfigExpiry"].as_str().unwrap_or("");
    if kc_exp != "0" && parse_duration(kc_exp).is_none() {
        return Err(bad_request("Invalid kubeconfig expiry"));
    }
    let checkin = cur["EdgeAgentCheckinInterval"].as_i64();
    if !checkin.is_some_and(|i| (1..=300).contains(&i)) {
        return Err(bad_request("Invalid edge agent check-in interval"));
    }
    let tpl_url = cur["TemplatesURL"].as_str().unwrap_or("");
    if !tpl_url.is_empty()
        && reqwest::Url::parse(tpl_url)
            .ok()
            .is_none_or(|u| !matches!(u.scheme(), "http" | "https"))
    {
        return Err(bad_request("TemplatesURL must use http:// or https://"));
    }
    let len = cur["InternalAuthSettings"]["RequiredPasswordLength"].as_u64();
    if !len.is_some_and(|l| (1..=72).contains(&l)) {
        return Err(bad_request("Invalid required password length"));
    }
    cur["InternalAuthSettings"] = json!({ "RequiredPasswordLength": len });
    db::put(&conn, BUCKET, 1, &cur)?;
    Ok(Json(redact(cur)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;
    use axum::http::StatusCode;

    #[test]
    fn durations_and_redaction() {
        assert_eq!(parse_duration("7d"), Some(7 * 86400));
        assert_eq!(parse_duration("8h"), Some(8 * 3600));
        assert_eq!(parse_duration("1h30m"), Some(5400));
        for bad in ["", "0s", "8", "8x", "h", "-1h"] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
        let mut s = defaults();
        s["LDAPSettings"]["Password"] = "ldap-secret".into();
        s["OAuthSettings"]["ClientSecret"] = "oauth-secret".into();
        s["OAuthSettings"]["KubeSecretKey"] = "a2V5".into();
        s["AgentSecret"] = "agent-secret".into();
        let out = redact(s).to_string();
        assert!(!out.contains("secret") && !out.contains("a2V5"), "{out}");
    }

    #[tokio::test]
    async fn admin_only_and_applied() {
        let (app, jwt, st0) = app_with_admin_state(state(None)).await;
        let (st, s) = call(&app, "GET", "/api/settings", Some(&jwt), json!({})).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(s["UserSessionTimeout"], "8h");
        assert_eq!(s["InternalAuthSettings"]["RequiredPasswordLength"], 12);
        for bad in [
            json!({"UserSessionTimeout": "bogus"}),
            json!({"UserSessionTimeout": "99999999999999s"}),
            json!({"KubeconfigExpiry": "bogus"}),
            json!({"EdgeAgentCheckinInterval": 0}),
            json!({"EdgeAgentCheckinInterval": 999}),
            json!({"TemplatesURL": "file:///etc/passwd"}),
            json!({"InternalAuthSettings": {"RequiredPasswordLength": 0}}),
            json!({"InternalAuthSettings": {"RequiredPasswordLength": 73}}),
            json!({"AuthenticationMethod": 4}),
            json!({"LDAPSettings": "x"}),
            json!({"LogoURL": 5}),
        ] {
            let (st, _) = call(&app, "PUT", "/api/settings", Some(&jwt), bad.clone()).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
        }
        let (st, s) = call(
            &app,
            "PUT",
            "/api/settings",
            Some(&jwt),
            json!({"UserSessionTimeout": "1h", "LogoURL": "x.png", "EnforceEdgeID": false,
                   "InternalAuthSettings": {"RequiredPasswordLength": 20}}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            (&s["UserSessionTimeout"], &s["LogoURL"], &s["EnforceEdgeID"]),
            (&json!("1h"), &json!("x.png"), &json!(false))
        );
        let (_, p) = call(&app, "GET", "/api/settings/public", None, json!({})).await;
        assert_eq!(
            (&p["RequiredPasswordLength"], &p["LogoURL"]),
            (&json!(20), &json!("x.png"))
        );
        // The new length now applies to passwords.
        let (st, _) = call(
            &app,
            "POST",
            "/api/users",
            Some(&jwt),
            json!({"Username":"u","Password":"averylongpassword","Role":2}),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        // Token lifetime follows UserSessionTimeout.
        let t = login_as(&app, "admin", "averylongpassword").await;
        let c = claims(&t);
        assert_eq!(c.exp - c.iat, 3600);

        // LDAP/OAuth forms: secrets are stored, never returned, and kept when omitted.
        let ldap = json!({"AuthenticationMethod": 2, "LDAPSettings": {"URL": "ldap:389", "ReaderDN": "cn=r", "Password": "ldap-pw"},
                          "OAuthSettings": {"ClientID": "cid", "ClientSecret": "oauth-pw"}});
        let (st, s) = call(&app, "PUT", "/api/settings", Some(&jwt), ldap).await;
        assert_eq!(st, StatusCode::OK);
        assert!(!s.to_string().contains("-pw"), "{s}");
        let same = json!({"LDAPSettings": {"URL": "ldap:389", "Password": ""}, "OAuthSettings": {"ClientID": "cid2"}});
        call(&app, "PUT", "/api/settings", Some(&jwt), same).await;
        let stored = load(&st0.db.lock().unwrap()).unwrap();
        assert_eq!(stored["LDAPSettings"]["Password"], "ldap-pw");
        assert_eq!(stored["OAuthSettings"]["ClientSecret"], "oauth-pw");
        let changed = json!({"LDAPSettings": {"URL": "ldap2:389", "Password": ""}, "OAuthSettings": {"AccessTokenURI": "https://other.example/token"}});
        let (_, s) = call(&app, "PUT", "/api/settings", Some(&jwt), changed).await;
        assert_eq!(
            (&s["LDAPSettings"]["URL"], &s["LDAPSettings"]["ReaderDN"]),
            (&json!("ldap2:389"), &json!("cn=r"))
        );
        let stored = load(&st0.db.lock().unwrap()).unwrap();
        assert_eq!(
            stored["LDAPSettings"]["Password"], "",
            "changing LDAP URL clears stored password"
        );
        assert_eq!(
            stored["OAuthSettings"]["ClientSecret"], "",
            "changing OAuth token URI clears stored secret"
        );
        call(
            &app,
            "PUT",
            "/api/settings",
            Some(&jwt),
            json!({"AuthenticationMethod": 1}),
        )
        .await;

        create_user(&app, &jwt, "bob", 2).await;
        let ut = login_as(&app, "bob", test_pw()).await;
        for (m, b) in [("GET", json!({})), ("PUT", json!({"LogoURL":"y"}))] {
            assert_eq!(
                call(&app, m, "/api/settings", Some(&ut), b).await.0,
                StatusCode::FORBIDDEN
            );
        }
    }
}
