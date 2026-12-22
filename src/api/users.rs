use super::{
    ApiError, ApiResult, Claims, access, auth, bad_request, err, not_found, require_admin,
};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::{Value, json};

pub const BUCKET: &str = "users";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/users/me", get(me))
        .route("/api/users", get(list).post(create_handler))
        .route("/api/users/{id}", get(get_user).put(update).delete(remove))
        .route("/api/users/{id}/passwd", put(passwd))
        .route("/api/users/{id}/memberships", get(memberships))
}

pub fn admin_exists(c: &db::Db) -> rusqlite::Result<bool> {
    Ok(db::list(c, BUCKET)?.iter().any(|u| u["Role"] == 1))
}

pub fn by_name(c: &db::Db, name: &str) -> rusqlite::Result<Option<Value>> {
    Ok(db::list(c, BUCKET)?.into_iter().find(|u| {
        u["Username"]
            .as_str()
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
    }))
}

/// Creates a user. Fails on a duplicate name (case-insensitive).
pub fn create(c: &db::Db, name: &str, password_hash: &str, role: i64) -> ApiResult<Value> {
    if by_name(c, name)?.is_some() {
        return Err(super::err(
            axum::http::StatusCode::CONFLICT,
            "Another user with the same username already exists",
            "User already exists",
        ));
    }
    let mut u = json!({
        "Username": name,
        "Password": password_hash,
        "Role": role,
        "TokenGen": 0,
        "ThemeSettings": { "color": "" },
        "UseCache": false,
        "RdockrAuthorizations": null,
        "EndpointAuthorizations": null,
    });
    db::insert(c, BUCKET, &mut u)?;
    Ok(u)
}

/// The user as the API returns it: never with the password hash.
pub fn public(mut u: Value) -> Value {
    if let Some(o) = u.as_object_mut() {
        o.remove("Password");
    }
    u
}

async fn me(State(s): State<AppState>, Extension(c): Extension<Claims>) -> ApiResult<Json<Value>> {
    let mut u = load(&s, c.id)?;
    u["forceChangePassword"] = c.force_change_password.into();
    Ok(Json(u))
}

async fn get_user(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if c.id != id && !c.is_admin() {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Permission denied inspect user",
            "Access denied to resource",
        ));
    }
    load(&s, id).map(Json)
}

/// Admins see everyone; others see the non-admin users. Entries carry Id, Username, Role only.
async fn list(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
) -> ApiResult<Json<Vec<Value>>> {
    Ok(Json(
        db::list(&s.db.lock().unwrap(), BUCKET)?
            .into_iter()
            .filter(|u| c.is_admin() || u["Role"] != 1)
            .map(|u| json!({"Id": u["Id"], "Username": u["Username"], "Role": u["Role"]}))
            .collect(),
    ))
}

#[derive(Deserialize)]
struct CreatePayload {
    #[serde(rename = "Username")]
    username: String,
    #[serde(rename = "Password", default)]
    password: String,
    #[serde(rename = "Role")]
    role: i64,
}

fn check_role(role: i64) -> ApiResult<()> {
    if role == 1 || role == 2 {
        Ok(())
    } else {
        Err(bad_request(
            "Invalid role value. Value must be one of: 1 (administrator) or 2 (regular user)",
        ))
    }
}

pub fn check_username(name: &str) -> ApiResult<()> {
    if name.is_empty() || name.contains(char::is_whitespace) {
        return Err(bad_request("Invalid username"));
    }
    Ok(())
}

fn weak_password(message: &str) -> ApiError {
    err(StatusCode::BAD_REQUEST, message, message)
}

async fn create_handler(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Json(p): Json<CreatePayload>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    check_username(&p.username)?;
    check_role(p.role)?;
    auth::check_password_rules(&s.db.lock().unwrap(), &p.password)
        .map_err(|_| weak_password("Password does not meet the requirements"))?;
    let hash = auth::hash_password(&p.password).await?;
    create(&s.db.lock().unwrap(), &p.username, &hash, p.role)
        .map(public)
        .map(Json)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UpdatePayload {
    #[serde(rename = "Username")]
    username: Option<String>,
    #[serde(rename = "Password")]
    password: Option<String>,
    #[serde(rename = "NewPassword", alias = "newPassword")]
    new_password: Option<String>,
    #[serde(rename = "Role")]
    role: Option<i64>,
    #[serde(rename = "Theme")]
    theme: Option<Value>,
    #[serde(rename = "UseCache")]
    use_cache: Option<bool>,
}

fn admin_count(conn: &db::Db) -> rusqlite::Result<usize> {
    Ok(db::list(conn, BUCKET)?
        .iter()
        .filter(|u| u["Role"] == 1)
        .count())
}

fn last_admin() -> ApiError {
    err(
        StatusCode::FORBIDDEN,
        "Cannot remove or demote the last administrator",
        "At least one administrator is required",
    )
}

fn wrong_password(message: &str) -> ApiError {
    err(
        StatusCode::FORBIDDEN,
        message,
        "Current password does not match the password provided. Please try again",
    )
}

fn update_denied() -> ApiError {
    err(
        StatusCode::FORBIDDEN,
        "Permission denied to update user",
        "Unauthorized",
    )
}

async fn update(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(p): Json<UpdatePayload>,
) -> ApiResult<Json<Value>> {
    if c.id != id && !c.is_admin() {
        return Err(update_denied());
    }
    // bcrypt is slow, so verify and hash before taking the database lock.
    let stored = db::get(&s.db.lock().unwrap(), BUCKET, id)?.ok_or_else(user_not_found)?;
    let mut new_hash = None;
    if let Some(np) = p.new_password.as_deref().filter(|np| !np.is_empty()) {
        // Admins reset other users' passwords; everyone else proves the current one.
        if !(c.is_admin() && c.id != id) {
            let current = p.password.as_deref().unwrap_or("");
            if !auth::verify_password(current, stored["Password"].as_str().unwrap_or("")).await {
                return Err(wrong_password(
                    "Current password doesn't match. Password left unchanged",
                ));
            }
        }
        auth::check_password_rules(&s.db.lock().unwrap(), np)
            .map_err(|_| weak_password("Password does not meet the requirements"))?;
        new_hash = Some(auth::hash_password(np).await?);
    } else if p.password.as_deref().is_some_and(|p| !p.is_empty()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Existing password field specified without new password field.",
            "To change the password as an admin, you only need 'newPassword' in your request",
        ));
    }
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut u = db::get(&conn, BUCKET, id)?.ok_or_else(user_not_found)?;
    if !(c.is_admin() && c.id != id) && new_hash.is_some() && u["TokenGen"] != stored["TokenGen"] {
        return Err(err(
            StatusCode::CONFLICT,
            "Password was changed concurrently",
            "Please retry with your current password",
        ));
    }
    let old_role = u["Role"].as_i64().unwrap_or(2);
    if let Some(role) = p.role.filter(|r| *r != 0) {
        check_role(role)?;
        if !c.is_admin() && role != u["Role"] {
            return Err(err(
                StatusCode::FORBIDDEN,
                "Permission denied to update user to administrator role",
                "Access denied to resource",
            ));
        }
        if u["Role"] == 1 && role != 1 && admin_count(&conn)? <= 1 {
            return Err(last_admin());
        }
        u["Role"] = role.into();
    }
    if let Some(name) = p.username.as_deref().filter(|n| *n != u["Username"]) {
        if !c.is_admin() {
            return Err(update_denied());
        }
        check_username(name)?;
        if by_name(&conn, name)?.is_some_and(|o| o["Id"] != id) {
            return Err(err(
                StatusCode::CONFLICT,
                "Another user with the same username already exists",
                "User already exists",
            ));
        }
        u["Username"] = name.into();
    }
    if let Some(h) = new_hash {
        u["Password"] = h.into();
        u["TokenGen"] = (u["TokenGen"].as_u64().unwrap_or(0) + 1).into();
    }
    if let Some(color) = p.theme.as_ref().and_then(|t| t.get("color")) {
        if !color.is_null() && color.as_str().is_none_or(|c| c.len() > 32) {
            return Err(bad_request("Invalid theme color"));
        }
        u["ThemeSettings"]["color"] = color.clone();
    }
    if let Some(cache) = p.use_cache {
        u["UseCache"] = cache.into();
    }
    db::put(&conn, BUCKET, id, &u)?;
    let demoted = old_role == 1 && u["Role"].as_i64() != Some(1);
    drop(conn);
    if demoted {
        super::kube_access::close_shells_for_user(id);
        super::kube_access::reconcile(&s, None, None);
    }
    Ok(Json(public(u)))
}

async fn remove(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_admin(&c)?;
    if c.id == id {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Cannot remove your own user account. Contact another administrator",
            "Access denied to resource",
        ));
    }
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let u = db::get(&conn, BUCKET, id)?.ok_or_else(user_not_found)?;
    if u["Role"] == 1 && admin_count(&conn)? <= 1 {
        return Err(last_admin());
    }
    db::tx(&conn, |conn| {
        db::delete(conn, BUCKET, id)?;
        access::purge_principal(conn, access::Principal::User(id))
    })?;
    drop(conn);
    super::kube_access::reconcile(&s, Some(id), None);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PasswdPayload {
    #[serde(rename = "Password")]
    password: String,
    #[serde(rename = "NewPassword")]
    new_password: String,
}

/// Users change only their own password, proving the current one.
async fn passwd(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(p): Json<PasswdPayload>,
) -> ApiResult<StatusCode> {
    if c.id != id {
        return Err(update_denied());
    }
    let stored = db::get(&s.db.lock().unwrap_or_else(|e| e.into_inner()), BUCKET, id)?
        .ok_or_else(user_not_found)?;
    if !auth::verify_password(&p.password, stored["Password"].as_str().unwrap_or("")).await {
        return Err(wrong_password("Current password doesn't match"));
    }
    auth::check_password_rules(
        &s.db.lock().unwrap_or_else(|e| e.into_inner()),
        &p.new_password,
    )
    .map_err(|_| weak_password("Password does not meet the minimum strength requirements"))?;
    let hash = auth::hash_password(&p.new_password).await?;
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut u = db::get(&conn, BUCKET, id)?.ok_or_else(user_not_found)?;
    if u["TokenGen"] != stored["TokenGen"] {
        return Err(err(
            StatusCode::CONFLICT,
            "Password was changed concurrently",
            "Please retry with your current password",
        ));
    }
    u["Password"] = hash.into();
    u["TokenGen"] = (u["TokenGen"].as_u64().unwrap_or(0) + 1).into();
    db::put(&conn, BUCKET, id, &u)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn memberships(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    if c.id != id && !c.is_admin() {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Permission denied to update user memberships",
            "Unauthorized",
        ));
    }
    Ok(Json(access::memberships_of(&s.db.lock().unwrap(), id)?))
}

fn user_not_found() -> ApiError {
    not_found("Unable to find a user with this identifier")
}

fn load(s: &AppState, id: i64) -> ApiResult<Value> {
    db::get(&s.db.lock().unwrap(), BUCKET, id)?
        .map(public)
        .ok_or_else(|| {
            super::not_found_key("Unable to find a user with this identifier", BUCKET, id)
        })
}

#[cfg(test)]
mod tests {
    use crate::api::testutil::*;
    use axum::http::StatusCode;
    use serde_json::json;

    #[tokio::test]
    async fn crud_and_escalation() {
        let (app, admin) = app_with_admin().await;
        let bob = create_user(&app, &admin, "bob", 2).await;
        let eve = create_user(&app, &admin, "eve", 2).await;
        for (body, want) in [
            (
                json!({"Username":"bob","Password":test_pw(),"Role":2}),
                StatusCode::CONFLICT,
            ),
            (
                json!({"Username":"BOB","Password":test_pw(),"Role":2}),
                StatusCode::CONFLICT,
            ),
            (
                json!({"Username":"x","Password":"short","Role":2}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"Username":"x","Password":test_pw(),"Role":3}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"Username":"a b","Password":test_pw(),"Role":2}),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            assert_eq!(
                call(&app, "POST", "/api/users", Some(&admin), body.clone())
                    .await
                    .0,
                want,
                "{body}"
            );
        }
        let (_, all) = call(&app, "GET", "/api/users", Some(&admin), json!({})).await;
        assert_eq!(all[1], json!({"Id": bob, "Username": "bob", "Role": 2}));
        assert!(!all.to_string().contains("Password"));

        let bt = login_as(&app, "bob", test_pw()).await;
        let (_, seen) = call(&app, "GET", "/api/users", Some(&bt), json!({})).await;
        assert_eq!(
            seen.as_array().unwrap().len(),
            2,
            "non-admins do not list admins"
        );
        let u = |id: i64| format!("/api/users/{id}");
        // A user cannot create users, promote themselves, edit or delete others.
        for (m, url, body) in [
            (
                "POST",
                "/api/users".to_string(),
                json!({"Username":"x","Password":test_pw(),"Role":1}),
            ),
            ("PUT", u(bob), json!({"Role":1})),
            ("PUT", u(eve), json!({"Role":2})),
            ("PUT", u(bob), json!({"Username":"bobby"})),
            ("DELETE", u(eve), json!({})),
            ("GET", u(eve), json!({})),
            ("GET", format!("{}/memberships", u(eve)), json!({})),
            (
                "PUT",
                format!("{}/passwd", u(eve)),
                json!({"Password":test_pw(),"NewPassword":test_pw()}),
            ),
            ("PUT", u(bob), json!({"NewPassword":"anotherlongpassword"})),
        ] {
            assert_eq!(
                call(&app, m, &url, Some(&bt), body.clone()).await.0,
                StatusCode::FORBIDDEN,
                "{m} {url} {body}"
            );
        }
        // Own password with the current one.
        let pw = |cur: &str, new: &str| json!({"Password": cur, "NewPassword": new});
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("{}/passwd", u(bob)),
                Some(&bt),
                pw("wrong", "anotherlongpassword")
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("{}/passwd", u(bob)),
                Some(&bt),
                pw(test_pw(), "short")
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("{}/passwd", u(bob)),
                Some(&bt),
                pw(test_pw(), "anotherlongpassword")
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        let bt = login_as(&app, "bob", "anotherlongpassword").await;
        let (st, me) = call(
            &app,
            "PUT",
            &u(bob),
            Some(&bt),
            json!({"Theme":{"color":"dark"}}),
        )
        .await;
        assert_eq!(
            (st, &me["ThemeSettings"]["color"]),
            (StatusCode::OK, &json!("dark"))
        );
        // Admin resets eve's password without the current one.
        let (st, _) = call(
            &app,
            "PUT",
            &u(eve),
            Some(&admin),
            json!({"NewPassword":"evesnewlongpassword"}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        login_as(&app, "eve", "evesnewlongpassword").await;

        // Last admin: cannot demote or delete it; a promoted second admin can be demoted again.
        assert_eq!(
            call(&app, "PUT", &u(1), Some(&admin), json!({"Role":2}))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "DELETE", &u(1), Some(&admin), json!({})).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "PUT", &u(bob), Some(&admin), json!({"Role":1}))
                .await
                .0,
            StatusCode::OK
        );
        let (st, _) = call(&app, "GET", "/api/settings", Some(&bt), json!({})).await;
        assert_eq!(st, StatusCode::OK, "promotion applies to existing tokens");
        assert_eq!(
            call(&app, "PUT", &u(bob), Some(&admin), json!({"Role":2}))
                .await
                .0,
            StatusCode::OK
        );
        let (st, _) = call(&app, "GET", "/api/settings", Some(&bt), json!({})).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "demotion applies to existing tokens"
        );
        assert_eq!(
            call(&app, "PUT", &u(1), Some(&admin), json!({"Role":2}))
                .await
                .0,
            StatusCode::FORBIDDEN
        );

        // Delete: tokens die, grants go, the id is not reused.
        call(
            &app,
            "PUT",
            "/api/endpoints/1",
            Some(&admin),
            json!({"UserAccessPolicies": {bob.to_string(): {"RoleId": 0}}}),
        )
        .await;
        assert_eq!(
            call(&app, "DELETE", &u(bob), Some(&admin), json!({}))
                .await
                .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(&app, "GET", "/api/users/me", Some(&bt), json!({}))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let (_, e) = call(&app, "GET", "/api/endpoints/1", Some(&admin), json!({})).await;
        assert_eq!(e["UserAccessPolicies"], json!({}));
        assert!(create_user(&app, &admin, "carl", 2).await > eve);
    }
}
