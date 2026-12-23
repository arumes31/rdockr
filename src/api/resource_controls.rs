//! `/api/resource_controls`: create and delete are admin-only; users who can access a
//! resource may share it with themselves, their teams or everyone, never restrict it to admins.
use super::{ApiError, ApiResult, Claims, access, bad_request, err, not_found, require_admin};
use crate::{AppState, db};
use access::RESOURCE_CONTROLS as BUCKET;
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{post, put},
};
use serde::Deserialize;
use serde_json::Value;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/resource_controls", post(create))
        .route("/api/resource_controls/{id}", put(update).delete(remove))
}

fn rc_not_found() -> ApiError {
    not_found("Unable to find a resource control with this identifier")
}

#[derive(Deserialize)]
struct CreatePayload {
    #[serde(rename = "ResourceID")]
    resource_id: String,
    #[serde(rename = "Type")]
    kind: i64,
    #[serde(rename = "Public", default)]
    public: bool,
    #[serde(rename = "AdministratorsOnly", default)]
    admins_only: bool,
    #[serde(rename = "Users", default)]
    users: Vec<i64>,
    #[serde(rename = "Teams", default)]
    teams: Vec<i64>,
    #[serde(rename = "SubResourceIDs", default)]
    sub: Vec<String>,
}

fn dedup_ids(mut ids: Vec<i64>) -> Vec<i64> {
    ids.sort_unstable();
    ids.dedup();
    ids
}

async fn create(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Json(p): Json<CreatePayload>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    if p.resource_id.is_empty() {
        return Err(bad_request("invalid resource identifier"));
    }
    if !(1..=8).contains(&p.kind) {
        return Err(bad_request("invalid type value"));
    }
    if p.public && p.admins_only {
        return Err(bad_request(
            "invalid payload: can't be public and administrators only",
        ));
    }
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    if access::find_rc(&conn, &p.resource_id, p.kind)?.is_some() {
        return Err(err(
            StatusCode::CONFLICT,
            "A resource control is already associated to this resource",
            "A resource control is already applied on this resource",
        ));
    }
    let users = dedup_ids(p.users);
    let teams = dedup_ids(p.teams);
    let mut rc = access::new_rc(&p.resource_id, p.kind, &users, &teams);
    rc["SubResourceIds"] = p.sub.into();
    rc["Public"] = p.public.into();
    rc["AdministratorsOnly"] = p.admins_only.into();
    db::insert(&conn, BUCKET, &mut rc)?;
    Ok(Json(rc))
}

#[derive(Deserialize)]
struct UpdatePayload {
    #[serde(rename = "Public", default)]
    public: bool,
    #[serde(rename = "AdministratorsOnly", default)]
    admins_only: bool,
    #[serde(rename = "Users", default)]
    users: Vec<i64>,
    #[serde(rename = "Teams", default)]
    teams: Vec<i64>,
}

async fn update(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(p): Json<UpdatePayload>,
) -> ApiResult<Json<Value>> {
    if p.public && p.admins_only {
        return Err(bad_request(
            "invalid payload: can't be public and administrators only",
        ));
    }
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut rc = db::get(&conn, BUCKET, id)?.ok_or_else(rc_not_found)?;
    let (mut users, mut team_ids) = (dedup_ids(p.users.clone()), dedup_ids(p.teams.clone()));
    if !c.is_admin() {
        let teams = access::team_ids(&conn, c.id)?;
        let denied = |m: &str| err(StatusCode::FORBIDDEN, m, "Access denied to resource");
        if rc["System"] == true {
            return Err(denied(
                "Permission denied to update system resource control",
            ));
        }
        if rc["Type"] == access::rc_type::STACK
            && let Some((eid, _)) = rc["ResourceId"].as_str().unwrap_or("").split_once('_')
            && let Ok(eid) = eid.parse::<i64>()
            && let Some(e) = db::get(&conn, super::endpoints::BUCKET, eid)?
            && !access::can_use_endpoint(&conn, &c, &e)?
        {
            return Err(denied("Permission denied to access the resource control"));
        }
        if !access::rc_allows(Some(&rc), &c, &teams) {
            return Err(denied("Permission denied to access the resource control"));
        }
        if p.admins_only {
            return Err(denied(
                "Permission denied to make the resource control non-public",
            ));
        }
        if rc["Public"] == true && !p.public {
            return Err(denied(
                "Permission denied to make the resource control non-public",
            ));
        }
        // Users may keep existing entries and only add themselves and teams they belong to.
        let ids = |list: &str, key: &str| -> Vec<i64> {
            rc[list]
                .as_array()
                .map(|a| a.iter().filter_map(|e| e[key].as_i64()).collect())
                .unwrap_or_default()
        };
        let (old_users, old_teams) = (ids("UserAccesses", "UserId"), ids("TeamAccesses", "TeamId"));
        // Prevent cross-environment self-granting on public resource controls.
        let explicitly_granted =
            old_users.contains(&c.id) || old_teams.iter().any(|t| teams.contains(t));
        if rc["Public"] == true && !explicitly_granted {
            return Err(denied(
                "Permission denied to update public resource control",
            ));
        }
        // A public control keeps its grants: the editor sends empty lists for "Public".
        if p.public {
            users.extend(old_users.iter().filter(|u| !p.users.contains(u)));
            team_ids.extend(old_teams.iter().filter(|t| !p.teams.contains(t)));
            users = dedup_ids(users);
            team_ids = dedup_ids(team_ids);
        }
        let added = p.users.iter().any(|u| *u != c.id && !old_users.contains(u))
            || p.teams
                .iter()
                .any(|t| !teams.contains(t) && !old_teams.contains(t));
        let removed = old_users.iter().any(|u| !users.contains(u))
            || old_teams.iter().any(|t| !team_ids.contains(t));
        if added || removed {
            return Err(denied("Permission denied to update the resource control"));
        }
    }
    let fresh = access::new_rc("", 0, &users, &team_ids);
    rc["UserAccesses"] = fresh["UserAccesses"].clone();
    rc["TeamAccesses"] = fresh["TeamAccesses"].clone();
    rc["Public"] = p.public.into();
    rc["AdministratorsOnly"] = p.admins_only.into();
    db::put(&conn, BUCKET, id, &rc)?;
    Ok(Json(rc))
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
        Err(rc_not_found())
    }
}

#[cfg(test)]
mod tests {
    use crate::api::testutil::*;
    use axum::http::StatusCode;
    use serde_json::json;

    #[tokio::test]
    async fn editor_keeps_grants_of_teams_it_cannot_see() {
        let (app, admin) = app_with_admin().await;
        let bob = create_user(&app, &admin, "bob", 2).await;
        let a = Some(admin.as_str());
        let (_, t1) = call(&app, "POST", "/api/teams", a, json!({"Name": "t1"})).await;
        let (_, t2) = call(&app, "POST", "/api/teams", a, json!({"Name": "t2"})).await;
        let m = json!({"UserID": bob, "TeamID": t1["Id"], "Role": 2});
        call(&app, "POST", "/api/team_memberships", a, m).await;
        let body = json!({"ResourceID":"vol_y","Type":3,"Teams":[t1["Id"], t2["Id"]]});
        let (_, rc) = call(&app, "POST", "/api/resource_controls", a, body).await;
        let url = format!("/api/resource_controls/{}", rc["Id"]);
        let bt = login_as(&app, "bob", test_pw()).await;
        // What the UI sends: the hidden team t2 kept, bob added.
        let keep = json!({"Users":[bob],"Teams":[t1["Id"], t2["Id"]]});
        let (st, rc) = call(&app, "PUT", &url, Some(&bt), keep).await;
        assert_eq!(st, StatusCode::OK, "{rc}");
        assert_eq!(rc["TeamAccesses"].as_array().unwrap().len(), 2);
        let drop = json!({"Users":[bob],"Teams":[t1["Id"]]});
        let st = call(&app, "PUT", &url, Some(&bt), drop).await.0;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn sharing_rules() {
        let (app, admin) = app_with_admin().await;
        let bob = create_user(&app, &admin, "bob", 2).await;
        let eve = create_user(&app, &admin, "eve", 2).await;
        let bt = login_as(&app, "bob", test_pw()).await;
        let et = login_as(&app, "eve", test_pw()).await;
        let body = json!({"ResourceID":"vol_x","Type":3,"Users":[bob]});
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/resource_controls",
                Some(&bt),
                body.clone()
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (st, rc) = call(
            &app,
            "POST",
            "/api/resource_controls",
            Some(&admin),
            body.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            rc["UserAccesses"],
            json!([{"UserId": bob, "AccessLevel": 1}])
        );
        assert_eq!(
            call(&app, "POST", "/api/resource_controls", Some(&admin), body)
                .await
                .0,
            StatusCode::CONFLICT
        );
        let url = format!("/api/resource_controls/{}", rc["Id"]);
        let (st, _) = call(&app, "PUT", &url, Some(&et), json!({"Public": true})).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "eve has no access");
        let (st, _) = call(
            &app,
            "PUT",
            &url,
            Some(&bt),
            json!({"AdministratorsOnly": true}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "users cannot lock out others");
        let (st, _) = call(&app, "PUT", &url, Some(&bt), json!({"Users": [bob, eve]})).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "users cannot grant others");
        let (st, rc2) = call(
            &app,
            "PUT",
            &url,
            Some(&bt),
            json!({"Public": true, "Users": [bob]}),
        )
        .await;
        assert_eq!((st, &rc2["Public"]), (StatusCode::OK, &json!(true)));
        let (st, _) = call(&app, "PUT", &url, Some(&bt), json!({"Users": [bob]})).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "users cannot turn Public off");
        let both = json!({"Public": true, "Users": [bob, eve]});
        assert_eq!(
            call(&app, "PUT", &url, Some(&admin), both.clone()).await.0,
            StatusCode::OK
        );
        // The access editor's "Public" payload: empty lists keep the existing grants.
        let editor = json!({"Public": true, "AdministratorsOnly": false, "Users": [], "Teams": []});
        let (st, rc3) = call(&app, "PUT", &url, Some(&bt), editor).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rc3["UserAccesses"].as_array().unwrap().len(), 2, "eve kept");
        assert_eq!(
            call(&app, "PUT", &url, Some(&bt), both).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "DELETE", &url, Some(&bt), json!({})).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&app, "DELETE", &url, Some(&admin), json!({})).await.0,
            StatusCode::NO_CONTENT
        );
    }
}
