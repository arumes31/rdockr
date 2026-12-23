//! Teams (`/api/teams`) and team memberships (`/api/team_memberships`).
//! Admins manage everything; a team leader manages the plain members of their own team.
use super::{
    ApiError, ApiResult, Claims, access, bad_request, err, forbidden, not_found, require_admin,
    users,
};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};

pub const BUCKET: &str = "teams";
use access::{MEMBERSHIPS, TEAM_LEADER, TEAM_MEMBER};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/teams", get(list).post(create))
        .route("/api/teams/{id}", get(get_one).put(update).delete(remove))
        .route("/api/teams/{id}/memberships", get(team_memberships))
        .route(
            "/api/team_memberships",
            get(list_memberships).post(create_membership),
        )
        .route(
            "/api/team_memberships/{id}",
            axum::routing::put(update_membership).delete(remove_membership),
        )
}

fn team_not_found() -> ApiError {
    not_found("Unable to find a team with this identifier")
}

fn membership_not_found() -> ApiError {
    not_found("Unable to find a team membership with this identifier")
}

fn team_denied() -> ApiError {
    err(
        StatusCode::FORBIDDEN,
        "Access denied to team",
        "Access denied to resource",
    )
}

fn manage_denied() -> ApiError {
    err(
        StatusCode::FORBIDDEN,
        "Permission denied to manage team memberships",
        "Access denied to resource",
    )
}

fn name_taken(conn: &db::Db, name: &str, except: i64) -> rusqlite::Result<bool> {
    Ok(db::list(conn, BUCKET)?
        .iter()
        .any(|t| t["Name"] == name && t["Id"] != except))
}

fn taken() -> ApiError {
    err(
        StatusCode::CONFLICT,
        "A team with the same name already exists",
        "Team already exists",
    )
}

/// Admins see every team; others the teams they belong to.
async fn list(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
) -> ApiResult<Json<Vec<Value>>> {
    let conn = s.db.lock().unwrap();
    let mine = access::team_ids(&conn, c.id)?;
    Ok(Json(
        db::list(&conn, BUCKET)?
            .into_iter()
            .filter(|t| c.is_admin() || t["Id"].as_i64().is_some_and(|id| mine.contains(&id)))
            .collect(),
    ))
}

#[derive(Deserialize)]
struct TeamPayload {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "TeamLeaders", default)]
    leaders: Vec<i64>,
}

async fn create(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Json(p): Json<TeamPayload>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let name = p.name.trim();
    if name.is_empty() {
        return Err(bad_request("Invalid team name"));
    }
    let conn = s.db.lock().unwrap();
    if name_taken(&conn, name, 0)? {
        return Err(taken());
    }
    let mut leaders = p.leaders;
    leaders.sort_unstable();
    leaders.dedup();
    for l in &leaders {
        db::get(&conn, users::BUCKET, *l)?
            .ok_or_else(|| bad_request("Invalid team leader identifier"))?;
    }
    let mut t = json!({ "Name": name, "DenyRdockrAccess": false });
    db::tx(&conn, |conn| {
        let id = db::insert(conn, BUCKET, &mut t)?;
        for l in leaders {
            db::insert(
                conn,
                MEMBERSHIPS,
                &mut json!({"UserID": l, "TeamID": id, "Role": TEAM_LEADER}),
            )?;
        }
        Ok(())
    })?;
    Ok(Json(t))
}

async fn get_one(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let conn = s.db.lock().unwrap();
    if !c.is_admin() && !access::team_ids(&conn, c.id)?.contains(&id) {
        return Err(team_denied());
    }
    db::get(&conn, BUCKET, id)?
        .ok_or_else(team_not_found)
        .map(Json)
}

async fn update(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let conn = s.db.lock().unwrap();
    let mut t = db::get(&conn, BUCKET, id)?.ok_or_else(team_not_found)?;
    if let Some(name) = p.get("Name").and_then(Value::as_str).map(str::trim) {
        if name.is_empty() {
            return Err(bad_request("Invalid team name"));
        }
        if name_taken(&conn, name, id)? {
            return Err(taken());
        }
        t["Name"] = name.into();
    }
    db::put(&conn, BUCKET, id, &t)?;
    Ok(Json(t))
}

async fn remove(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_admin(&c)?;
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let deleted = db::tx(&conn, |conn| {
        if !db::delete(conn, BUCKET, id)? {
            return Ok(false);
        }
        access::purge_principal(conn, access::Principal::Team(id))?;
        Ok(true)
    })?;
    if !deleted {
        return Err(team_not_found());
    }
    drop(conn);
    super::kube_access::reconcile(&s, None, None);
    Ok(StatusCode::NO_CONTENT)
}

fn may_manage(conn: &db::Db, c: &Claims, team: i64) -> rusqlite::Result<bool> {
    Ok(c.is_admin() || access::is_leader(conn, c.id, team)?)
}

async fn team_memberships(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Value>>> {
    let conn = s.db.lock().unwrap();
    if !may_manage(&conn, &c, id)? {
        return Err(team_denied());
    }
    db::get(&conn, BUCKET, id)?.ok_or_else(team_not_found)?;
    Ok(Json(
        db::list(&conn, MEMBERSHIPS)?
            .into_iter()
            .filter(|m| m["TeamID"] == id)
            .collect(),
    ))
}

/// Admins see all memberships; others their own and those of the teams they lead.
async fn list_memberships(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
) -> ApiResult<Json<Vec<Value>>> {
    let conn = s.db.lock().unwrap();
    let led: Vec<i64> = access::memberships_of(&conn, c.id)?
        .iter()
        .filter(|m| m["Role"] == TEAM_LEADER)
        .filter_map(|m| m["TeamID"].as_i64())
        .collect();
    Ok(Json(
        db::list(&conn, MEMBERSHIPS)?
            .into_iter()
            .filter(|m| {
                c.is_admin()
                    || m["UserID"] == c.id
                    || m["TeamID"].as_i64().is_some_and(|t| led.contains(&t))
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct MembershipPayload {
    #[serde(rename = "UserID")]
    user: i64,
    #[serde(rename = "TeamID")]
    team: i64,
    #[serde(rename = "Role")]
    role: i64,
}

/// Checks a membership the caller wants to write. Leaders may only write plain members of
/// their own team (leaders cannot appoint other leaders).
fn check_membership(conn: &db::Db, c: &Claims, p: &MembershipPayload) -> ApiResult<()> {
    if p.role != TEAM_LEADER && p.role != TEAM_MEMBER {
        return Err(bad_request(
            "Invalid role value. Value must be one of: 1 (leader) or 2 (member)",
        ));
    }
    if !may_manage(conn, c, p.team)? || (!c.is_admin() && p.role != TEAM_MEMBER) {
        return Err(manage_denied());
    }
    db::get(conn, users::BUCKET, p.user)?
        .ok_or_else(|| not_found("Unable to find a user with this identifier"))?;
    db::get(conn, BUCKET, p.team)?.ok_or_else(team_not_found)?;
    Ok(())
}

fn duplicate(conn: &db::Db, p: &MembershipPayload, except: i64) -> ApiResult<()> {
    if db::list(conn, MEMBERSHIPS)?
        .iter()
        .any(|m| m["UserID"] == p.user && m["TeamID"] == p.team && m["Id"] != except)
    {
        return Err(err(
            StatusCode::CONFLICT,
            "Team membership already registered",
            "Team membership already exists for this user and team",
        ));
    }
    Ok(())
}

async fn create_membership(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Json(p): Json<MembershipPayload>,
) -> ApiResult<Json<Value>> {
    let conn = s.db.lock().unwrap();
    check_membership(&conn, &c, &p)?;
    duplicate(&conn, &p, 0)?;
    let mut m = json!({"UserID": p.user, "TeamID": p.team, "Role": p.role});
    db::insert(&conn, MEMBERSHIPS, &mut m)?;
    drop(conn);
    super::kube_access::reconcile(&s, None, None);
    Ok(Json(
        json!({"Id": m["Id"], "UserID": p.user, "TeamID": p.team, "Role": p.role}),
    ))
}

/// The stored membership, if the caller may change it (leaders: plain members of their team).
fn load_managed(conn: &db::Db, c: &Claims, id: i64) -> ApiResult<Value> {
    let m = db::get(conn, MEMBERSHIPS, id)?.ok_or_else(membership_not_found)?;
    let team = m["TeamID"].as_i64().unwrap_or_default();
    if c.is_admin() || (access::is_leader(conn, c.id, team)? && m["Role"] == TEAM_MEMBER) {
        Ok(m)
    } else {
        Err(manage_denied())
    }
}

async fn update_membership(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(p): Json<MembershipPayload>,
) -> ApiResult<Json<Value>> {
    let conn = s.db.lock().unwrap();
    load_managed(&conn, &c, id)?;
    check_membership(&conn, &c, &p)?;
    duplicate(&conn, &p, id)?;
    let m = json!({"Id": id, "UserID": p.user, "TeamID": p.team, "Role": p.role});
    db::put(&conn, MEMBERSHIPS, id, &m)?;
    drop(conn);
    super::kube_access::reconcile(&s, None, None);
    Ok(Json(m))
}

async fn remove_membership(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let conn = s.db.lock().unwrap();
    let m = db::get(&conn, MEMBERSHIPS, id)?.ok_or_else(membership_not_found)?;
    // Anyone may leave a team; otherwise the usual management rule.
    if m["UserID"] != c.id {
        load_managed(&conn, &c, id).map_err(|_| forbidden())?;
    }
    db::delete(&conn, MEMBERSHIPS, id)?;
    drop(conn);
    super::kube_access::reconcile(&s, None, None);
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use crate::api::testutil::*;
    use axum::http::StatusCode;
    use serde_json::json;

    #[tokio::test]
    async fn teams_and_leaders() {
        let (app, admin) = app_with_admin().await;
        let lead = create_user(&app, &admin, "lead", 2).await;
        let bob = create_user(&app, &admin, "bob", 2).await;
        let eve = create_user(&app, &admin, "eve", 2).await;
        let (st, t) = call(
            &app,
            "POST",
            "/api/teams",
            Some(&admin),
            json!({"Name":"dev"}),
        )
        .await;
        assert_eq!(
            (st, &t["DenyRdockrAccess"]),
            (StatusCode::OK, &json!(false))
        );
        let dev = t["Id"].as_i64().unwrap();
        let (_, t) = call(
            &app,
            "POST",
            "/api/teams",
            Some(&admin),
            json!({"Name":"ops"}),
        )
        .await;
        let ops = t["Id"].as_i64().unwrap();
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/teams",
                Some(&admin),
                json!({"Name":"dev"})
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        let (st, m) = call(
            &app,
            "POST",
            "/api/team_memberships",
            Some(&admin),
            json!({"UserID": lead, "TeamID": dev, "Role": 1}),
        )
        .await;
        assert_eq!((st, &m["Role"]), (StatusCode::OK, &json!(1)));
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/team_memberships",
                Some(&admin),
                json!({"UserID": lead, "TeamID": dev, "Role": 2})
            )
            .await
            .0,
            StatusCode::CONFLICT
        );

        let lt = login_as(&app, "lead", test_pw()).await;
        let et = login_as(&app, "eve", test_pw()).await;
        // A leader adds a plain member to their own team ...
        let (st, bm) = call(
            &app,
            "POST",
            "/api/team_memberships",
            Some(&lt),
            json!({"UserID": bob, "TeamID": dev, "Role": 2}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        // ... but cannot appoint leaders, touch other teams, or create teams.
        for body in [
            json!({"UserID": eve, "TeamID": dev, "Role": 1}),
            json!({"UserID": eve, "TeamID": ops, "Role": 2}),
        ] {
            assert_eq!(
                call(
                    &app,
                    "POST",
                    "/api/team_memberships",
                    Some(&lt),
                    body.clone()
                )
                .await
                .0,
                StatusCode::FORBIDDEN,
                "{body}"
            );
        }
        let bm_id = bm["Id"].as_i64().unwrap();
        assert_eq!(
            call(
                &app,
                "PUT",
                &format!("/api/team_memberships/{bm_id}"),
                Some(&lt),
                json!({"UserID": bob, "TeamID": dev, "Role": 1})
            )
            .await
            .0,
            StatusCode::FORBIDDEN,
            "leader cannot promote"
        );
        assert_eq!(
            call(&app, "POST", "/api/teams", Some(&lt), json!({"Name":"x"}))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        // Visibility: lead sees dev and its memberships; eve sees nothing.
        let (_, ts) = call(&app, "GET", "/api/teams", Some(&lt), json!({})).await;
        assert_eq!(ts.as_array().unwrap().len(), 1);
        let (st, ms) = call(
            &app,
            "GET",
            &format!("/api/teams/{dev}/memberships"),
            Some(&lt),
            json!({}),
        )
        .await;
        assert_eq!((st, ms.as_array().unwrap().len()), (StatusCode::OK, 2));
        assert_eq!(
            call(
                &app,
                "GET",
                &format!("/api/teams/{ops}/memberships"),
                Some(&lt),
                json!({})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (_, ts) = call(&app, "GET", "/api/teams", Some(&et), json!({})).await;
        assert_eq!(ts, json!([]));
        let (_, ms) = call(&app, "GET", "/api/team_memberships", Some(&et), json!({})).await;
        assert_eq!(ms, json!([]));
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/team_memberships/{bm_id}"),
                Some(&et),
                json!({})
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (_, um) = call(
            &app,
            "GET",
            &format!("/api/users/{bob}/memberships"),
            Some(&admin),
            json!({}),
        )
        .await;
        assert_eq!(um.as_array().unwrap().len(), 1);
        // Leader removes the member; deleting the team removes the rest.
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/team_memberships/{bm_id}"),
                Some(&lt),
                json!({})
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(
                &app,
                "DELETE",
                &format!("/api/teams/{dev}"),
                Some(&admin),
                json!({})
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        let (_, ms) = call(
            &app,
            "GET",
            "/api/team_memberships",
            Some(&admin),
            json!({}),
        )
        .await;
        assert_eq!(ms, json!([]));
        // A new team never inherits the deleted team's id.
        let (_, t) = call(
            &app,
            "POST",
            "/api/teams",
            Some(&admin),
            json!({"Name":"new"}),
        )
        .await;
        assert!(t["Id"].as_i64().unwrap() > ops);
    }
}
