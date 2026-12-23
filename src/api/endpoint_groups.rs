//! `/api/endpoint_groups`. Group 1 "Unassigned" always exists and cannot be removed.
use super::{ApiResult, Claims, bad_request, endpoints, err, not_found, require_admin};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
};
use serde_json::{Value, json};

pub const BUCKET: &str = "endpoint_groups";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/endpoint_groups", get(list).post(create))
        .route(
            "/api/endpoint_groups/{id}",
            get(get_one).put(update).delete(remove),
        )
}

fn group_not_found() -> super::ApiError {
    not_found("Unable to find an environment group with this identifier")
}

fn new_group(name: &str, description: &str) -> Value {
    json!({"Name": name, "Description": description, "TagIds": [],
        "UserAccessPolicies": {}, "TeamAccessPolicies": {}})
}

/// Creates the default group on first use, so no startup code is needed.
fn ensure_default(conn: &db::Db) -> rusqlite::Result<()> {
    if db::get(conn, BUCKET, 1)?.is_none() {
        let mut g = new_group("Unassigned", "Unassigned environments");
        g["Id"] = 1.into();
        db::put(conn, BUCKET, 1, &g)?;
    }
    Ok(())
}

fn load(conn: &db::Db, id: i64) -> ApiResult<Value> {
    ensure_default(conn)?;
    db::get(conn, BUCKET, id)?.ok_or_else(group_not_found)
}

/// Response shape: empty policies and tags left out; `Total` and `TypeInfo` are
/// counted only with `?size=true` (zero otherwise).
fn with_counts(mut g: Value, envs: &[Value]) -> Value {
    if let Some(o) = g.as_object_mut() {
        for k in ["UserAccessPolicies", "TeamAccessPolicies", "TagIds"] {
            if o.get(k).is_some_and(|v| {
                v.as_object().is_some_and(|m| m.is_empty())
                    || v.as_array().is_some_and(|a| a.is_empty())
                    || v.is_null()
            }) {
                o.remove(k);
            }
        }
    }
    let mine: Vec<&Value> = envs.iter().filter(|e| e["GroupId"] == g["Id"]).collect();
    let count = |types: &[i64]| {
        mine.iter()
            .filter(|e| types.contains(&e["Type"].as_i64().unwrap_or(0)))
            .count()
    };
    let (docker, kube) = (count(&[1, 2, 4]), count(&[5, 6, 7]));
    g["Total"] = mine.len().into();
    g["TypeInfo"] =
        json!({"Docker": docker, "Kubernetes": kube, "Podman": 0, "Mixed": docker > 0 && kube > 0});
    g
}

#[derive(serde::Deserialize)]
struct SizeQuery {
    #[serde(default)]
    size: bool,
}

async fn list(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Query(q): Query<SizeQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    ensure_default(&conn)?;
    let all_envs = db::list(&conn, endpoints::BUCKET)?;
    let mut visible_envs = vec![];
    for e in all_envs {
        if super::access::can_use_endpoint(&conn, &c, &e)? {
            visible_envs.push(e);
        }
    }
    let counts_envs = if q.size { &visible_envs[..] } else { &[] };
    let mut out = vec![];
    for mut g in db::list(&conn, BUCKET)? {
        if !c.is_admin() {
            let gid = g["Id"].as_i64().unwrap_or(0);
            if !visible_envs.iter().any(|e| e["GroupId"] == gid) {
                continue;
            }
            if let Some(o) = g.as_object_mut() {
                o.remove("UserAccessPolicies");
                o.remove("TeamAccessPolicies");
            }
        }
        out.push(with_counts(g, counts_envs));
    }
    Ok(Json(out))
}

async fn get_one(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let conn = s.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut g = load(&conn, id)?;
    if !c.is_admin() {
        let mut allowed = false;
        for e in db::list(&conn, endpoints::BUCKET)? {
            if e["GroupId"] == id && super::access::can_use_endpoint(&conn, &c, &e)? {
                allowed = true;
                break;
            }
        }
        if !allowed {
            return Err(super::forbidden());
        }
        if let Some(o) = g.as_object_mut() {
            o.remove("UserAccessPolicies");
            o.remove("TeamAccessPolicies");
        }
    }
    Ok(Json(with_counts(g, &[])))
}

/// Moves the listed environments into group `id`.
fn assign(conn: &db::Db, id: i64, envs: &Value) -> ApiResult<()> {
    for eid in envs
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_i64)
    {
        if let Some(mut e) = db::get(conn, endpoints::BUCKET, eid)? {
            e["GroupId"] = id.into();
            db::put(conn, endpoints::BUCKET, eid, &e)?;
        }
    }
    Ok(())
}

async fn create(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let name = p["Name"].as_str().unwrap_or("").trim();
    if name.is_empty() {
        return Err(bad_request("Invalid environment group name"));
    }
    let mut g = new_group(name, p["Description"].as_str().unwrap_or(""));
    if p["TagIDs"].is_array() {
        g["TagIds"] = p["TagIDs"].clone();
    }
    let conn = s.db.lock().unwrap();
    ensure_default(&conn)?;
    let id = db::insert(&conn, BUCKET, &mut g)?;
    assign(&conn, id, &p["AssociatedEndpoints"])?;
    Ok(Json(g))
}

async fn update(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let conn = s.db.lock().unwrap();
    let mut g = load(&conn, id)?;
    if let Some(n) = p["Name"].as_str().filter(|n| !n.trim().is_empty()) {
        g["Name"] = n.trim().into();
    }
    if let Some(d) = p["Description"].as_str() {
        g["Description"] = d.into();
    }
    if p["TagIDs"].is_array() {
        g["TagIds"] = p["TagIDs"].clone();
    }
    for k in ["UserAccessPolicies", "TeamAccessPolicies"] {
        if p[k].is_object() {
            g[k] = p[k].clone();
        }
    }
    let policy_changed =
        p.get("UserAccessPolicies").is_some() || p.get("TeamAccessPolicies").is_some();
    db::put(&conn, BUCKET, id, &g)?;
    drop(conn);
    if policy_changed {
        super::kube_access::reconcile(&s, None, None);
    }
    Ok(Json(g))
}

async fn remove(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_admin(&c)?;
    if id == 1 {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Unable to remove the default 'Unassigned' group",
            "Cannot remove the default environment group",
        ));
    }
    let conn = s.db.lock().unwrap();
    if !db::delete(&conn, BUCKET, id)? {
        return Err(group_not_found());
    }
    for mut e in db::list(&conn, endpoints::BUCKET)? {
        if e["GroupId"] == id {
            e["GroupId"] = 1.into();
            let eid = e["Id"].as_i64().unwrap_or(0);
            db::put(&conn, endpoints::BUCKET, eid, &e)?;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use crate::api::testutil::*;
    use axum::http::StatusCode;
    use serde_json::json;

    #[tokio::test]
    async fn default_group_and_reassignment() {
        let (app, jwt) = app_with_admin().await;
        let (_, l) = call(&app, "GET", "/api/endpoint_groups", Some(&jwt), json!({})).await;
        assert_eq!(l[0]["Total"], 0, "counted only with size=true");
        assert!(l[0].get("TagIds").is_none());
        let (_, l) = call(
            &app,
            "GET",
            "/api/endpoint_groups?size=true",
            Some(&jwt),
            json!({}),
        )
        .await;
        assert_eq!(l[0]["Name"], "Unassigned");
        assert_eq!(l[0]["Total"], 1);
        let (st, g) = call(
            &app,
            "POST",
            "/api/endpoint_groups",
            Some(&jwt),
            json!({"Name":"g1","Description":"d","TagIDs":[],"AssociatedEndpoints":[1]}),
        )
        .await;
        assert_eq!((st, g["Id"].as_i64()), (StatusCode::OK, Some(2)));
        let (_, e) = call(&app, "GET", "/api/endpoints/1", Some(&jwt), json!({})).await;
        assert_eq!(e["GroupId"], 2);
        let del = |p: &'static str| call(&app, "DELETE", p, Some(&jwt), json!({}));
        assert_eq!(del("/api/endpoint_groups/1").await.0, StatusCode::FORBIDDEN);
        assert_eq!(
            del("/api/endpoint_groups/2").await.0,
            StatusCode::NO_CONTENT
        );
        let (_, e) = call(&app, "GET", "/api/endpoints/1", Some(&jwt), json!({})).await;
        assert_eq!(e["GroupId"], 1);
    }
}
