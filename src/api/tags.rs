//! `/api/tags`. The tag id is spelled `ID`, unlike most objects.
use super::{
    ApiResult, Claims, bad_request, endpoint_groups, endpoints, err, not_found, require_admin,
};
use crate::{AppState, db};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get},
};
use serde_json::{Value, json};

pub const BUCKET: &str = "tags";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/tags", get(list).post(create))
        .route("/api/tags/{id}", delete(remove))
}

async fn list(State(s): State<AppState>) -> ApiResult<Json<Vec<Value>>> {
    Ok(Json(db::list(&s.db.lock().unwrap(), BUCKET)?))
}

async fn create(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Json(p): Json<Value>,
) -> ApiResult<Json<Value>> {
    require_admin(&c)?;
    let name = p["Name"].as_str().unwrap_or("").trim();
    if name.is_empty() {
        return Err(bad_request("Invalid tag name"));
    }
    let conn = s.db.lock().unwrap();
    if db::list(&conn, BUCKET)?.iter().any(|t| t["Name"] == name) {
        return Err(err(
            StatusCode::CONFLICT,
            "This name is already associated to a tag",
            "This name is already associated to a tag",
        ));
    }
    // shortcut: the Endpoints/EndpointGroups maps stay empty; environments and groups hold TagIds.
    let mut t = json!({"Name": name, "Endpoints": {}, "EndpointGroups": {}});
    let id = db::insert(&conn, BUCKET, &mut t)?;
    let t = json!({"ID": id, "Name": name, "Endpoints": {}, "EndpointGroups": {}});
    db::put(&conn, BUCKET, id, &t)?;
    Ok(Json(t))
}

/// Deletes the tag and drops it from every environment and group.
async fn remove(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_admin(&c)?;
    let conn = s.db.lock().unwrap();
    if !db::delete(&conn, BUCKET, id)? {
        return Err(not_found("Unable to find a tag with this identifier"));
    }
    for bucket in [endpoints::BUCKET, endpoint_groups::BUCKET] {
        for mut o in db::list(&conn, bucket)? {
            let Some(tags) = o["TagIds"].as_array_mut() else {
                continue;
            };
            let before = tags.len();
            tags.retain(|t| t != id);
            if tags.len() != before {
                let oid = o["Id"].as_i64().unwrap_or(0);
                db::put(&conn, bucket, oid, &o)?;
            }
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
    async fn create_and_delete_untags() {
        let (app, jwt) = app_with_admin().await;
        let (st, t) = call(&app, "POST", "/api/tags", Some(&jwt), json!({"Name":"t1"})).await;
        assert_eq!(
            t,
            json!({"ID":1,"Name":"t1","Endpoints":{},"EndpointGroups":{}})
        );
        assert_eq!(st, StatusCode::OK);
        let dup = call(&app, "POST", "/api/tags", Some(&jwt), json!({"Name":"t1"})).await;
        assert_eq!(dup.0, StatusCode::CONFLICT);
        call(
            &app,
            "PUT",
            "/api/endpoints/1",
            Some(&jwt),
            json!({"TagIDs":[1]}),
        )
        .await;
        let del = call(&app, "DELETE", "/api/tags/1", Some(&jwt), json!({})).await;
        assert_eq!(del.0, StatusCode::NO_CONTENT);
        let (_, e) = call(&app, "GET", "/api/endpoints/1", Some(&jwt), json!({})).await;
        assert_eq!(e["TagIds"], json!([]));
    }
}
