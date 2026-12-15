//! HTTP API. Each API area is one module exposing `routes()`; `router` merges them.
//! Modules that need a login add their routes to `authed`, the rest to `open`.
pub mod access;
pub mod activity;
pub mod auth;
pub mod backup;
pub mod common;
pub mod docker;
pub mod docker_access;
pub mod edge;
pub mod endpoint_groups;
pub mod endpoints;
pub mod extauth;
pub mod gitops;
pub mod kube_access;
pub mod kubectl;
pub mod kubernetes;
pub mod kubernetes_read;
pub mod kubernetes_resources;
pub mod kubernetes_write;
pub mod registries;
pub mod resource_controls;
pub mod settings;
pub mod stacks;
pub mod stubs;
pub mod swarm;
pub mod system;
pub mod tags;
pub mod teams;
pub mod templates;
pub mod users;
pub mod websocket;

pub use common::*;

use crate::AppState;
use axum::{Router, middleware};

pub fn router(state: AppState, public_dir: &str) -> Router {
    let open = Router::new()
        .merge(system::routes())
        .merge(auth::routes())
        .merge(extauth::open_routes())
        .merge(websocket::routes())
        .merge(kubernetes::open_routes())
        .merge(backup::open_routes())
        .merge(edge::routes())
        .merge(detached(gitops::open_routes()));
    let authed = Router::new()
        .merge(users::routes())
        .merge(endpoints::routes())
        .merge(docker::routes())
        .merge(detached(swarm::routes()))
        .merge(extauth::routes())
        .merge(detached(stacks::routes()))
        .merge(stubs::routes())
        .merge(registries::routes())
        .merge(endpoint_groups::routes())
        .merge(tags::routes())
        .merge(templates::routes())
        .merge(backup::routes())
        .merge(detached(gitops::routes()))
        .merge(kubernetes::routes())
        .merge(kubernetes_resources::routes())
        .merge(kubernetes_write::routes())
        .merge(kubernetes_read::routes())
        .merge(kubectl::routes())
        .merge(teams::routes())
        .merge(resource_controls::routes())
        .merge(settings::routes())
        .merge(activity::routes())
        // Inner layer: runs after require_auth, so it sees the caller's Claims.
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            activity::track,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ));
    open.merge(authed)
        .fallback_service(tower_http::services::ServeDir::new(public_dir))
        .layer(middleware::map_request(default_json))
        .with_state(state)
}

/// API bodies are JSON whatever the Content-Type; axum's Json extractor needs the header, so a request without one, or with curl's default form type, is treated as JSON.
async fn default_json(mut req: axum::extract::Request) -> axum::extract::Request {
    let h = axum::http::header::CONTENT_TYPE;
    let form = req.headers().get(&h).is_some_and(|v| {
        v.as_bytes()
            .starts_with(b"application/x-www-form-urlencoded")
    });
    if req.uri().path().starts_with("/api/") && (form || !req.headers().contains_key(&h)) {
        req.headers_mut()
            .insert(h, axum::http::HeaderValue::from_static("application/json"));
    }
    req
}

#[cfg(test)]
pub mod testutil;

/// Runs each handler in its own task. Deploys can take minutes; without this, a client or proxy
/// that gives up drops the handler mid-way, kills compose and skips the status/cleanup writes.
fn detached(r: Router<AppState>) -> Router<AppState> {
    r.route_layer(middleware::from_fn(
        |req: axum::extract::Request, next: middleware::Next| async move {
            tokio::spawn(next.run(req)).await.unwrap_or_else(|_| {
                axum::response::IntoResponse::into_response(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                )
            })
        },
    ))
}

#[cfg(test)]
mod detached_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tower::ServiceExt;

    static DONE: AtomicBool = AtomicBool::new(false);

    #[tokio::test]
    async fn handler_finishes_after_the_client_gives_up() {
        let app = detached(Router::new().route(
            "/slow",
            axum::routing::post(|| async {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                DONE.store(true, Ordering::SeqCst);
            }),
        ))
        .with_state(testutil::state(None));
        let req = axum::http::Request::post("/slow")
            .body(axum::body::Body::empty())
            .unwrap();
        // The client drops the request after 20 ms, long before the handler is done.
        let gave_up = tokio::time::timeout(std::time::Duration::from_millis(20), app.oneshot(req));
        assert!(gave_up.await.is_err());
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert!(DONE.load(Ordering::SeqCst));
    }
}
