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
        .merge(gitops::open_routes());
    let authed = Router::new()
        .merge(users::routes())
        .merge(endpoints::routes())
        .merge(edge::credential_routes())
        .merge(docker::routes())
        .merge(swarm::routes())
        .merge(extauth::routes())
        .merge(stacks::routes())
        .merge(stubs::routes())
        .merge(registries::routes())
        .merge(endpoint_groups::routes())
        .merge(tags::routes())
        .merge(templates::routes())
        .merge(backup::routes())
        .merge(gitops::routes())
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
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// API bodies are JSON whatever the Content-Type; add the header when missing. Only `/api/auth`
/// also rewrites `application/x-www-form-urlencoded` so legacy curl clients keep working without
/// weakening the JSON CSRF barrier on authenticated routes.
async fn default_json(mut req: axum::extract::Request) -> axum::extract::Request {
    let h = axum::http::header::CONTENT_TYPE;
    let path = req.uri().path();
    let form = path == "/api/auth"
        && req.headers().get(&h).is_some_and(|v| {
            v.as_bytes()
                .starts_with(b"application/x-www-form-urlencoded")
        });
    if path.starts_with("/api/") && (form || !req.headers().contains_key(&h)) {
        req.headers_mut()
            .insert(h, axum::http::HeaderValue::from_static("application/json"));
    }
    req
}

async fn security_headers(
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    use axum::http::{HeaderValue, header};
    let path = req.uri().path().to_string();
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
        ),
    );
    if !path.starts_with("/api/") {
        let cc = if path.starts_with("/vendor/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cc));
    }
    res
}

#[cfg(test)]
pub mod testutil;

#[cfg(test)]
mod security_header_tests {
    use super::*;
    use tower::ServiceExt;

    #[tokio::test]
    async fn static_and_api_responses_carry_security_headers() {
        let app = router(testutil::state(None), "ui");
        let res = app
            .clone()
            .oneshot(
                axum::http::Request::get("/api/status")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), axum::http::StatusCode::OK);
        assert_eq!(res.headers()["x-content-type-options"], "nosniff");
        assert_eq!(res.headers()["x-frame-options"], "DENY");
        assert_eq!(res.headers()["referrer-policy"], "no-referrer");
        assert!(
            res.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
        let ui_res = app
            .oneshot(
                axum::http::Request::get("/")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ui_res.headers()["cache-control"], "no-cache");
    }
}
