use super::{ApiResult, Claims, endpoints, err};
use crate::AppState;
use axum::{
    Extension, Router,
    body::Body,
    extract::{Path, Request, State},
    http::StatusCode,
    response::Response,
    routing::any,
};

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/endpoints/{id}/docker/{*path}", any(proxy))
}

/// The engine socket path of a local environment.
pub fn socket_of(endpoint: &serde_json::Value) -> ApiResult<String> {
    endpoint["URL"]
        .as_str()
        .and_then(|u| u.strip_prefix("unix://"))
        .map(str::to_string)
        .ok_or_else(|| {
            err(
                StatusCode::NOT_IMPLEMENTED,
                "Unsupported environment",
                "Only unix socket environments are supported",
            )
        })
}

async fn proxy(
    State(s): State<AppState>,
    Extension(c): Extension<Claims>,
    Path((id, path)): Path<(i64, String)>,
    req: Request<Body>,
) -> ApiResult<Response> {
    let e = endpoints::load_for(&s, &c, id)?;
    let mut req = req;
    let method = req.method().clone();
    super::registries::decorate_auth(&s, &c, method.as_str(), &path, req.headers_mut())?;
    super::docker_access::forward(&s, &c, &e, &path, req).await
}

/// Sends one request to the environment's engine: a local unix socket, a remote tcp:// (TLS)
/// engine, or an Edge agent through its reverse tunnel.
pub async fn send(
    s: &crate::AppState,
    endpoint: &serde_json::Value,
    target: &str,
    mut req: Request<Body>,
) -> Response {
    if endpoint["Type"] == super::edge::EDGE_DOCKER {
        let addr = match crate::tunnel::addr(s, endpoint).await {
            Ok(a) => a,
            Err(e) => {
                return axum::response::IntoResponse::into_response(err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Unable to get the tunnel address",
                    &e,
                ));
            }
        };
        let h = req.headers_mut();
        for k in h
            .keys()
            .filter(|k| k.as_str().starts_with("x-rdockragent-"))
            .cloned()
            .collect::<Vec<_>>()
        {
            h.remove(k);
        }
        for (k, v) in crate::agentsign::legacy_headers() {
            h.insert(k, v.parse().unwrap());
        }
        let url = format!("tcp://{addr}");
        return crate::docker::forward_tcp(&url, &serde_json::Value::Null, target, req).await;
    }
    if let Some(url) = endpoint["URL"].as_str().filter(|u| u.starts_with("tcp://")) {
        return crate::docker::forward_tcp(url, &endpoint["TLSConfig"], target, req).await;
    }
    match socket_of(endpoint) {
        Ok(sock) => crate::docker::forward(&sock, target, req).await,
        Err(e) => axum::response::IntoResponse::into_response(e),
    }
}
