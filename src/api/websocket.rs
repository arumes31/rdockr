//! `/api/websocket/exec` and `/api/websocket/attach`: the container console. The websocket is
//! bridged to the engine's hijacked exec/attach stream; output goes out as text frames because
//! the frontend feeds `e.data` to a TextEncoder.
use super::{ApiResult, auth, bad_request, docker::socket_of, endpoints, err, require_admin};
use crate::AppState;
use axum::{
    Router,
    extract::{
        Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade, rejection::WebSocketUpgradeRejection},
    },
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::get,
};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Open routes (auth checked in the handler): the browser cannot set an Authorization header on a websocket, so the token
/// comes from the cookie or the `token` query parameter and is checked here.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/websocket/exec", get(exec))
        .route("/api/websocket/attach", get(attach))
}

#[derive(Deserialize)]
struct Params {
    #[serde(rename = "endpointId")]
    endpoint_id: i64,
    id: String,
    token: Option<String>,
}

/// Exec ids and container ids/names only; anything else could steer the engine path.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
        && !id.starts_with('.')
}

fn engine_socket(s: &AppState, mut headers: HeaderMap, p: &Params) -> ApiResult<serde_json::Value> {
    if let Some(t) = &p.token {
        let v = format!("Bearer {t}")
            .parse()
            .map_err(|_| bad_request("Invalid token"))?;
        headers.insert(header::AUTHORIZATION, v);
    }
    let c = auth::current(s, &headers).ok_or_else(|| {
        err(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            "A valid authorisation token is missing",
        )
    })?;
    // shortcut: same rule as the Docker proxy, admins only until Phase 3 access lists.
    require_admin(&c)?;
    if !valid_id(&p.id) {
        return Err(bad_request("Invalid identifier"));
    }
    let e = endpoints::load(s, p.endpoint_id)?;
    // Local sockets and remote tcp:// engines; Edge has no hijack through its tunnel yet.
    if e["Type"] == super::edge::EDGE_DOCKER {
        socket_of(&e)?;
    }
    Ok(e)
}

async fn exec(
    State(s): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<Params>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> ApiResult<Response> {
    let socket = engine_socket(&s, headers, &p)?;
    let ws = ws.map_err(|e| bad_request(&e.body_text()))?;
    let path = format!("/exec/{}/start", p.id);
    let body = r#"{"Detach":false,"Tty":true}"#.to_string();
    Ok(ws.on_upgrade(move |w| bridge(w, socket, path, body)))
}

async fn attach(
    State(s): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<Params>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> ApiResult<Response> {
    let socket = engine_socket(&s, headers, &p)?;
    let ws = ws.map_err(|e| bad_request(&e.body_text()))?;
    let path = format!(
        "/containers/{}/attach?logs=0&stream=1&stdin=1&stdout=1&stderr=1",
        p.id
    );
    Ok(ws.on_upgrade(move |w| bridge(w, socket, path, String::new())))
}

async fn bridge(mut ws: WebSocket, socket: serde_json::Value, path: String, body: String) {
    let io = match crate::docker::hijack(&socket, &path, body).await {
        Ok(io) => io,
        Err(e) => {
            let _ = ws.send(Message::Text(format!("{e}\r\n").into())).await;
            return;
        }
    };
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut buf = vec![0u8; 8192];
    let mut pending: Vec<u8> = Vec::new();
    loop {
        tokio::select! {
            n = rd.read(&mut buf) => match n {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    pending.extend_from_slice(&buf[..n]);
                    let text = take_utf8(&mut pending);
                    if !text.is_empty() && ws.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
            },
            m = ws.recv() => match m {
                Some(Ok(Message::Text(t))) => { if wr.write_all(t.as_bytes()).await.is_err() { break; } }
                Some(Ok(Message::Binary(b))) => { if wr.write_all(&b).await.is_err() { break; } }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
        }
    }
    let _ = wr.shutdown().await;
    let _ = ws.send(Message::Close(None)).await;
}

/// Takes the decodable prefix of `buf` as text, keeping an incomplete trailing UTF-8 sequence
/// for the next read; invalid bytes become U+FFFD.
pub(crate) fn take_utf8(buf: &mut Vec<u8>) -> String {
    let keep = match std::str::from_utf8(buf) {
        Ok(_) => 0,
        Err(e) if e.error_len().is_none() => buf.len() - e.valid_up_to(),
        Err(_) => 0,
    };
    let tail = buf.split_off(buf.len() - keep);
    let text = String::from_utf8_lossy(buf).into_owned();
    *buf = tail;
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testutil::*;
    use serde_json::json;

    #[test]
    fn ids_and_utf8() {
        assert!(valid_id("a1b2c3") && valid_id("my_container-1.web"));
        for bad in ["", "../x", "a/b", "a?b", ".x", "a b"] {
            assert!(!valid_id(bad), "{bad}");
        }
        let mut b = "hé".as_bytes().to_vec();
        b.pop();
        assert_eq!(take_utf8(&mut b), "h");
        assert_eq!(b, vec![0xc3]);
        b.push(0xa9);
        assert_eq!(take_utf8(&mut b), "é");
        assert!(b.is_empty());
    }

    #[tokio::test]
    async fn needs_token_and_valid_id() {
        let (app, jwt) = app_with_admin().await;
        let ws = [
            ("connection", "upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ];
        let (st, _) = call_h(
            &app,
            "GET",
            "/api/websocket/exec?endpointId=1&id=abc",
            &ws,
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        let (st, _) = call_h(
            &app,
            "GET",
            &format!("/api/websocket/exec?endpointId=1&id=..%2Fx&token={jwt}"),
            &ws,
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = call_h(
            &app,
            "GET",
            &format!("/api/websocket/attach?endpointId=9&id=abc&token={jwt}"),
            &ws,
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        // The role comes from the database: a demoted admin's token no longer opens a console.
        let id = create_user(&app, &jwt, "ex", 1).await;
        let ex = login_as(&app, "ex", test_pw()).await;
        let (st, _) = call(
            &app,
            "PUT",
            &format!("/api/users/{id}"),
            Some(&jwt),
            json!({"Role": 2}),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = call_h(
            &app,
            "GET",
            &format!("/api/websocket/exec?endpointId=1&id=..%2Fx&token={ex}"),
            &ws,
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
}
