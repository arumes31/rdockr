//! `/api/websocket/exec` and `/api/websocket/attach`: the container console. The websocket is
//! bridged to the engine's hijacked exec/attach stream; output goes out as text frames because
//! the frontend feeds `e.data` to a TextEncoder.
use super::{ApiResult, auth, bad_request, docker::socket_of, endpoints, err};
use crate::AppState;
use axum::{
    Router,
    extract::{
        Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade, rejection::WebSocketUpgradeRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Open routes (auth checked in the handler): the browser cannot set an Authorization header on a websocket, so the token
/// comes from the cookie (with Origin check) or the `token` query parameter and is checked here.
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

async fn engine_socket(
    s: &AppState,
    headers: &HeaderMap,
    p: &Params,
    is_exec: bool,
) -> ApiResult<(super::Claims, serde_json::Value)> {
    let c = auth::ws_claims(s, headers, p.token.as_deref())?;
    let e = endpoints::load_for(s, &c, p.endpoint_id)?;
    if !valid_id(&p.id) {
        return Err(bad_request("Invalid identifier"));
    }
    // Only Docker API environments (unix:// or tcp://); Edge and Kubernetes have no Docker hijack.
    if e["Type"] != 1 {
        return Err(err(
            StatusCode::NOT_IMPLEMENTED,
            "Unsupported environment",
            "Container console is only supported on Docker API environments",
        ));
    }
    let url = e["URL"].as_str().unwrap_or("");
    if !url.starts_with("tcp://") {
        socket_of(&e)?;
    }
    super::docker_access::check_ws_access(s, &c, &e, is_exec, &p.id).await?;
    Ok((c, e))
}

async fn exec(
    State(s): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<Params>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> ApiResult<Response> {
    let (c, socket) = engine_socket(&s, &headers, &p, true).await?;
    let ws = ws.map_err(|e| bad_request(&e.body_text()))?;
    super::activity::record(&s, &c.username, "exec", "/api/websocket/exec", 101);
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
    let (c, socket) = engine_socket(&s, &headers, &p, false).await?;
    let ws = ws.map_err(|e| bad_request(&e.body_text()))?;
    super::activity::record(&s, &c.username, "attach", "/api/websocket/attach", 101);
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
    let mut ping = tokio::time::interval(std::time::Duration::from_secs(30));
    ping.tick().await;
    loop {
        tokio::select! {
            _ = ping.tick() => {
                if ws.send(Message::Ping(Default::default())).await.is_err() {
                    break;
                }
            }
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
/// for the next read (even if an earlier byte was invalid); invalid bytes become U+FFFD.
pub(crate) fn take_utf8(buf: &mut Vec<u8>) -> String {
    let mut keep = 0;
    for back in 1..=buf.len().min(3) {
        let idx = buf.len() - back;
        if let Err(e) = std::str::from_utf8(&buf[idx..])
            && e.error_len().is_none()
            && e.valid_up_to() == 0
        {
            keep = back;
            break;
        }
    }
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

        // Invalid byte before a trailing incomplete UTF-8 sequence must still preserve the tail.
        let mut mixed = vec![0xff, b'a', 0xc3];
        assert_eq!(take_utf8(&mut mixed), "\u{fffd}a");
        assert_eq!(mixed, vec![0xc3]);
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
