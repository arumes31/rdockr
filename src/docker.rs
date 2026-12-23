use axum::{
    body::Body,
    http::{HeaderMap, Request, Response, StatusCode},
};
use hyper_util::rt::TokioIo;
use std::time::Duration;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_UPGRADE_ERR_BODY: usize = 64 * 1024;

fn proxy_error(e: BoxError) -> Response<Body> {
    let body = serde_json::json!({
        "message": "Unable to connect to Docker engine",
        "details": e.to_string(),
    })
    .to_string();
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

/// Forwards one request to the Docker engine on a Unix socket and streams the answer back.
/// `path_and_query` is the Docker API path, e.g. `/containers/json?all=1`.
pub async fn forward(socket: &str, path_and_query: &str, req: Request<Body>) -> Response<Body> {
    try_forward(socket, path_and_query, req)
        .await
        .unwrap_or_else(proxy_error)
}

async fn try_forward(
    socket: &str,
    path_and_query: &str,
    mut req: Request<Body>,
) -> Result<Response<Body>, BoxError> {
    let (mut sender, conn) = tokio::time::timeout(CONNECT_TIMEOUT, async {
        let stream = tokio::net::UnixStream::connect(socket)
            .await
            .map_err(|e| Box::new(e) as BoxError)?;
        hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| Box::new(e) as BoxError)
    })
    .await
    .map_err(|_| -> BoxError { "timed out connecting to Docker socket".into() })??;
    tokio::spawn(conn);
    *req.uri_mut() = path_and_query.parse()?;
    let h = req.headers_mut();
    h.insert("host", "docker".parse()?);
    h.remove("connection");
    // rdockr's token must never reach the engine.
    h.remove("authorization");
    h.remove("cookie");
    Ok(sender.send_request(req).await?.map(Body::new))
}

/// Hijacked engine connection (exec start / attach): raw bytes both ways.
pub type Hijacked = TokioIo<hyper::upgrade::Upgraded>;

/// Sends `POST path` with `Upgrade: tcp` and returns the raw stream once the engine answers 101.
/// `endpoint` is a stored environment: a local `unix://` socket or a remote `tcp://` engine (TLS).
/// Connection setup (TCP, TLS, upgrade) is bounded; the console stream itself is not.
pub async fn hijack(
    endpoint: &serde_json::Value,
    path: &str,
    body: String,
) -> Result<Hijacked, BoxError> {
    tokio::time::timeout(Duration::from_secs(30), open_hijack(endpoint, path, body))
        .await
        .map_err(|_| "timed out connecting to the engine")?
}

async fn open_hijack(
    endpoint: &serde_json::Value,
    path: &str,
    body: String,
) -> Result<Hijacked, BoxError> {
    let url = endpoint["URL"].as_str().unwrap_or_default();
    if let Some(sock) = url.strip_prefix("unix://") {
        return upgrade(tokio::net::UnixStream::connect(sock).await?, path, body).await;
    }
    let addr = url
        .strip_prefix("tcp://")
        .ok_or("unsupported environment URL")?;
    let tls = &endpoint["TLSConfig"];
    let (addr, host) = engine_addr(addr.trim_end_matches('/'), tls["TLS"] == true)?;
    let tcp = tokio::net::TcpStream::connect(addr.as_str()).await?;
    if tls["TLS"] != true {
        return upgrade(tcp, path, body).await;
    }
    let read = |k: &str| {
        tls[k]
            .as_str()
            .filter(|p| !p.is_empty())
            .map(std::fs::read)
            .transpose()
    };
    let creds = crate::kube::Creds {
        token: None,
        ca: read("TLSCACert")?,
        cert: read("TLSCert")?,
        key: read("TLSKey")?,
        insecure: tls["TLSSkipVerify"] == true,
    };
    let name = rustls::pki_types::ServerName::try_from(host)?;
    let stream = crate::kube::tls_connector(&creds)?
        .connect(name, tcp)
        .await?;
    upgrade(stream, path, body).await
}

/// `host[:port]` of a tcp:// URL as (connect address, TLS server name). The port defaults
/// like the REST client's (443 with TLS, 80 without); IPv6 takes brackets: `[::1]:2376`.
fn engine_addr(authority: &str, tls: bool) -> Result<(String, String), BoxError> {
    let default = if tls { 443 } else { 80 };
    let port = |p: &str| {
        p.parse::<u16>()
            .map_err(|_| format!("invalid port in engine address {authority}"))
    };
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or("unclosed [ in engine address")?;
        let port = match after {
            "" => default,
            _ => port(after.strip_prefix(':').ok_or("invalid engine address")?)?,
        };
        return Ok((format!("[{host}]:{port}"), host.to_string()));
    }
    if authority.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok((format!("[{authority}]:{default}"), authority.to_string()));
    }
    Ok(match authority.rsplit_once(':') {
        Some((h, p)) => (format!("{h}:{}", port(p)?), h.to_string()),
        None => (format!("{authority}:{default}"), authority.to_string()),
    })
}

async fn upgrade<T>(io: T, path: &str, body: String) -> Result<Hijacked, BoxError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(conn.with_upgrades());
    let req = Request::post(path)
        .header("host", "docker")
        .header("connection", "Upgrade")
        .header("upgrade", "tcp")
        .header("content-type", "application/json")
        .body(Body::from(body))?;
    let res = sender.send_request(req).await?;
    if res.status() != StatusCode::SWITCHING_PROTOCOLS {
        let status = res.status();
        let b = axum::body::to_bytes(Body::new(res.into_body()), MAX_UPGRADE_ERR_BODY).await?;
        return Err(format!("engine answered {status}: {}", String::from_utf8_lossy(&b)).into());
    }
    Ok(TokioIo::new(hyper::upgrade::on(res).await?))
}

/// Forwards one request to a remote Docker engine (`tcp://` URL, optionally TLS) and streams
/// the answer back. `tls` is the environment's stored `TLSConfig`.
pub async fn forward_tcp(
    url: &str,
    tls: &serde_json::Value,
    path_and_query: &str,
    req: Request<Body>,
) -> Response<Body> {
    try_forward_tcp(url, tls, path_and_query, req)
        .await
        .unwrap_or_else(proxy_error)
}

/// The HTTP(S) client for a remote engine, built from the environment's TLS settings.
pub fn tcp_client(tls: &serde_json::Value) -> Result<reqwest::Client, BoxError> {
    // Long pulls and log streams must not be cut, so no overall timeout.
    let mut b = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    if tls["TLS"] == true {
        if tls["TLSSkipVerify"] == true {
            b = b.danger_accept_invalid_certs(true);
        } else if let Some(ca) = tls["TLSCACert"].as_str().filter(|p| !p.is_empty()) {
            let certs = reqwest::Certificate::from_pem_bundle(&std::fs::read(ca)?)?;
            b = b.tls_certs_only(certs);
        }
        if let (Some(c), Some(k)) = (tls["TLSCert"].as_str(), tls["TLSKey"].as_str())
            && !c.is_empty()
            && !k.is_empty()
        {
            let mut pem = std::fs::read(c)?;
            pem.push(b'\n');
            pem.extend(std::fs::read(k)?);
            b = b.identity(reqwest::Identity::from_pem(&pem)?);
        }
    }
    Ok(b.build()?)
}

/// `tcp://host:port` as an http(s) base URL.
pub fn tcp_base(url: &str, tls: bool) -> String {
    let host = url
        .strip_prefix("tcp://")
        .unwrap_or(url)
        .trim_end_matches('/');
    format!("{}://{host}", if tls { "https" } else { "http" })
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let conn_extra: Vec<String> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    for h in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(h);
    }
    for h in conn_extra {
        headers.remove(h.as_str());
    }
}

async fn try_forward_tcp(
    url: &str,
    tls: &serde_json::Value,
    path_and_query: &str,
    req: Request<Body>,
) -> Result<Response<Body>, BoxError> {
    // shortcut: a client per request (re-reads the TLS files); cache per environment if it shows up in profiles.
    let client = tcp_client(tls)?;
    let (parts, body) = req.into_parts();
    let mut headers = parts.headers;
    strip_hop_by_hop(&mut headers);
    for h in ["host", "authorization", "cookie", "content-length"] {
        headers.remove(h);
    }
    let target = format!("{}{path_and_query}", tcp_base(url, tls["TLS"] == true));
    let mut rb = client.request(parts.method, target).headers(headers);
    if axum::body::HttpBody::size_hint(&body).exact() != Some(0) {
        rb = rb.body(reqwest::Body::wrap_stream(body.into_data_stream()));
    }
    let res = rb.send().await?;
    let mut res_headers = res.headers().clone();
    strip_hop_by_hop(&mut res_headers);
    let mut out = Response::builder().status(res.status());
    for (k, v) in &res_headers {
        out = out.header(k, v);
    }
    Ok(out.body(Body::from_stream(res.bytes_stream()))?)
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request};

    #[test]
    fn engine_addr_defaults_ports_and_handles_ipv6() {
        for (input, tls, addr, host) in [
            ("agent.lan", true, "agent.lan:443", "agent.lan"),
            ("agent.lan", false, "agent.lan:80", "agent.lan"),
            ("10.0.0.5:9001", true, "10.0.0.5:9001", "10.0.0.5"),
            ("[fd00::1]", true, "[fd00::1]:443", "fd00::1"),
            ("[fd00::1]:2376", true, "[fd00::1]:2376", "fd00::1"),
            ("fd00::1", false, "[fd00::1]:80", "fd00::1"),
        ] {
            assert_eq!(
                super::engine_addr(input, tls).unwrap(),
                (addr.to_string(), host.to_string()),
                "{input}"
            );
        }
        for bad in [
            "[::1]:bad",
            "[::1]junk",
            "[::1",
            "agent.lan:bad",
            "agent.lan:",
        ] {
            assert!(super::engine_addr(bad, true).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn forward_tcp_streams_and_strips_auth() {
        use axum::{http::HeaderMap, routing::post};
        let echo = axum::Router::new().route(
            "/v1/echo",
            post(|h: HeaderMap, body: String| async move {
                format!("{body}|auth={}", h.contains_key("authorization"))
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, echo).await.unwrap() });
        let req = Request::post("/x")
            .header("authorization", "Bearer secret")
            .body(Body::from("hello"))
            .unwrap();
        let res = super::forward_tcp(
            &format!("tcp://{addr}/"),
            &serde_json::json!({}),
            "/v1/echo",
            req,
        )
        .await;
        assert_eq!(res.status(), 200);
        let b = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&b[..], b"hello|auth=false");
    }

    #[tokio::test]
    async fn forward_tcp_does_not_follow_redirects() {
        use axum::{
            Router,
            http::{StatusCode, header},
            routing::get,
        };
        let redir = Router::new().route(
            "/redir",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://127.0.0.1:1/")],
                )
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, redir).await.unwrap() });
        let res = super::forward_tcp(
            &format!("tcp://{addr}"),
            &serde_json::json!({}),
            "/redir",
            Request::get("/x").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::FOUND);
    }

    #[tokio::test]
    async fn forward_error_matches_api_contract() {
        let res = super::forward(
            "/nonexistent-rdockr-socket-test.sock",
            "/_ping",
            Request::get("/_ping").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(res.status(), axum::http::StatusCode::BAD_GATEWAY);
        assert_eq!(
            res.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let b: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 4096).await.unwrap())
                .unwrap();
        assert!(b["message"].is_string());
        assert!(b["details"].is_string());
    }

    /// Needs network and `git`: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn real_clone() {
        let dir =
            std::env::temp_dir().join(format!("rdockr-clone-{}", uuid::Uuid::new_v4().simple()));
        let git = serde_json::json!({"URL": "https://github.com/docker/awesome-compose.git", "ReferenceName": "refs/heads/master"});
        let hash = crate::api::gitops::clone(&git, &dir).await.unwrap();
        assert_eq!(hash.len(), 40);
        assert!(dir.join("README.md").is_file());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tcp_base_url() {
        assert_eq!(
            super::tcp_base("tcp://10.0.0.1:2376/", true),
            "https://10.0.0.1:2376"
        );
        assert_eq!(super::tcp_base("tcp://h:2375", false), "http://h:2375");
    }
}
