//! Kubernetes API client. A local environment (type 5) reaches the cluster API with the
//! in-cluster service account, or with the kubeconfig at `RDOCKR_KUBECONFIG` when rdockr runs
//! outside the cluster. An agent environment (type 6) reaches `https://{URL}/kubernetes` on the
//! agent, with rdockr's agent signature headers.
use axum::{
    body::Body,
    http::{Request, Response, StatusCode},
};
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Default, Debug, PartialEq, Clone)]
pub struct Creds {
    pub token: Option<String>,
    pub ca: Option<Vec<u8>>,
    pub cert: Option<Vec<u8>>,
    pub key: Option<Vec<u8>>,
    pub insecure: bool,
}

#[derive(Clone)]
pub enum Target {
    /// Cluster API base URL and the credentials rdockr itself uses.
    Local { base: String, creds: Creds },
    /// `https://host:port` of an agent; `user_token` makes the agent act as that
    /// service account instead of its own.
    Agent {
        base: String,
        user_token: Option<String>,
    },
}

impl Target {
    /// The same cluster acting as the service account whose bearer token is `token`.
    pub fn as_user(&self, token: &str) -> Target {
        match self {
            // The client certificate must go too: the API server prefers it to the token.
            Target::Local { base, creds } => Target::Local {
                base: base.clone(),
                creds: Creds {
                    token: Some(token.to_string()),
                    ca: creds.ca.clone(),
                    insecure: creds.insecure,
                    ..Default::default()
                },
            },
            Target::Agent { base, .. } => Target::Agent {
                base: base.clone(),
                user_token: Some(token.to_string()),
            },
        }
    }
}

/// Directory holding `token` and `ca.crt`; the in-cluster default, overridable for tests.
fn sa_dir() -> String {
    std::env::var("RDOCKR_KUBE_SA_DIR")
        .unwrap_or_else(|_| "/var/run/secrets/kubernetes.io/serviceaccount".into())
}

/// The target of a local environment whose stored URL is `url`.
pub fn local(url: &str) -> Result<Target, BoxError> {
    if let Ok(path) = std::env::var("RDOCKR_KUBECONFIG") {
        let text = std::fs::read_to_string(&path).map_err(|e| format!("kubeconfig {path}: {e}"))?;
        let (base, creds) = parse_kubeconfig(&text)?;
        return Ok(Target::Local { base, creds });
    }
    let dir = sa_dir();
    let token = std::fs::read_to_string(format!("{dir}/token"))
        .map_err(|e| format!("service account token: {e}"))?;
    Ok(Target::Local {
        base: url.to_string(),
        creds: Creds {
            token: Some(token.trim().to_string()),
            ca: std::fs::read(format!("{dir}/ca.crt")).ok(),
            ..Default::default()
        },
    })
}

pub fn agent(url: &str) -> Target {
    Target::Agent {
        base: format!("https://{}", url.trim_start_matches("tcp://")),
        user_token: None,
    }
}

/// Reads the server and credentials of a kubeconfig's first cluster and user.
/// shortcut: scans flat `key: value` lines (what k3s, kind and `kubectl config view --raw
/// --minify` write) instead of parsing YAML; file-path variants (`certificate-authority:`) and
/// exec plugins are not supported.
pub fn parse_kubeconfig(text: &str) -> Result<(String, Creds), BoxError> {
    use base64::Engine;
    let field = |k: &str| {
        text.lines().find_map(|l| {
            let l = l.trim().trim_start_matches("- ");
            l.strip_prefix(k)
                .and_then(|r| r.strip_prefix(':'))
                .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_string())
        })
    };
    let b64 = |k: &str| -> Result<Option<Vec<u8>>, BoxError> {
        field(k)
            .map(|v| base64::engine::general_purpose::STANDARD.decode(v))
            .transpose()
            .map_err(|e| format!("kubeconfig {k}: {e}").into())
    };
    let server = field("server").ok_or("kubeconfig has no cluster server")?;
    Ok((
        server,
        Creds {
            token: field("token"),
            ca: b64("certificate-authority-data")?,
            cert: b64("client-certificate-data")?,
            key: b64("client-key-data")?,
            insecure: field("insecure-skip-tls-verify").as_deref() == Some("true"),
        },
    ))
}

fn error_response(status: StatusCode, msg: String) -> Response<Body> {
    let body = serde_json::json!({ "message": msg }).to_string();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

/// Forwards one request (as an administrator) to the cluster API path and streams the answer.
pub async fn forward(t: &Target, path_and_query: &str, req: Request<Body>) -> Response<Body> {
    match try_forward(t, path_and_query, req, "admin").await {
        Ok(r) => r,
        Err(e) => error_response(StatusCode::BAD_GATEWAY, format!("kubernetes proxy: {e}")),
    }
}

/// GETs a cluster API path as rdockr itself and parses the JSON answer; non-2xx is an error.
pub async fn get_json(t: &Target, path: &str) -> Result<serde_json::Value, BoxError> {
    let res = try_forward(t, path, Request::new(Body::empty()), "rdockr").await?;
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX).await?;
    if !status.is_success() {
        return Err(format!("{path}: {status}: {}", String::from_utf8_lossy(&bytes)).into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

/// GETs a path as rdockr and returns the status and raw body (for non-JSON answers like `/metrics`).
pub async fn get_raw(t: &Target, path: &str) -> Result<(StatusCode, axum::body::Bytes), BoxError> {
    let res = try_forward(t, path, Request::new(Body::empty()), "rdockr").await?;
    let status = res.status();
    Ok((
        status,
        axum::body::to_bytes(res.into_body(), 64 << 20).await?,
    ))
}

/// Sends one JSON request as `reason` (agents only) and returns the status and parsed body
/// (Null when empty or not JSON).
pub async fn send(
    t: &Target,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    reason: &str,
) -> Result<(StatusCode, serde_json::Value), BoxError> {
    let mut req = Request::builder().method(method);
    if body.is_some() {
        let ct = if method == "PATCH" {
            "application/strategic-merge-patch+json"
        } else {
            "application/json"
        };
        req = req.header("content-type", ct);
    }
    let req = req.body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))?;
    let res = try_forward(t, path, req, reason).await?;
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX).await?;
    Ok((status, serde_json::from_slice(&bytes).unwrap_or_default()))
}

/// Operator-supplied roots for direct remote agents. Never learn them from the peer.
fn agent_credentials(path: Option<std::ffi::OsString>) -> Result<Creds, BoxError> {
    let path = path.ok_or("direct Kubernetes agents require RDOCKR_KUBE_AGENT_CA_FILE")?;
    let ca =
        std::fs::read(path).map_err(|e| format!("cannot read Kubernetes agent CA bundle: {e}"))?;
    Ok(Creds {
        ca: Some(ca),
        ..Default::default()
    })
}

/// Opens a (TLS) connection to the target; returns the stream, the host header value and the
/// path prefix requests need on that target.
pub async fn connect(t: &Target) -> Result<(Box<dyn Io>, String, &'static str), BoxError> {
    connect_with_agent_ca(t, std::env::var_os("RDOCKR_KUBE_AGENT_CA_FILE")).await
}

async fn connect_with_agent_ca(
    t: &Target,
    agent_ca: Option<std::ffi::OsString>,
) -> Result<(Box<dyn Io>, String, &'static str), BoxError> {
    let (base, creds, prefix) = match t {
        Target::Local { base, creds } => (base, Some(creds), ""),
        Target::Agent { base, .. } => (base, None, "/kubernetes"),
    };
    let uri: hyper::Uri = base.parse()?;
    let tls = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err("cluster URL must be http:// or https://".into()),
    };
    let host = uri.host().ok_or("cluster URL has no host")?;
    let dial_host = host.trim_matches(['[', ']']);
    let authority = uri
        .authority()
        .ok_or("cluster URL has no authority")?
        .to_string();
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });

    let mut connector = None;
    if matches!(t, Target::Agent { .. }) {
        if authority.contains('@') || uri.path() != "/" || uri.query().is_some() {
            return Err("agent URL must contain just a host and optional port".into());
        }
        if tls {
            let trust = agent_credentials(agent_ca)?;
            connector = Some(tls_connector(&trust)?);
        } else if !dial_host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
        {
            // HTTP is only used inside the authenticated Edge tunnel.
            return Err("unencrypted Kubernetes agents require a local Edge tunnel".into());
        }
    }
    let tcp = tokio::net::TcpStream::connect((dial_host, port)).await?;
    if !tls {
        return Ok((Box::new(tcp), authority, prefix));
    }
    let connector = match connector {
        Some(c) => c,
        None => tls_connector(creds.ok_or("missing TLS credentials")?)?,
    };
    let stream = connector
        .connect(
            rustls::pki_types::ServerName::try_from(dial_host.to_string())?,
            tcp,
        )
        .await?;
    Ok((Box::new(stream), authority, prefix))
}

/// The discovery probe uses the same verified direct transport as credential-bearing requests.
pub async fn agent_status(t: &Target) -> Result<(StatusCode, axum::http::HeaderMap), BoxError> {
    let (io, authority, _) = connect(t).await?;
    let req = Request::builder()
        .uri("/ping")
        .header("host", authority)
        .body(Body::empty())?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(conn);
    let response = sender.send_request(req).await?;
    Ok((response.status(), response.headers().clone()))
}

/// Sets the request's target credentials: the bearer token for a cluster, the signature
/// headers for an agent. `body` is the exact body sent (agents sign it).
pub fn authorize(
    t: &Target,
    h: &mut axum::http::HeaderMap,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    reason: &str,
) -> Result<(), BoxError> {
    match t {
        Target::Local { creds, .. } => {
            if let Some(tok) = &creds.token {
                h.insert("authorization", format!("Bearer {tok}").parse()?);
            }
        }
        Target::Agent {
            user_token: Some(tok),
            ..
        } => {
            // The agent acts as this service account, unsigned.
            for (k, v) in crate::agentsign::legacy_headers() {
                h.insert(k, v.parse()?);
            }
            h.insert("X-RdockrAgent-SA-Token", tok.parse()?);
        }
        Target::Agent { .. } => {
            let (path, query) = path_and_query
                .split_once('?')
                .unwrap_or((path_and_query, ""));
            for (k, v) in crate::agentsign::legacy_headers().into_iter().chain(
                crate::agentsign::request_headers(method, path, query, body, reason),
            ) {
                h.insert(k, v.parse()?);
            }
        }
    }
    Ok(())
}

async fn try_forward(
    t: &Target,
    path_and_query: &str,
    req: Request<Body>,
    reason: &str,
) -> Result<Response<Body>, BoxError> {
    let (mut parts, body) = req.into_parts();
    let (io, authority, prefix) = connect(t).await?;
    let full = format!("{prefix}{path_and_query}");
    // Agents sign the body, so buffer it; kube API request bodies are small manifests.
    let body = axum::body::to_bytes(body, 64 << 20).await?;
    parts.uri = full.parse()?;
    let h = &mut parts.headers;
    // rdockr's own credentials must never reach the cluster.
    for k in ["cookie", "connection", "authorization", "upgrade"] {
        h.remove(k);
    }
    h.insert("host", authority.parse()?);
    authorize(t, h, parts.method.as_str(), &full, &body, reason)?;
    let req = Request::from_parts(parts, Body::from(body));
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(conn);
    Ok(sender.send_request(req).await?.map(Body::new))
}

pub fn tls_connector(c: &Creds) -> Result<tokio_rustls::TlsConnector, BoxError> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    // ring is deprecated in rustls for lacking post-quantum key exchange; it builds without
    // cmake/clang, which aws-lc-rs would need. shortcut: switch to aws-lc-rs once the build image has them.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = if c.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
    } else {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(c.ca.as_deref().unwrap_or_default()) {
            roots.add(cert?)?;
        }
        if roots.is_empty() {
            return Err("no trusted Kubernetes CA certificates".into());
        }
        builder.with_root_certificates(roots)
    };
    let config = match (&c.cert, &c.key) {
        (Some(cert), Some(key)) => builder.with_client_auth_cert(
            CertificateDer::pem_slice_iter(cert).collect::<Result<_, _>>()?,
            PrivateKeyDer::from_pem_slice(key)?,
        )?,
        _ => builder.with_no_client_auth(),
    };
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// Accepts any server certificate (agents and `insecure-skip-tls-verify` clusters) while
/// still checking the handshake signatures.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn direct_agent_tls_needs_operator_roots() {
        let target = super::agent("127.0.0.1:1234");
        let err = super::connect_with_agent_ca(&target, None)
            .await
            .err()
            .expect("unconfigured direct agent must fail");
        assert!(err.to_string().contains("RDOCKR_KUBE_AGENT_CA_FILE"));
    }

    #[tokio::test]
    async fn direct_agent_tls_checks_the_peer() {
        use rustls::pki_types::PrivatePkcs8KeyDer;
        use std::{ffi::OsString, sync::Arc};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let other_cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let paths = (
            std::env::temp_dir().join(format!("rdockr-test-{}.pem", uuid::Uuid::new_v4())),
            std::env::temp_dir().join(format!("rdockr-test-{}.pem", uuid::Uuid::new_v4())),
        );
        std::fs::write(&paths.0, cert.cert.pem()).unwrap();
        std::fs::write(&paths.1, other_cert.cert.pem()).unwrap();

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let peer = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let _ = acceptor.accept(stream).await;
            }
        });
        let result = async {
            let target = super::agent(&format!("127.0.0.1:{port}"));
            let trusted = super::connect_with_agent_ca(&target, Some(OsString::from(&paths.0)))
                .await
                .is_ok();
            let unrelated = super::connect_with_agent_ca(&target, Some(OsString::from(&paths.1)))
                .await
                .is_ok();
            (trusted, unrelated)
        };
        let observed = tokio::time::timeout(std::time::Duration::from_secs(5), result).await;
        peer.abort();
        let _ = std::fs::remove_file(paths.0);
        let _ = std::fs::remove_file(paths.1);
        assert_eq!(observed.unwrap(), (true, false));
    }

    use super::*;

    #[test]
    fn kubeconfig_fields() {
        let k = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: Q0E=\n    server: https://k3s:6443\n  name: default\nusers:\n- name: default\n  user:\n    client-certificate-data: Q0VSVA==\n    client-key-data: S0VZ\n";
        let (server, c) = parse_kubeconfig(k).unwrap();
        assert_eq!(server, "https://k3s:6443");
        assert_eq!(c.ca.as_deref(), Some(&b"CA"[..]));
        assert_eq!(c.cert.as_deref(), Some(&b"CERT"[..]));
        assert_eq!(c.key.as_deref(), Some(&b"KEY"[..]));
        assert_eq!((c.token, c.insecure), (None, false));
        let (_, c) =
            parse_kubeconfig("server: \"https://x\"\ninsecure-skip-tls-verify: true\ntoken: abc\n")
                .unwrap();
        assert_eq!((c.token.as_deref(), c.insecure), (Some("abc"), true));
        assert!(parse_kubeconfig("users: []").is_err());
    }

    #[test]
    fn user_identity() {
        let admin = Target::Local {
            base: "https://k".into(),
            creds: Creds {
                token: Some("admin".into()),
                ca: Some(b"CA".to_vec()),
                cert: Some(b"C".to_vec()),
                key: Some(b"K".to_vec()),
                insecure: false,
            },
        };
        let Target::Local { creds, .. } = admin.as_user("user") else {
            panic!()
        };
        // The client certificate would override the token, so it must go.
        assert_eq!((creds.cert, creds.key), (None, None));
        assert_eq!(
            (creds.token.as_deref(), creds.ca.as_deref()),
            (Some("user"), Some(&b"CA"[..]))
        );
        let mut h = axum::http::HeaderMap::new();
        authorize(
            &agent("10.0.0.1:9001").as_user("sa"),
            &mut h,
            "GET",
            "/kubernetes/api",
            b"",
            "admin",
        )
        .unwrap();
        assert_eq!(h["X-RdockrAgent-SA-Token"], "sa");
        assert!(h.contains_key("X-RdockrAgent-Signature"));
        assert!(!h.contains_key("X-RdockrAgent-Privileged-Reason"));
        assert!(!h.contains_key("X-RdockrAgent-Request-Signature"));
    }
}
